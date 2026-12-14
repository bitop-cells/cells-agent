//! Worker-side bridge between a local Unix socket and an authenticated data
//! TLS connection to the controller relay. The guest stream carries its own
//! framed FIN; this bridge never parses or synthesizes framing and aborts both
//! sockets on any EOF, error, timeout, or revocation.
use cells_core::link::{Client, DATA_PROTOCOL};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::Shutdown,
    ops::Range,
    os::unix::net::UnixStream,
    thread,
    time::{Duration, Instant},
};

const CHUNK: usize = 16 * 1024;
const IDLE: Duration = Duration::from_secs(45);
const STALL: Duration = Duration::from_secs(8);
const TICK: Duration = Duration::from_millis(4);
const MAX_TLS_OPS: usize = 8;

fn denied() -> io::Error {
    ErrorKind::PermissionDenied.into()
}

fn check_handshake(handshaking: bool, alpn: Option<&[u8]>, has_peer_cert: bool) -> io::Result<()> {
    if handshaking || alpn != Some(DATA_PROTOCOL) || !has_peer_cert {
        return Err(denied());
    }
    Ok(())
}

fn validate_tls(tls: &Client) -> io::Result<()> {
    check_handshake(
        tls.conn.is_handshaking(),
        tls.conn.alpn_protocol(),
        tls.conn.peer_certificates().is_some_and(|c| !c.is_empty()),
    )
}

enum WireRead {
    WouldBlock,
    Eof,
    Progressed { plaintext: usize, peer_closed: bool },
}

trait Remote {
    fn wants_write(&self) -> bool;
    fn enqueue(&mut self, data: &[u8]) -> io::Result<()>;
    fn flush_write(&mut self) -> io::Result<usize>;
    fn read_plain(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    fn read_wire(&mut self) -> io::Result<WireRead>;
    fn abort(&mut self);
}

impl Remote for Client {
    fn wants_write(&self) -> bool {
        self.conn.wants_write()
    }

    fn enqueue(&mut self, data: &[u8]) -> io::Result<()> {
        self.conn.writer().write_all(data)
    }

    fn flush_write(&mut self) -> io::Result<usize> {
        self.conn.write_tls(&mut self.sock)
    }

    fn read_plain(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.conn.reader().read(buf)
    }

    fn read_wire(&mut self) -> io::Result<WireRead> {
        match self.conn.read_tls(&mut self.sock) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(WireRead::WouldBlock),
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(WireRead::Progressed {
                plaintext: 0,
                peer_closed: false,
            }),
            Err(e) => Err(e),
            Ok(0) => Ok(WireRead::Eof),
            Ok(_) => {
                let state = self.conn.process_new_packets().map_err(io::Error::other)?;
                Ok(WireRead::Progressed {
                    plaintext: state.plaintext_bytes_to_read(),
                    peer_closed: state.peer_has_closed(),
                })
            }
        }
    }

    fn abort(&mut self) {
        let _ = self.sock.shutdown(Shutdown::Both);
    }
}

/// Bridge one local Unix stream with an established `bitop-cells-data/1` TLS
/// client connection. Sends the exact 32-byte raw ticket first, then relays
/// opaque bytes full duplex with bounded buffers, independent backpressure,
/// 45s idle timeout, bounded write stalls, and live `current()` checks.
pub fn bridge(
    mut local: UnixStream,
    mut tls: Client,
    ticket: [u8; 32],
    current: impl Fn() -> bool,
) -> io::Result<()> {
    let result = validate_tls(&tls).and_then(|()| {
        if !current() {
            return Err(denied());
        }
        local.set_nonblocking(true)?;
        tls.sock.set_nonblocking(true)?;
        run(&mut local, &mut tls, ticket, &current, IDLE, STALL)
    });
    let _ = local.shutdown(Shutdown::Both);
    tls.abort();
    result
}

enum Step {
    Data,
    Control,
    Idle,
    Eof,
}

enum PlainRead {
    Data(usize),
    Idle,
    Eof,
}

fn send_ticket(
    remote: &mut impl Remote,
    ticket: [u8; 32],
    current: &impl Fn() -> bool,
    stall_timeout: Duration,
) -> io::Result<()> {
    if !current() {
        return Err(denied());
    }
    remote.enqueue(&ticket)?;
    let mut last_progress = Instant::now();
    while remote.wants_write() {
        if !current() {
            return Err(denied());
        }
        match remote.flush_write() {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(_) => last_progress = Instant::now(),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                let Some(left) = stall_timeout.checked_sub(last_progress.elapsed()) else {
                    return Err(ErrorKind::TimedOut.into());
                };
                thread::sleep(TICK.min(left));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn flush_tls(
    remote: &mut impl Remote,
    pending_tls_data: &mut bool,
    tls_stall: &mut Option<Instant>,
) -> io::Result<Step> {
    let mut wrote = false;
    let had_data = *pending_tls_data;
    for _ in 0..MAX_TLS_OPS {
        if !remote.wants_write() {
            break;
        }
        match remote.flush_write() {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(_) => {
                wrote = true;
                *tls_stall = Some(Instant::now());
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                tls_stall.get_or_insert_with(Instant::now);
                break;
            }
            Err(e) => return Err(e),
        }
    }
    if !remote.wants_write() {
        *pending_tls_data = false;
        *tls_stall = None;
    } else {
        tls_stall.get_or_insert_with(Instant::now);
    }
    if wrote {
        Ok(if had_data { Step::Data } else { Step::Control })
    } else {
        Ok(Step::Idle)
    }
}

fn pump_local_to_tls(
    local: &mut UnixStream,
    remote: &mut impl Remote,
    buf: &mut [u8],
    pending_tls_data: &mut bool,
    tls_stall: &mut Option<Instant>,
) -> io::Result<Step> {
    if remote.wants_write() {
        return flush_tls(remote, pending_tls_data, tls_stall);
    }
    *pending_tls_data = false;
    *tls_stall = None;
    let n = loop {
        match local.read(buf) {
            Ok(0) => return Ok(Step::Eof),
            Ok(n) => break n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Step::Idle),
            Err(e) => return Err(e),
        }
    };
    remote.enqueue(&buf[..n])?;
    *pending_tls_data = true;
    *tls_stall = Some(Instant::now());
    let _ = flush_tls(remote, pending_tls_data, tls_stall)?;
    Ok(Step::Data)
}

fn read_tls_plain(remote: &mut impl Remote, buf: &mut [u8]) -> io::Result<PlainRead> {
    match remote.read_plain(buf) {
        Ok(0) => return Ok(PlainRead::Eof),
        Ok(n) => return Ok(PlainRead::Data(n)),
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }
    for _ in 0..MAX_TLS_OPS {
        match remote.read_wire()? {
            WireRead::WouldBlock => return Ok(PlainRead::Idle),
            WireRead::Eof => return Err(ErrorKind::UnexpectedEof.into()),
            WireRead::Progressed {
                plaintext,
                peer_closed,
            } => {
                if plaintext > 0 || peer_closed {
                    break;
                }
            }
        }
    }
    match remote.read_plain(buf) {
        Ok(0) => Ok(PlainRead::Eof),
        Ok(n) => Ok(PlainRead::Data(n)),
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(PlainRead::Idle),
        Err(e) => Err(e),
    }
}

fn write_local(
    local: &mut UnixStream,
    buf: &[u8],
    pending: &mut Range<usize>,
    local_stall: &mut Option<Instant>,
) -> io::Result<Step> {
    let mut wrote = false;
    for _ in 0..MAX_TLS_OPS {
        if pending.start >= pending.end {
            break;
        }
        match local.write(&buf[pending.clone()]) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => {
                wrote = true;
                pending.start += n;
                *local_stall = Some(Instant::now());
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                local_stall.get_or_insert_with(Instant::now);
                break;
            }
            Err(e) => return Err(e),
        }
    }
    if pending.start >= pending.end {
        *pending = 0..0;
        *local_stall = None;
    }
    Ok(if wrote { Step::Data } else { Step::Idle })
}

fn pump_tls_to_local(
    remote: &mut impl Remote,
    local: &mut UnixStream,
    buf: &mut [u8],
    pending: &mut Range<usize>,
    local_stall: &mut Option<Instant>,
) -> io::Result<Step> {
    if pending.start < pending.end {
        return write_local(local, buf, pending, local_stall);
    }
    *local_stall = None;
    let n = match read_tls_plain(remote, buf)? {
        PlainRead::Data(n) => n,
        PlainRead::Idle => return Ok(Step::Idle),
        PlainRead::Eof => return Ok(Step::Eof),
    };
    *pending = 0..n;
    *local_stall = Some(Instant::now());
    let _ = write_local(local, buf, pending, local_stall)?;
    Ok(Step::Data)
}

fn check_stall(since: Option<Instant>, stall_timeout: Duration) -> io::Result<()> {
    if let Some(started) = since
        && started.elapsed() >= stall_timeout
    {
        return Err(ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn next_sleep(
    activity: Instant,
    idle_timeout: Duration,
    tls_stall: Option<Instant>,
    local_stall: Option<Instant>,
    stall_timeout: Duration,
) -> Option<Duration> {
    let mut wait = idle_timeout.checked_sub(activity.elapsed())?;
    for started in [tls_stall, local_stall].into_iter().flatten() {
        wait = wait.min(stall_timeout.checked_sub(started.elapsed())?);
    }
    Some(wait.min(TICK))
}

fn run(
    local: &mut UnixStream,
    remote: &mut impl Remote,
    ticket: [u8; 32],
    current: &impl Fn() -> bool,
    idle_timeout: Duration,
    stall_timeout: Duration,
) -> io::Result<()> {
    send_ticket(remote, ticket, current, stall_timeout)?;

    let mut from_local = vec![0u8; CHUNK].into_boxed_slice();
    let mut to_local = vec![0u8; CHUNK].into_boxed_slice();
    let mut to_local_range = 0..0;
    let mut pending_tls_data = false;
    let mut tls_stall = None;
    let mut local_stall = None;
    let mut activity = Instant::now();

    loop {
        if !current() {
            return Err(denied());
        }
        let a = pump_local_to_tls(
            local,
            remote,
            &mut from_local,
            &mut pending_tls_data,
            &mut tls_stall,
        )?;
        if matches!(a, Step::Eof) {
            return Ok(());
        }

        if !current() {
            return Err(denied());
        }
        let b = pump_tls_to_local(
            remote,
            local,
            &mut to_local,
            &mut to_local_range,
            &mut local_stall,
        )?;
        if matches!(b, Step::Eof) {
            return Ok(());
        }

        if matches!(a, Step::Data) || matches!(b, Step::Data) {
            activity = Instant::now();
        }
        check_stall(tls_stall, stall_timeout)?;
        check_stall(local_stall, stall_timeout)?;
        if activity.elapsed() >= idle_timeout {
            return Err(ErrorKind::TimedOut.into());
        }

        if matches!(a, Step::Idle) && matches!(b, Step::Idle) {
            if remote.wants_write() && tls_stall.is_none() {
                continue;
            }
            let Some(sleep_for) = next_sleep(
                activity,
                idle_timeout,
                tls_stall,
                local_stall,
                stall_timeout,
            ) else {
                return Err(ErrorKind::TimedOut.into());
            };
            thread::sleep(sleep_for);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::VecDeque,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    /// Nonblocking TLS-like test remote backed by a UnixStream pair, with
    /// optional write-pause, chunked ciphertext framing, close_notify, and
    /// peak buffer accounting to exercise every rustls state transition.
    struct MockTls {
        sock: UnixStream,
        outgoing: VecDeque<u8>,
        max_outgoing: Arc<AtomicUsize>,
        incoming_plain: VecDeque<u8>,
        incoming_wire_chunk: usize,
        wire_pending: usize,
        write_paused: Arc<AtomicBool>,
        read_eof_is_close_notify: bool,
        peer_closed: bool,
        control_noise: bool,
        aborted: Arc<AtomicBool>,
    }

    impl MockTls {
        fn pair() -> (Self, UnixStream) {
            let (a, b) = UnixStream::pair().unwrap();
            a.set_nonblocking(true).unwrap();
            b.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            b.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            (
                Self {
                    sock: a,
                    outgoing: VecDeque::new(),
                    max_outgoing: Arc::new(AtomicUsize::new(0)),
                    incoming_plain: VecDeque::new(),
                    incoming_wire_chunk: 4096,
                    wire_pending: 0,
                    write_paused: Arc::new(AtomicBool::new(false)),
                    read_eof_is_close_notify: false,
                    peer_closed: false,
                    control_noise: false,
                    aborted: Arc::new(AtomicBool::new(false)),
                },
                b,
            )
        }
    }

    impl Remote for MockTls {
        fn wants_write(&self) -> bool {
            !self.outgoing.is_empty()
        }

        fn enqueue(&mut self, data: &[u8]) -> io::Result<()> {
            self.outgoing.extend(data);
            self.max_outgoing
                .fetch_max(self.outgoing.len(), Ordering::SeqCst);
            Ok(())
        }

        fn flush_write(&mut self) -> io::Result<usize> {
            if self.write_paused.load(Ordering::Acquire) {
                return Err(ErrorKind::WouldBlock.into());
            }
            let (slice, _) = self.outgoing.as_slices();
            if slice.is_empty() {
                return Ok(0);
            }
            let n = self.sock.write(slice)?;
            self.outgoing.drain(..n);
            Ok(n)
        }

        fn read_plain(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.incoming_plain.is_empty() {
                if self.peer_closed {
                    return Ok(0);
                }
                return Err(ErrorKind::WouldBlock.into());
            }
            let n = buf.len().min(self.incoming_plain.len());
            for slot in &mut buf[..n] {
                *slot = self.incoming_plain.pop_front().unwrap();
            }
            Ok(n)
        }

        fn read_wire(&mut self) -> io::Result<WireRead> {
            if self.control_noise {
                return Ok(WireRead::Progressed {
                    plaintext: 0,
                    peer_closed: false,
                });
            }
            let mut tmp = vec![0u8; self.incoming_wire_chunk];
            match self.sock.read(&mut tmp) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(WireRead::WouldBlock),
                Err(e) => Err(e),
                Ok(0) => {
                    if self.read_eof_is_close_notify {
                        self.peer_closed = true;
                        Ok(WireRead::Progressed {
                            plaintext: 0,
                            peer_closed: true,
                        })
                    } else {
                        Ok(WireRead::Eof)
                    }
                }
                Ok(n) => {
                    // Simulate multi-chunk TLS record deframing when wire_pending > 0.
                    self.incoming_plain.extend(&tmp[..n]);
                    if self.wire_pending > 0 {
                        self.wire_pending -= 1;
                        return Ok(WireRead::Progressed {
                            plaintext: 0,
                            peer_closed: false,
                        });
                    }
                    Ok(WireRead::Progressed {
                        plaintext: self.incoming_plain.len(),
                        peer_closed: self.peer_closed,
                    })
                }
            }
        }

        fn abort(&mut self) {
            self.aborted.store(true, Ordering::Release);
            let _ = self.sock.shutdown(Shutdown::Both);
        }
    }

    fn run_mock(
        mut local: UnixStream,
        mut remote: MockTls,
        ticket: [u8; 32],
        current: impl Fn() -> bool,
        idle: Duration,
        stall: Duration,
    ) -> io::Result<()> {
        local.set_nonblocking(true)?;
        let result = run(&mut local, &mut remote, ticket, &current, idle, stall);
        let _ = local.shutdown(Shutdown::Both);
        remote.abort();
        result
    }

    fn assert_closed(stream: &mut UnixStream) {
        let mut b = [0u8; 1];
        match stream.read(&mut b) {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::UnexpectedEof
                        | ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("expected closed stream, got {other:?}"),
        }
    }

    #[test]
    fn handshake_validation_rejects_control_and_incomplete_tls() {
        assert_eq!(IDLE, Duration::from_secs(45));
        assert!(STALL < IDLE);

        assert!(check_handshake(false, Some(b"bitop-cells-data/1"), true).is_ok());
        assert_eq!(
            check_handshake(true, Some(b"bitop-cells-data/1"), true)
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            check_handshake(false, Some(b"bitop-cells/1"), true)
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            check_handshake(false, None, true).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            check_handshake(false, Some(b"http/1.1"), true)
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            check_handshake(false, Some(b"bitop-cells-data/1"), false)
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn ticket_first_opaque_framed_fin_and_full_duplex() {
        let (mut local_peer, local_bridge) = UnixStream::pair().unwrap();
        local_peer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (remote, mut remote_peer) = MockTls::pair();
        let ticket = [0xA5; 32];
        let alive = Arc::new(AtomicBool::new(true));
        let alive_ref = Arc::clone(&alive);

        // Pre-queue bytes on local before bridge starts to prove ticket still goes first.
        local_peer.write_all(b"\0\x04ping\0\0").unwrap();

        let h = thread::spawn(move || {
            run_mock(
                local_bridge,
                remote,
                ticket,
                move || alive_ref.load(Ordering::Acquire),
                Duration::from_secs(5),
                Duration::from_secs(2),
            )
        });

        let mut got_ticket = [0u8; 32];
        remote_peer.read_exact(&mut got_ticket).unwrap();
        assert_eq!(got_ticket, ticket);

        // Framed request + guest framed FIN pass through unchanged; channel stays open.
        let mut req = [0u8; 8];
        remote_peer.read_exact(&mut req).unwrap();
        assert_eq!(&req, b"\0\x04ping\0\0");

        // Full-duplex multi-chunk transfer in both directions simultaneously.
        let payload_up: Vec<u8> = (0..(CHUNK * 6 + 37)).map(|i| (i % 251) as u8).collect();
        let payload_down: Vec<u8> = (0..(CHUNK * 7 + 19)).map(|i| (i % 241) as u8).collect();
        let up_copy = payload_up.clone();
        let down_copy = payload_down.clone();
        let mut local_writer = local_peer.try_clone().unwrap();
        let mut remote_writer = remote_peer.try_clone().unwrap();

        let t1 = thread::spawn(move || local_writer.write_all(&up_copy).unwrap());
        let t2 = thread::spawn(move || remote_writer.write_all(&down_copy).unwrap());

        let mut recv_up = vec![0u8; payload_up.len()];
        let mut recv_down = vec![0u8; payload_down.len()];
        let t3 = thread::spawn(move || {
            remote_peer.read_exact(&mut recv_up).unwrap();
            (remote_peer, recv_up)
        });
        local_peer.read_exact(&mut recv_down).unwrap();
        let (mut remote_peer, recv_up) = t3.join().unwrap();
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(recv_up, payload_up);
        assert_eq!(recv_down, payload_down);

        // Local half-close must NOT synthesize a framed FIN; it aborts both sockets.
        local_peer.shutdown(Shutdown::Write).unwrap();
        assert_closed(&mut remote_peer);
        assert_closed(&mut local_peer);
        assert!(h.join().unwrap().is_ok());
    }

    #[test]
    fn remote_abrupt_eof_and_close_notify_abort_both_sockets() {
        for close_notify in [false, true] {
            let (mut local_peer, local_bridge) = UnixStream::pair().unwrap();
            local_peer
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let (mut remote, mut remote_peer) = MockTls::pair();
            remote.read_eof_is_close_notify = close_notify;
            let ticket = [7u8; 32];

            let h = thread::spawn(move || {
                run_mock(
                    local_bridge,
                    remote,
                    ticket,
                    || true,
                    Duration::from_secs(5),
                    Duration::from_secs(2),
                )
            });

            let mut got = [0u8; 32];
            remote_peer.read_exact(&mut got).unwrap();
            assert_eq!(got, ticket);
            remote_peer.write_all(b"final").unwrap();
            drop(remote_peer);

            let mut received = [0u8; 5];
            local_peer.read_exact(&mut received).unwrap();
            assert_eq!(&received, b"final");
            assert_closed(&mut local_peer);

            let res = h.join().unwrap();
            if close_notify {
                assert!(res.is_ok());
            } else {
                assert_eq!(res.unwrap_err().kind(), ErrorKind::UnexpectedEof);
            }
        }
    }

    #[test]
    fn backpressure_bounds_ram_and_keeps_opposite_direction_moving() {
        let (mut local_peer, local_bridge) = UnixStream::pair().unwrap();
        local_peer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        local_peer.set_nonblocking(false).unwrap();
        let (remote, mut remote_peer) = MockTls::pair();
        let write_paused = Arc::clone(&remote.write_paused);
        let max_outgoing = Arc::clone(&remote.max_outgoing);
        let ticket = [3u8; 32];

        let h = thread::spawn(move || {
            run_mock(
                local_bridge,
                remote,
                ticket,
                || true,
                Duration::from_secs(5),
                Duration::from_secs(2),
            )
        });

        let mut got = [0u8; 32];
        remote_peer.read_exact(&mut got).unwrap();

        // Pause TLS writes so local -> tls is backpressured.
        write_paused.store(true, Ordering::Release);
        local_peer.set_nonblocking(true).unwrap();
        let junk = vec![0x42u8; CHUNK * 16];
        let mut pushed = 0usize;
        let mut blocked = 0;
        while pushed < junk.len() && blocked < 5 {
            match local_peer.write(&junk[pushed..]) {
                Ok(n) => {
                    pushed += n;
                    blocked = 0;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    blocked += 1;
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("unexpected write error: {e}"),
            }
        }
        local_peer.set_nonblocking(false).unwrap();
        // Outgoing TLS queue must never grow beyond a single CHUNK.
        assert!(pushed > 0);
        assert!(max_outgoing.load(Ordering::SeqCst) <= CHUNK);

        // Opposite direction (tls -> local) must still flow freely while local -> tls is paused!
        remote_peer.write_all(b"still-alive").unwrap();
        let mut msg = [0u8; 11];
        local_peer.read_exact(&mut msg).unwrap();
        assert_eq!(&msg, b"still-alive");

        // Resume TLS writes and verify all buffered local bytes arrive intact.
        write_paused.store(false, Ordering::Release);
        let mut drained = vec![0u8; pushed];
        remote_peer.read_exact(&mut drained).unwrap();
        assert_eq!(drained, junk[..pushed]);

        drop(local_peer);
        assert_closed(&mut remote_peer);
        assert!(h.join().unwrap().is_ok());
    }

    #[test]
    fn current_false_aborts_promptly_under_load_and_before_ticket() {
        // 1) Already false before start: never sends ticket, aborts both sockets.
        let (mut local_peer, local_bridge) = UnixStream::pair().unwrap();
        let (remote, mut remote_peer) = MockTls::pair();
        let aborted = Arc::clone(&remote.aborted);
        let err = run_mock(
            local_bridge,
            remote,
            [9u8; 32],
            || false,
            Duration::from_secs(5),
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(aborted.load(Ordering::Acquire));
        assert_closed(&mut local_peer);
        assert_closed(&mut remote_peer);

        // 2) Flipped to false under continuous load: exits promptly.
        let (mut local_peer, local_bridge) = UnixStream::pair().unwrap();
        let (remote, mut remote_peer) = MockTls::pair();
        let alive = Arc::new(AtomicBool::new(true));
        let alive_bridge = Arc::clone(&alive);
        let h = thread::spawn(move || {
            run_mock(
                local_bridge,
                remote,
                [4u8; 32],
                move || alive_bridge.load(Ordering::Acquire),
                Duration::from_secs(5),
                Duration::from_secs(2),
            )
        });

        let mut got = [0u8; 32];
        remote_peer.read_exact(&mut got).unwrap();

        let flood_alive = Arc::clone(&alive);
        let mut local_flood = local_peer.try_clone().unwrap();
        let flood = thread::spawn(move || {
            let chunk = [0x11u8; CHUNK];
            while flood_alive.load(Ordering::Acquire) {
                if local_flood.write_all(&chunk).is_err() {
                    break;
                }
            }
        });
        let drain_alive = Arc::clone(&alive);
        let mut remote_drain = remote_peer.try_clone().unwrap();
        let drain = thread::spawn(move || {
            let mut sink = [0u8; CHUNK];
            while drain_alive.load(Ordering::Acquire) {
                match remote_drain.read(&mut sink) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });

        thread::sleep(Duration::from_millis(30));
        let start = Instant::now();
        alive.store(false, Ordering::Release);
        let err = h.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(start.elapsed() < Duration::from_millis(500));
        let _ = flood.join();
        let _ = drain.join();
        assert_closed(&mut local_peer);
    }

    #[test]
    fn idle_and_stall_timeouts_bound_wedged_streams() {
        // 1) Idle timeout fires even with zero-plaintext TLS control noise.
        let (mut local_peer, local_bridge) = UnixStream::pair().unwrap();
        let (mut remote, mut remote_peer) = MockTls::pair();
        remote.control_noise = true;
        let start = Instant::now();
        let h = thread::spawn(move || {
            run_mock(
                local_bridge,
                remote,
                [5u8; 32],
                || true,
                Duration::from_millis(60),
                Duration::from_secs(2),
            )
        });
        let mut got = [0u8; 32];
        remote_peer.read_exact(&mut got).unwrap();
        let err = h.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(50));
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_closed(&mut local_peer);
        assert_closed(&mut remote_peer);

        // 2) Stalled ticket send times out at stall bound.
        let (mut local_peer, local_bridge) = UnixStream::pair().unwrap();
        let (remote, mut remote_peer) = MockTls::pair();
        remote.write_paused.store(true, Ordering::Release);
        let start = Instant::now();
        let err = run_mock(
            local_bridge,
            remote,
            [6u8; 32],
            || true,
            Duration::from_secs(5),
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_closed(&mut local_peer);
        assert_closed(&mut remote_peer);

        // 3) Stalled local -> tls write times out even while tls -> local keeps flowing!
        let (mut local_peer, local_bridge) = UnixStream::pair().unwrap();
        local_peer
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (remote, mut remote_peer) = MockTls::pair();
        let write_paused = Arc::clone(&remote.write_paused);
        let h = thread::spawn(move || {
            run_mock(
                local_bridge,
                remote,
                [8u8; 32],
                || true,
                Duration::from_secs(5),
                Duration::from_millis(80),
            )
        });
        let mut got = [0u8; 32];
        remote_peer.read_exact(&mut got).unwrap();
        write_paused.store(true, Ordering::Release);
        local_peer.write_all(b"wedged-outbound").unwrap();

        let start = Instant::now();
        // Keep feeding the opposite direction to prove stall is independent of global idle!
        while start.elapsed() < Duration::from_millis(250) {
            if remote_peer.write_all(b"x").is_err() {
                break;
            }
            let mut b = [0u8; 1];
            if local_peer.read(&mut b).unwrap_or(0) == 0 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let err = h.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_closed(&mut local_peer);
        assert_closed(&mut remote_peer);

        // 4) Stalled tls -> local write times out even while local -> tls keeps flowing!
        let (mut local_peer, local_bridge) = UnixStream::pair().unwrap();
        local_peer
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (remote, mut remote_peer) = MockTls::pair();
        let h = thread::spawn(move || {
            run_mock(
                local_bridge,
                remote,
                [10u8; 32],
                || true,
                Duration::from_secs(5),
                Duration::from_millis(160),
            )
        });
        let mut got = [0u8; 32];
        remote_peer.read_exact(&mut got).unwrap();

        // Fill local_peer's receive buffer and the bridge's staging buffer until
        // remote_peer stays backpressured even after giving the bridge time to drain.
        remote_peer.set_nonblocking(true).unwrap();
        let filler = [0x55u8; CHUNK];
        let mut blocked = 0;
        while blocked < 5 {
            match remote_peer.write(&filler) {
                Ok(_) => blocked = 0,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    blocked += 1;
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        remote_peer.set_nonblocking(false).unwrap();

        // Opposite direction (local -> tls) still moves data while tls -> local is stalled.
        local_peer.write_all(b"up").unwrap();
        let mut up = [0u8; 2];
        remote_peer.read_exact(&mut up).unwrap();
        assert_eq!(&up, b"up");

        // Continue feeding local -> tls; tls -> local stall must still trip TimedOut.
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(400) {
            if local_peer.write_all(b"y").is_err() {
                break;
            }
            let mut b = [0u8; 1];
            if remote_peer.read(&mut b).unwrap_or(0) == 0 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let err = h.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_closed(&mut remote_peer);
    }

    #[test]
    fn multi_chunk_tls_deframing_delivers_record() {
        let (mut local_peer, local_bridge) = UnixStream::pair().unwrap();
        local_peer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (mut remote, mut remote_peer) = MockTls::pair();
        remote.incoming_wire_chunk = 4;
        remote.wire_pending = 3;
        let ticket = [0x33; 32];

        let h = thread::spawn(move || {
            run_mock(
                local_bridge,
                remote,
                ticket,
                || true,
                Duration::from_secs(5),
                Duration::from_secs(2),
            )
        });

        let mut got = [0u8; 32];
        remote_peer.read_exact(&mut got).unwrap();
        assert_eq!(got, ticket);

        remote_peer.write_all(b"0123456789abcdef").unwrap();
        let mut out = [0u8; 16];
        local_peer.read_exact(&mut out).unwrap();
        assert_eq!(&out, b"0123456789abcdef");

        drop(local_peer);
        assert_closed(&mut remote_peer);
        assert!(h.join().unwrap().is_ok());
    }
}
