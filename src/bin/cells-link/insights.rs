//! A slow, read-only sample must release the control link before queued
//! lifecycle commands expire. Nothing is retried. Each job has its own
//! supervisor socket, so a late result can never become the next reply.
use super::*;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketType};
use std::io::Read;

const BUDGET: Duration = Duration::from_millis(1200);

pub(super) fn sample(args: &[String]) -> bool {
    let [op, target, version] = args else {
        return false;
    };
    op == "stats"
        && version == "bounded-v1"
        && target.split_once('@').is_some_and(|(id, generation)| {
            id.strip_prefix("c-").is_some_and(|s| {
                s.len() == 32
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            }) && !generation.starts_with('0')
                && generation.bytes().all(|b| b.is_ascii_digit())
                && generation.parse::<u64>().is_ok()
        })
}

struct Sample {
    peer: UnixStream,
    deadline: Instant,
}

impl Sample {
    fn left(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|n| !n.is_zero())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
}

impl Read for Sample {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // The supervisor closes immediately after replying. On macOS a
        // new SO_RCVTIMEO can fail with EINVAL after that close, even with
        // data still queued. Drain the nonblocking socket through EOF.
        loop {
            let left = self.left()?;
            match self.peer.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
            let mut fds = [PollFd::new(&self.peer, PollFlags::IN)];
            let timeout = Timespec::try_from(left).map_err(|_| io::ErrorKind::InvalidInput)?;
            poll(&mut fds, Some(&timeout))?;
        }
    }
}

pub(super) fn read(socket: &Path, body: &[u8]) -> io::Result<Value> {
    let deadline = Instant::now() + BUDGET;
    let fd = net::socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
    let mut sample = Sample {
        peer: UnixStream::from(fd),
        deadline,
    };
    // Do not wait for a place in a full local accept queue. The small
    // fixed request must fit immediately or the observation is skipped.
    sample.peer.set_nonblocking(true)?;
    net::connect(&sample.peer, &SocketAddrUnix::new(socket)?)?;
    sample.left()?;
    sample.peer.write_all(body)?;
    sample.peer.shutdown(Shutdown::Write)?;
    let result = cells_agent::read_reply(&mut sample)?;
    sample.left()?;
    Ok(result)
}
