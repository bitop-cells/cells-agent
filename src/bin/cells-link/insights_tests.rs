use super::*;
use std::io::Read;
use std::os::unix::net::UnixListener;
use std::sync::mpsc;

const CELL: &str = "c-0123456789abcdef0123456789abcdef";
const REF: &str = "c-0123456789abcdef0123456789abcdef@42";
const WAIT: Duration = Duration::from_secs(4);

fn accept(listener: &UnixListener, verb: &str, reference: &str) -> UnixStream {
    let until = Instant::now() + WAIT;
    listener.set_nonblocking(true).unwrap();
    let mut peer = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("worker request missing: {e}"),
        }
    };
    peer.set_nonblocking(false).unwrap();
    peer.set_read_timeout(Some(WAIT)).unwrap();
    peer.set_write_timeout(Some(WAIT)).unwrap();
    let mut wire = Vec::new();
    Read::by_ref(&mut peer)
        .take(256)
        .read_to_end(&mut wire)
        .unwrap();
    let mut expected = vec![verb, reference];
    if verb == "stats" && reference == REF {
        expected.push("bounded-v1");
    }
    assert_eq!(wire, serde_json::to_vec(&expected).unwrap());
    peer
}

#[test]
fn capability_and_fixed_target_only() {
    let hello = call(Path::new("no socket"), &[]).unwrap();
    assert_eq!(hello, json!({"ok":"pong","stats":"bounded-v1"}));
    assert!(insights::sample(&[
        "stats".into(),
        REF.into(),
        "bounded-v1".into()
    ]));
    assert!(!insights::sample(&["stats".into(), REF.into()]));
    for target in [
        CELL,
        &format!("{CELL}@0"),
        &format!("{CELL}@+3"),
        &format!("{CELL}@03"),
        &REF.to_ascii_uppercase(),
        "missing@1",
    ] {
        assert!(!insights::sample(&[
            "stats".into(),
            target.into(),
            "bounded-v1".into()
        ]));
    }
    assert!(!insights::sample(&["stop".into(), REF.into()]));
    assert!(!insights::sample(&[
        "stats".into(),
        REF.into(),
        "extra".into()
    ]));
}

#[test]
fn complete_tagged_sample_survives_an_immediate_supervisor_close() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("agent.sock");
    let listener = UnixListener::bind(&path).unwrap();
    thread::scope(|s| {
        let caller = s.spawn(|| call(&path, &["stats".into(), REF.into(), "bounded-v1".into()]));
        let mut peer = accept(&listener, "stats", REF);
        let response = json!({"ok":{"generation":42,"cpu_usage_ns":17}});
        peer.write_all(&serde_json::to_vec(&response).unwrap())
            .unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        drop(peer);
        assert_eq!(caller.join().unwrap().unwrap(), response);
    });
}

#[test]
fn abandoned_local_reply_does_not_block_or_become_a_stop_reply() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("agent.sock");
    let listener = UnixListener::bind(&path).unwrap();
    thread::scope(|s| {
        let (tx, rx) = mpsc::channel();
        let client = s.spawn(move || {
            let start = Instant::now();
            let failure =
                call(&path, &["stats".into(), REF.into(), "bounded-v1".into()]).unwrap_err();
            tx.send((failure.kind(), start.elapsed())).unwrap();
            call(&path, &["stop".into(), REF.into()]).unwrap()
        });
        let mut sample = accept(&listener, "stats", REF);
        sample.write_all(br#"{"ok":"#).unwrap();
        let end = Instant::now() + WAIT;
        let (kind, elapsed) = loop {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(v) => break v,
                Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() < end => {
                    if sample.write_all(b" ").is_err() {
                        break rx.recv_timeout(WAIT).unwrap();
                    }
                }
                Err(e) => panic!("late sample did not release the link: {e}"),
            }
        };
        let mut stop = accept(&listener, "stop", REF);
        let _ = sample.write_all(br#"{"state":"running"}}"#);
        drop(sample);
        let reply = json!({"ok":{"state":"stopped"}});
        stop.write_all(&serde_json::to_vec(&reply).unwrap())
            .unwrap();
        drop(stop);
        assert_eq!(client.join().unwrap(), reply);
        assert!(matches!(
            kind,
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        assert!((Duration::from_secs(1)..WAIT).contains(&elapsed));
    });
}

#[test]
fn bare_stats_keeps_its_existing_supervisor_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("agent.sock");
    let listener = UnixListener::bind(&path).unwrap();
    thread::scope(|s| {
        let caller = s.spawn(|| call(&path, &["stats".into(), CELL.into()]));
        let mut peer = accept(&listener, "stats", CELL);
        thread::sleep(Duration::from_millis(1550));
        let response = json!({"ok":{"cpu_usage_ns":17}});
        peer.write_all(&serde_json::to_vec(&response).unwrap())
            .unwrap();
        drop(peer);
        assert_eq!(caller.join().unwrap().unwrap(), response);
    });
}
