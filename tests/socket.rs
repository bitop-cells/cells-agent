//! Run the actual client with an isolated HOME and a disposable Unix peer.
use std::{
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[test]
fn local_call_preserves_arguments_and_waits_for_an_explicit_reply() {
    // macOS TMPDIR plus the supervisor suffix can exceed sockaddr_un.sun_path.
    let home = tempfile::tempdir_in("/tmp").unwrap();
    let dir = home.path().join(".local/share/bitop-cells/managed-v1");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut client = Command::new(env!("CARGO_BIN_EXE_cells-agent"))
        .arg("call")
        .env("HOME", home.path().canonicalize().unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let body = br#"["status","c-0123456789abcdef0123456789abcdef"]"#;
    client.stdin.take().unwrap().write_all(body).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut peer = loop {
        match listener.accept() {
            Ok((peer, _)) => break peer,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("missing local request: {e}"),
        }
    };
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut input = Vec::new();
    peer.read_to_end(&mut input).unwrap();
    assert_eq!(input, body);
    peer.write_all(br#"{"ok":{"state":"stopped"}}"#).unwrap();
    drop(peer);
    let output = client.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"{\"state\":\"stopped\"}\n");
}
