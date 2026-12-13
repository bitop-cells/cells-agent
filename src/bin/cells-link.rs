//! Outbound-only adapter from one pinned controller to the existing local socket.
use cells_agent::{MAX_ARGS, MAX_REQUEST};
use cells_core::link;
use serde_json::{Value, json};
use std::{
    env,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

fn call(socket: &Path, args: &[String]) -> io::Result<Value> {
    if args.is_empty() {
        return Ok(json!({"ok":"pong"}));
    }
    let body = serde_json::to_vec(args)?;
    if body.len() > MAX_REQUEST || args.len() > MAX_ARGS {
        return Err(io::Error::other("invalid request"));
    }
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(90)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&body)?;
    stream.shutdown(Shutdown::Write)?;
    Ok(serde_json::from_reader(
        stream.take(link::MAX_FRAME as u64),
    )?)
}

fn session(dir: &Path, socket: &Path) -> io::Result<()> {
    let mut tls = link::connect(dir)?;
    let mut last = 0;
    loop {
        let (sequence, args): (u64, Vec<String>) = link::read(&mut tls, MAX_REQUEST)?;
        if sequence != last + 1 {
            return Err(io::Error::other("out of order request"));
        }
        if last == 0 {
            eprintln!(
                "connected: TLS 1.3 {:?}",
                tls.conn.negotiated_key_exchange_group().map(|g| g.name())
            );
        }
        last = sequence;
        let reply = call(socket, &args)
            .unwrap_or_else(|_| json!({"error":"local agent unavailable; outcome unknown"}));
        link::send(&mut tls, &(sequence, reply))?;
    }
}
fn main() -> io::Result<()> {
    let home = PathBuf::from(env::var_os("HOME").ok_or_else(|| io::Error::other("missing HOME"))?);
    let dir = home.join(".config/bitop-cells/link");
    let socket = home.join(".local/share/bitop-cells/managed-v1/agent.sock");
    let mut delay = 1;
    loop {
        let start = Instant::now();
        if let Err(error) = session(&dir, &socket) {
            eprintln!("link closed: {:?}; reconnecting", error.kind())
        }
        if start.elapsed() > Duration::from_secs(20) {
            delay = 1
        }
        thread::sleep(Duration::from_secs(delay));
        delay = (delay * 2).min(30)
    }
}
