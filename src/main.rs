//! One local, serialized owner. The host account owns the Unix socket.
//! The outbound cells-link process handles controller authentication.
use cells_agent::{MAX_ARGS, MAX_REQUEST};
use serde_json::{Value, json};
use std::{
    env,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::PathBuf,
    time::Duration,
};

fn receive(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_REQUEST + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_REQUEST {
        return Err(io::Error::other("input too large"));
    }
    Ok(bytes)
}
fn parse(data: &[u8]) -> io::Result<Vec<String>> {
    let args: Vec<String> = serde_json::from_slice(data)?;
    if args.is_empty() || args.len() > MAX_ARGS {
        return Err(io::Error::other("invalid operation"));
    }
    Ok(args)
}
fn base() -> io::Result<PathBuf> {
    let dir = PathBuf::from(env::var_os("HOME").ok_or_else(|| io::Error::other("HOME missing"))?)
        .join(".local/share/bitop-cells/managed-v1");
    if dir.canonicalize()? != dir || dir.metadata()?.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::other("unsafe store"));
    }
    Ok(dir)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn serve() -> io::Result<()> {
    use cells_runtime::managed::dispatch;
    use std::fs;
    use std::{
        os::unix::{fs::FileTypeExt, net::UnixListener},
        time::Instant,
    };
    let dir = base()?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("agent.lock"))?;
    lock.try_lock()
        .map_err(|_| io::Error::other("agent already running"))?;
    let socket = cells_agent::agent_socket(&dir);
    if socket.try_exists()? && socket.symlink_metadata()?.file_type().is_socket() {
        fs::remove_file(&socket)?
    }
    let listener = UnixListener::bind(socket)?;
    listener.set_nonblocking(true)?;
    let mut next = Instant::now();
    loop {
        if Instant::now() >= next {
            if let Err(e) = dispatch(&dir, &["reconcile"]) {
                eprintln!("reconcile: {e}")
            }
            next = Instant::now() + Duration::from_secs(2);
        }
        match listener.accept() {
            Ok((mut peer, _)) => {
                let result: io::Result<Value> = (|| {
                    peer.set_read_timeout(Some(Duration::from_secs(3)))?;
                    peer.set_write_timeout(Some(Duration::from_secs(3)))?;
                    let args = parse(&receive(&peer)?)?;
                    dispatch(&dir, &args.iter().map(String::as_str).collect::<Vec<_>>())
                })();
                let reply = match result {
                    Ok(value) => json!({"ok":value}),
                    Err(e) => json!({"error":e.to_string()}),
                };
                let _ = peer.write_all(reply.to_string().as_bytes());
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e),
        }
    }
}
fn call() -> io::Result<()> {
    let body = receive(io::stdin())?;
    parse(&body)?;
    let mut peer = UnixStream::connect(cells_agent::agent_socket(&base()?))?;
    peer.set_read_timeout(Some(Duration::from_secs(90)))?;
    peer.write_all(&body)?;
    peer.shutdown(Shutdown::Write)?;
    let reply: Value = cells_agent::read_reply(peer)?;
    if let Some(value) = reply.get("ok") {
        println!("{value}");
        Ok(())
    } else {
        Err(io::Error::other(
            reply["error"]
                .as_str()
                .unwrap_or("invalid reply")
                .to_owned(),
        ))
    }
}
fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    let result = match args.as_slice() {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        [op] if op == "serve" => serve(),
        [op] if op == "call" => call(),
        _ => Err(io::Error::other("expected serve or call")),
    };
    if let Err(error) = result {
        eprintln!("{}", json!({"error":error.to_string()}));
        std::process::exit(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_requests() {
        assert!(receive(&[0; 98305][..]).is_err());
        assert!(parse(b"[]").is_err());
        assert!(parse(br#"["list"]"#).is_ok());
        assert!(parse(br#"[1]"#).is_err());
    }
}
