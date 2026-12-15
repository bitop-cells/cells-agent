//! Outbound-only adapter from one pinned controller to the existing local socket.
use cells_agent::{MAX_ARGS, MAX_REQUEST};
use cells_core::link;
use serde_json::{Value, json};
use std::{
    env,
    io::{self, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "insights")]
#[path = "cells-link/insights.rs"]
mod insights;
#[cfg(all(test, feature = "insights"))]
#[path = "cells-link/insights_tests.rs"]
mod insights_tests;
#[path = "cells-link/project.rs"]
mod project;

fn call(socket: &Path, args: &[String]) -> io::Result<Value> {
    if args.is_empty() {
        // Existing controllers read only "ok". New ones require the
        // capability on the authenticated hello before asking for samples.
        #[cfg(feature = "insights")]
        return Ok(json!({"ok":"pong","stats":"bounded-v1"}));
        #[cfg(not(feature = "insights"))]
        return Ok(json!({"ok":"pong"}));
    }
    let body = serde_json::to_vec(args)?;
    if body.len() > MAX_REQUEST || args.len() > MAX_ARGS {
        return Err(io::Error::other("invalid request"));
    }
    #[cfg(feature = "insights")]
    if insights::sample(args) {
        return insights::read(socket, &body);
    }
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(90)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&body)?;
    stream.shutdown(Shutdown::Write)?;
    cells_agent::read_reply(stream)
}

fn session(dir: &Path, socket: &Path, links: &Arc<project::Links>) -> io::Result<()> {
    // Project grants never outlive the control session that installed them.
    let _control = links.control();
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
        let reply = links
            .job(&args, |args| call(socket, args))
            .unwrap_or_else(|_| json!({"error":"local agent unavailable; outcome unknown"}));
        link::send(&mut tls, &(sequence, reply))?;
    }
}
fn main() -> io::Result<()> {
    let home = PathBuf::from(env::var_os("HOME").ok_or_else(|| io::Error::other("missing HOME"))?);
    let dir = home.join(".config/bitop-cells/link");
    let socket = cells_agent::agent_socket(&home.join(".local/share/bitop-cells/managed-v1"));
    let links = project::Links::new(&dir, &socket);
    let mut delay = 1;
    loop {
        let start = Instant::now();
        if let Err(error) = session(&dir, &socket, &links) {
            eprintln!("link closed: {:?}; reconnecting", error.kind())
        }
        if start.elapsed() > Duration::from_secs(20) {
            delay = 1
        }
        thread::sleep(Duration::from_secs(delay));
        delay = (delay * 2).min(30)
    }
}
