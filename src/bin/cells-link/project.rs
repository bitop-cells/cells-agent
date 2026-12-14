//! Cross-host project grants carried over the pinned controller endpoint.
//! Only an acknowledged `project-split` activates a grant. It lives in memory,
//! never outlasts its policy or the control session, and reaches nothing but
//! the supervisor's `r-{key}` socket and the pinned data endpoint.
use cells_agent::relay;
use cells_core::{
    link,
    project::{
        label,
        network::{MAX_SECONDS, Policy},
    },
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    io::{self, ErrorKind, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// The unit allows eight tasks: main, one standby watcher and three bridges.
const MAX_BRIDGES: usize = 3;
const MAX_GRANTS: usize = 8;
const TICK: Duration = Duration::from_millis(10);
const RETRY: Duration = Duration::from_millis(250);
const TICKET_WAIT: Duration = Duration::from_secs(2);
const WRITE_WAIT: Duration = Duration::from_secs(3);
const TRIGGER: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Role {
    Source,
    Destination,
}

#[derive(Debug, Eq, PartialEq)]
struct Plan {
    key: String,
    role: Role,
    issued_at: u64,
    expires_at: u64,
}

struct Grant {
    role: Role,
    generation: u64,
    deadline: Instant,
    expires_at: u64,
    revoked: AtomicBool,
}

#[derive(Default)]
struct State {
    grants: HashMap<String, Arc<Grant>>,
    watching: bool,
}

struct Standby {
    grant: Arc<Grant>,
    stream: Option<UnixStream>,
    retry: Instant,
}

pub struct Links {
    dir: PathBuf,
    store: PathBuf,
    generation: AtomicU64,
    bridges: AtomicUsize,
    state: Mutex<State>,
}

/// Held for one control session. Every grant ends with it.
pub struct Control(Arc<Links>);

impl Drop for Control {
    fn drop(&mut self) {
        self.0.reset()
    }
}

struct Slot(Arc<Links>);

impl Slot {
    fn take(links: &Arc<Links>) -> Option<Self> {
        links
            .bridges
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < MAX_BRIDGES).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(links.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.bridges.fetch_sub(1, Ordering::SeqCst);
    }
}

fn denied() -> io::Error {
    ErrorKind::PermissionDenied.into()
}

fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

fn hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn ticket(text: &str) -> Option<[u8; 32]> {
    if !hex(text, 64) {
        return None;
    }
    let mut out = [0; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Accept one directed rule between two members on two hosts, one of them here.
fn plan(args: &[String], alias: &str) -> Option<Plan> {
    let [_, key, raw] = args else { return None };
    if !hex(key, 32) {
        return None;
    }
    let policy: Policy = serde_json::from_str(raw).ok()?;
    let [rule] = policy.rules.as_slice() else {
        return None;
    };
    if !policy.valid() || policy.project.members.len() != 2 {
        return None;
    }
    let host = |name: &str| {
        let member = policy.project.members.iter().find(|m| m.name == name)?;
        let endpoint = policy
            .endpoints
            .iter()
            .find(|e| e.cell_id == member.cell_id)?;
        Some(endpoint.host.as_str())
    };
    let (from, to) = (host(&rule.from)?, host(&rule.to)?);
    let role = match alias {
        _ if from == to => return None,
        a if a == from => Role::Source,
        a if a == to => Role::Destination,
        _ => return None,
    };
    Some(Plan {
        key: key.clone(),
        role,
        issued_at: policy.issued_at,
        expires_at: policy.expires_at,
    })
}

/// Read exactly one ticket before a total deadline, however the bytes arrive.
fn read_ticket<S: Read>(
    stream: &mut S,
    wait: Duration,
    timeout: impl Fn(&S, Duration) -> io::Result<()>,
) -> io::Result<[u8; 32]> {
    let deadline = Instant::now() + wait;
    let mut out = [0; 32];
    let mut filled = 0;
    while filled < out.len() {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(ErrorKind::TimedOut)?;
        timeout(stream, left)?;
        match stream.read(&mut out[filled..]) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

impl Grant {
    fn live(&self, links: &Links) -> bool {
        !self.revoked.load(Ordering::SeqCst)
            && self.generation == links.generation.load(Ordering::SeqCst)
            && Instant::now() < self.deadline
            && wall() < self.expires_at
    }
    fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst)
    }
}

impl Links {
    pub fn new(dir: &Path, socket: &Path) -> Arc<Self> {
        Arc::new(Self {
            dir: dir.into(),
            store: socket.parent().unwrap_or(Path::new("/nonexistent")).into(),
            generation: AtomicU64::new(0),
            bridges: AtomicUsize::new(0),
            state: Mutex::default(),
        })
    }

    pub fn control(self: &Arc<Self>) -> Control {
        self.reset();
        Control(self.clone())
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn reset(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        for (_, grant) in self.lock().grants.drain() {
            grant.revoke()
        }
    }

    fn purge(&self, state: &mut State) {
        state.grants.retain(|_, grant| {
            let live = grant.live(self);
            if !live {
                grant.revoke()
            }
            live
        })
    }

    fn revoke(&self, key: &str) {
        if let Some(grant) = self.lock().grants.remove(key) {
            grant.revoke()
        }
    }

    fn alias(&self) -> Option<String> {
        let text = fs::read_to_string(self.store.join("project.enabled")).ok()?;
        let alias = text.trim_end_matches('\n');
        label(alias).then(|| alias.into())
    }

    /// Answer one controller job. `call` reaches the local supervisor.
    pub fn job(
        self: &Arc<Self>,
        args: &[String],
        call: impl Fn(&[String]) -> io::Result<Value>,
    ) -> io::Result<Value> {
        match args.first().map(String::as_str) {
            Some("project-split") => self.split(args, call),
            Some("project-accept") => Ok(self.accept(args)),
            Some("project-close") => {
                // Stop relaying even when the supervisor cannot confirm.
                if let Some(key) = args.get(1) {
                    self.revoke(key)
                }
                call(args)
            }
            _ => call(args),
        }
    }

    fn split(
        self: &Arc<Self>,
        args: &[String],
        call: impl Fn(&[String]) -> io::Result<Value>,
    ) -> io::Result<Value> {
        let plan = self.alias().and_then(|alias| plan(args, &alias));
        let Some(plan) = plan.filter(|p| wall() < p.expires_at) else {
            return Ok(json!({"error":"invalid project split"}));
        };
        {
            let mut state = self.lock();
            self.purge(&mut state);
            if let Some(old) = state.grants.remove(&plan.key) {
                old.revoke()
            }
            if state.grants.len() >= MAX_GRANTS {
                return Ok(json!({"error":"project link busy"}));
            }
        }
        let generation = self.generation.load(Ordering::SeqCst);
        let reply = call(args)?;
        if reply != json!({"ok":{"key":plan.key,"active":true}}) || self.activate(&plan, generation)
        {
            return Ok(reply);
        }
        // The supervisor opened a grant this link cannot serve. Withdraw it.
        call(&["project-close".into(), plan.key])?;
        Ok(json!({"error":"project link unavailable"}))
    }

    fn activate(self: &Arc<Self>, plan: &Plan, generation: u64) -> bool {
        let left = plan
            .expires_at
            .saturating_sub(wall())
            .min(plan.expires_at.saturating_sub(plan.issued_at))
            .min(MAX_SECONDS);
        if left == 0 || generation != self.generation.load(Ordering::SeqCst) {
            return false;
        }
        let grant = Arc::new(Grant {
            role: plan.role,
            generation,
            deadline: Instant::now() + Duration::from_secs(left),
            expires_at: plan.expires_at,
            revoked: AtomicBool::new(false),
        });
        // The watcher blocks on this lock until the grant is installed.
        let mut state = self.lock();
        if plan.role == Role::Source && !state.watching {
            let links = self.clone();
            let watcher = thread::Builder::new().name("project-source".into());
            if watcher.spawn(move || links.watch()).is_err() {
                return false;
            }
            state.watching = true;
        }
        state.grants.insert(plan.key.clone(), grant);
        true
    }

    fn accept(self: &Arc<Self>, args: &[String]) -> Value {
        let deny = || json!({"error":"project connection unavailable"});
        let [_, key, text] = args else { return deny() };
        let Some(ticket) = ticket(text) else {
            return deny();
        };
        let grant = {
            let mut state = self.lock();
            self.purge(&mut state);
            state.grants.get(key).cloned()
        };
        let Some(grant) = grant.filter(|g| g.role == Role::Destination) else {
            return deny();
        };
        let Some(slot) = Slot::take(self) else {
            return json!({"error":"project link busy"});
        };
        let (links, name) = (self.clone(), key.clone());
        let work = move || {
            let _slot = slot;
            let _ = links.deliver(&name, ticket, &grant);
        };
        let bridge = thread::Builder::new().name("project-accept".into());
        match bridge.spawn(work) {
            Ok(_) => json!({"ok":{"key":key,"accepted":true}}),
            Err(_) => deny(),
        }
    }

    fn data(&self, hello: &[u8], current: &impl Fn() -> bool) -> io::Result<link::Client> {
        if !current() {
            return Err(denied());
        }
        let mut tls = link::data_connect(&self.dir)?;
        tls.sock.set_write_timeout(Some(WRITE_WAIT))?;
        tls.write_all(hello)?;
        tls.flush()?;
        if !current() {
            return Err(denied());
        }
        Ok(tls)
    }

    fn local(&self, key: &str, role: u8) -> io::Result<UnixStream> {
        let mut stream = UnixStream::connect(self.store.join(format!("r-{key}")))?;
        stream.set_write_timeout(Some(WRITE_WAIT))?;
        stream.write_all(&[role])?;
        Ok(stream)
    }

    fn deliver(&self, key: &str, ticket: [u8; 32], grant: &Grant) -> io::Result<()> {
        let current = || grant.live(self);
        let tls = self.data(b"D", &current)?;
        let local = self.local(key, b'D')?;
        relay::bridge(local, tls, ticket, current)
    }

    fn open(&self, key: &str, local: UnixStream, grant: &Grant) -> io::Result<()> {
        let current = || grant.live(self);
        let mut hello = [b'S'; 33];
        hello[1..].copy_from_slice(key.as_bytes());
        let ready = self.data(&hello, &current).and_then(|mut tls| {
            let ticket = read_ticket(&mut tls, TICKET_WAIT, |tls, left| {
                tls.sock.set_read_timeout(Some(left))
            })?;
            Ok((tls, ticket))
        });
        match ready {
            Ok((tls, ticket)) => relay::bridge(local, tls, ticket, current),
            Err(error) => {
                let _ = local.shutdown(Shutdown::Both);
                Err(error)
            }
        }
    }

    fn launch(self: &Arc<Self>, key: &str, local: UnixStream, grant: Arc<Grant>) {
        let Some(slot) = Slot::take(self) else {
            let _ = local.shutdown(Shutdown::Both);
            return;
        };
        let (links, name) = (self.clone(), key.to_owned());
        let work = move || {
            let _slot = slot;
            let _ = links.open(&name, local, &grant);
        };
        // A failed spawn drops the closure, which closes the guest stream.
        let _ = thread::Builder::new()
            .name("project-bridge".into())
            .spawn(work);
    }

    fn standby(&self, key: &str, standby: &mut Standby) {
        let stream = self.local(key, b'S').and_then(|stream| {
            stream.set_nonblocking(true)?;
            Ok(stream)
        });
        standby.stream = stream.ok();
        standby.retry = Instant::now() + RETRY;
    }

    fn poll(self: &Arc<Self>, key: &str, standby: &mut Standby) {
        let Some(stream) = &mut standby.stream else {
            if Instant::now() >= standby.retry {
                self.standby(key, standby)
            }
            return;
        };
        let mut byte = [0];
        match stream.read(&mut byte) {
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Ok(1) if byte[0] == TRIGGER => {
                if let Some(local) = standby.stream.take() {
                    self.launch(key, local, standby.grant.clone())
                }
                self.standby(key, standby)
            }
            _ => {
                let _ = stream.shutdown(Shutdown::Both);
                standby.stream = None;
                standby.retry = Instant::now() + RETRY;
            }
        }
    }

    /// The only waiting thread. It holds one standby per live source grant.
    fn watch(self: Arc<Self>) {
        let mut waiting: HashMap<String, Standby> = HashMap::new();
        loop {
            let sources: Vec<_> = {
                let mut state = self.lock();
                self.purge(&mut state);
                let sources = state.grants.iter();
                let sources: Vec<_> = sources
                    .filter(|(_, grant)| grant.role == Role::Source)
                    .map(|(key, grant)| (key.clone(), grant.clone()))
                    .collect();
                if sources.is_empty() {
                    state.watching = false;
                    return;
                }
                sources
            };
            waiting.retain(|key, standby| {
                sources
                    .iter()
                    .any(|(k, grant)| k == key && Arc::ptr_eq(grant, &standby.grant))
            });
            for (key, grant) in sources {
                let standby = waiting.entry(key.clone()).or_insert_with(|| Standby {
                    grant,
                    stream: None,
                    retry: Instant::now(),
                });
                self.poll(&key, standby)
            }
            thread::sleep(TICK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, os::unix::net::UnixListener};

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    fn policy(expires_in: i64) -> Value {
        let now = wall() as i64;
        let expires_at = now + expires_in;
        let cell = |n: u8| format!("c-{}", format!("{n:x}").repeat(32));
        json!({
            "owner": "alice", "runner": "bob",
            "project": {"name": "demo", "revision": 1, "members": [
                {"name": "web", "cell_id": cell(1)}, {"name": "db", "cell_id": cell(2)}]},
            "issued_at": expires_at - 60, "expires_at": expires_at,
            "endpoints": [
                {"cell_id": cell(1), "host": "alpha", "generation": 1, "expires_at": expires_at},
                {"cell_id": cell(2), "host": "beta", "generation": 1, "expires_at": expires_at}],
            "rules": [{"from": "web", "to": "db", "port": 5432}],
        })
    }

    fn split(policy: &Value) -> Vec<String> {
        vec!["project-split".into(), KEY.into(), policy.to_string()]
    }

    fn links(alias: &str) -> (tempfile::TempDir, Arc<Links>) {
        let home = tempfile::tempdir().unwrap();
        fs::write(home.path().join("project.enabled"), format!("{alias}\n")).unwrap();
        let links = Links::new(&home.path().join("link"), &home.path().join("agent.sock"));
        (home, links)
    }

    fn active() -> io::Result<Value> {
        Ok(json!({"ok":{"key":KEY,"active":true}}))
    }

    fn role(links: &Links) -> Option<Role> {
        let grant = links.lock().grants.get(KEY).cloned()?;
        grant.live(links).then_some(grant.role)
    }

    fn until(what: impl Fn() -> bool) {
        let start = Instant::now();
        while !what() {
            assert!(start.elapsed() < Duration::from_secs(5), "timed out");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn plans_only_one_rule_between_two_hosts() {
        let good = policy(60);
        let role = |alias| plan(&split(&good), alias).map(|p| p.role);
        assert_eq!(role("alpha"), Some(Role::Source));
        assert_eq!(role("beta"), Some(Role::Destination));
        assert_eq!(role("gamma"), None);

        let mut same = good.clone();
        same["endpoints"][1]["host"] = json!("alpha");
        let mut two = good.clone();
        two["rules"] =
            json!([{"from":"web","to":"db","port":5432},{"from":"db","to":"web","port":5432}]);
        let mut three = good.clone();
        let extra = format!("c-{}", "3".repeat(32));
        three["project"]["members"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"cache","cell_id":extra}));
        three["endpoints"].as_array_mut().unwrap().push(
            json!({"cell_id":extra,"host":"gamma","generation":1,"expires_at":good["expires_at"]}),
        );
        let mut unknown = good.clone();
        unknown["extra"] = json!(1);
        for bad in [same, two, three, unknown] {
            assert_eq!(plan(&split(&bad), "alpha"), None);
        }
        for key in ["", "0123456789ABCDEF0123456789ABCDEF", &KEY[1..], "../x"] {
            let args = ["project-split".into(), key.into(), good.to_string()];
            assert_eq!(plan(&args, "alpha"), None);
        }
        assert_eq!(plan(&split(&good)[..2], "alpha"), None);
    }

    #[test]
    fn activates_only_after_the_exact_acknowledgement() {
        let (_home, links) = links("beta");
        let _control = links.control();
        let args = split(&policy(60));
        for reply in [
            json!({"ok":{"key":KEY,"active":false}}),
            json!({"ok":{"key":KEY,"active":true,"more":1}}),
            json!({"ok":{"key":"f".repeat(32),"active":true}}),
            json!({"error":"denied"}),
        ] {
            assert_eq!(links.job(&args, |_| Ok(reply.clone())).unwrap(), reply);
            assert_eq!(role(&links), None);
        }
        assert!(links.job(&args, |_| Err(denied())).is_err());
        assert_eq!(role(&links), None);
        assert_eq!(links.job(&args, |_| active()).unwrap(), active().unwrap());
        assert_eq!(role(&links), Some(Role::Destination));
        // A repeated split with an unknown outcome withdraws the old grant.
        assert!(links.job(&args, |_| Err(denied())).is_err());
        assert_eq!(role(&links), None);
    }

    #[test]
    fn rejects_without_forwarding() {
        let (home, links) = links("gamma");
        let _control = links.control();
        let never = |_: &[String]| -> io::Result<Value> { panic!("forwarded") };
        let invalid = json!({"error":"invalid project split"});
        assert_eq!(links.job(&split(&policy(60)), never).unwrap(), invalid);
        fs::write(home.path().join("project.enabled"), "beta\n").unwrap();
        assert_eq!(links.job(&split(&policy(0)), never).unwrap(), invalid);
        fs::remove_file(home.path().join("project.enabled")).unwrap();
        assert_eq!(links.job(&split(&policy(60)), never).unwrap(), invalid);
        assert_eq!(role(&links), None);
    }

    #[test]
    fn grants_end_with_close_expiry_and_the_control_session() {
        let (_home, links) = links("beta");
        let control = links.control();
        let args = split(&policy(60));
        let close = ["project-close".to_owned(), KEY.to_owned()];

        links.job(&args, |_| active()).unwrap();
        let grant = links.lock().grants[KEY].clone();
        assert!(grant.deadline <= Instant::now() + Duration::from_secs(60));
        assert!(links.job(&close, |_| Err(denied())).is_err());
        assert!(!grant.live(&links) && role(&links).is_none());

        links.job(&args, |_| active()).unwrap();
        let grant = links.lock().grants[KEY].clone();
        drop(control);
        assert!(!grant.live(&links) && role(&links).is_none());

        let _control = links.control();
        links.job(&split(&policy(1)), |_| active()).unwrap();
        assert_eq!(role(&links), Some(Role::Destination));
        until(|| role(&links).is_none());
    }

    #[test]
    fn withdraws_a_grant_it_cannot_serve() {
        let (_home, links) = links("beta");
        let _control = links.control();
        let seen = RefCell::new(Vec::new());
        let plan = Plan {
            key: KEY.into(),
            role: Role::Destination,
            issued_at: 5,
            expires_at: 5,
        };
        let generation = links.generation.load(Ordering::SeqCst);
        assert!(!links.activate(&plan, generation));
        // The control session changes between the forward and the reply.
        let reply = links.job(&split(&policy(60)), |args| {
            seen.borrow_mut().push(args.to_vec());
            links.generation.fetch_add(1, Ordering::SeqCst);
            active()
        });
        assert_eq!(reply.unwrap(), json!({"error":"project link unavailable"}));
        assert_eq!(role(&links), None);
        let seen = seen.borrow();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1], ["project-close", KEY]);
    }

    #[test]
    fn accepts_only_for_an_active_destination() {
        let deny = json!({"error":"project connection unavailable"});
        let never = |_: &[String]| -> io::Result<Value> { panic!("forwarded") };
        let accept = |ticket: &str| {
            [
                "project-accept".to_owned(),
                KEY.to_owned(),
                ticket.to_owned(),
            ]
        };
        let good = "ab".repeat(32);

        let (_home, source) = links("alpha");
        let _control = source.control();
        assert_eq!(source.job(&accept(&good), never).unwrap(), deny);
        source.job(&split(&policy(60)), |_| active()).unwrap();
        assert_eq!(role(&source), Some(Role::Source));
        assert_eq!(source.job(&accept(&good), never).unwrap(), deny);

        let (_home, links) = links("beta");
        let _control = links.control();
        links.job(&split(&policy(60)), |_| active()).unwrap();
        for bad in ["", &good[1..], &"AB".repeat(32), &"zz".repeat(32)] {
            assert_eq!(links.job(&accept(bad), never).unwrap(), deny);
        }
        assert_eq!(links.job(&accept(&good)[..2], never).unwrap(), deny);
        assert_eq!(
            links.job(&accept(&good), never).unwrap(),
            json!({"ok":{"key":KEY,"accepted":true}})
        );
        // No endpoint is configured, so the bridge fails and frees its slot.
        until(|| links.bridges.load(Ordering::SeqCst) == 0);

        let held: Vec<_> = (0..MAX_BRIDGES).map(|_| Slot::take(&links)).collect();
        assert!(held.iter().all(Option::is_some) && Slot::take(&links).is_none());
        assert_eq!(
            links.job(&accept(&good), never).unwrap(),
            json!({"error":"project link busy"})
        );
        drop(held);
        assert_eq!(links.bridges.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn source_keeps_one_standby_and_reconnects_on_trigger() {
        let (home, links) = links("alpha");
        let _control = links.control();
        let listener = UnixListener::bind(home.path().join(format!("r-{KEY}"))).unwrap();
        let next = || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut role = [0];
            stream.read_exact(&mut role).unwrap();
            assert_eq!(role, *b"S");
            stream
        };
        links.job(&split(&policy(60)), |_| active()).unwrap();
        assert!(links.lock().watching);

        let mut first = next();
        first.write_all(&[TRIGGER]).unwrap();
        let mut second = next();
        // The bridge has no endpoint to reach, so the guest stream closes.
        assert_eq!(first.read(&mut [0]).unwrap(), 0);
        until(|| links.bridges.load(Ordering::SeqCst) == 0);

        // Anything but the trigger drops the standby, and a fresh one follows.
        second.write_all(b"[").unwrap();
        assert_eq!(second.read(&mut [0]).unwrap(), 0);
        let mut third = next();

        let close = ["project-close".to_owned(), KEY.to_owned()];
        links.job(&close, |_| Ok(json!({"ok":true}))).unwrap();
        assert_eq!(third.read(&mut [0]).unwrap(), 0);
        until(|| !links.lock().watching);
    }

    #[test]
    fn ticket_must_arrive_whole_and_in_time() {
        let timeout = |s: &UnixStream, left| s.set_read_timeout(Some(left));
        let wait = Duration::from_millis(150);
        let (mut near, mut far) = UnixStream::pair().unwrap();
        far.write_all(&[7; 20]).unwrap();
        far.write_all(&[7; 20]).unwrap();
        assert_eq!(read_ticket(&mut near, wait, timeout).unwrap(), [7; 32]);
        let mut rest = [0; 8];
        near.read_exact(&mut rest).unwrap();

        far.write_all(&[7; 31]).unwrap();
        let start = Instant::now();
        let error = read_ticket(&mut near, wait, timeout).unwrap_err();
        assert!(matches!(
            error.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut
        ));
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(far);
        // Some systems refuse to set a timeout once the peer has gone.
        let error = read_ticket(&mut near, wait, |s, left| {
            let _ = s.set_read_timeout(Some(left));
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);

        assert_eq!(ticket(&"0f".repeat(32)), Some([15; 32]));
    }
}
