//! End-to-end tests with real daemons, each with its own home directory and ports.
use chatum::ipc::{MAX_TEXT, Request};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::UdpSocket;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

struct Node {
    home: PathBuf,
    port: u16,
    id: String,
    daemon: Option<Child>,
    /// Address of a private D-Bus; the tests never use the desktop of whoever runs them.
    bus: String,
}

impl Node {
    fn new(lan: bool) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let home = std::env::temp_dir().join(format!("chatum-test-{}-{n}", std::process::id()));
        std::fs::create_dir(&home).unwrap();
        // Below the ports the system gives to others, who could take it while the daemon is stopped.
        let port = std::iter::repeat_with(|| 12_000 + (random() % 20_000) as u16)
            .find(|p| UdpSocket::bind(("0.0.0.0", *p)).is_ok())
            .unwrap();
        let cfg = format!(r#"{{"port":{port},"lan_discovery":{lan},"notifications":false}}"#);
        std::fs::write(home.join("config.json"), cfg).unwrap();
        let mut node = Self {
            home,
            port,
            id: String::new(),
            daemon: None,
            bus: "unix:path=/nonexistent".into(),
        };
        node.start();
        node.id = node.ok(&["id"]).trim().into();
        node
    }

    /// Two nodes that know each other's addresses.
    fn pair() -> (Self, Self) {
        let (a, b) = (Self::new(false), Self::new(false));
        a.ok(&["add", "peer", &b.id, &b.addr()]);
        b.ok(&["add", "peer", &a.id, &a.addr()]);
        (a, b)
    }

    fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn start(&mut self) {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.home.join("log"))
            .unwrap();
        self.daemon = Some(
            Command::new(env!("CARGO_BIN_EXE_chatumd"))
                .env("CHATUM_HOME", &self.home)
                .env("CHATUM_TEST_FAST", "1")
                .env("DBUS_SESSION_BUS_ADDRESS", &self.bus)
                .stderr(log)
                .spawn()
                .unwrap(),
        );
        until("daemon start", || self.run(&["list"]).0);
    }

    fn kill(&mut self) {
        if let Some(mut d) = self.daemon.take() {
            d.kill().unwrap();
            d.wait().unwrap();
        }
    }

    /// An orderly end, which the others notice at once.
    fn stop(&mut self) {
        let Some(mut d) = self.daemon.take() else {
            return;
        };
        let pid = d.id().to_string();
        assert!(Command::new("kill").arg(pid).status().unwrap().success());
        d.wait().unwrap();
    }

    fn run(&self, args: &[&str]) -> (bool, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_chatum"))
            .args(args)
            .env("CHATUM_HOME", &self.home)
            .current_dir(&self.home)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let s = [o.stdout, o.stderr].concat();
        (o.status.success(), String::from_utf8(s).unwrap())
    }

    fn ok(&self, args: &[&str]) -> String {
        let (ok, s) = self.run(args);
        assert!(ok, "{args:?}: {s}");
        s
    }

    fn fails(&self, args: &[&str], why: &str) {
        let (ok, s) = self.run(args);
        assert!(!ok && s.contains(why), "{args:?}: {s}");
    }

    fn log(&self) -> String {
        self.ok(&["log", "peer"])
    }

    fn ipc(&self, line: &str) -> String {
        let mut s = UnixStream::connect(self.home.join("chatum.sock")).unwrap();
        s.write_all(line.as_bytes()).unwrap();
        s.write_all(b"\n").unwrap();
        let mut l = String::new();
        BufReader::new(s).read_line(&mut l).unwrap();
        l
    }

    fn read_all(&self, peer: &Node) {
        let r = Request::MarkRead {
            id: peer.id.clone(),
            upto: i64::MAX,
        };
        self.ipc(&serde_json::to_string(&r).unwrap());
    }

    fn export(&self) -> Value {
        static N: AtomicU32 = AtomicU32::new(0);
        let f = self
            .home
            .join(format!("e{}.zip", N.fetch_add(1, Ordering::Relaxed)));
        self.ok(&["export", f.to_str().unwrap()]);
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let mut z = zip::ZipArchive::new(std::fs::File::open(f).unwrap()).unwrap();
        let mut s = String::new();
        z.by_name("chatum-export.json")
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        serde_json::from_str(&s).unwrap()
    }

    /// (message id, text, status) of messages in one direction.
    fn messages(&self, direction: &str) -> Vec<(String, String, String)> {
        let s = |m: &Value, k: &str| m[k].as_str().unwrap().to_string();
        self.export()["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["direction"] == direction)
            .map(|m| (s(m, "message_id"), s(m, "text"), s(m, "status")))
            .collect()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let log = std::fs::read_to_string(self.home.join("log")).unwrap_or_default();
            eprintln!("--- daemon log {}\n{log}", self.id);
        }
        self.kill();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(50), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn random() -> u32 {
    let mut b = [0; 4];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut b)
        .unwrap();
    u32::from_le_bytes(b)
}

#[test]
fn delivery_and_read_receipt() {
    let (a, b) = Node::pair();
    a.ok(&["send", "peer", "ahoj \u{10d}\u{1f600}"]);
    until("delivered", || a.log().contains("delivered"));
    assert!(b.log().contains("ahoj \u{10d}\u{1f600}"));
    assert!(!a.log().contains("read"));
    b.read_all(&a);
    until("read", || a.log().contains("read"));
}

#[test]
fn found_on_lan_without_address() {
    let (a, b) = (Node::new(true), Node::new(true));
    a.ok(&["add", "peer", &b.id]);
    b.ok(&["add", "peer", &a.id]);
    until("online", || {
        a.ok(&["list"]).contains(" online") && b.ok(&["list"]).contains(" online")
    });
}

#[test]
fn queue_survives_crashes_in_order() {
    let (mut a, mut b) = Node::pair();
    b.kill();
    let sent: Vec<String> = (0..60).map(|i| format!("m{i}")).collect();
    for m in &sent {
        a.ok(&["send", "peer", m]);
    }
    a.kill();
    a.start();
    assert_eq!(a.log().matches("waiting").count(), 60);
    b.start();
    until("delivered", || !a.log().contains("waiting"));
    let got: Vec<String> = b.messages("received").into_iter().map(|m| m.1).collect();
    assert_eq!(got, sent);
}

#[test]
fn largest_message_with_worst_escaping() {
    let (a, b) = Node::pair();
    let text = "\u{1}".repeat(MAX_TEXT);
    a.ok(&["send", "peer", &text]);
    until("delivered", || a.log().contains("delivered"));
    assert_eq!(b.messages("received")[0].1, text);
    assert!(
        !b.log().contains('\u{1}'),
        "control characters must not reach the terminal"
    );
    a.fails(&["send", "peer", &"x".repeat(MAX_TEXT + 1)], "too long");
    a.fails(&["send", "peer", " "], "empty");
}

#[test]
fn cancel_informs_peer() {
    let (a, mut b) = Node::pair();
    a.fails(&["cancel", "peer"], "no waiting message");
    b.kill();
    for m in ["one", "secret", "three"] {
        a.ok(&["send", "peer", m]);
        if m == "secret" {
            a.ok(&["cancel", "peer"]);
        }
    }
    assert!(a.log().contains("not informed yet"));
    b.start();
    until("informed", || {
        a.log().contains("(peer informed)") && !a.log().contains("waiting")
    });
    let got = b.messages("received");
    let got: Vec<_> = got.iter().map(|m| (m.1.as_str(), m.2.as_str())).collect();
    assert_eq!(
        got,
        [("one", "unread"), ("", "cancelled"), ("three", "unread")]
    );
    assert!(b.log().contains("[message cancelled by sender]"));
    b.read_all(&a);
    until("read", || a.log().matches("read").count() == 2);
    assert!(a.log().contains("cancelled"));
}

#[test]
fn strangers_and_wrong_keys_are_rejected() {
    let (a, b) = Node::pair();
    let x = Node::new(false);
    x.ok(&["add", "peer", &a.id, &a.addr()]);
    x.ok(&["add", "fake", &b.id, &a.addr()]);
    x.ok(&["send", "peer", "spam"]);
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(x.ok(&["list"]).matches("offline").count(), 2);
    assert!(x.log().contains("waiting"));
    assert!(a.messages("received").is_empty());
    assert_eq!(a.ok(&["requests"]).matches(CHAT).count(), 1);
    a.ok(&["add", "x", &x.id]);
    assert!(a.ok(&["requests"]).contains("Nobody"));
    until("accepted", || x.log().contains("delivered"));
}

#[test]
fn remove_by_id_or_name() {
    let (a, b) = Node::pair();
    until("online", || b.ok(&["list"]).contains(" online"));
    a.fails(&["remove", "nobody"], "no contact");
    a.ok(&["remove", &b.id.to_uppercase()]);
    assert!(a.ok(&["list"]).is_empty());
    until("offline", || b.ok(&["list"]).contains("offline"));
    std::thread::sleep(Duration::from_secs(3));
    assert!(b.ok(&["list"]).contains("offline"));
    // Messages waiting at removal are not sent after adding the contact again.
    b.ok(&["send", "peer", "stale"]);
    b.ok(&["remove", "peer"]);
    a.ok(&["add", "peer", &b.id, &b.addr()]);
    b.ok(&["add", "peer", &a.id, &a.addr()]);
    b.ok(&["send", "peer", "fresh"]);
    until("delivered", || b.log().contains("delivered"));
    let got: Vec<String> = a.messages("received").into_iter().map(|m| m.1).collect();
    assert_eq!(got, ["", "fresh"]);
}

#[test]
fn id_and_export_work_without_daemon() {
    let (mut a, b) = Node::pair();
    a.ok(&["send", "peer", "quote \" and\nnewline"]);
    until("delivered", || a.log().contains("delivered"));
    a.ok(&["remove", "peer"]);
    let online = a.export();
    a.kill();
    assert_eq!(a.ok(&["id"]).trim(), a.id);
    let e = a.export();
    assert_eq!(e, online);
    assert_eq!(e["my_id"], a.id);
    let m = &e["messages"][0];
    assert_eq!(m["text"], "quote \" and\nnewline");
    assert_eq!(m["contact_id"], b.id);
    assert!(m["contact_name"].is_null() && m["time_utc"].as_str().unwrap().ends_with('Z'));
    std::fs::write(a.home.join("mine.zip"), "x").unwrap();
    a.fails(&["export", "mine.zip"], "cannot create");
    assert_eq!(std::fs::read(a.home.join("mine.zip")).unwrap(), b"x");
    a.fails(&["list"], "not running");
}

#[test]
fn files_are_private() {
    let (mut a, b) = Node::pair();
    a.ok(&["send", "peer", "x"]);
    until("delivered", || a.log().contains("delivered"));
    let mode = |n: &Node, f: &str| n.home.join(f).metadata().unwrap().permissions().mode() & 0o777;
    for f in [
        "identity.key",
        "chatum.db",
        "chatum.db-wal",
        "chatum.db-shm",
        "chatum.sock",
    ] {
        assert_eq!(mode(&b, f), 0o600, "{f}");
    }
    assert_eq!(mode(&b, "."), 0o700);
    // Files from an older version or a careless copy are fixed at start.
    a.kill();
    for f in ["identity.key", "chatum.db"] {
        let loose = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(a.home.join(f), loose).unwrap();
    }
    a.start();
    assert_eq!(
        (mode(&a, "identity.key"), mode(&a, "chatum.db")),
        (0o600, 0o600)
    );
}

#[test]
fn damaged_key_is_not_replaced() {
    let mut a = Node::new(false);
    a.kill();
    let key = a.home.join("identity.key");
    std::fs::write(&key, "damaged").unwrap();
    a.fails(&["id"], "damaged");
    assert_eq!(std::fs::read(&key).unwrap(), b"damaged");
}

#[test]
fn message_cannot_imitate_another_one() {
    let (a, b) = Node::pair();
    a.ok(&[
        "send",
        "peer",
        "hi\n2026-01-01 10:00 me: I agree \u{2713}\u{2713} read\r\x1b[1A",
    ]);
    until("delivered", || a.log().contains("delivered"));
    let log = b.log();
    assert_eq!(
        log.lines().filter(|l| l.starts_with("20")).count(),
        1,
        "{log}"
    );
    assert!(!log.contains(['\r', '\x1b']));
}

/// Makes a file with random-looking content.
fn make_file(n: &Node, name: &str, size: usize) -> PathBuf {
    let mut x = random() | 1;
    let data: Vec<u8> = (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect();
    let p = n.home.join(name);
    std::fs::write(&p, data).unwrap();
    p
}

/// The number of the last file in `chatum files`.
fn last_file(n: &Node) -> String {
    let s = n.ok(&["files"]);
    let l = s.lines().rfind(|l| l.starts_with('#')).unwrap();
    l[1..].split(' ').next().unwrap().into()
}

#[test]
fn file_transfer() {
    let (a, b) = Node::pair();
    let f = make_file(&a, "my photo.jpg", 3_000_000);
    a.fails(&["sendfile", "peer", "/nonexistent"], "cannot open");
    a.fails(&["sendfile", "peer", "/dev/zero"], "not a regular file");
    a.ok(&["sendfile", "peer", f.to_str().unwrap()]);
    until("offered", || b.log().contains("my photo.jpg (2.9 MiB)"));
    assert!(!b.home.join("files").exists());
    let n = last_file(&b);
    b.ok(&["accept", &n]);
    until("received", || b.log().contains("saved as"));
    let got = b.home.join("files/my photo.jpg");
    assert!(std::fs::read(&got).unwrap() == std::fs::read(&f).unwrap());
    assert_eq!(got.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    until("sender knows", || {
        a.log().contains("received by the other side")
    });
    until("read", || a.log().contains("read"));
    b.fails(&["accept", &n], "already been received");
    b.fails(&["reject", &n], "already been received");
    b.fails(&["accept", "999"], "no received file");
    a.fails(&["accept", &last_file(&a)], "no received file");

    // The same name again, an empty file, and one that is refused.
    a.ok(&["sendfile", "peer", f.to_str().unwrap()]);
    until("offered", || last_file(&b) != n);
    b.ok(&["accept", &last_file(&b)]);
    until("received", || {
        b.home.join("files/my photo (1).jpg").exists()
    });
    let empty = make_file(&a, "empty", 0);
    a.ok(&["sendfile", "peer", empty.to_str().unwrap()]);
    until("offered", || b.log().contains("empty (0 B)"));
    b.ok(&["accept", &last_file(&b)]);
    until("received", || b.home.join("files/empty").exists());
    a.ok(&["sendfile", "peer", f.to_str().unwrap()]);
    until("offered", || b.log().contains("accept with"));
    b.ok(&["reject", &last_file(&b)]);
    until("sender knows", || {
        a.log().contains("rejected by the other side")
    });
    let e = b.export();
    let m = &e["messages"].as_array().unwrap()[0]["file"];
    assert_eq!(
        (m["name"].as_str(), m["status"].as_str()),
        (Some("my photo.jpg"), Some("received"))
    );
}

#[test]
fn file_transfer_continues_after_crashes() {
    let (mut a, mut b) = Node::pair();
    let f = make_file(&a, "big.bin", 150_000_000);
    a.ok(&["sendfile", "peer", f.to_str().unwrap()]);
    until("offered", || b.log().contains("big.bin"));
    b.ok(&["accept", &last_file(&b)]);
    let have = |b: &Node| {
        let part = std::fs::read_dir(b.home.join("files"))
            .into_iter()
            .flatten()
            .flatten();
        part.map(|f| f.metadata().map_or(0, |m| m.len()))
            .max()
            .unwrap_or(0)
    };
    let mut last = 0;
    for kill_sender in [false, true, false] {
        until("progress", || have(&b) > last);
        let victim = if kill_sender { &mut a } else { &mut b };
        victim.kill();
        let now = have(&b);
        assert!(now >= last, "the transfer must not start again");
        last = now;
        let victim = if kill_sender { &mut a } else { &mut b };
        victim.start();
    }
    assert!(last > 0);
    // Messages get through during the transfer.
    a.ok(&["send", "peer", "meanwhile"]);
    until("message", || b.log().contains("meanwhile"));
    until("received", || b.log().contains("saved as"));
    assert!(std::fs::read(b.home.join("files/big.bin")).unwrap() == std::fs::read(&f).unwrap());
}

#[test]
fn file_problems_are_reported() {
    let (mut a, mut b) = Node::pair();
    let f = make_file(&a, "x.bin", 1000);
    a.ok(&["sendfile", "peer", f.to_str().unwrap()]);
    until("offered", || b.log().contains("x.bin"));
    // Same size, other content.
    make_file(&a, "x.bin", 1000);
    let n = last_file(&b);
    b.ok(&["accept", &n]);
    until("failed", || b.log().contains("does not match"));
    until("sender knows", || a.log().contains("transfer failed"));
    std::fs::remove_file(&f).unwrap();
    b.ok(&["accept", &n]);
    until("gone", || b.log().contains("no longer available"));
    // The directory cannot be written; it works again after the problem is fixed.
    let g = make_file(&a, "y.bin", 1000);
    a.ok(&["sendfile", "peer", g.to_str().unwrap()]);
    until("offered", || b.log().contains("y.bin"));
    let dir = b.home.join("files");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    b.ok(&["accept", &last_file(&b)]);
    until("denied", || b.log().contains("Permission denied"));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    b.ok(&["accept", &last_file(&b)]);
    until("received", || dir.join("y.bin").exists());
    // An offer cancelled before delivery cannot be accepted.
    b.kill();
    a.ok(&["sendfile", "peer", g.to_str().unwrap()]);
    a.ok(&["cancel", "peer"]);
    b.start();
    until("informed", || {
        b.log().contains("[message cancelled by sender]")
    });
    a.kill();
}

/// The number of the only waiting request, once there is one with this text.
fn asked(n: &Node, what: &str) -> String {
    let find = || {
        let all = n.ok(&["requests"]);
        let l = all.lines().find(|l| l.contains(what))?.to_string();
        Some(l[1..].split(' ').next().unwrap().to_string())
    };
    until(what, || find().is_some());
    find().unwrap()
}

const CHAT: &str = "wants to chat with you";
const BOX: &str = "wants to use this computer as a mailbox";

#[test]
fn one_side_adds_and_the_other_accepts() {
    let (a, mut b) = (Node::new(false), Node::new(false));
    a.ok(&["add", "peer", &b.id, &b.addr()]);
    a.ok(&["send", "peer", "early"]);
    let n = asked(&b, CHAT);
    let r = b.ok(&["requests"]);
    assert!(r.contains(&a.id) && r.contains(&a.addr()), "{r}");
    until("a knows", || a.ok(&["list"]).contains("has to accept"));
    assert!(b.ok(&["list"]).contains("waiting for your answer: 1"));
    // Nothing gets through before the answer, and the request survives a restart.
    std::thread::sleep(Duration::from_secs(3));
    b.kill();
    b.start();
    assert_eq!(asked(&b, CHAT), n);
    assert!(b.messages("received").is_empty());
    b.fails(&["approve", "999"], "no request");
    b.ok(&["approve", &n, "peer"]);
    until("delivered", || b.log().contains("early"));
    b.ok(&["send", "peer", "answer"]);
    until("answered", || a.log().contains("answer"));
    until("online", || a.ok(&["list"]).contains(" online"));
    assert!(b.ok(&["requests"]).contains("Nobody"));
    // The address of the request is kept: b can connect by itself.
    assert!(b.ok(&["list"]).contains(&a.addr()));
    b.ok(&["rename", "peer", "other"]);
    assert!(b.ok(&["list"]).contains(&a.addr()));
}

#[test]
fn declined_request_does_not_come_back() {
    let (mut a, b) = (Node::new(false), Node::new(false));
    a.ok(&["add", "peer", &b.id, &b.addr()]);
    let n = asked(&b, CHAT);
    b.ok(&["decline", &n]);
    b.fails(&["decline", &n], "not waiting");
    until("a knows", || a.ok(&["list"]).contains("declined"));
    a.kill();
    a.start();
    until("a asks again", || a.ok(&["list"]).contains("declined"));
    assert!(b.ok(&["requests"]).contains("Nobody"));
    assert!(b.messages("received").is_empty());
    // b can still change the decision.
    b.ok(&["approve", &n, "peer"]);
    a.ok(&["send", "peer", "at last"]);
    until("delivered", || a.log().contains("delivered"));
}

#[test]
fn removed_contact_does_not_ask_again() {
    let (a, b) = Node::pair();
    until("online", || a.ok(&["list"]).contains(" online"));
    b.ok(&["remove", "peer"]);
    until("offline", || a.ok(&["list"]).contains("offline"));
    std::thread::sleep(Duration::from_secs(4));
    let r = b.ok(&["requests"]);
    assert!(r.contains("Nobody") && r.contains("removed contact"), "{r}");
    let l = a.ok(&["list"]);
    assert!(!l.contains("declined") && !l.contains("accept"), "{l}");
    b.ok(&["add", "peer", &a.id, &a.addr()]);
    until("online", || a.ok(&["list"]).contains(" online"));
}

#[test]
fn requests_can_be_turned_off() {
    let (a, mut b) = (Node::new(false), Node::new(false));
    b.kill();
    let f = b.home.join("config.json");
    let cfg = std::fs::read_to_string(&f).unwrap();
    std::fs::write(&f, cfg.replace('{', r#"{"requests":false,"#)).unwrap();
    b.start();
    a.ok(&["add", "peer", &b.id, &b.addr()]);
    std::thread::sleep(Duration::from_secs(4));
    assert!(b.ok(&["requests"]).contains("Nobody"));
    b.ok(&["add", "peer", &a.id]);
    until("online", || a.ok(&["list"]).contains(" online"));
}

#[test]
fn mailbox_request_can_be_declined() {
    let (b, h) = Node::pair();
    b.ok(&["mailbox", "use", "peer"]);
    let n = asked(&h, BOX);
    until("waiting", || b.ok(&["mailbox"]).contains("until peer"));
    h.ok(&["decline", &n]);
    until("declined", || b.ok(&["mailbox"]).contains("declined"));
    // Asking again does not help, but the host can change the decision.
    b.ok(&["mailbox", "stop", "peer"]);
    until("stopped", || b.ok(&["mailbox"]).contains("mailbox use"));
    b.ok(&["mailbox", "use", "peer"]);
    until("declined", || b.ok(&["mailbox"]).contains("declined"));
    assert!(h.ok(&["requests"]).contains("Nobody"));
    h.ok(&["approve", &n]);
    until("ready", || b.ok(&["mailbox"]).contains("ready"));
    // A request that was taken back disappears.
    let (c, k) = Node::pair();
    c.ok(&["mailbox", "use", "peer"]);
    asked(&k, BOX);
    c.ok(&["mailbox", "stop", "peer"]);
    until("withdrawn", || k.ok(&["requests"]).contains("Nobody"));
}

/// The host is a contact only of b, but a, who may leave parcels there, adds it too.
#[test]
fn guest_of_a_mailbox_can_ask_to_be_a_contact() {
    let (a, _b, h) = mailbox();
    a.ok(&["add", "host", &h.id, &h.addr()]);
    let n = asked(&h, CHAT);
    assert!(a.ok(&["list"]).contains("offline, has to accept"));
    h.ok(&["approve", &n]);
    until("online", || {
        a.ok(&["list"]).lines().all(|l| l.contains(" online"))
    });
}

#[test]
fn backup_and_restore() {
    let (mut a, b) = Node::pair();
    a.ok(&["send", "peer", "before the backup"]);
    until("delivered", || a.log().contains("delivered"));
    let run = |n: &Node, args: &[&str], pw: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_chatum"))
            .args(args)
            .env("CHATUM_HOME", &n.home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The command may refuse before it asks for the password.
        let _ = writeln!(c.stdin.take().unwrap(), "{pw}");
        let o = c.wait_with_output().unwrap();
        (
            o.status.success(),
            String::from_utf8([o.stdout, o.stderr].concat()).unwrap(),
        )
    };
    let file = b.home.join("a.backup");
    let path = file.to_str().unwrap();
    assert!(!run(&a, &["backup", path], "short").0);
    assert!(!file.exists());
    assert!(run(&a, &["backup", path], "long enough password").0);
    assert!(
        !run(&a, &["backup", path], "long enough password").0,
        "no overwriting"
    );
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let raw = std::fs::read(&file).unwrap();
    assert!(!raw.windows(17).any(|w| w == b"before the backup"));

    let (ok, why) = run(&a, &["restore", path], "long enough password");
    assert!(!ok && why.contains("already has"), "{why}");
    // A new computer: only the configuration exists.
    a.kill();
    let list = |n: &Node| {
        let mut v: Vec<_> = std::fs::read_dir(&n.home)
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .filter(|f| !["log", "config.json"].contains(&f.as_str()))
            .collect();
        v.sort();
        v
    };
    for f in list(&a) {
        std::fs::remove_file(a.home.join(f)).unwrap();
    }
    let (ok, why) = run(&a, &["restore", path], "wrong password");
    assert!(!ok && why.contains("wrong password"), "{why}");
    assert!(
        list(&a).is_empty(),
        "nothing is left behind: {:?}",
        list(&a)
    );
    let (ok, why) = run(&a, &["restore", path], "long enough password");
    assert!(ok, "{why}");
    assert_eq!(list(&a), ["chatum.db", "identity.key"]);
    a.start();
    assert_eq!(a.ok(&["id"]).trim(), a.id);
    assert!(a.log().contains("before the backup"));
    a.ok(&["send", "peer", "after the restore"]);
    until("delivered", || b.log().contains("after the restore"));
}

#[test]
fn garbage_does_not_break_the_daemon() {
    let (a, _b) = Node::pair();
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0..500 {
        let junk: Vec<u8> = (0..i * 2 + 1).map(|_| random() as u8).collect();
        s.send_to(&junk, a.addr()).unwrap();
    }
    for l in [
        "",
        "{",
        "[]",
        r#"{"Cancel":{"id":"x","all":true}}"#,
        r#"{"Nope":1}"#,
    ] {
        assert!(a.ipc(l).contains("Error"), "{l}");
    }
    let refused = a.ipc(r#"{"Send":{"id":"x","text":"y"}}"#);
    assert!(
        refused.starts_with(r#"{"NotSent":{"id":"x","text":"y","#),
        "{refused}"
    );
    a.fails(&["add", "me", &a.id], "own ID");
    a.fails(&["add", "z", &"ab".repeat(32), "8.8.8.8"], "not a private");
    a.fails(&["add", "peer", &"ab".repeat(32)], "already used");
    a.ok(&["send", "peer", "alive"]);
    until("delivered", || a.log().contains("delivered"));
}

/// The sender must not wait for the dead connection to time out.
#[test]
fn restarted_peer_is_served_quickly() {
    let (a, mut b) = Node::pair();
    until("online", || a.ok(&["list"]).contains(" online"));
    b.kill();
    a.ok(&["send", "peer", "hi"]);
    b.start();
    let t = Instant::now();
    until("delivered", || a.log().contains("delivered"));
    assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
}

/// Kills both sides at random moments while messages are sent, cancelled and read. In the end
/// both must agree on what happened to every message.
#[test]
fn random_crashes_and_cancellations_stay_consistent() {
    let (mut a, mut b) = Node::pair();
    for round in 0..15 {
        let away = round % 2 == 0;
        if away {
            b.kill();
        }
        for i in 0..4 {
            a.ok(&["send", "peer", &format!("r{round}-{i}")]);
            if random() % 2 == 0 {
                let _ = a.run(&["cancel", "peer"]);
            }
        }
        if away {
            b.start();
        }
        if random() % 3 == 0 {
            b.read_all(&a);
        }
        std::thread::sleep(Duration::from_millis((random() % 60).into()));
        let victim = if random() % 2 == 0 { &mut a } else { &mut b };
        victim.kill();
        victim.start();
    }
    until("queue is empty", || {
        let l = a.log();
        !l.contains("waiting") && !l.contains("not informed yet")
    });
    b.read_all(&a);
    until("all read", || !a.log().contains("delivered"));
    let (sent, got) = (a.messages("sent"), b.messages("received"));
    assert_eq!(sent.len(), 60);
    assert_eq!(got.len(), 60);
    let n = sent.iter().filter(|m| m.2 == "cancelled").count();
    println!("cancelled: {n} of 60");
    for (s, g) in sent.iter().zip(&got) {
        assert_eq!((&s.0, &s.2), (&g.0, &g.2));
        assert_eq!(g.1, if s.2 == "cancelled" { "" } else { &s.1 });
    }
}

fn lossy_pump(from: UdpSocket, send: impl Fn(&[u8]) + Send + 'static) {
    std::thread::spawn(move || {
        let mut buf = [0; 65536];
        loop {
            if let Ok(n) = from.recv(&mut buf)
                && random() % 5 != 0
            {
                send(&buf[..n]);
            }
        }
    });
}

/// The only path between the two leads through a proxy that loses 20 % of packets.
#[test]
fn lossy_network() {
    let (a, b) = (Node::new(false), Node::new(false));
    let front = UdpSocket::bind("127.0.0.1:0").unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").unwrap();
    back.connect(b.addr()).unwrap();
    let proxy = front.local_addr().unwrap().to_string();
    let to_a = a.addr();
    let (f2, b2) = (front.try_clone().unwrap(), back.try_clone().unwrap());
    lossy_pump(front, move |d| drop(b2.send(d)));
    lossy_pump(back, move |d| drop(f2.send_to(d, &to_a)));
    b.ok(&["add", "peer", &a.id]);
    a.ok(&["add", "peer", &b.id, &proxy]);
    for i in 0..30 {
        a.ok(&["send", "peer", &format!("a{i}")]);
        b.ok(&["send", "peer", &format!("b{i}")]);
    }
    until("both delivered", || {
        !a.log().contains("waiting") && !b.log().contains("waiting")
    });
    let want: Vec<String> = (0..30).map(|i| format!("a{i}")).collect();
    let got: Vec<String> = b.messages("received").into_iter().map(|m| m.1).collect();
    assert_eq!(got, want);
}

/// a and b, and a host h that knows only b. b uses a mailbox on h, and a knows it.
fn mailbox() -> (Node, Node, Node) {
    let (a, b) = Node::pair();
    let h = Node::new(false);
    h.ok(&["add", "peer", &b.id, &b.addr()]);
    b.ok(&["add", "host", &h.id, &h.addr()]);
    b.ok(&["mailbox", "use", "host"]);
    h.ok(&["approve", &asked(&h, BOX)]);
    until("mailbox ready", || b.ok(&["mailbox"]).contains("ready"));
    routed(&a, &b, 1);
    (a, b, h)
}

/// Waits until a has learned the mailboxes of b.
fn routed(a: &Node, b: &Node, n: i64) {
    until("route", || {
        let c = rusqlite::Connection::open(a.home.join("chatum.db")).unwrap();
        c.query_row("SELECT count(*) FROM routes WHERE peer=?1", [&b.id], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
            == n
    });
}

fn held(h: &Node) -> bool {
    !h.ok(&["mailbox"]).contains(" 0 held")
}

#[test]
fn mailbox_delivers_between_people_who_never_meet() {
    let (mut a, mut b, h) = mailbox();
    for round in 0..3 {
        // Once with a crash, which takes the others a while to notice.
        let off = |n: &mut Node| if round == 0 { n.kill() } else { n.stop() };
        off(&mut b);
        let secret = format!("tajne-{round}");
        a.ok(&["send", "peer", &secret]);
        until("in mailbox", || a.log().contains("in mailbox"));
        assert!(held(&h));
        for f in ["chatum.db", "chatum.db-wal", "log"] {
            let d = std::fs::read(h.home.join(f)).unwrap_or_default();
            assert!(
                !d.windows(5).any(|w| w == b"tajne"),
                "the host sees the text"
            );
        }
        off(&mut a);
        b.start();
        until("delivered by mail", || b.log().contains(&secret));
        b.read_all(&a);
        until("receipt on the host", || held(&h));
        off(&mut b);
        a.start();
        until("read", || {
            !a.log().contains("in mailbox") && a.messages("sent")[round].2 == "read"
        });
        until("mailbox is empty", || !held(&h));
    }
    b.start();
    until("online", || a.ok(&["list"]).contains(" online"));
    assert_eq!(b.messages("received").len(), 3, "nothing is duplicated");
}

#[test]
fn mailed_message_can_be_cancelled() {
    let (mut a, mut b, h) = mailbox();
    b.kill();
    a.ok(&["send", "peer", "omyl"]);
    a.ok(&["send", "peer", "spravne"]);
    until("in mailbox", || a.log().matches("in mailbox").count() == 2);
    a.ok(&["send", "peer", "posledna"]);
    a.ok(&["cancel", "peer"]);
    until("cancelled in mailbox", || {
        h.ok(&["mailbox"]).contains(" 3 held")
    });
    a.kill();
    b.start();
    until("mail", || b.messages("received").len() == 3);
    let got = b.messages("received");
    let texts: Vec<_> = got.iter().map(|m| m.1.as_str()).collect();
    assert_eq!(texts, ["omyl", "spravne", ""]);
    a.start();
    until("statuses", || {
        let s: Vec<_> = a.messages("sent").into_iter().map(|m| m.2).collect();
        s == ["delivered", "delivered", "cancelled"]
    });
}

#[test]
fn mailbox_can_be_stopped_by_both_sides() {
    let (a, mut b, h) = mailbox();
    b.ok(&["mailbox", "stop", "host"]);
    until("stopped", || b.ok(&["mailbox"]).contains("mailbox use"));
    routed(&a, &b, 0);
    b.ok(&["mailbox", "use", "host"]);
    routed(&a, &b, 1);
    h.ok(&["mailbox", "unhost", "peer"]);
    until("refused", || b.ok(&["mailbox"]).contains("declined"));
    routed(&a, &b, 0);
    b.kill();
    a.ok(&["send", "peer", "x"]);
    std::thread::sleep(Duration::from_secs(3));
    assert!(a.log().contains("waiting"));
    h.fails(&["mailbox", "unhost", "peer"], "do not host");
    a.fails(&["mailbox", "stop", "peer"], "not your mailbox");
}

/// Computers go off and on at random; at the end everything is there once and in order.
#[test]
fn random_outages_with_mailbox() {
    let (mut a, mut b, mut h) = mailbox();
    let mut n = 0;
    for _ in 0..12 {
        for x in [&mut a, &mut b, &mut h] {
            match (random() % 3, x.daemon.is_some()) {
                (0, true) => x.kill(),
                (1 | 2, false) => x.start(),
                _ => {}
            }
        }
        for _ in 0..3 {
            if a.daemon.is_some() {
                a.ok(&["send", "peer", &n.to_string()]);
                n += 1;
            }
        }
        if b.daemon.is_some() && random() % 2 == 0 {
            b.read_all(&a);
        }
        std::thread::sleep(Duration::from_millis(u64::from(random() % 1500)));
    }
    for x in [&mut a, &mut b, &mut h] {
        if x.daemon.is_none() {
            x.start();
        }
    }
    until("all received", || b.messages("received").len() == n);
    until("all read", || {
        b.read_all(&a);
        a.messages("sent").iter().all(|m| m.2 == "read")
    });
    let mut got: Vec<usize> = b
        .messages("received")
        .iter()
        .map(|m| m.1.parse().unwrap())
        .collect();
    got.sort();
    assert_eq!(got, (0..n).collect::<Vec<_>>());
    // Receipts that a got directly meanwhile may stay on the host until they expire.
    let c = rusqlite::Connection::open(h.home.join("chatum.db")).unwrap();
    until("nothing is left for b", || {
        let sql = "SELECT count(*) FROM held WHERE receiver=?1";
        c.query_row(sql, [&b.id], |r| r.get::<_, i64>(0)).unwrap() == 0
    });
}

#[test]
fn a_new_daemon_replaces_the_running_one() {
    let (mut a, b) = Node::pair();
    a.ok(&["send", "peer", "before"]);
    until("delivered", || a.log().contains("delivered"));
    let mut old = a.daemon.take().unwrap();
    a.start();
    // Until here the old one is a zombie, which must not count as running.
    assert!(old.wait().unwrap().success(), "an orderly end");
    until("the new one works", || a.run(&["send", "peer", "after"]).0);
    until("delivered by the new one", || b.log().contains("after"));

    // A version that cannot read the data must not stop the running one.
    let c = rusqlite::Connection::open(a.home.join("chatum.db")).unwrap();
    let v: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    c.execute_batch("PRAGMA user_version=99").unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_chatumd"))
        .env("CHATUM_HOME", &a.home)
        .output()
        .unwrap();
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("newer version"));
    assert!(a.run(&["list"]).0);
    c.execute_batch(&format!("PRAGMA user_version={v}"))
        .unwrap();
}

/// The log may be on a full disk.
#[test]
fn works_without_a_log() {
    let (mut a, b) = Node::pair();
    a.stop();
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    a.daemon = Some(
        Command::new(env!("CARGO_BIN_EXE_chatumd"))
            .env("CHATUM_HOME", &a.home)
            .stderr(full)
            .spawn()
            .unwrap(),
    );
    until("start", || a.run(&["list"]).0);
    b.ok(&["send", "peer", "there"]);
    until("received", || a.log().contains("there"));
    a.ok(&["send", "peer", "back"]);
    until("answered", || b.log().contains("back"));
}

#[test]
fn history_without_a_key_does_not_get_a_new_one() {
    let mut a = Node::new(false);
    a.stop();
    std::fs::remove_file(a.home.join("identity.key")).unwrap();
    a.fails(&["id"], "is missing");
    let o = Command::new(env!("CARGO_BIN_EXE_chatumd"))
        .env("CHATUM_HOME", &a.home)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(!a.home.join("identity.key").exists());
}

/// The chat in a terminal of 80x24 characters.
struct Terminal {
    chat: Child,
    keys: Option<std::fs::File>,
    closing: std::sync::Arc<std::sync::atomic::AtomicBool>,
    output: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

impl Terminal {
    fn open(n: &Node, path: &str, args: &[&str]) -> Self {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        use std::os::unix::process::CommandExt;
        let main = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).unwrap();
        grantpt(&main).unwrap();
        unlockpt(&main).unwrap();
        let name = ptsname(&main, vec![]).unwrap().into_string().unwrap();
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(name)
            .unwrap();
        let size = rustix::termios::Winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        rustix::termios::tcsetwinsize(&tty, size).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_chatum"));
        c.args(args)
            .env("CHATUM_HOME", &n.home)
            .env("TERM", "xterm-256color")
            .env("PATH", path)
            // Never the clipboard of whoever runs the tests.
            .env("WAYLAND_DISPLAY", "test")
            .env_remove("DISPLAY")
            .stdin(tty.try_clone().unwrap())
            .stdout(tty.try_clone().unwrap())
            .stderr(tty);
        // Away from the terminal the tests run in.
        unsafe {
            c.pre_exec(|| Ok(rustix::process::setsid().map(|_| ())?));
        }
        let chat = c.spawn().unwrap();
        drop(c);
        let keys = std::fs::File::from(main);
        let mut from = keys.try_clone().unwrap();
        let output = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
        let to = output.clone();
        let closing = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = closing.clone();
        std::thread::spawn(move || {
            let mut b = [0; 4096];
            while !stop.load(Ordering::Relaxed) {
                use rustix::event::{PollFd, PollFlags, Timespec, poll};
                let wait = Timespec {
                    tv_sec: 0,
                    tv_nsec: 50_000_000,
                };
                let mut fds = [PollFd::new(&from, PollFlags::IN)];
                if poll(&mut fds, Some(&wait)) == Ok(0) {
                    continue;
                }
                let Ok(n @ 1..) = from.read(&mut b) else {
                    return;
                };
                to.lock().unwrap().extend(&b[..n]);
            }
        });
        Self {
            chat,
            keys: Some(keys),
            closing,
            output,
        }
    }

    /// The window disappears.
    fn close(&mut self) {
        self.closing.store(true, Ordering::Relaxed);
        self.keys = None;
    }

    /// Waits for this output, and forgets it with everything before.
    fn wait(&mut self, what: &str) {
        until(what, || {
            let mut o = self.output.lock().unwrap();
            let at = o.windows(what.len()).position(|w| w == what.as_bytes());
            at.map(|i| o.drain(..i + what.len())).is_some()
        });
    }

    fn write(&mut self, s: &str) {
        self.keys.as_ref().unwrap().write_all(s.as_bytes()).unwrap();
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.chat.kill();
        let _ = self.chat.wait();
    }
}

#[test]
fn copying_in_a_real_terminal() {
    let (a, b) = Node::pair();
    // 201 characters: more than three rows.
    let link = format!("https://a.sk/{}", "x".repeat(188));
    let encoded = format!("aHR0cHM6Ly9hLnNrL3{}", "h4eH".repeat(3)); // its beginning in Base64
    a.ok(&["send", "peer", &link]);
    until("delivered", || a.log().contains("delivered"));
    let (bin, clip) = (b.home.join("bin"), b.home.join("clip"));
    std::fs::create_dir(&bin).unwrap();
    let program = bin.join("wl-copy");
    let script = format!(
        "#!/bin/sh\ncat > {0}.new && mv {0}.new {0}\n",
        clip.display()
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let copied = || {
        until("copied", || clip.exists());
        assert_eq!(std::fs::read_to_string(&clip).unwrap(), link);
        std::fs::remove_file(&clip).unwrap();
    };

    let mut t = Terminal::open(&b, &path, &[]);
    t.wait("\x1b[?1006h"); // the mouse is on
    // Only what changes is drawn, so spaces and characters that were there before are left out.
    t.wait("/help");
    t.wait(&"x".repeat(20));
    // From the first character of the text down to the last column of the window.
    t.write("\x1b[<0;28;3M\x1b[<32;79;7M\x1b[<0;79;7m");
    t.wait(&format!("\x1b]52;c;{encoded}"));
    copied();
    t.write("\x1bOR\x1b[C\x03"); // F3, Right, Ctrl+C
    t.wait(&format!("\x1b]52;c;{encoded}"));
    copied();
    // Alone: in one piece, and the mouse belongs to the terminal.
    t.write("\x1bORv");
    t.wait("\x1b[?1006l");
    t.wait(&link);
    t.write(" ");
    t.wait("\x1b[?1006h");
    t.wait(&"x".repeat(20));
    t.wait("/help");
    t.write("\x1bOP");
    t.wait("Copying");
    t.write("\x18");
    t.wait("\x1b[?1006l");
    until("quit", || t.chat.try_wait().unwrap().is_some());
    assert!(t.chat.wait().unwrap().success());
}

#[test]
fn closed_terminal_ends_the_chat() {
    let (_a, b) = Node::pair();
    let mut t = Terminal::open(&b, "/usr/bin:/bin", &[]);
    t.wait("/help");
    t.close();
    until("the chat ends", || t.chat.try_wait().unwrap().is_some());

    let file = b.home.join("saved");
    let mut t = Terminal::open(&b, "/usr/bin:/bin", &["backup", file.to_str().unwrap()]);
    t.wait("New password for the backup: ");
    // Later than the program starts to wait for it, which makes a difference on FreeBSD.
    std::thread::sleep(Duration::from_millis(500));
    t.close();
    until("the question ends", || t.chat.try_wait().unwrap().is_some());
    assert!(!file.exists());
}

/// A mistake in the configuration must not cost the user the daemon that runs.
#[test]
fn wrong_configuration_does_not_stop_the_running_daemon() {
    let mut n = Node::new(false);
    let good = std::fs::read_to_string(n.home.join("config.json")).unwrap();
    for (key, why) in [
        (r#""download_dir":"files""#, "download_dir"),
        (r#""port":0"#, "port"),
        (r#""prot":1"#, "prot"),
    ] {
        let bad = good.replace(r#""notifications":false"#, key);
        let bad = match key.starts_with("\"port") {
            true => format!("{{{key}}}"),
            false => bad,
        };
        std::fs::write(n.home.join("config.json"), bad).unwrap();
        let mut second = Command::new(env!("CARGO_BIN_EXE_chatumd"))
            .env("CHATUM_HOME", &n.home)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let t = Instant::now();
        while second.try_wait().unwrap().is_none() && t.elapsed().as_secs() < 5 {
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = second.kill();
        let o = second.wait_with_output().unwrap();
        let said = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!o.status.success() && said.contains(why), "{key}: {said}");
        assert!(n.run(&["list"]).0, "{key} stopped the daemon: {said}");
        assert!(n.daemon.as_mut().unwrap().try_wait().unwrap().is_none());
    }
}

#[test]
fn password_in_a_real_terminal() {
    let n = Node::new(false);
    let file = n.home.join("saved");
    let ask = |second: &str| {
        let mut t = Terminal::open(&n, "/usr/bin:/bin", &["backup", file.to_str().unwrap()]);
        t.wait("New password for the backup: ");
        // Ctrl+U starts again and other control keys write nothing.
        t.write("wrong\x15long enougx\x7fh\x17\x01 password\r");
        t.wait("Repeat the password: ");
        t.write(second);
        until("end", || t.chat.try_wait().unwrap().is_some());
        let ok = t.chat.wait().unwrap().success();
        let shown = String::from_utf8_lossy(&t.output.lock().unwrap()).into_owned();
        assert!(!shown.contains("enoug"), "{shown}");
        (ok, file.exists())
    };
    assert_eq!(ask("another password\r"), (false, false));
    assert_eq!(ask("long\x03"), (false, false));
    assert_eq!(ask("long enough password\r"), (true, true));
}

#[test]
fn commands_without_a_daemon() {
    let mut n = Node::new(false);
    n.kill();
    assert!(n.ok(&["help"]).contains("chatum backup"));
    assert!(n.ok(&["--version"]).contains(env!("CARGO_PKG_VERSION")));
    n.fails(&["nonsense"], "unknown command");
    n.fails(&["list"], "chatumd");
    n.ok(&["export"]);
    let made = |start: &str| {
        let all = std::fs::read_dir(&n.home).unwrap();
        all.filter(|f| {
            let name = f.as_ref().unwrap().file_name();
            name.to_str().unwrap().starts_with(start)
        })
        .count()
    };
    assert_eq!(made("chatum-export-"), 1);
    // An unwritable place leaves nothing and says why.
    n.fails(&["export", "/nonexistent/x.zip"], "cannot create");
    std::fs::write(n.home.join("config.json"), "{broken").unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_chatumd"))
        .env("CHATUM_HOME", &n.home)
        .output()
        .unwrap();
    let why = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!o.status.success() && why.contains("invalid configuration"));
}

#[test]
fn default_places_follow_xdg() {
    let home = std::env::temp_dir().join(format!("chatum-xdg-{}", std::process::id()));
    std::fs::create_dir(&home).unwrap();
    let id = |data: &str| {
        let o = Command::new(env!("CARGO_BIN_EXE_chatum"))
            .arg("id")
            .env_remove("CHATUM_HOME")
            .env("HOME", &home)
            .env("XDG_DATA_HOME", data)
            .current_dir(&home)
            .output()
            .unwrap();
        assert!(o.status.success());
        o.stdout
    };
    // A relative path is invalid by the specification and must not depend on where we are.
    let first = id("relative");
    assert!(home.join(".local/share/chatum/identity.key").exists());
    assert_eq!(first, id(""));
    assert_ne!(first, id(home.join("data").to_str().unwrap()));
    let dir = home.join("data/chatum");
    assert_eq!(dir.metadata().unwrap().permissions().mode() & 0o777, 0o700);
    assert!(!home.join("relative").exists());
    std::fs::remove_dir_all(&home).unwrap();
}

/// Only a chatumd may be stopped, never a program that happens to use the socket.
#[test]
fn another_program_on_the_socket_is_not_killed() {
    let mut n = Node::new(false);
    n.stop();
    let socket = n.home.join("chatum.sock");
    let _ours = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_chatumd"))
        .env("CHATUM_HOME", &n.home)
        .output()
        .unwrap();
    let why = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        !o.status.success() && why.contains("another program"),
        "{why}"
    );
    assert!(socket.exists());
}

type Shown = std::sync::Arc<std::sync::Mutex<Vec<(u32, String, String)>>>;

/// Stands for the desktop: remembers (replaced notification, title, text).
struct Desktop(Shown);

#[zbus::interface(name = "org.freedesktop.Notifications")]
impl Desktop {
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        _app: String,
        replaces: u32,
        _icon: String,
        title: String,
        body: String,
        _actions: Vec<String>,
        _hints: std::collections::HashMap<String, zbus::OwnedVariant>,
        _timeout: i32,
    ) -> u32 {
        let mut all = self.0.lock().unwrap();
        all.push((replaces, title, body));
        all.len() as u32
    }
}

#[test]
fn notifications_on_a_real_bus() {
    let (mut a, b) = Node::pair();
    let (conf, address) = (
        a.home.join("bus.conf"),
        format!("unix:path={}", a.home.join("bus").display()),
    );
    // No service directories: nothing of the real desktop can be started.
    let text = format!(
        "<busconfig><type>session</type><listen>{address}</listen><policy context=\"default\">\
         <allow send_destination=\"*\" eavesdrop=\"true\"/><allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>"
    );
    std::fs::write(&conf, text).unwrap();
    let bus = Command::new("dbus-daemon")
        .arg(format!("--config-file={}", conf.display()))
        .arg("--nofork")
        .spawn();
    let Ok(mut bus) = bus else {
        return eprintln!("skipped: there is no dbus-daemon");
    };
    until("bus", || a.home.join("bus").exists());
    let shown = Shown::default();
    let (at, all) = (address.clone(), shown.clone());
    let (ready, started) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let _c = zbus::connection::Builder::address(at.as_str())
                .name("org.freedesktop.Notifications")
                .serve_at("/org/freedesktop/Notifications", Desktop(all))
                .build()
                .await
                .unwrap();
            ready.send(()).unwrap();
            std::future::pending::<()>().await;
        });
    });
    started.recv_timeout(Duration::from_secs(20)).unwrap();

    a.stop();
    let cfg = std::fs::read_to_string(a.home.join("config.json")).unwrap();
    let cfg = cfg.replace(
        r#""notifications":false"#,
        r#""notifications":true,"notification_text":true"#,
    );
    std::fs::write(a.home.join("config.json"), cfg).unwrap();
    a.bus = address;
    a.start();
    let last = |n: usize| {
        until("notification", || shown.lock().unwrap().len() >= n);
        shown.lock().unwrap()[n - 1].clone()
    };
    b.ok(&["send", "peer", "<b>hi</b>"]);
    let peer = || "peer".to_string();
    assert_eq!(last(1), (0, peer(), "&lt;b&gt;hi&lt;/b&gt;".into()));
    // The next one replaces it, so that they do not pile up.
    b.ok(&["send", "peer", "again"]);
    assert_eq!(last(2), (1, peer(), "Unread messages: 2\nagain".into()));
    let c = Node::new(false);
    c.ok(&["add", "peer", &a.id, &a.addr()]);
    let (_, title, body) = last(3);
    assert!(title == "chatum" && body.contains("wants to chat with you"));
    bus.kill().unwrap();
    bus.wait().unwrap();
    // The daemon goes on without the desktop.
    b.ok(&["send", "peer", "no desktop"]);
    until("delivered", || a.log().contains("no desktop"));
}

/// For example on a full disk: what the user has written must not disappear.
#[test]
fn text_that_cannot_be_stored_stays_in_the_chat() {
    let (a, b) = Node::pair();
    let db = rusqlite::Connection::open(a.home.join("chatum.db")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute_batch(
        "CREATE TRIGGER broken BEFORE INSERT ON messages
         BEGIN SELECT RAISE(ABORT, 'ZZZZZZZZ'); END;",
    )
    .unwrap();
    let mut t = Terminal::open(&a, "/usr/bin:/bin", &[]);
    t.wait("/help");
    until("contact", || a.ok(&["list"]).contains("online"));
    t.write("precious\r");
    t.wait("ZZZZZZZZ");
    a.fails(&["send", "peer", "x"], "ZZZZZZZZ");
    db.execute_batch("DROP TRIGGER broken").unwrap();
    t.write("\r");
    until("delivered", || b.log().contains("precious"));
    assert_eq!(b.messages("received").len(), 1);
}

/// `chatum log peer | head -1` is normal, not a crash.
#[test]
fn closed_pipe_is_not_a_crash() {
    let (a, _b) = Node::pair();
    a.ok(&["send", "peer", "x"]);
    for args in [&["log", "peer"][..], &["list"], &["help"], &["id"]] {
        let mut c = Command::new(env!("CARGO_BIN_EXE_chatum"));
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let o = c
            .args(args)
            .env("CHATUM_HOME", &a.home)
            .stdout(writer)
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let why = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!why.contains("panicked"), "{args:?}: {why}");
    }
}

/// Without a desktop only the terminal could do it, and it does not say whether it has.
#[test]
fn chat_does_not_claim_to_have_copied() {
    let (a, b) = Node::pair();
    a.ok(&["send", "peer", "text"]);
    until("received", || b.log().contains("text"));
    let mut t = Terminal::open(&b, "/nonexistent", &[]);
    t.wait("/help");
    t.wait("text");
    t.write("\x1bOR\x03"); // F3, Ctrl+C
    t.wait("\x1b]52;c;dGV4dA==");
    t.wait("Perhaps");
}

#[test]
fn searching_the_history() {
    let (mut a, mut b) = Node::pair();
    a.ok(&["send", "peer", "\u{10e}akujem za pomoc"]);
    a.ok(&["send", "peer", "nieco ine"]);
    until("delivered", || a.log().matches("delivered").count() == 2);
    b.ok(&["send", "peer", "dakujem aj ja,\ntu je VIAC riadkov"]);
    until("answer", || a.log().contains("VIAC"));
    let s = a.ok(&["search", "DAKUJEM"]);
    let at = |t: &str| s.find(t).unwrap_or_else(|| panic!("{t} in {s}"));
    assert!(at("to peer: \u{10e}akujem") < at("from peer: dakujem"));
    assert!(s.contains("\n    | tu je") && !s.contains("nieco"));
    // All words in any order, as one argument or more.
    for words in [&["viac", "dakujem"][..], &["viac dakujem"]] {
        let s = a.ok(&[&["search"], words].concat());
        assert_eq!(s.matches("peer: ").count(), 1, "{s}");
    }
    assert!(a.ok(&["search", "%"]).contains("Nothing found."));
    a.fails(&["search", " "], "nothing to search for");
    a.fails(&["search"], "unknown command");
    // It also works without the daemon and finds messages of removed contacts.
    a.ok(&["remove", "peer"]);
    a.stop();
    assert!(a.ok(&["search", "viac"]).contains(&b.id));

    let mut t = Terminal::open(&b, "/usr/bin:/bin", &[]);
    t.wait("/help");
    t.write("draft\x06"); // Ctrl+F
    t.wait("accents");
    t.write("pomoc\r");
    t.wait("\u{b7} 1 "); // the number of results
    t.write("\r");
    t.wait("draft");
    t.write("\x18");
    until("quit", || t.chat.try_wait().unwrap().is_some());
    b.stop();
}

#[test]
fn chat_without_a_terminal_says_so() {
    let n = Node::new(false);
    let (ok, s) = n.run(&[]);
    assert!(
        !ok && s.starts_with("error: the chat needs a terminal"),
        "{s:?}"
    );
    assert!(!s.contains('\x1b'), "{s:?}");
}

#[test]
fn invisible_texts_and_names_are_refused() {
    let (a, b) = Node::pair();
    let id = "7".repeat(64);
    for hidden in ["\u{200b}", " \u{2060}\n", "\u{3164}"] {
        a.fails(&["send", "peer", hidden], "the message is empty");
        a.fails(&["add", hidden, &id], "a name must have");
        a.fails(&["rename", "peer", hidden], "a name must have");
    }
    assert!(a.messages("sent").is_empty() && b.messages("received").is_empty());
}

#[test]
fn repeated_address_is_kept_once() {
    let n = Node::new(false);
    let id = "7".repeat(64);
    n.ok(&["add", "x", &id, "10.0.0.1", "10.0.0.2", "10.0.0.1:47700"]);
    let list = n.ok(&["list"]);
    assert_eq!(list.matches("10.0.0.1:47700").count(), 1, "{list}");
    assert!(list.contains("10.0.0.2:47700"), "{list}");
}
