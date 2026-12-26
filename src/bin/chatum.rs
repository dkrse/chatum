use anyhow::{Context, Result, anyhow, bail};
use chatum::backup;
use chatum::config::Paths;
use chatum::identity::{Identity, PeerId};
use chatum::ipc::{Approval, ContactInfo, Message, Request, RequestInfo, Response};
use chatum::net::files::{MAX_SIZE, hash_file};
use chatum::store::mail::mailbox_state;
use chatum::store::requests::{request_kind, request_state};
use chatum::store::{Store, file_state};
use chatum::text::{clean, find_words, is_blank, printable, search_words, size, width, widths};
use ratatui::crossterm::cursor::MoveTo;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, DisableFocusChange, DisableMouseCapture, EnableBracketedPaste,
    EnableFocusChange, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers,
    KeyboardEnhancementFlags, MouseButton, MouseEvent, MouseEventKind, PopKeyboardEnhancementFlags,
    PushKeyboardEnhancementFlags,
};
use ratatui::crossterm::execute;
use ratatui::crossterm::style::Print;
use ratatui::crossterm::terminal::{
    Clear as ClearScreen, ClearType, disable_raw_mode, enable_raw_mode,
};
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{Block, Clear, Paragraph};
use ratatui::{DefaultTerminal, Frame};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, BufWriter, IsTerminal, Write, stdout};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use unicode_width::UnicodeWidthChar;
use zip::{ZipWriter, write::SimpleFileOptions};

const HELP: &str = "chatum - encrypted 1:1 chat

  chatum                               open the chat
  chatum id                            show my ID
  chatum version                       show the version
  chatum add <name> <ID> [address...]  add or change a contact; the other side has to accept
  chatum requests                      show who wants to chat or to use a mailbox here
  chatum approve <number> [name]       accept a request, optionally under another name
  chatum decline <number>              refuse a request
  chatum rename <contact> <new name>   change the name of a contact
  chatum list                          list contacts
  chatum remove <contact>              disconnect and remove a contact (history is kept)
  chatum send <contact> <text>         send a message
  chatum cancel <contact> [all]        cancel the last (or every) waiting message
  chatum log <contact>                 show recent messages (does not mark them as read)
  chatum search <word...>              find messages with all these words
  chatum sendfile <contact> <file>     offer a file
  chatum files                         show files and their numbers
  chatum accept <number>               receive an offered file
  chatum reject <number>               refuse a file or stop receiving it
  chatum mailbox                       show mailboxes
  chatum mailbox use|stop <contact>    ask a contact's computer to hold messages while I am offline
  chatum mailbox host|unhost <contact> hold messages for a contact on this computer
  chatum backup [file]                 save identity, contacts and history, encrypted
  chatum restore <file>                restore a backup on a new computer
  chatum export [file.zip]             save the whole history as zipped JSON

<contact> is a name or an ID. An address is an IP or a host name in a LAN or VPN; it is not
needed on the local network.
In the chat F1 or /help shows the keys, Ctrl+X quits.";

/// Shown in the chat; has to fit into 80x24.
const KEYS: &str = "Ctrl+X       quit
Enter        send; Ctrl+Enter or Alt+Enter starts a new line
Tab, Up/Down another contact
PgUp, PgDn   history, also with the mouse wheel
Ctrl+End     back to the newest message
Ctrl+F       search the messages of all contacts
Ctrl+Z       cancel the last waiting message
Ctrl+Y/N     accept or decline the shown request

/file <path>, /accept <number>, /reject <number>

Copying: select with the mouse, or double-click a link or a word. It is
copied at once, without any key. Paste as usual (Ctrl+V, Ctrl+Shift+V).
F3           copy without a mouse, then:
  Up/Down    choose a message
  Left/Right the whole message or only a link in it
  V          show it alone, to be selected and copied by the terminal
  Ctrl+C     copy
  Esc        back
If pasting does not work, use V.
With Shift the mouse works as without chatum.";

/// Unlike the one in the standard library it does not panic when nobody reads the output any more,
/// as in `chatum log peer | head -1`.
macro_rules! println {
    ($($t:tt)*) => { print_line(format_args!($($t)*)) };
}

fn print_line(text: std::fmt::Arguments) {
    if let Err(e) = writeln!(stdout(), "{text}") {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            eprintln!("error: cannot write the output: {e}");
        }
        std::process::exit(1);
    }
}

struct Daemon {
    w: UnixStream,
    r: BufReader<UnixStream>,
}

impl Daemon {
    fn connect() -> Result<Self> {
        let p = Paths::resolve()?.socket;
        let w = UnixStream::connect(&p).map_err(|_| {
            anyhow!(
                "the daemon is not running, start chatumd (socket {})",
                p.display()
            )
        })?;
        Ok(Self {
            r: BufReader::new(w.try_clone()?),
            w,
        })
    }

    fn call(&mut self, req: Request) -> Result<Response> {
        send(&mut self.w, &req)?;
        loop {
            match recv(&mut self.r)? {
                Response::Changed => {}
                Response::Error(e) | Response::NotSent { error: e, .. } => bail!(e),
                r => return Ok(r),
            }
        }
    }

    fn contacts(&mut self) -> Result<Vec<ContactInfo>> {
        match self.call(Request::Contacts)? {
            Response::Contacts(c) => Ok(c),
            _ => bail!("unexpected reply from the daemon"),
        }
    }

    fn requests(&mut self) -> Result<Vec<RequestInfo>> {
        match self.call(Request::Requests)? {
            Response::Requests(r) => Ok(r),
            _ => bail!("unexpected reply from the daemon"),
        }
    }

    fn find(&mut self, name: &str) -> Result<ContactInfo> {
        self.contacts()?
            .into_iter()
            .find(|c| c.name == name || c.id.eq_ignore_ascii_case(name))
            .with_context(|| format!("there is no contact \"{name}\""))
    }
}

fn send(w: &mut UnixStream, req: &Request) -> Result<()> {
    let mut b = serde_json::to_vec(req)?;
    b.push(b'\n');
    w.write_all(&b).context("the daemon closed the connection")
}

fn recv(r: &mut BufReader<UnixStream>) -> Result<Response> {
    let mut l = String::new();
    if r.read_line(&mut l)? == 0 {
        bail!("the daemon closed the connection");
    }
    Ok(serde_json::from_str(&l)?)
}

fn state(m: &Message) -> &'static str {
    match (m.outgoing, m.cancelled, m.state) {
        (false, ..) => "",
        (_, 1, _) => " ✗ cancelled (peer not informed yet)",
        (_, 2, _) => " ✗ cancelled (peer informed)",
        (_, _, 0) if m.in_mailbox => " … in mailbox",
        (_, _, 0) => " … waiting",
        (_, _, 1) => " ✓ delivered",
        _ => " ✓✓ read",
    }
}

fn body(m: &Message) -> String {
    if !m.outgoing && m.cancelled > 0 {
        return "[message cancelled by sender]".into();
    }
    let Some(f) = &m.file else {
        return m.text.clone();
    };
    use file_state::*;
    let n = m.seq;
    let status = match (m.outgoing, f.state) {
        _ if m.cancelled > 0 => return m.text.clone(),
        (true, OFFERED) => "offered, waiting for the other side to accept".into(),
        (true, DONE) => "received by the other side".into(),
        (true, REJECTED) => "rejected by the other side".into(),
        (true, _) => "transfer failed, the other side can accept it again".into(),
        (false, OFFERED) => format!("accept with /accept {n} or refuse with /reject {n}"),
        (false, ACCEPTED) => {
            let percent = (f.done.min(f.size) * 100)
                .checked_div(f.size)
                .unwrap_or(100);
            format!("receiving, {percent} % (stop with /reject {n})")
        }
        (false, DONE) => format!("saved as {}", f.detail),
        (false, REJECTED) => "rejected".into(),
        (false, _) => format!("failed: {} (try again with /accept {n})", f.detail),
    };
    format!("{}\n{status}", m.text)
}

/// Later lines are marked so that a message cannot imitate another one.
fn cli_text(m: &Message) -> String {
    let mut s = clean(&body(m)).replace('\n', "\n    | ");
    if m.file.is_some() {
        for cmd in ["accept", "reject"] {
            s = s.replace(
                &format!("/{cmd} {}", m.seq),
                &format!("chatum {cmd} {}", m.seq),
            );
        }
    }
    s
}

/// Offers a file; reads it whole to compute its hash.
fn offer_file(id: String, path: &str) -> Result<String> {
    let path = std::fs::canonicalize(path).with_context(|| format!("cannot open {path}"))?;
    if !path.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let (size, sha256) = hash_file(&path).context("cannot read the file")?;
    if size > MAX_SIZE {
        bail!("the file is too large");
    }
    let text = path.to_str().context("the file name is not valid UTF-8")?;
    Daemon::connect()?.call(Request::SendFile {
        id,
        path: text.into(),
        size,
        sha256,
    })?;
    Ok(format!(
        "{} offered. Keep the file until it is received.",
        path.display()
    ))
}

/// Calls this when the terminal disappears. Reading events would never end then and take a whole
/// processor, unless a signal ends the program first.
fn on_hangup(f: impl FnOnce() + Send + 'static) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return;
    }
    std::thread::spawn(move || {
        let wait = Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        loop {
            // Nothing is asked for: only the end is reported. FreeBSD does not report it to somebody
            // who already waits, so look from time to time.
            let mut fds = [PollFd::new(&stdin, PollFlags::empty())];
            let r = poll(&mut fds, Some(&wait));
            if fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR) || !stdin.is_terminal()
            {
                return f();
            }
            match r {
                Ok(0) | Err(rustix::io::Errno::INTR) => {}
                _ => return,
            }
        }
    });
}

/// Reads a password without showing it, or a line from a pipe.
fn password(prompt: &str) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        let mut l = String::new();
        std::io::stdin().read_line(&mut l)?;
        return Ok(l.trim_end_matches(['\r', '\n']).to_string());
    }
    eprint!("{prompt}: ");
    enable_raw_mode()?;
    let asking = Arc::new(AtomicBool::new(true));
    let still = asking.clone();
    on_hangup(move || {
        if still.load(Ordering::Relaxed) {
            std::process::exit(1);
        }
    });
    let mut s = String::new();
    let r = loop {
        match event::read() {
            Err(e) => break Err(e.into()),
            Ok(Event::Key(k)) if k.kind != KeyEventKind::Release => match k.code {
                KeyCode::Enter => break Ok(()),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    break Err(anyhow!("cancelled"));
                }
                // As elsewhere in a terminal. Other control keys must not write letters nobody sees.
                KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => s.clear(),
                KeyCode::Char('h') if k.modifiers.contains(KeyModifiers::CONTROL) => drop(s.pop()),
                KeyCode::Char(c) if !k.modifiers.contains(KeyModifiers::CONTROL) => s.push(c),
                KeyCode::Backspace => drop(s.pop()),
                _ => {}
            },
            Ok(_) => {}
        }
    };
    asking.store(false, Ordering::Relaxed);
    disable_raw_mode()?;
    eprintln!();
    r.map(|()| s)
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn backup(file: Option<&str>) -> Result<()> {
    let paths = Paths::resolve()?;
    let name = match file {
        Some(f) => f.to_string(),
        None => format!("chatum-backup-{}.bin", now()?),
    };
    let pw = password("New password for the backup")?;
    if std::io::stdin().is_terminal() && password("Repeat the password")? != pw {
        bail!("the passwords differ");
    }
    backup::create(&paths, name.as_ref(), &pw)?;
    println!("Backup saved to {name}. Without the password it cannot be restored.");
    Ok(())
}

fn restore(file: &str) -> Result<()> {
    let paths = Paths::resolve()?;
    paths.prepare()?;
    let id = backup::restore(&paths, file.as_ref(), &password("Password of the backup")?)?.id;
    println!("Restored {id}.\nNever run the same identity on two computers at once.");
    Ok(())
}

fn mailbox(args: &[&str]) -> Result<()> {
    let mut d = Daemon::connect()?;
    match args {
        [] => {
            let contacts = d.contacts()?;
            let name = |id: &str| {
                let c = contacts.iter().find(|c| c.id == id);
                c.map_or(id.to_string(), |c| c.name.clone())
            };
            let Response::Mailboxes { using, hosting } = d.call(Request::Mailboxes)? else {
                bail!("unexpected reply from the daemon");
            };
            println!("My mailboxes:");
            for (id, state) in &using {
                use mailbox_state::*;
                let n = name(id);
                match *state {
                    READY => println!("  {n}: ready"),
                    ASKED => println!("  {n}: waiting until {n} approves it"),
                    REFUSED => println!("  {n}: declined by {n}"),
                    LEAVING => println!("  {n}: stopped, {n} will be told when connected"),
                    _ => println!("  {n}: waiting for a connection"),
                }
            }
            if using.is_empty() {
                println!("  none (chatum mailbox use <contact>)");
            }
            println!("Mailboxes on this computer:");
            for (id, n, bytes) in &hosting {
                println!("  {}: {n} held, {}", name(id), size(*bytes));
            }
            if hosting.is_empty() {
                println!("  none (chatum mailbox host <contact>)");
            }
        }
        [action @ ("use" | "stop" | "host" | "unhost"), name] => {
            let c = d.find(name)?;
            let on = matches!(*action, "use" | "host");
            let id = c.id;
            match *action {
                "use" | "stop" => d.call(Request::UseMailbox { id, on })?,
                _ => d.call(Request::HostMailbox { id, on })?,
            };
            match *action {
                "use" => println!(
                    "{name} gets a request and has to approve it.\n\
                     {name} learns the IDs of all your contacts, but not the messages."
                ),
                "host" => println!("{name} can now use this computer: chatum mailbox use <you>"),
                _ => println!("Stopped."),
            }
        }
        _ => bail!("use: chatum mailbox [use|stop|host|unhost <contact>]"),
    }
    Ok(())
}

fn wants(r: &RequestInfo) -> &'static str {
    match r.kind {
        request_kind::MAILBOX => "wants to use this computer as a mailbox",
        _ => "wants to chat with you",
    }
}

fn requests() -> Result<()> {
    let mut d = Daemon::connect()?;
    let (all, contacts) = (d.requests()?, d.contacts()?);
    let (waiting, old): (Vec<_>, Vec<_>) = all.iter().partition(|r| is_waiting(r));
    let print = |r: &RequestInfo, what: &str| {
        println!("#{} {} {}: {what}", r.seq, r.time, printable(&r.name));
        println!("    {}  {}", r.id, r.addr);
    };
    for r in &waiting {
        print(r, wants(r));
        if is_imitation(r, &contacts) {
            println!("    WARNING: another contact of yours has this name");
        }
    }
    match waiting.is_empty() {
        true => println!("Nobody is waiting for an answer."),
        false => println!("Answer with: chatum approve <number> [name], chatum decline <number>"),
    }
    if !old.is_empty() {
        println!("\nDeclined or removed (approve allows them again):");
    }
    for r in &old {
        let what = match (r.state, r.kind) {
            (request_state::REMOVED, _) => "removed contact",
            (_, request_kind::MAILBOX) => "mailbox declined",
            _ => "contact declined",
        };
        print(r, what);
    }
    Ok(())
}

/// Somebody new with the name of a contact.
fn is_imitation(r: &RequestInfo, contacts: &[ContactInfo]) -> bool {
    // Without characters that cannot be seen.
    let plain = |s: &str| {
        let s: String = s.chars().filter(|c| c.width() != Some(0)).collect();
        s.trim().to_lowercase()
    };
    let name = plain(&r.name);
    r.kind == request_kind::CONTACT
        && contacts
            .iter()
            .any(|c| c.id != r.id && plain(&c.name) == name)
}

fn is_waiting(r: &RequestInfo) -> bool {
    r.state == request_state::WAITING
}

fn status(c: &ContactInfo) -> &'static str {
    match (c.online, c.approval) {
        (true, _) => "online",
        (_, Approval::Waiting) => "offline, has to accept your request",
        (_, Approval::Declined) => "offline, declined your request",
        _ => "offline",
    }
}

/// Works without the daemon too; the key is created on first use.
fn my_id() -> Result<PeerId> {
    let paths = Paths::resolve()?;
    paths.prepare()?;
    Ok(Identity::load_or_create(&paths.data.join("identity.key"))?.id)
}

fn export(file: Option<&str>) -> Result<()> {
    let store = Store::open_read_only(&Paths::resolve()?.data.join("chatum.db"))?;
    let name = match file {
        Some(f) => f.to_string(),
        None => format!("chatum-export-{}.zip", now()?),
    };
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&name)
        .with_context(|| format!("cannot create {name}"))?;
    let write = || -> Result<usize> {
        let mut zip = ZipWriter::new(BufWriter::new(f));
        let opt = SimpleFileOptions::default()
            .unix_permissions(0o600)
            .large_file(true);
        zip.start_file("chatum-export.json", opt)?;
        let n = store.export(my_id()?, &mut zip)?;
        zip.finish()?.into_inner()?.sync_all()?;
        Ok(n)
    };
    match write() {
        Ok(n) => println!("{n} messages exported to {name} (not encrypted)"),
        Err(e) => {
            let _ = std::fs::remove_file(&name);
            return Err(e);
        }
    }
    Ok(())
}

/// The most messages one search finds.
const MAX_FOUND: usize = 100;

/// Reads the database itself, so that a long history does not keep the daemon from its work.
fn find_messages(db: &Path, query: &str) -> Result<Vec<(String, Message)>> {
    let words = search_words(query);
    if words.is_empty() {
        bail!("there is nothing to search for");
    }
    Store::open_read_only(db)?.search(&words, MAX_FOUND)
}

fn search(query: &str) -> Result<()> {
    let db = Paths::resolve()?.data.join("chatum.db");
    let found = find_messages(&db, query)?;
    let contacts = Store::open_read_only(&db)?.contacts()?;
    for (id, m) in found.iter().rev() {
        let name = contacts.iter().find(|c| c.id.to_string() == *id);
        let name = name.map_or(id, |c| &c.name);
        let way = if m.outgoing { "to" } else { "from" };
        println!("{} {way} {name}: {}{}", m.time, cli_text(m), state(m));
    }
    match found.len() {
        0 => println!("Nothing found."),
        MAX_FOUND => println!("These are only the last {MAX_FOUND}. More words find less."),
        _ => {}
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => return tui(),
        ["id"] => println!("{}", my_id()?),
        ["export"] => export(None)?,
        ["export", file] => export(Some(file))?,
        ["backup"] => backup(None)?,
        ["backup", file] => backup(Some(file))?,
        ["restore", file] => restore(file)?,
        ["mailbox", rest @ ..] => mailbox(rest)?,
        ["requests"] => requests()?,
        ["approve", n, name @ ..] if name.len() < 2 => {
            Daemon::connect()?.call(Request::Approve {
                seq: number(n)?,
                name: name.first().map(|n| n.to_string()),
            })?;
            println!("Approved.");
        }
        ["decline", n] => {
            Daemon::connect()?.call(Request::Decline { seq: number(n)? })?;
            println!("Declined.");
        }
        ["rename", name, new] => {
            let mut d = Daemon::connect()?;
            let c = d.find(name)?;
            d.call(Request::PutContact {
                name: new.to_string(),
                id: c.id,
                addrs: c.addrs,
            })?;
        }
        ["sendfile", name, file] => {
            let id = Daemon::connect()?.find(name)?.id;
            println!("{}", offer_file(id, file)?);
        }
        ["files"] => {
            let mut d = Daemon::connect()?;
            let contacts = d.contacts()?;
            if let Response::Files(files) = d.call(Request::Files)? {
                for (id, m) in files {
                    let name = contacts
                        .iter()
                        .find(|c| c.id == id)
                        .map_or(&id, |c| &c.name);
                    let way = if m.outgoing { "to" } else { "from" };
                    let text = cli_text(&m);
                    println!("#{} {} {way} {name}: {text}{}", m.seq, m.time, state(&m));
                }
            }
        }
        ["accept", n] => {
            Daemon::connect()?.call(Request::AcceptFile { seq: number(n)? })?;
            println!("Accepted. Follow it with: chatum files");
        }
        ["reject", n] => {
            Daemon::connect()?.call(Request::RejectFile { seq: number(n)? })?;
        }
        ["cancel", name, all @ ..] if matches!(all, [] | ["all"]) => {
            let mut d = Daemon::connect()?;
            let id = d.find(name)?.id;
            if let Response::Cancelled(n) = d.call(Request::Cancel {
                id,
                all: !all.is_empty(),
            })? {
                println!("Cancelled: {n}");
            }
        }
        ["add", name, id, addrs @ ..] => {
            Daemon::connect()?.call(Request::PutContact {
                name: name.to_string(),
                id: id.to_string(),
                addrs: addrs.iter().map(|s| s.to_string()).collect(),
            })?;
            println!("Contact {name} saved. The other side gets a request and has to accept it.");
        }
        ["list"] => {
            let mut d = Daemon::connect()?;
            for c in d.contacts()? {
                println!(
                    "{}  {}  unread: {}  {}  {}",
                    c.name,
                    status(&c),
                    c.unread,
                    c.id,
                    c.addrs.join(" ")
                );
            }
            let n = d.requests()?.iter().filter(|r| is_waiting(r)).count();
            if n > 0 {
                println!("Requests waiting for your answer: {n} (chatum requests)");
            }
        }
        ["remove", name] => {
            let mut d = Daemon::connect()?;
            let id = d.find(name)?.id;
            d.call(Request::RemoveContact { id })?;
        }
        ["send", name, text @ ..] if !text.is_empty() => {
            let mut d = Daemon::connect()?;
            let id = d.find(name)?.id;
            d.call(Request::Send {
                id,
                text: text.join(" "),
            })?;
        }
        ["search", words @ ..] if !words.is_empty() => search(&words.join(" "))?,
        ["log", name] => {
            let mut d = Daemon::connect()?;
            let id = d.find(name)?.id;
            if let Response::History { messages, .. } = d.call(Request::History {
                id,
                before: None,
                limit: 100,
            })? {
                for m in messages {
                    let who = if m.outgoing { "me" } else { name };
                    println!("{} {who}: {}{}", m.time, cli_text(&m), state(&m));
                }
            }
        }
        ["help" | "--help" | "-h"] => println!("{HELP}"),
        ["version" | "--version" | "-V"] => println!("chatum {}", env!("CARGO_PKG_VERSION")),
        _ => bail!("unknown command\n\n{HELP}"),
    }
    Ok(())
}

fn number(s: &str) -> Result<i64> {
    let n = s.trim().trim_start_matches('#').parse();
    n.with_context(|| format!("\"{s}\" is not a number from the list"))
}

enum Input {
    Term(Event),
    Daemon(Response),
    Lost(String),
    /// A finished background job.
    Notice(String),
    /// What was searched for, and the result.
    Found(String, Result<Vec<(String, Message)>, String>),
}

/// Searching, shown instead of the messages. What is being written waits.
#[derive(Default)]
struct Search {
    query: Vec<char>,
    /// The last query asked for, and whether it is still running.
    asked: Option<String>,
    running: bool,
    /// Contact IDs with messages, the newest first.
    found: Vec<(String, Message)>,
    chosen: usize,
}

/// How many messages are loaded at a time.
const PAGE: usize = 50;

/// A place in the shown texts: the message (or `REQUEST`) and the character in its text. It stays
/// valid when lines are wrapped differently or messages arrive.
type Place = (i64, usize);
type Range = (Place, Place);

/// Instead of a message number: the text of the shown request.
const REQUEST: i64 = -1;

/// A displayed row of the right window.
struct Row {
    /// Where its text begins.
    at: Place,
    text: String,
    /// Columns before the text.
    indent: u16,
}

struct App {
    w: UnixStream,
    contacts: Vec<ContactInfo>,
    /// Requests waiting for an answer; shown before the contacts.
    requests: Vec<RequestInfo>,
    /// The shown request; then there is no current contact.
    request: Option<i64>,
    /// Since when it is shown.
    since: Instant,
    /// No requests have been loaded yet.
    starting: bool,
    /// An accepted contact to show as soon as it is in the list.
    accepted: Option<String>,
    /// The chat was changed by something else than the user, who may be writing to somebody else.
    moved: bool,
    current: Option<String>,
    messages: Vec<Message>,
    /// Older messages are shown: only those before this one. None: up to the newest.
    until: Option<i64>,
    /// The next refresh adds newer messages below the shown ones.
    grow: bool,
    /// A found message to show, and the words in it.
    found: Option<(i64, Vec<String>)>,
    search: Option<Search>,
    /// For searching.
    db: Option<PathBuf>,
    input: Vec<char>,
    cursor: usize,
    /// What is being written to the other contacts, with the cursor. An empty ID: to nobody, for
    /// example while a request is shown.
    drafts: HashMap<String, (Vec<char>, usize)>,
    /// The chat of the text being written has disappeared. The text stays in sight until it is
    /// sent, also when the user looks for another contact, and drafts wait.
    homeless: bool,
    /// How many lines the history is scrolled up from the end.
    scroll: usize,
    focused: bool,
    marked: i64,
    /// A history request is running; `stale` asks for another one after it.
    loading: bool,
    stale: bool,
    /// How many messages the last refresh asked for.
    asked: usize,
    /// There may be messages older than the loaded ones.
    more: bool,
    /// The view is close to the oldest loaded message.
    near_top: bool,
    width: usize,
    input_width: usize,
    error: String,
    /// For jobs in other threads.
    jobs: Option<mpsc::Sender<Input>>,
    /// The first line of the help that is shown.
    help: Option<usize>,
    /// The inside of the right window and its rows as last drawn.
    pane: Rect,
    rows: Vec<Row>,
    /// The marked text.
    marked_text: Option<Range>,
    /// Where the mouse button was pressed, and when.
    pressed: Option<Range>,
    clicked: Option<(Instant, u16, u16)>,
    /// Copying with the keyboard: the message, and 0 for all of it or the number of a link.
    pick: Option<(i64, usize)>,
    /// Scroll to the marked text.
    follow: bool,
    /// Text to put into the clipboard, or to show alone.
    copy: Option<String>,
    alone: Option<String>,
    clipboard: Clipboard,
}

fn tui() -> Result<()> {
    if !stdout().is_terminal() {
        bail!("the chat needs a terminal; for scripts there are commands, see: chatum help");
    }
    let Daemon { w, mut r } = Daemon::connect()?;
    let (tx, rx) = mpsc::channel();
    let tx2 = tx.clone();
    std::thread::spawn(move || {
        loop {
            let (msg, end) = match recv(&mut r) {
                Ok(m) => (Input::Daemon(m), false),
                Err(e) => (Input::Lost(e.to_string()), true),
            };
            if tx.send(msg).is_err() || end {
                return;
            }
        }
    });
    let mut app = App::new(w);
    app.jobs = Some(tx2.clone());
    app.db = Some(Paths::resolve()?.data.join("chatum.db"));
    let mut term = ratatui::try_init().context("the chat needs a terminal")?;
    // Otherwise the shell would get mouse events as text after a crash.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |p| {
        let _ = execute!(stdout(), DisableMouseCapture);
        hook(p);
    }));
    let _ = execute!(
        stdout(),
        EnableMouseCapture,
        EnableFocusChange,
        EnableBracketedPaste,
        // Tells Ctrl+Enter from Enter. Terminals that cannot do it ignore this.
        PushKeyboardEnhancementFlags(KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES)
    );
    let gone = tx2.clone();
    on_hangup(move || drop(gone.send(Input::Lost("the terminal was closed".into()))));
    std::thread::spawn(move || {
        while let Ok(e) = event::read() {
            // The mouse only moves: nothing changes, so do not draw everything again.
            if matches!(&e, Event::Mouse(m) if m.kind == MouseEventKind::Moved) {
                continue;
            }
            if tx2.send(Input::Term(e)).is_err() {
                return;
            }
        }
        let _ = tx2.send(Input::Lost("the terminal was closed".into()));
    });
    let res = app.run(&mut term, rx);
    // Gives the desktop time to take over what was copied. Not if a copying thread hangs.
    if let Ok(mut c) = app.clipboard.try_lock() {
        *c = None;
    }
    let _ = execute!(
        stdout(),
        PopKeyboardEnhancementFlags,
        DisableMouseCapture,
        DisableFocusChange,
        DisableBracketedPaste
    );
    ratatui::restore();
    res
}

impl App {
    fn new(w: UnixStream) -> Self {
        Self {
            w,
            contacts: vec![],
            requests: vec![],
            request: None,
            since: Instant::now(),
            starting: true,
            accepted: None,
            moved: false,
            current: None,
            messages: vec![],
            until: None,
            grow: false,
            found: None,
            search: None,
            db: None,
            input: vec![],
            cursor: 0,
            drafts: HashMap::new(),
            homeless: false,
            scroll: 0,
            focused: true,
            marked: 0,
            loading: false,
            stale: false,
            asked: PAGE,
            more: false,
            near_top: false,
            width: 80,
            input_width: 76,
            error: String::new(),
            jobs: None,
            help: None,
            pane: Rect::default(),
            rows: vec![],
            marked_text: None,
            pressed: None,
            clicked: None,
            pick: None,
            follow: false,
            copy: None,
            alone: None,
            clipboard: Clipboard::default(),
        }
    }

    fn run(&mut self, term: &mut DefaultTerminal, rx: mpsc::Receiver<Input>) -> Result<()> {
        send(&mut self.w, &Request::Contacts)?;
        send(&mut self.w, &Request::Requests)?;
        loop {
            term.draw(|f| self.draw(f))?;
            // Only what was really drawn counts as read.
            self.mark_read()?;
            self.load_more()?;
            if let Some(text) = self.copy.take() {
                self.to_clipboard(text)?;
                continue;
            }
            if let Some(text) = self.alone.take() {
                self.show_alone(term, &rx, &text)?;
                continue;
            }
            let mut next = Some(rx.recv()?);
            while let Some(i) = next {
                match i {
                    Input::Term(e) => {
                        if self.on_event(e)? {
                            return Ok(());
                        }
                    }
                    Input::Daemon(r) => self.on_daemon(r)?,
                    Input::Lost(e) => bail!(e),
                    Input::Notice(s) => self.error = s,
                    Input::Found(query, r) => self.on_found(query, r),
                }
                next = rx.try_recv().ok();
            }
        }
    }

    /// The terminal can set the clipboard also over ssh, but many terminals do not do it and do not
    /// say so. Therefore the clipboard of this computer is set as well, and only that is certain.
    fn to_clipboard(&self, text: String) -> std::io::Result<()> {
        let mut out = stdout();
        write!(out, "\x1b]52;c;{}\x07", base64(text.as_bytes()))?;
        out.flush()?;
        let (clipboard, jobs) = (self.clipboard.clone(), self.jobs.clone());
        // In a thread: a program that hangs must not stop the chat.
        std::thread::spawn(move || {
            let answer = match set_clipboard(&clipboard, &text) {
                true => "Copied.",
                false => "Perhaps not copied. If pasting does not work, press F3 and V.",
            };
            jobs.map(|tx| tx.send(Input::Notice(answer.into())))
        });
        Ok(())
    }

    /// Prints the text without borders and lets the terminal wrap it, so that its own selection
    /// gets no line ends that are not in the text.
    fn show_alone(
        &mut self,
        term: &mut DefaultTerminal,
        rx: &mpsc::Receiver<Input>,
        text: &str,
    ) -> Result<()> {
        execute!(
            stdout(),
            DisableMouseCapture,
            ClearScreen(ClearType::All),
            MoveTo(0, 0),
            Print("[Select the text with the mouse. Any key goes back.]\r\n\r\n"),
            Print(text.replace('\n', "\r\n"))
        )?;
        loop {
            match rx.recv()? {
                Input::Term(Event::Key(k)) if k.kind != KeyEventKind::Release => break,
                Input::Term(e @ (Event::FocusGained | Event::FocusLost)) => {
                    self.on_event(e)?;
                }
                Input::Term(_) => {}
                Input::Daemon(r) => self.on_daemon(r)?,
                Input::Lost(e) => bail!(e),
                Input::Notice(s) => self.error = s,
                Input::Found(query, r) => self.on_found(query, r),
            }
        }
        // Not `term.clear`: it asks the terminal for the cursor position, and the thread that reads
        // events would take the answer.
        execute!(stdout(), EnableMouseCapture, ClearScreen(ClearType::All))?;
        term.swap_buffers(); // forgets what was drawn
        Ok(())
    }

    fn mark_read(&mut self) -> Result<()> {
        let Some(id) = &self.current else {
            return Ok(());
        };
        let hidden = self.help.is_some() || self.search.is_some() || self.until.is_some();
        if !self.focused || self.scroll > 0 || hidden {
            return Ok(());
        }
        let last = self
            .messages
            .iter()
            .rev()
            .find(|m| !m.outgoing && m.state == 0)
            .map(|m| m.seq);
        if let Some(upto) = last.filter(|s| *s > self.marked) {
            send(
                &mut self.w,
                &Request::MarkRead {
                    id: id.clone(),
                    upto,
                },
            )?;
            self.marked = upto;
        }
        Ok(())
    }

    fn load(&mut self) -> Result<()> {
        // At most one request at a time, so that a flood of messages cannot pile them up.
        if self.loading {
            self.stale = true;
            return Ok(());
        }
        if let Some(id) = &self.current {
            self.loading = true;
            // Keep what the user has scrolled through; back at the end forget old pages.
            let n = self.messages.len();
            self.asked = if self.grow {
                n + PAGE
            } else if self.scroll == 0 && self.until.is_none() && n > 4 * PAGE {
                PAGE
            } else {
                n.max(PAGE)
            };
            let limit = self.asked as u32;
            send(
                &mut self.w,
                &Request::History {
                    id: id.clone(),
                    before: self.until,
                    limit,
                },
            )?;
        }
        Ok(())
    }

    /// Loads messages above or below the shown ones when the view comes close to them.
    fn load_more(&mut self) -> Result<()> {
        if self.loading {
            return Ok(());
        }
        if self.until.is_some()
            && self.scroll < usize::from(self.pane.height)
            && let Some(last) = self.messages.last().map(|m| m.seq)
        {
            self.until = self.later(last, PAGE);
            self.grow = true;
            return self.load();
        }
        if !self.more || !self.near_top {
            return Ok(());
        }
        if let (Some(id), Some(first)) = (&self.current, self.messages.first()) {
            self.loading = true;
            let r = Request::History {
                id: id.clone(),
                before: Some(first.seq),
                limit: PAGE as u32,
            };
            send(&mut self.w, &r)?;
        }
        Ok(())
    }

    /// See `Store::later`. On a problem None, which leads to the newest messages.
    fn later(&self, seq: i64, n: usize) -> Option<i64> {
        let id = self.current.as_ref()?.parse().ok()?;
        let store = Store::open_read_only(self.db.as_ref()?).ok()?;
        store.later(id, seq, n).ok()?
    }

    /// Leaves older messages.
    fn show_newest(&mut self) -> Result<()> {
        self.scroll = 0;
        if self.until.take().is_some() {
            self.messages.clear();
            self.grow = false;
            self.load()?;
        }
        Ok(())
    }

    fn on_history(&mut self, before: Option<i64>, mut new: Vec<Message>) {
        if before != self.until {
            if before.is_some() && before == self.messages.first().map(|m| m.seq) {
                self.more = new.len() == PAGE;
                new.append(&mut self.messages);
                self.messages = new;
            }
            return;
        }
        self.more = new.len() == self.asked;
        // Keep the view in place when something arrives while reading older messages.
        if (std::mem::take(&mut self.grow) || self.scroll > 0)
            && let Some(last) = self.messages.last().map(|m| m.seq)
        {
            let added = new.iter().filter(|m| m.seq > last);
            self.scroll += added
                .map(|m| 1 + text_lines(m, self.width).len())
                .sum::<usize>();
        }
        self.messages = new;
        if let Some((seq, words)) = self.found.take()
            && let Some(text) = self.text_of(seq)
            && let Some(r) = find_words(&text, &words)
        {
            self.marked_text = Some(((seq, r.start), (seq, r.end)));
            self.follow = true;
        }
    }

    fn start_search(&mut self, query: &str) {
        self.search = Some(Search {
            query: query.chars().collect(),
            ..Default::default()
        });
        self.pressed = None;
        if !query.is_empty() {
            self.ask_search();
        }
    }

    /// Searches in a thread: a long history takes a while.
    fn ask_search(&mut self) {
        let (Some(s), Some(db), Some(tx)) = (&mut self.search, &self.db, &self.jobs) else {
            return;
        };
        let query: String = s.query.iter().collect();
        s.asked = Some(query.clone());
        s.running = true;
        s.found.clear();
        s.chosen = 0;
        let (db, tx) = (db.clone(), tx.clone());
        std::thread::spawn(move || {
            let r = find_messages(&db, &query).map_err(|e| format!("{e:#}"));
            tx.send(Input::Found(query, r))
        });
    }

    fn on_found(&mut self, query: String, r: Result<Vec<(String, Message)>, String>) {
        // Not an answer that comes after the search was closed or changed.
        let Some(s) = self.search.as_mut().filter(|s| s.asked == Some(query)) else {
            return;
        };
        s.running = false;
        match r {
            Ok(found) => s.found = found,
            Err(e) => {
                s.asked = None;
                self.error = e;
            }
        }
    }

    fn on_search_key(&mut self, k: KeyEvent) -> Result<()> {
        let Some(s) = &mut self.search else {
            return Ok(());
        };
        let last = s.found.len().saturating_sub(1);
        match k.code {
            KeyCode::Esc => self.search = None,
            KeyCode::Up => s.chosen = s.chosen.saturating_sub(1),
            KeyCode::Down => s.chosen = (s.chosen + 1).min(last),
            KeyCode::PageUp => s.chosen = s.chosen.saturating_sub(5),
            KeyCode::PageDown => s.chosen = (s.chosen + 5).min(last),
            KeyCode::Backspace => drop(s.query.pop()),
            KeyCode::Enter => {
                let query: String = s.query.iter().collect();
                if s.asked != Some(query) {
                    self.ask_search();
                } else if let Some((id, m)) = s.found.get(s.chosen) {
                    let (id, seq) = (id.clone(), m.seq);
                    self.open_found(&id, seq)?;
                }
            }
            KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => s.query.clear(),
            KeyCode::Char(c) if !k.modifiers.contains(KeyModifiers::CONTROL) => s.query.push(c),
            _ => {}
        }
        Ok(())
    }

    /// Shows a found message among those around it.
    fn open_found(&mut self, id: &str, seq: i64) -> Result<()> {
        let Some(i) = self.contacts.iter().position(|c| c.id == id) else {
            self.error = "This contact was removed. Use: chatum search".into();
            return Ok(());
        };
        let query = self.search.take().and_then(|s| s.asked);
        self.go(self.requests.len() + i)?;
        self.until = self.later(seq, PAGE / 2);
        self.found = Some((seq, search_words(&query.unwrap_or_default())));
        self.load()
    }

    fn loaded(&mut self) -> Result<()> {
        self.loading = false;
        if std::mem::take(&mut self.stale) {
            self.load()?;
        }
        Ok(())
    }

    fn on_daemon(&mut self, r: Response) -> Result<()> {
        match r {
            Response::Changed => {
                send(&mut self.w, &Request::Contacts)?;
                send(&mut self.w, &Request::Requests)?;
                self.load()?;
            }
            Response::Contacts(c) => {
                self.contacts = c;
                let index = |id: &Option<String>| {
                    self.contacts
                        .iter()
                        .position(|c| Some(&c.id) == id.as_ref())
                };
                if let Some(i) = index(&self.accepted) {
                    self.accepted = None;
                    // What was written while the request was shown belongs to the new contact.
                    self.homeless |= self.current.is_none();
                    self.select(self.requests.len() + i)?;
                    self.homeless = false;
                } else if self.request.is_none() && index(&self.current).is_none() {
                    let before = self.current.is_some();
                    self.select(0)?;
                    self.moved = before;
                }
            }
            Response::Requests(r) => {
                self.requests = r.into_iter().filter(is_waiting).collect();
                let gone = self
                    .request
                    .is_some_and(|n| self.requests.iter().all(|r| r.seq != n));
                // Never while the user may be writing to somebody.
                let nothing = self.current.is_none() && self.request.is_none();
                let show = std::mem::take(&mut self.starting) || nothing;
                if gone || show && !self.requests.is_empty() {
                    self.select(0)?;
                    self.moved = gone;
                }
            }
            Response::History {
                id,
                before,
                messages,
            } => {
                if Some(&id) == self.current.as_ref() {
                    self.on_history(before, messages);
                }
                self.loaded()?;
            }
            Response::NotSent { id, text, error } => {
                let text = text.chars().collect();
                // The user may be writing to somebody else already.
                if self.current.as_ref() == Some(&id) && !self.homeless {
                    put_before(&mut self.input, &mut self.cursor, text);
                } else if self.contacts.iter().any(|c| c.id == id) {
                    let (draft, cursor) = self.drafts.entry(id).or_default();
                    put_before(draft, cursor, text);
                } else {
                    // The contact has just been removed: the text must stay in sight.
                    if !self.homeless && !self.input.is_empty() {
                        let id = self.current.clone().unwrap_or_default();
                        let draft = (std::mem::take(&mut self.input), self.cursor);
                        self.drafts.insert(id, draft);
                    }
                    put_before(&mut self.input, &mut self.cursor, text);
                    (self.homeless, self.moved) = (true, true);
                }
                self.error = format!("not sent: {error}");
            }
            Response::Error(e) => {
                self.accepted = None;
                self.error = e;
                self.loaded()?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Shows a request or a contact, numbered as in the list on the left.
    fn select(&mut self, i: usize) -> Result<()> {
        self.go(i)?;
        self.load()
    }

    /// Like `select`, but does not load the messages yet.
    fn go(&mut self, i: usize) -> Result<()> {
        let exists = match (&self.current, self.request) {
            (Some(id), _) => self.contacts.iter().any(|c| c.id == *id),
            (_, Some(n)) => self.requests.iter().any(|r| r.seq == n),
            _ => false,
        };
        let old = self.current.clone().unwrap_or_default();
        self.homeless = (self.homeless || !exists) && !self.input.is_empty();
        self.moved = false;
        self.request = self.requests.get(i).map(|r| r.seq);
        self.since = Instant::now();
        self.current = i
            .checked_sub(self.requests.len())
            .and_then(|i| self.contacts.get(i))
            .map(|c| c.id.clone());
        let new = self.current.clone().unwrap_or_default();
        if !self.homeless {
            let (mut text, mut cursor) = (std::mem::take(&mut self.input), self.cursor);
            if !text.is_empty() {
                // There is one already if it had to wait for a homeless text.
                if let Some((earlier, _)) = self.drafts.remove(&old) {
                    put_before(&mut text, &mut cursor, earlier);
                }
                self.drafts.insert(old, (text, cursor));
            }
            (self.input, self.cursor) = self.drafts.remove(&new).unwrap_or_default();
        }
        self.messages.clear();
        self.until = None;
        self.grow = false;
        self.found = None;
        self.more = false;
        self.scroll = 0;
        self.marked = 0;
        self.rows.clear();
        self.marked_text = None;
        self.pressed = None;
        self.pick = None;
        Ok(())
    }

    /// The number of the shown request or contact in the list on the left.
    fn shown(&self) -> usize {
        let ids = self.requests.iter().map(|r| (Some(r.seq), None));
        let mut ids = ids.chain(self.contacts.iter().map(|c| (None, Some(&c.id))));
        let now = (self.request, self.current.as_ref());
        ids.position(|x| x == now).unwrap_or(0)
    }

    fn step(&mut self, by: usize) -> Result<()> {
        let n = self.requests.len() + self.contacts.len();
        if n < 2 {
            return Ok(());
        }
        self.select((self.shown() + by) % n)
    }

    /// Answers the shown request.
    fn answer(&mut self, yes: bool) -> Result<()> {
        let Some(r) = self.requests.iter().find(|r| Some(r.seq) == self.request) else {
            return Ok(());
        };
        // A key held or pressed twice must not answer the next request, which nobody has read.
        if self.since.elapsed() < Duration::from_millis(700) {
            return Ok(());
        }
        let seq = r.seq;
        if !yes {
            return send(&mut self.w, &Request::Decline { seq });
        }
        if r.kind == request_kind::CONTACT {
            self.accepted = Some(r.id.clone());
        }
        send(&mut self.w, &Request::Approve { seq, name: None })
    }

    fn insert(&mut self, s: &str) {
        // Terminals paste line ends as \r.
        let s = s.replace("\r\n", "\n").replace('\r', "\n");
        let new: Vec<char> = clean(&s).chars().collect();
        let end = self.cursor + new.len();
        // All at once: one by one a long text would move the rest of the input every time.
        self.input.splice(self.cursor..self.cursor, new);
        self.cursor = end;
    }

    fn on_event(&mut self, e: Event) -> Result<bool> {
        let k = match e {
            Event::FocusGained => {
                self.focused = true;
                return Ok(false);
            }
            Event::FocusLost => {
                self.focused = false;
                return Ok(false);
            }
            Event::Paste(s) => {
                match &mut self.search {
                    Some(search) => search
                        .query
                        .extend(printable(&s.replace(['\r', '\n'], " ")).chars()),
                    None => self.insert(&s),
                }
                return Ok(false);
            }
            Event::Mouse(m) => {
                self.on_mouse(m);
                return Ok(false);
            }
            Event::Key(k) if k.kind != KeyEventKind::Release => k,
            _ => return Ok(false),
        };
        self.error.clear();
        // Some terminals also pass on Ctrl+Shift+C, which people know from there.
        let ctrl = |c| {
            matches!(k.code, KeyCode::Char(x) if x.eq_ignore_ascii_case(&c))
                && k.modifiers.contains(KeyModifiers::CONTROL)
        };
        if ctrl('x') {
            return Ok(true);
        }
        if let Some(line) = self.help {
            self.help = match k.code {
                KeyCode::Up | KeyCode::PageUp => Some(line.saturating_sub(1)),
                KeyCode::Down | KeyCode::PageDown => Some(line + 1),
                _ => None,
            };
            return Ok(false);
        }
        if self.search.is_some() {
            self.on_search_key(k)?;
            return Ok(false);
        }
        if ctrl('c') {
            match self.marked() {
                Some(text) => self.copy = Some(text),
                None => self.error = "Nothing is selected. Ctrl+X quits, F1 shows help.".into(),
            }
            self.pick = None;
            return Ok(false);
        }
        if ctrl('f') {
            self.pick = None;
            self.start_search("");
            return Ok(false);
        }
        if k.code == KeyCode::F(1) {
            self.help = Some(0);
            return Ok(false);
        }
        if self.pick.is_some() {
            self.on_pick_key(k);
            return Ok(false);
        }
        self.marked_text = None;
        let n = self.requests.len() + self.contacts.len();
        match k.code {
            // Not plain letters: the user could be typing when a request appears.
            KeyCode::Char('y') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                self.answer(true)?
            }
            KeyCode::Char('n') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                self.answer(false)?
            }
            KeyCode::Char('z') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                if let Some(id) = &self.current {
                    send(
                        &mut self.w,
                        &Request::Cancel {
                            id: id.clone(),
                            all: false,
                        },
                    )?;
                }
            }
            KeyCode::Up if self.input_rows().len() > 1 => self.move_row(-1),
            KeyCode::Down if self.input_rows().len() > 1 => self.move_row(1),
            KeyCode::Tab | KeyCode::Down => self.step(1)?,
            KeyCode::BackTab | KeyCode::Up => self.step(n.saturating_sub(1))?,
            KeyCode::F(3) => self.start_pick(),
            KeyCode::PageUp => self.scroll += 10,
            KeyCode::PageDown => self.scroll = self.scroll.saturating_sub(10),
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.input.len()),
            KeyCode::Home => self.cursor = self.input_rows()[self.cursor_row()].0,
            KeyCode::End if k.modifiers.contains(KeyModifiers::CONTROL) => self.show_newest()?,
            KeyCode::End => self.cursor = self.row_end(self.cursor_row()),
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                self.input.remove(self.cursor);
            }
            KeyCode::Delete if self.cursor < self.input.len() => {
                self.input.remove(self.cursor);
            }
            KeyCode::Enter => {
                // Many terminals do not tell Ctrl+Enter from Enter, but they do tell Alt+Enter.
                self.enter(!k.modifiers.is_empty())?;
            }
            // Ctrl+Enter in some terminals.
            KeyCode::Char('j') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                self.enter(true)?
            }
            KeyCode::Char(c) if !k.modifiers.contains(KeyModifiers::CONTROL) => {
                self.insert(c.encode_utf8(&mut [0; 4]));
            }
            _ => {}
        }
        Ok(false)
    }

    /// What can be selected in the right window, in order.
    fn texts(&self) -> Vec<(i64, String)> {
        if let Some(r) = self.requests.iter().find(|r| Some(r.seq) == self.request) {
            return vec![(REQUEST, request_text(r, &self.contacts))];
        }
        let all = self.messages.iter();
        all.map(|m| (m.seq, clean(&body(m)))).collect()
    }

    fn text_of(&self, key: i64) -> Option<String> {
        self.texts().into_iter().find(|t| t.0 == key).map(|t| t.1)
    }

    /// The marked text, without line ends made only by wrapping.
    fn marked(&self) -> Option<String> {
        let (from, to) = self.marked_text?;
        let parts: Vec<String> = self
            .texts()
            .into_iter()
            .filter(|(key, _)| (from.0..=to.0).contains(key))
            .map(|(key, text)| {
                let start = if key == from.0 { from.1 } else { 0 };
                let end = if key == to.0 { to.1 } else { usize::MAX };
                let n = end.saturating_sub(start);
                text.chars().skip(start).take(n).collect()
            })
            .collect();
        let s = parts.join("\n").trim_matches('\n').to_string();
        (!s.is_empty()).then_some(s)
    }

    /// The character at a position on the screen, or an empty range next to the text. Positions
    /// outside the right window belong to its nearest row.
    fn hit(&self, x: u16, y: u16) -> Option<Range> {
        let row = usize::from(y.saturating_sub(self.pane.y)).min(self.rows.len().checked_sub(1)?);
        let row = &self.rows[row];
        let place = |i: usize| (row.at.0, row.at.1 + i);
        let Some(x) = x.checked_sub(self.pane.x + row.indent) else {
            return Some((row.at, row.at));
        };
        let chars: Vec<(char, usize)> = widths(&row.text).collect();
        let mut right = 0;
        for (i, (_, w)) in chars.iter().enumerate() {
            right += w;
            if usize::from(x) < right {
                // With everything that belongs to it, like accents.
                let more = chars[i + 1..].iter();
                let more = more.take_while(|(_, w)| *w == 0).count();
                return Some((place(i), place(i + 1 + more)));
            }
        }
        Some((place(chars.len()), place(chars.len())))
    }

    fn on_mouse(&mut self, m: MouseEvent) {
        if self.help.is_some() {
            return;
        }
        if let Some(s) = &mut self.search {
            match m.kind {
                MouseEventKind::ScrollUp => s.chosen = s.chosen.saturating_sub(1),
                MouseEventKind::ScrollDown => {
                    s.chosen = (s.chosen + 1).min(s.found.len().saturating_sub(1));
                }
                _ => {}
            }
            return;
        }
        let (x, y) = (m.column, m.row);
        match m.kind {
            MouseEventKind::ScrollUp => self.scroll += 3,
            MouseEventKind::ScrollDown => self.scroll = self.scroll.saturating_sub(3),
            MouseEventKind::Down(MouseButton::Left) => {
                self.pick = None;
                self.marked_text = None;
                let inside = self.pane.contains(Position::new(x, y));
                self.pressed = self.hit(x, y).filter(|_| inside);
                let again = self.clicked.take().is_some_and(|(t, cx, cy)| {
                    (cx, cy) == (x, y) && t.elapsed() < Duration::from_millis(400)
                });
                if !again {
                    self.clicked = Some((Instant::now(), x, y));
                } else if let Some((at, end)) = self.pressed.take()
                    && at != end
                {
                    self.marked_text = self.word(at);
                    self.copy = self.marked();
                }
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                let (Some(a), Some(b)) = (self.pressed, self.hit(x, y)) else {
                    return;
                };
                self.clicked = None;
                self.marked_text = Some((a.0.min(b.0), a.1.max(b.1)));
                // The selection never leaves the window; at its edge the history moves.
                if y < self.pane.y {
                    self.scroll += 1;
                } else if y >= self.pane.bottom() {
                    self.scroll = self.scroll.saturating_sub(1);
                }
            }
            MouseEventKind::Up(MouseButton::Left)
                if self.pressed.take().is_some() && self.marked_text.is_some() =>
            {
                self.copy = self.marked();
            }
            _ => {}
        }
    }

    /// The link or word at a place.
    fn word(&self, (key, at): Place) -> Option<Range> {
        let text = self.text_of(key)?;
        let link = links(&text).into_iter().find(|l| l.contains(&at));
        let r = link.or_else(|| words(&text).into_iter().find(|w| w.contains(&at)))?;
        Some(((key, r.start), (key, r.end)))
    }

    fn start_pick(&mut self) {
        match self.texts().last() {
            Some((key, _)) => self.set_pick(*key, 0),
            None => self.error = "There is nothing to copy.".into(),
        }
    }

    fn set_pick(&mut self, key: i64, part: usize) {
        let Some(text) = self.text_of(key) else {
            self.pick = None;
            return;
        };
        let all = 0..text.chars().count();
        let r = match part {
            0 => all,
            n => links(&text).get(n - 1).cloned().unwrap_or(all),
        };
        self.pick = Some((key, part));
        self.marked_text = Some(((key, r.start), (key, r.end)));
        self.follow = true;
    }

    /// Copying without a mouse.
    fn on_pick_key(&mut self, k: KeyEvent) {
        let Some((key, part)) = self.pick else { return };
        let texts = self.texts();
        let Some(i) = texts.iter().position(|t| t.0 == key) else {
            self.pick = None;
            self.marked_text = None;
            return;
        };
        let parts = links(&texts[i].1).len() + 1;
        match k.code {
            KeyCode::Up => self.set_pick(texts[i.saturating_sub(1)].0, 0),
            KeyCode::Down => self.set_pick(texts[(i + 1).min(texts.len() - 1)].0, 0),
            KeyCode::Right | KeyCode::Tab => self.set_pick(key, (part + 1) % parts),
            KeyCode::Left | KeyCode::BackTab => self.set_pick(key, (part + parts - 1) % parts),
            KeyCode::Char('v' | 'V') => {
                self.alone = self.marked();
                self.pick = None;
            }
            KeyCode::Esc | KeyCode::F(3) => {
                self.pick = None;
                self.marked_text = None;
            }
            _ => {}
        }
    }

    fn enter(&mut self, with_modifier: bool) -> Result<()> {
        if !with_modifier {
            return self.submit();
        }
        self.insert("\n");
        Ok(())
    }

    /// Start and end of every displayed row of the text being written.
    fn input_rows(&self) -> Vec<(usize, usize)> {
        let (mut rows, mut start, mut width) = (vec![], 0, 0);
        let text: String = self.input.iter().collect();
        for (i, (c, w)) in widths(&text).enumerate() {
            if c == '\n' {
                rows.push((start, i));
                (start, width) = (i + 1, 0);
                continue;
            }
            if width + w > self.input_width {
                rows.push((start, i));
                (start, width) = (i, 0);
            }
            width += w;
        }
        rows.push((start, self.input.len()));
        rows
    }

    fn cursor_row(&self) -> usize {
        let rows = self.input_rows();
        rows.iter().rposition(|r| r.0 <= self.cursor).unwrap_or(0)
    }

    fn move_row(&mut self, by: isize) {
        let (rows, now) = (self.input_rows(), self.cursor_row());
        if let Some(i) = now.checked_add_signed(by).filter(|i| *i < rows.len()) {
            self.cursor = (rows[i].0 + self.cursor - rows[now].0).min(self.row_end(i));
        }
    }

    /// The last cursor position in a row. The end of a wrapped row already belongs to the next one.
    fn row_end(&self, row: usize) -> usize {
        let rows = self.input_rows();
        let (start, end) = rows[row];
        match rows.get(row + 1) {
            Some(next) if next.0 == end => end.saturating_sub(1).max(start),
            _ => end,
        }
    }

    /// Runs a chat command; false means the text is an ordinary message.
    fn command(&mut self, text: &str, id: String) -> Result<bool> {
        let (cmd, arg) = text.trim().split_once(' ').unwrap_or((text.trim(), ""));
        let seq = match cmd {
            "/accept" | "/reject" => match number(arg) {
                Ok(n) => n,
                Err(e) => {
                    self.error = e.to_string();
                    return Ok(true);
                }
            },
            "/file" => 0,
            _ => return Ok(false),
        };
        match cmd {
            "/accept" => send(&mut self.w, &Request::AcceptFile { seq })?,
            "/reject" => send(&mut self.w, &Request::RejectFile { seq })?,
            _ => {
                let path = dropped_path(arg);
                self.error = format!("reading {path}");
                if let Some(tx) = self.jobs.clone() {
                    std::thread::spawn(move || {
                        let r = offer_file(id, &path);
                        let _ = tx.send(Input::Notice(r.unwrap_or_else(|e| format!("{e:#}"))));
                    });
                }
            }
        }
        Ok(true)
    }

    /// The text was used.
    fn clear_input(&mut self) {
        self.input.clear();
        self.cursor = 0;
        if std::mem::take(&mut self.homeless) {
            let id = self.current.clone().unwrap_or_default();
            (self.input, self.cursor) = self.drafts.remove(&id).unwrap_or_default();
        }
    }

    fn submit(&mut self) -> Result<()> {
        let text: String = self.input.iter().collect();
        if text.trim() == "/help" {
            self.help = Some(0);
            self.clear_input();
            return Ok(());
        }
        let first = text.trim().split_once(' ').unwrap_or((text.trim(), ""));
        if let ("/search", query) = first {
            let query = query.trim().to_string();
            self.clear_input();
            self.start_search(&query);
            return Ok(());
        }
        let Some(id) = self.current.clone() else {
            return Ok(());
        };
        if is_blank(&clean(&text)) {
            return Ok(());
        }
        if std::mem::take(&mut self.moved) {
            let name = self.contacts.iter().find(|c| c.id == id);
            let name = name.map_or("somebody else", |c| &c.name);
            self.error = format!("This chat is now with {name}. Enter sends the text there.");
            return Ok(());
        }
        if self.command(&text, id.clone())? {
            self.clear_input();
            return Ok(());
        }
        if text.len() > chatum::ipc::MAX_TEXT {
            self.error = "the message is too long".into();
            return Ok(());
        }
        send(&mut self.w, &Request::Send { id, text })?;
        self.clear_input();
        self.show_newest()
    }

    fn draw(&mut self, f: &mut Frame) {
        // Two columns for the border, one for the cursor at the end of a full row.
        self.input_width = (f.area().width as usize).saturating_sub(3).max(2);
        let rows = self.input_rows();
        let most = (f.area().height as usize / 3).clamp(1, 8);
        let height = match self.search {
            Some(_) => 1,
            None => rows.len().min(most),
        };
        let [top, bottom] =
            Layout::vertical([Constraint::Min(3), Constraint::Length(height as u16 + 2)])
                .areas(f.area());
        let [left, right] =
            Layout::horizontal([Constraint::Length(24), Constraint::Min(20)]).areas(top);

        let current = self
            .contacts
            .iter()
            .find(|c| Some(&c.id) == self.current.as_ref());
        let block = Block::bordered().title(" Contacts ");
        let inner = block.inner(left);
        let room = usize::from(inner.width).saturating_sub(2);
        let asking = self.requests.iter().map(|r| {
            let name = shorten(&printable(&r.name), room);
            let l = Line::from(vec!["? ".yellow().bold(), name.yellow()]);
            if Some(r.seq) == self.request {
                l.reversed()
            } else {
                l
            }
        });
        let list: Vec<Line> = asking
            .chain(self.contacts.iter().map(|c| {
                let dot = if c.online {
                    "● ".green()
                } else {
                    "○ ".dark_gray()
                };
                let unread = match c.unread {
                    0 => String::new(),
                    n => format!(" ({n})"),
                };
                let shown = Some(&c.id) == self.current.as_ref();
                // Something is being written to them.
                let draft = match self.drafts.contains_key(&c.id) && (!shown || self.homeless) {
                    true => " \u{270e}",
                    false => "",
                };
                let name = shorten(&c.name, room.saturating_sub(unread.len() + width(draft)));
                let unread = unread.yellow().bold();
                let l = Line::from(vec![dot, name.into(), draft.cyan(), unread]);
                if Some(&c.id) == self.current.as_ref() {
                    l.reversed()
                } else {
                    l
                }
            }))
            .collect();
        // The shown one is always visible; below the list stands what does not fit.
        let h = usize::from(inner.height);
        let first = (self.shown() + 1).saturating_sub(h).min(list.len());
        let end = (first + h).min(list.len());
        let hidden = |i: usize| i < first || i >= end;
        let contacts = (self.requests.len()..).zip(&self.contacts);
        let unread = contacts.filter(|(i, c)| hidden(*i) && c.unread > 0).count();
        let more = match (list.len() + first - end, unread) {
            (0, _) => String::new(),
            (n, 0) => format!(" {n} more "),
            (n, u) => format!(" {n} more, {u} unread "),
        };
        let list: Vec<Line> = list.into_iter().take(end).skip(first).collect();
        f.render_widget(
            Paragraph::new(list).block(block.title_bottom(more.yellow())),
            left,
        );

        if self.search.is_some() {
            self.draw_search(f, right, bottom);
            return;
        }
        let request = self.requests.iter().find(|r| Some(r.seq) == self.request);
        let title = match (current, request) {
            (Some(c), _) if self.until.is_some() => {
                format!(" {} · older messages, Ctrl+End: newest ", c.name)
            }
            (Some(c), _) => format!(" {} · {} ", c.name, status(c)),
            (_, Some(_)) => " Request ".into(),
            _ => " chatum ".into(),
        };
        let block = Block::bordered().title(title);
        let inner = block.inner(right);
        self.width = inner.width.saturating_sub(2) as usize;
        let mut lines: Vec<Line> = vec![];
        let mut drawn: Vec<Row> = vec![];
        let (width, marked) = (self.width, self.marked_text);
        let mut add = |lines: &mut Vec<Line>, mut at: Place, text: &str, indent: u16| {
            for (text, end) in wrap(text, width) {
                lines.push(marked_line(&text, at, marked, indent));
                let next = at.1 + text.chars().count() + end.len();
                drawn.push(Row { at, text, indent });
                at.1 = next;
            }
        };
        if let Some(r) = request {
            add(
                &mut lines,
                (REQUEST, 0),
                &request_text(r, &self.contacts),
                0,
            );
        } else if current.is_none() {
            lines.push("You have no contacts yet. Add one with:".into());
            lines.push("chatum add <name> <ID> [address]".into());
        }
        for m in &self.messages {
            let who = if m.outgoing {
                "me"
            } else {
                current.map_or("?", |c| &c.name)
            };
            let color = if m.outgoing {
                Color::Cyan
            } else {
                Color::Green
            };
            add(&mut lines, (m.seq, 0), "", 0);
            lines.pop();
            lines.push(Line::from(vec![
                format!("{} ", m.time).dark_gray(),
                ratatui::text::Span::styled(who.to_string(), Style::new().fg(color).bold()),
                state(m).dark_gray(),
            ]));
            add(&mut lines, (m.seq, 0), &clean(&body(m)), 2);
        }
        let h = inner.height as usize;
        let max = lines.len().saturating_sub(h);
        self.scroll = self.scroll.min(max);
        if std::mem::take(&mut self.follow)
            && let Some((start, _)) = marked
            && let Some(row) = drawn.iter().rposition(|r| r.at <= start)
        {
            // With the name above it.
            let top = max - self.scroll;
            if row <= top {
                self.scroll = max - row.saturating_sub(1).min(max);
            } else if row >= top + h {
                self.scroll = max - (row + 1 - h);
            }
        }
        let from = max - self.scroll;
        self.near_top = from < h;
        let shown: Vec<Line> = lines.into_iter().skip(from).take(h).collect();
        f.render_widget(Paragraph::new(shown).block(block), right);
        self.pane = inner;
        self.rows = drawn.into_iter().skip(from).take(h).collect();

        let hint = if !self.error.is_empty() {
            format!(" {} ", clean(&self.error))
        } else if self.pick.is_some() {
            " Up/Down message · Left/Right link · V show alone · Ctrl+C copy · Esc back ".into()
        } else {
            " F1 or /help ".into()
        };
        let block = Block::bordered().title(hint);
        let area = block.inner(bottom);
        // Of a long text show the part around the cursor.
        let row = self.cursor_row();
        let first = (row + 1).saturating_sub(height);
        let text: Vec<Line> = rows[first..]
            .iter()
            .take(height)
            .map(|(a, b)| self.input[*a..*b].iter().collect::<String>().into())
            .collect();
        let before: String = self.input[rows[row].0..self.cursor].iter().collect();
        let x = chatum::text::width(&before);
        f.render_widget(Paragraph::new(text).block(block), bottom);
        let at = Position::new(area.x + x as u16, area.y + (row - first) as u16);
        // Not in a window too small for the text.
        if area.contains(at) && self.help.is_none() {
            f.set_cursor_position(at);
        }
        if let Some(first) = &mut self.help {
            let block = Block::bordered().title(" Help · any key closes it ");
            let inner = block.inner(f.area());
            let lines = wrap(KEYS, inner.width as usize);
            *first = (*first).min(lines.len().saturating_sub(inner.height as usize));
            let lines: Vec<Line> = lines.into_iter().skip(*first).map(|l| l.0.into()).collect();
            f.render_widget(Clear, f.area());
            f.render_widget(Paragraph::new(lines).block(block), f.area());
        }
    }
}

impl App {
    fn draw_search(&mut self, f: &mut Frame, right: Rect, bottom: Rect) {
        self.pane = Rect::default();
        self.rows.clear();
        let Some(s) = &self.search else { return };
        let words = search_words(s.asked.as_deref().unwrap_or_default());
        let count = match s.found.len() {
            0 => String::new(),
            MAX_FOUND => format!("· the last {MAX_FOUND} "),
            n => format!("· {n} "),
        };
        let block = Block::bordered().title(format!(" Search {count}"));
        let inner = block.inner(right);
        let (w, h) = (usize::from(inner.width), usize::from(inner.height));
        let mut lines: Vec<Line> = vec![];
        // Two rows for each, and the chosen one always visible.
        let fits = (h / 2).max(1);
        let first = (s.chosen + 1).saturating_sub(fits);
        for (i, (id, m)) in s.found.iter().enumerate().skip(first).take(fits) {
            let contact = self.contacts.iter().find(|c| c.id == *id);
            let name = contact.map_or(&id[..id.len().min(8)], |c| &c.name);
            let who = match m.outgoing {
                true => format!("me \u{2192} {name}"),
                false => name.to_string(),
            };
            let color = if m.outgoing {
                Color::Cyan
            } else {
                Color::Green
            };
            let head = Line::from(vec![
                format!("{} ", m.time).dark_gray(),
                ratatui::text::Span::styled(who, Style::new().fg(color).bold()),
            ]);
            lines.push(if i == s.chosen { head.reversed() } else { head });
            lines.push(snippet(&clean(&m.text), &words, w.saturating_sub(2)));
        }
        if s.found.is_empty() {
            lines.push(match (s.running, &s.asked) {
                (true, _) => "Searching...".into(),
                (_, Some(_)) => "Nothing found.".into(),
                _ => "Write one or more words and press Enter.".into(),
            });
            lines.push("Case and accents do not matter.".dark_gray().into());
        }
        f.render_widget(Paragraph::new(lines).block(block), right);

        let hint = match self.error.is_empty() {
            true => " Search · Enter search or open · Up/Down choose · Esc back ".into(),
            false => format!(" {} ", clean(&self.error)),
        };
        let block = Block::bordered().title(hint);
        let area = block.inner(bottom);
        // Of a long query show the end.
        let query: String = s.query.iter().collect();
        let mut from = width(&query).saturating_sub(usize::from(area.width).saturating_sub(1));
        let shown = widths(&query).skip_while(|(_, w)| {
            let skip = from > 0 || *w == 0;
            from = from.saturating_sub(*w);
            skip
        });
        let shown: String = shown.map(|(c, _)| c).collect();
        let at = Position::new(area.x + width(&shown) as u16, area.y);
        f.render_widget(Paragraph::new(shown).block(block), bottom);
        if area.contains(at) {
            f.set_cursor_position(at);
        }
    }
}

/// One row of a found message with the first word highlighted.
fn snippet(text: &str, words: &[String], room: usize) -> Line<'static> {
    let text = text.replace('\n', " ");
    let found = find_words(&text, words).unwrap_or(0..0);
    // From the beginning if the word is visible then, otherwise from a bit before it.
    let head: String = text.chars().take(found.end).collect();
    let start = match width(&head) < room {
        true => 0,
        false => found.start.saturating_sub(room / 3).max(1),
    };
    let mut part: String = text.chars().skip(start).collect();
    let mut at = start;
    if start > 0 {
        part.insert(0, '\u{2026}');
        at -= 1;
    }
    let marked = Some(((0, found.start), (0, found.end)));
    marked_line(&shorten(&part, room), (0, at), marked, 2)
}

/// Puts a text in front of what has been written since.
fn put_before(input: &mut Vec<char>, cursor: &mut usize, mut text: Vec<char>) {
    if input.is_empty() {
        *cursor = 0;
    } else {
        text.push('\n');
    }
    *cursor += text.len();
    input.splice(0..0, text);
}

fn request_text(r: &RequestInfo, contacts: &[ContactInfo]) -> String {
    let mut text = format!("{} {}.\n\nID: {}\n", printable(&r.name), wants(r), r.id);
    if r.kind == request_kind::MAILBOX {
        text += "\nThis computer would hold encrypted messages for them while they are \
                         offline, at most 50 MB. You cannot read them.\n";
    } else {
        text += &format!("Address: {}\n", r.addr);
        if is_imitation(r, contacts) {
            text += "\nWARNING: you already have a contact with this name. This is another \
                             ID, so it may be somebody else.\n";
        }
        text += "\nThey chose the name themselves. If you are not sure who it is, compare \
                         the ID with what they see in: chatum id\n";
    }
    text += "\nCtrl+Y  accept\nCtrl+N  decline\nTab     decide later";
    text
}

/// The text cut to a number of columns.
fn shorten(text: &str, room: usize) -> String {
    if width(text) <= room {
        return text.into();
    }
    let mut used = 0;
    let fits = widths(text).take_while(|(_, w)| {
        used += w;
        used < room
    });
    fits.map(|(c, _)| c).chain(['\u{2026}']).collect()
}

/// A row of text with its marked part highlighted.
fn marked_line(text: &str, at: Place, marked: Option<Range>, indent: u16) -> Line<'static> {
    let mut spans = [String::new(), String::new(), String::new()];
    for (i, c) in text.chars().enumerate() {
        let here = (at.0, at.1 + i);
        let part = match marked {
            Some((from, to)) if here >= from => 1 + usize::from(here >= to),
            _ => 0,
        };
        spans[part].push(c);
    }
    let [before, inside, after] = spans;
    Line::from(vec![
        " ".repeat(indent.into()).into(),
        before.into(),
        inside.reversed(),
        after.into(),
    ])
}

/// Character ranges of words.
fn words(text: &str) -> Vec<std::ops::Range<usize>> {
    let mut all = vec![];
    let mut start = None;
    for (i, c) in text.chars().chain([' ']).enumerate() {
        match (c.is_whitespace(), start) {
            (false, None) => start = Some(i),
            (true, Some(s)) => {
                all.push(s..i);
                start = None;
            }
            _ => {}
        }
    }
    all
}

/// Character ranges of links, without punctuation around them.
fn links(text: &str) -> Vec<std::ops::Range<usize>> {
    let chars: Vec<char> = text.chars().collect();
    let begins = |at: &[char]| {
        ["https://", "http://", "ftp://", "www."].iter().any(|p| {
            at.len() > p.len() && p.chars().zip(at).all(|(p, c)| p == c.to_ascii_lowercase())
        })
    };
    let link = |w: std::ops::Range<usize>| {
        let start = w.clone().find(|i| begins(&chars[*i..w.end]))?;
        let mut end = w.end;
        while end > start {
            let count = |c| chars[start..end].iter().filter(|x| **x == c).count();
            let extra = match chars[end - 1] {
                // Brackets may belong to the link.
                ')' => count(')') > count('('),
                ']' => count(']') > count('['),
                c => ".,;:!?>\"'\u{201c}\u{201d}".contains(c),
            };
            if !extra {
                break;
            }
            end -= 1;
        }
        Some(start..end)
    };
    words(text).into_iter().filter_map(link).collect()
}

fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = c.iter().fold(0, |n, b| n << 8 | usize::from(*b)) << (8 * (3 - c.len()));
        for i in 0..4 {
            out.push(match i <= c.len() {
                true => DIGITS[n >> (18 - 6 * i) & 63].into(),
                false => '=',
            });
        }
    }
    out
}

/// Under X11 a program has to stay and hand out what it has copied, so this is kept.
type Clipboard = Arc<Mutex<Option<arboard::Clipboard>>>;

/// False if no way works, for example over ssh.
fn set_clipboard(kept: &Clipboard, text: &str) -> bool {
    let has = |v: &str| std::env::var_os(v).is_some_and(|v| !v.is_empty());
    if has("WAYLAND_DISPLAY") && pipe_to("wl-copy", &[], text).is_ok_and(|ok| ok) {
        return true;
    }
    // Wayland desktops share the clipboard with X11 programs.
    if !has("DISPLAY") {
        return false;
    }
    let mut kept = kept.lock().unwrap_or_else(|e| e.into_inner());
    // The second time with a new connection, if the old one is broken.
    for _ in 0..2 {
        if kept.is_none() {
            *kept = arboard::Clipboard::new().ok();
        }
        match kept.as_mut().map(|c| c.set_text(text)) {
            Some(Ok(())) => return true,
            _ => *kept = None,
        }
    }
    let programs: [(&str, &[&str]); 2] = [
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["-b", "-i"]),
    ];
    let mut programs = programs.iter();
    programs.any(|(p, args)| pipe_to(p, args, text).is_ok_and(|ok| ok))
}

/// Runs a program with the text as its input; true if it succeeds.
fn pipe_to(program: &str, args: &[&str], text: &str) -> std::io::Result<bool> {
    use std::process::{Command, Stdio};
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let written = child.stdin.take().map(|mut i| i.write_all(text.as_bytes()));
    let ok = child.wait()?.success();
    Ok(ok && matches!(written, Some(Ok(()))))
}

fn text_lines(m: &Message, width: usize) -> Vec<(String, &'static str)> {
    wrap(&clean(&body(m)), width)
}

/// A path as typed, or as a terminal inserts it when a file is dropped on it.
fn dropped_path(arg: &str) -> String {
    let s = arg.trim();
    let quoted = |q| s.len() > 1 && s.starts_with(q) && s.ends_with(q);
    // An apostrophe in the name ends the quotes, stands alone and starts them again.
    let s = match s {
        _ if quoted('\'') => &s[1..s.len() - 1].replace(r"'\''", "'"),
        _ if quoted('"') => &s[1..s.len() - 1],
        _ => s,
    };
    match (s.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) => format!("{home}/{rest}"),
        _ => s.to_string(),
    }
}

/// Wraps text to a width, at a space if possible. With every line comes what stood between it and
/// the next one: a line end, a space, or nothing.
fn wrap(text: &str, width: usize) -> Vec<(String, &'static str)> {
    let width = width.max(2);
    let mut out = vec![];
    for para in text.split('\n') {
        let (mut line, mut w) = (String::new(), 0);
        for (c, cw) in widths(para) {
            if w + cw > width {
                if c == ' ' {
                    out.push((std::mem::take(&mut line), " "));
                    w = 0;
                    continue;
                }
                let (rest, end) = match line.rfind(' ') {
                    Some(i) => {
                        let r = line[i + 1..].to_string();
                        line.truncate(i);
                        (r, " ")
                    }
                    None => (String::new(), ""),
                };
                out.push((std::mem::replace(&mut line, rest), end));
                w = chatum::text::width(&line);
                // A wide character may not fit even after the moved word.
                if w + cw > width {
                    out.push((std::mem::take(&mut line), ""));
                    w = 0;
                }
            }
            line.push(c);
            w += cw;
        }
        out.push((line, "\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_width::UnicodeWidthStr;

    fn wrap(text: &str, width: usize) -> Vec<String> {
        let lines = super::wrap(text, width);
        let all: String = lines.iter().flat_map(|(l, end)| [l, *end]).collect();
        assert_eq!(all, format!("{text}\n"), "nothing is lost or added");
        lines.into_iter().map(|l| l.0).collect()
    }

    #[test]
    fn wrapping() {
        assert_eq!(wrap("ahoj svet", 5), ["ahoj", "svet"]);
        assert_eq!(wrap("abcdefg", 3), ["abc", "def", "g"]);
        assert_eq!(wrap("a\nb", 10), ["a", "b"]);
    }

    /// What is wider than the window would not be visible.
    #[test]
    fn wrapped_lines_always_fit() {
        for text in [
            "\u{4e2d}a bcd\u{4e2d}\u{4e2d}",
            " abcd\u{4e2d}ef",
            "a bcde\u{4e2d} f  ghij\u{4e2d}",
        ] {
            for width in 2..12 {
                let lines = wrap(text, width);
                for l in &lines {
                    let w: usize = l.chars().map(|c| c.width().unwrap_or(0)).sum();
                    assert!(w <= width, "{l:?} in {width}");
                }
            }
        }
    }

    #[test]
    fn moving_in_a_long_line() {
        let mut f = Fake::new(0);
        let w = f.app.input_width;
        f.app.insert(&"x".repeat(2 * w + 5));
        f.key(KeyCode::Up);
        assert_eq!((f.app.cursor_row(), f.app.cursor), (1, w + 5));
        f.key(KeyCode::End);
        assert_eq!(f.app.cursor_row(), 1, "End stays in the row");
        f.key(KeyCode::Up);
        assert_eq!(f.app.cursor_row(), 0);
        f.key(KeyCode::End);
        assert_eq!(f.app.cursor_row(), 0);
        // From the end of a full last row.
        f.app.input.truncate(2 * w);
        f.app.cursor = 2 * w;
        f.key(KeyCode::Up);
        assert_eq!(f.app.cursor_row(), 0);
    }

    #[test]
    fn imitations() {
        let mut f = Fake::new(0);
        let contacts = std::mem::take(&mut f.app.contacts);
        let mut r = request(1, request_kind::CONTACT);
        for (name, same) in [
            ("Peer", true),
            (" pEER ", true),
            ("Pe\u{200b}er", true),
            ("Peer\u{2060}", true),
            ("Peter", false),
        ] {
            r.name = name.into();
            assert_eq!(is_imitation(&r, &contacts), same, "{name:?}");
        }
        r.name = "Peer".into();
        r.id = "id".into();
        assert!(!is_imitation(&r, &contacts), "the contact itself");
    }

    /// The chat view connected to a fake daemon with `total` messages.
    struct Fake {
        app: App,
        requests: BufReader<UnixStream>,
        term: ratatui::Terminal<ratatui::backend::TestBackend>,
        total: i64,
        largest: usize,
        /// Messages sent to the client in all replies.
        served: usize,
        /// Answers with this history instead of an invented one.
        store: Option<Store>,
    }

    impl Fake {
        fn new(total: i64) -> Self {
            let (w, r) = UnixStream::pair().unwrap();
            r.set_nonblocking(true).unwrap();
            let backend = ratatui::backend::TestBackend::new(80, 24);
            let mut f = Self {
                app: App::new(w),
                requests: BufReader::new(r),
                term: ratatui::Terminal::new(backend).unwrap(),
                total,
                largest: 0,
                served: 0,
                store: None,
            };
            let contact = ContactInfo {
                id: "id".into(),
                name: "Peer".into(),
                addrs: vec![],
                online: true,
                approval: Approval::Unknown,
                unread: 0,
            };
            f.app.on_daemon(Response::Contacts(vec![contact])).unwrap();
            f.settle();
            f
        }

        /// Draws and answers requests until the client asks for nothing more.
        fn settle(&mut self) {
            for _ in 0..100 {
                self.term.draw(|f| self.app.draw(f)).unwrap();
                self.app.load_more().unwrap();
                let mut l = String::new();
                if self.requests.read_line(&mut l).is_err() {
                    return;
                }
                if let Request::History { id, before, limit } = serde_json::from_str(&l).unwrap() {
                    if let Some(store) = &self.store {
                        let peer = id.parse().unwrap();
                        let messages = store.history_before(peer, before, limit).unwrap();
                        let r = Response::History {
                            id,
                            before,
                            messages,
                        };
                        self.app.on_daemon(r).unwrap();
                        continue;
                    }
                    let end = before.unwrap_or(self.total);
                    let messages: Vec<_> = ((end - i64::from(limit)).max(0)..end)
                        .map(|seq| Message {
                            seq,
                            outgoing: true,
                            text: format!("m{seq}."),
                            state: 2,
                            time: "t".into(),
                            cancelled: 0,
                            in_mailbox: false,
                            file: None,
                        })
                        .collect();
                    self.largest = self.largest.max(messages.len());
                    self.served += messages.len();
                    self.app
                        .on_daemon(Response::History {
                            id,
                            before,
                            messages,
                        })
                        .unwrap();
                }
            }
            panic!("the client never stops asking");
        }

        fn key(&mut self, k: KeyCode) {
            self.app.on_event(Event::Key(k.into())).unwrap();
            self.settle();
        }

        fn screen(&self) -> String {
            let b = self.term.backend().buffer();
            b.content().iter().map(|c| c.symbol()).collect()
        }
    }

    #[test]
    fn history_is_loaded_page_by_page() {
        let mut f = Fake::new(1000);
        assert!(f.screen().contains("m999."));
        assert_eq!(f.served, PAGE, "opening the chat loads one page");
        let mut seen = std::collections::HashSet::new();
        for _ in 0..250 {
            let s = f.screen();
            seen.extend((0..1000).filter(|i| s.contains(&format!("m{i}."))));
            f.key(KeyCode::PageUp);
        }
        assert_eq!(seen.len(), 1000, "nothing is skipped");
        assert!(f.screen().contains("m0."));
        assert_eq!(
            (f.largest, f.served),
            (PAGE, 1000),
            "nothing is loaded twice"
        );
        // Back at the end old pages are forgotten with the next change.
        for _ in 0..250 {
            f.key(KeyCode::PageDown);
        }
        assert!(f.screen().contains("m999."));
        f.app.on_daemon(Response::Changed).unwrap();
        f.settle();
        assert_eq!(f.app.messages.len(), PAGE);
    }

    #[test]
    fn view_stays_in_place_when_a_message_arrives() {
        let mut f = Fake::new(300);
        for _ in 0..12 {
            f.key(KeyCode::PageUp);
        }
        let before = f.screen();
        f.total += 3;
        f.app.on_daemon(Response::Changed).unwrap();
        f.settle();
        assert_eq!(f.screen(), before);
    }

    #[test]
    fn short_and_empty_history() {
        for n in [0, 1, PAGE as i64 - 1, PAGE as i64, PAGE as i64 + 1] {
            let mut f = Fake::new(n);
            for _ in 0..20 {
                f.key(KeyCode::PageUp);
            }
            assert_eq!(f.app.messages.len() as i64, n);
        }
    }

    #[test]
    fn chat_commands() {
        let mut f = Fake::new(0);
        let mut run = |s: &str| f.app.command(s, "id".into()).unwrap();
        for text in ["hello", "/etc/hosts", "/accepted 5", "/ file x", "//file x"] {
            assert!(!run(text), "{text} is a message");
        }
        for cmd in [
            "/accept 5",
            " /reject #7 ",
            "/accept",
            "/accept x",
            "/file /nope",
        ] {
            assert!(run(cmd), "{cmd} is a command");
        }
        let mut sent = String::new();
        f.requests.read_line(&mut sent).unwrap();
        f.requests.read_line(&mut sent).unwrap();
        assert_eq!(
            sent,
            "{\"AcceptFile\":{\"seq\":5}}\n{\"RejectFile\":{\"seq\":7}}\n"
        );
        assert!(
            f.requests.read_line(&mut sent).is_err(),
            "nothing else is sent"
        );
    }

    fn request(seq: i64, kind: u8) -> RequestInfo {
        RequestInfo {
            seq,
            id: format!("id{seq}"),
            name: format!("asker{seq}\x1b"),
            addr: "10.0.0.1:47700".into(),
            kind,
            state: request_state::WAITING,
            time: "t".into(),
        }
    }

    /// Everything the chat has sent so far.
    fn sent_requests(f: &mut Fake) -> String {
        let mut all = String::new();
        while f.requests.read_line(&mut all).is_ok() {}
        all
    }

    #[test]
    fn requests_are_shown_and_answered() {
        let mut f = Fake::new(3);
        let ctrl = |f: &mut Fake, c: char| {
            let e =
                ratatui::crossterm::event::KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL);
            f.app.since -= Duration::from_secs(1);
            f.app.on_event(Event::Key(e)).unwrap();
        };
        let show = |f: &mut Fake, r: Vec<RequestInfo>| {
            f.app.on_daemon(Response::Requests(r)).unwrap();
            f.settle();
        };
        // Waiting at the start: shown first.
        let three = || vec![request(1, 0), request(2, 1), request(3, 0)];
        show(&mut f, three());
        assert!(f.screen().contains("asker1\u{fffd} wants to chat with you"));
        assert!(f.screen().contains("ID: id1"));
        // Typing does not answer, and other changes do not move to another request.
        f.key(KeyCode::Char('y'));
        f.key(KeyCode::Tab);
        assert!(f.screen().contains("as a mailbox"));
        show(&mut f, three());
        assert!(f.screen().contains("as a mailbox"));
        assert_eq!(sent_requests(&mut f), "");
        ctrl(&mut f, 'n');
        assert_eq!(sent_requests(&mut f), "{\"Decline\":{\"seq\":2}}\n");
        show(&mut f, vec![request(1, 0), request(3, 0)]);
        assert!(f.screen().contains("ID: id1"));
        // Pressed again at once: this one has not been read yet.
        let n = KeyEvent::new(KeyCode::Char('n'), KeyModifiers::CONTROL);
        f.app.on_event(Event::Key(n)).unwrap();
        assert_eq!(sent_requests(&mut f), "");
        assert!(!f.screen().contains("WARNING"));
        f.app.requests[0].name = "PEER".into();
        f.settle();
        assert!(f.screen().contains("WARNING"));
        ctrl(&mut f, 'y');
        assert_eq!(
            sent_requests(&mut f),
            "{\"Approve\":{\"seq\":1,\"name\":null}}\n"
        );
        // The accepted contact is opened.
        let mut c = f.app.contacts[0].clone();
        (c.id, c.name) = ("id1".into(), "asker1".into());
        c.online = false;
        c.approval = Approval::Waiting;
        let contacts = vec![f.app.contacts[0].clone(), c];
        f.app.on_daemon(Response::Contacts(contacts)).unwrap();
        show(&mut f, vec![request(3, 0)]);
        assert_eq!(f.app.current.as_deref(), Some("id1"));
        assert!(f.screen().contains("has to accept your request"));
        // A new one does not disturb a running chat, and without it the keys do nothing.
        show(&mut f, vec![request(3, 0), request(4, 0)]);
        assert_eq!(f.app.current.as_deref(), Some("id1"));
        ctrl(&mut f, 'y');
        assert_eq!(sent_requests(&mut f), "");
        for _ in 0..4 {
            f.key(KeyCode::Tab);
        }
        assert_eq!(f.app.current.as_deref(), Some("id1"), "around the list");
    }

    #[test]
    fn dropped_paths() {
        // As terminals quote an apostrophe.
        assert_eq!(dropped_path(r"'/a/it'\''s.txt' "), "/a/it's.txt");
        assert_eq!(dropped_path(r"'/a/'\'''"), "/a/'");
        for (arg, path) in [
            (" /a b.txt ", "/a b.txt"),
            ("'/a b.txt'", "/a b.txt"),
            ("\"/a.txt\"", "/a.txt"),
            ("'", "'"),
            ("/it's", "/it's"),
        ] {
            assert_eq!(dropped_path(arg), path);
        }
        assert!(!dropped_path("~/x").starts_with('~'));
    }

    /// Texts of messages sent by the chat so far.
    fn sent(f: &mut Fake) -> Vec<String> {
        let mut v = vec![];
        let mut l = String::new();
        while f.requests.read_line(&mut l).is_ok() {
            if let Request::Send { text, .. } = serde_json::from_str(&l).unwrap() {
                v.push(text);
            }
            l.clear();
        }
        v
    }

    #[test]
    fn enter_sends_or_starts_a_line() {
        let mut f = Fake::new(0);
        let press = |f: &mut Fake, k: KeyCode, m: KeyModifiers| {
            let e = ratatui::crossterm::event::KeyEvent::new(k, m);
            f.app.on_event(Event::Key(e)).unwrap();
        };
        let others = [
            (KeyCode::Enter, KeyModifiers::CONTROL),
            (KeyCode::Enter, KeyModifiers::ALT),
            (KeyCode::Char('j'), KeyModifiers::CONTROL),
        ];
        for (k, m) in others {
            f.app.insert("a");
            press(&mut f, k, m);
            f.app.insert("b");
            assert!(sent(&mut f).is_empty());
            press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
            assert_eq!(sent(&mut f), ["a\nb"]);
        }
        // F2 swapped them in older versions.
        press(&mut f, KeyCode::F(2), KeyModifiers::NONE);
        f.app
            .on_event(Event::Paste("x\r\ny\rz\x1b".into()))
            .unwrap();
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(sent(&mut f), ["x\ny\nz\u{fffd}"]);
    }

    #[test]
    fn writing_more_lines() {
        let mut f = Fake::new(3);
        f.app.insert("first\nsecond\n");
        f.settle();
        let cursor = |f: &mut Fake| {
            let p = f.term.get_cursor_position().unwrap();
            (p.x, p.y)
        };
        assert!(f.screen().contains("first") && f.screen().contains("second"));
        assert_eq!(cursor(&mut f), (1, 22), "an empty third line");
        f.key(KeyCode::Up);
        f.key(KeyCode::End);
        assert_eq!(cursor(&mut f), (7, 21));
        f.key(KeyCode::Up);
        assert_eq!(cursor(&mut f), (6, 20), "the first line is shorter");
        f.key(KeyCode::Up);
        f.key(KeyCode::Home);
        f.key(KeyCode::Delete);
        assert_eq!(f.app.input.iter().collect::<String>(), "irst\nsecond\n");
        // More than fits, wide characters, and a tiny window: the cursor stays visible.
        f.app.insert(&"\u{4e2d}x\n".repeat(50));
        f.app.insert(&"\u{4e2d}".repeat(500));
        for (w, h) in [(80, 24), (30, 8), (5, 4), (1, 1), (200, 60)] {
            f.term.backend_mut().resize(w, h);
            f.term
                .resize(ratatui::layout::Rect::new(0, 0, w, h))
                .unwrap();
            for k in [KeyCode::Up, KeyCode::Down, KeyCode::Home, KeyCode::End] {
                for _ in 0..70 {
                    f.key(k);
                }
                assert!(h < 8 || cursor(&mut f).0 < w && cursor(&mut f).1 < h);
            }
        }
        f.app.input.clear();
        f.app.cursor = 0;
        f.key(KeyCode::Up);
        f.key(KeyCode::Backspace);
    }

    const LINK: &str = "https://example.com/a/very/long/path?with=many&parameters=1234567890\
                        &and=even_more_of_them#so-that-it-needs-more-rows-than-one-in-the-window";

    /// A chat with these received messages, numbered from 1.
    fn chat(texts: &[&str]) -> Fake {
        let mut f = Fake::new(0);
        let message = |(i, t): (usize, &&str)| Message {
            seq: i as i64 + 1,
            outgoing: false,
            text: t.to_string(),
            state: 2,
            time: "t".into(),
            cancelled: 0,
            in_mailbox: false,
            file: None,
        };
        f.app.messages = texts.iter().enumerate().map(message).collect();
        redraw(&mut f);
        f
    }

    fn redraw(f: &mut Fake) {
        f.term.draw(|x| f.app.draw(x)).unwrap();
    }

    fn mouse(f: &mut Fake, kind: MouseEventKind, x: u16, y: u16) {
        let e = MouseEvent {
            kind,
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        };
        assert!(!f.app.on_event(Event::Mouse(e)).unwrap());
        redraw(f);
    }

    /// Drags the mouse and returns what was copied.
    fn drag(f: &mut Fake, from: (u16, u16), to: (u16, u16)) -> Option<String> {
        let b = MouseButton::Left;
        mouse(f, MouseEventKind::Down(b), from.0, from.1);
        mouse(f, MouseEventKind::Drag(b), to.0, to.1);
        mouse(f, MouseEventKind::Up(b), to.0, to.1);
        f.app.copy.take()
    }

    fn press(f: &mut Fake, k: KeyCode, m: KeyModifiers) -> bool {
        let quit = f.app.on_event(Event::Key(KeyEvent::new(k, m))).unwrap();
        redraw(f);
        quit
    }

    fn highlighted(f: &Fake) -> usize {
        let cells = f.term.backend().buffer().content().iter();
        let reversed = ratatui::style::Modifier::REVERSED;
        // Without the current contact on the left.
        cells
            .enumerate()
            .filter(|(i, c)| i % 80 > 24 && c.modifier.contains(reversed))
            .count()
    }

    // The right window has columns 25 to 78; the text of a message starts at 27, and in the first
    // message in row 2.

    #[test]
    fn mouse_selection_has_no_added_line_ends() {
        let mut f = chat(&[LINK, "second\nline"]);
        assert!(!f.screen().contains(LINK), "it needs more rows");
        assert_eq!(drag(&mut f, (27, 2), (78, 4)).unwrap(), LINK);
        assert_eq!(highlighted(&f), LINK.len());
        // Backwards, and real line ends stay.
        assert_eq!(drag(&mut f, (78, 7), (27, 6)).unwrap(), "second\nline");
        assert_eq!(drag(&mut f, (29, 6), (31, 6)).unwrap(), "con");
        assert_eq!(
            drag(&mut f, (27, 2), (30, 7)).unwrap(),
            format!("{LINK}\nsecond\nline")
        );
        // A click alone copies nothing and removes the marking.
        assert_eq!(drag(&mut f, (0, 0), (0, 0)), None);
        assert_eq!(highlighted(&f), 0);
    }

    #[test]
    fn mouse_selection_stays_in_its_window() {
        let mut f = chat(&["hello", "bye"]);
        // Far to the left, into the contacts, and down into the written text.
        assert_eq!(drag(&mut f, (29, 2), (3, 2)).unwrap(), "hel");
        assert_eq!(drag(&mut f, (27, 2), (40, 23)).unwrap(), "hello\nbye");
        // Started elsewhere.
        assert_eq!(drag(&mut f, (3, 2), (40, 4)), None);
        assert_eq!(drag(&mut f, (3, 22), (40, 4)), None);
        assert_eq!(highlighted(&f), 0);
        // Nothing to select, a tiny window, and the help.
        let mut f = chat(&[]);
        assert_eq!(drag(&mut f, (30, 2), (40, 4)), None);
        let mut f = chat(&["hello"]);
        f.key(KeyCode::F(1));
        f.app.messages = vec![];
        assert_eq!(drag(&mut f, (27, 2), (40, 4)), None);
    }

    #[test]
    fn double_click_copies_a_link_or_a_word() {
        let mut f = chat(&[&format!("see ({LINK}), ok?")]);
        let click = |f: &mut Fake, x, y| {
            mouse(f, MouseEventKind::Down(MouseButton::Left), x, y);
            mouse(f, MouseEventKind::Up(MouseButton::Left), x, y);
            f.app.copy.take()
        };
        assert_eq!(click(&mut f, 30, 3), None);
        assert_eq!(click(&mut f, 30, 3).unwrap(), LINK);
        assert_eq!(click(&mut f, 28, 2), None);
        assert_eq!(click(&mut f, 28, 2).unwrap(), "see");
        // Two slow clicks are not a double click.
        click(&mut f, 28, 2);
        f.app.clicked.as_mut().unwrap().0 -= Duration::from_secs(1);
        assert_eq!(click(&mut f, 28, 2), None);
    }

    #[test]
    fn selecting_wide_characters() {
        let mut f = chat(&["\u{4e2d}\u{6587}e\u{301}x"]);
        assert_eq!(drag(&mut f, (28, 2), (29, 2)).unwrap(), "\u{4e2d}\u{6587}");
        assert_eq!(drag(&mut f, (31, 2), (30, 2)).unwrap(), "\u{6587}e\u{301}");
    }

    #[test]
    fn wheel_and_edge_move_the_history() {
        let mut f = Fake::new(100);
        mouse(&mut f, MouseEventKind::ScrollUp, 30, 5);
        assert_eq!(f.app.scroll, 3);
        mouse(&mut f, MouseEventKind::ScrollDown, 30, 5);
        assert_eq!(f.app.scroll, 0);
        let b = MouseButton::Left;
        mouse(&mut f, MouseEventKind::Down(b), 30, 5);
        for _ in 0..30 {
            mouse(&mut f, MouseEventKind::Drag(b), 27, 0);
        }
        mouse(&mut f, MouseEventKind::Up(b), 27, 0);
        assert_eq!(f.app.scroll, 30);
        let text = f.app.copy.take().unwrap();
        assert!(text.lines().count() > 15, "more than one screen: {text}");
    }

    #[test]
    fn copying_with_the_keyboard() {
        let none = KeyModifiers::NONE;
        let with_links = format!("first {LINK}\nthen www.x.sk.");
        let mut f = chat(&[&with_links, "plain"]);
        f.app.insert("draft");
        press(&mut f, KeyCode::F(3), none);
        assert_eq!(highlighted(&f), 5);
        press(&mut f, KeyCode::Down, none);
        press(&mut f, KeyCode::Enter, none);
        assert!(
            f.app.copy.is_none() && f.app.pick.is_some(),
            "Enter does nothing"
        );
        press(&mut f, KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(f.app.copy.take().unwrap(), "plain");
        // Up to the other message, then through its links and around.
        press(&mut f, KeyCode::F(3), none);
        press(&mut f, KeyCode::Up, none);
        press(&mut f, KeyCode::Up, none);
        for want in [&with_links, LINK, "www.x.sk", &with_links] {
            assert_eq!(f.app.marked().unwrap(), want);
            press(&mut f, KeyCode::Right, none);
        }
        press(&mut f, KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(f.app.copy.take().unwrap(), LINK);
        press(&mut f, KeyCode::F(3), none);
        press(&mut f, KeyCode::Char('v'), none);
        assert_eq!(f.app.alone.take().unwrap(), "plain");
        press(&mut f, KeyCode::F(3), none);
        press(&mut f, KeyCode::Char('q'), none);
        press(&mut f, KeyCode::Esc, none);
        assert_eq!((highlighted(&f), f.app.pick), (0, None));
        assert_eq!(f.app.input.iter().collect::<String>(), "draft");
        assert_eq!(sent_requests(&mut f), "", "nothing was sent");
        // Without messages.
        let mut f = chat(&[]);
        press(&mut f, KeyCode::F(3), none);
        assert!(f.app.pick.is_none() && f.screen().contains("nothing to copy"));
    }

    #[test]
    fn picked_message_is_visible_and_older_ones_load() {
        let mut f = Fake::new(200);
        f.key(KeyCode::F(3));
        for i in (0..200).rev() {
            assert_eq!(f.app.marked().unwrap(), format!("m{i}."));
            assert_eq!(
                highlighted(&f),
                format!("m{i}.").len(),
                "m{i} is not visible"
            );
            f.key(KeyCode::Up);
        }
        for i in 1..200 {
            f.key(KeyCode::Down);
            assert_eq!(
                highlighted(&f),
                format!("m{i}.").len(),
                "m{i} is not visible"
            );
        }
    }

    #[test]
    fn id_in_a_request_can_be_copied() {
        let mut f = Fake::new(0);
        let mut r = request(1, 0);
        r.id = "ab".repeat(32);
        f.app.on_daemon(Response::Requests(vec![r])).unwrap();
        redraw(&mut f);
        // "ID: " in the third row, so the long ID goes to the fourth and fifth one.
        let text = drag(&mut f, (25, 3), (78, 5)).unwrap();
        assert!(text.contains(&"ab".repeat(32)), "{text}");
    }

    #[test]
    fn finding_links() {
        for (text, want) in [
            ("no link here, http:// www.", vec![]),
            ("https://a.sk", vec!["https://a.sk"]),
            (
                "(https://a.sk/x_(y)), HTTP://b.sk/?q=1!",
                vec!["https://a.sk/x_(y)", "HTTP://b.sk/?q=1"],
            ),
            (
                "\u{10d}\u{4e2d} <www.a.sk>\nhttps://\u{10d}.sk/\u{4e2d}.",
                vec!["www.a.sk", "https://\u{10d}.sk/\u{4e2d}"],
            ),
        ] {
            let chars: Vec<char> = text.chars().collect();
            let got: Vec<String> = links(text)
                .into_iter()
                .map(|r| chars[r].iter().collect())
                .collect();
            assert_eq!(got, want, "{text}");
        }
    }

    #[test]
    fn base64_and_programs() {
        for (s, want) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("\u{ff}\u{fe}a", "w7/DvmE="),
        ] {
            assert_eq!(base64(s.as_bytes()), want);
        }
        assert!(pipe_to("grep", &["-q", "^text$"], "text").unwrap());
        assert!(!pipe_to("grep", &["-q", "^text$"], "other").unwrap());
        assert!(pipe_to("/no/such/program", &[], "x").is_err());
    }

    #[test]
    fn quitting_and_help() {
        let (none, ctrl) = (KeyModifiers::NONE, KeyModifiers::CONTROL);
        let mut f = chat(&["hello"]);
        assert!(f.screen().contains("F1 or /help") && !f.screen().contains("F2"));
        assert!(!press(&mut f, KeyCode::Esc, none));
        assert!(!press(&mut f, KeyCode::Char('c'), ctrl));
        assert!(f.screen().contains("Ctrl+X quits"));
        press(&mut f, KeyCode::F(1), none);
        for l in KEYS.lines() {
            assert!(f.screen().contains(l), "not visible in 80x24: {l}");
        }
        press(&mut f, KeyCode::Char('a'), none);
        assert!(
            f.app.help.is_none() && f.app.input.is_empty(),
            "the key only closes it"
        );
        f.app.insert("/help");
        press(&mut f, KeyCode::Enter, none);
        assert!(f.app.help.is_some() && f.app.input.is_empty());
        // In a small window it scrolls, but not past the end.
        f.term.backend_mut().resize(40, 10);
        f.term.resize(Rect::new(0, 0, 40, 10)).unwrap();
        for _ in 0..99 {
            press(&mut f, KeyCode::Down, none);
        }
        assert!(f.screen().contains("as without"));
        assert!(
            press(&mut f, KeyCode::Char('x'), ctrl),
            "quits from anywhere"
        );
        assert_eq!(sent_requests(&mut f), "");
        // What Ctrl+X did before.
        let mut f = chat(&["hello"]);
        press(&mut f, KeyCode::Char('z'), ctrl);
        assert_eq!(
            sent_requests(&mut f),
            "{\"Cancel\":{\"id\":\"id\",\"all\":false}}\n"
        );
    }

    #[test]
    fn hidden_messages_are_not_marked_as_read() {
        let mut f = chat(&["hello"]);
        f.app.messages[0].state = 0;
        f.key(KeyCode::F(1));
        f.app.mark_read().unwrap();
        assert_eq!(sent_requests(&mut f), "");
        f.key(KeyCode::Esc);
        f.app.mark_read().unwrap();
        assert!(sent_requests(&mut f).contains("MarkRead"));
    }

    #[test]
    fn long_paste_in_the_middle_is_fast() {
        let mut f = Fake::new(0);
        f.app.insert(&"a".repeat(200_000));
        f.app.cursor = 1;
        let t = Instant::now();
        f.app
            .on_event(Event::Paste("b\u{4e2d}".repeat(100_000)))
            .unwrap();
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        assert_eq!((f.app.cursor, f.app.input.len()), (200_001, 400_000));
        assert_eq!(f.app.input[..3], ['a', 'b', '\u{4e2d}']);
        assert_eq!(f.app.input[200_000..200_002], ['\u{4e2d}', 'a']);
    }

    /// Nothing a user, a contact or a window does may crash the chat.
    #[test]
    fn random_events_do_not_panic() {
        let start = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let mut seed = start.as_nanos() as u64 | 1;
        println!("seed {seed}"); // shown if the test fails
        let mut random = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        const PARTS: [&str; 12] = [
            "a",
            " ",
            "\n",
            "\u{4e2d}",
            "\u{301}",
            "\u{200d}",
            "https://x.sk/",
            "(",
            ").",
            "\x1b[2J",
            "word",
            "\u{1f468}\u{200d}\u{1f469}",
        ];
        const KEYS: [KeyCode; 20] = [
            KeyCode::Up,
            KeyCode::Down,
            KeyCode::Left,
            KeyCode::Right,
            KeyCode::Home,
            KeyCode::End,
            KeyCode::PageUp,
            KeyCode::PageDown,
            KeyCode::Tab,
            KeyCode::BackTab,
            KeyCode::Enter,
            KeyCode::Esc,
            KeyCode::Delete,
            KeyCode::Backspace,
            KeyCode::F(1),
            KeyCode::F(3),
            KeyCode::Char('v'),
            KeyCode::Char('c'),
            KeyCode::Char('f'),
            KeyCode::Backspace,
        ];
        let mut f = chat(&[]);
        for step in 0..6000 {
            let text = |random: &mut dyn FnMut(u64) -> u64| -> String {
                (0..random(40))
                    .map(|_| PARTS[random(12) as usize])
                    .collect()
            };
            match random(12) {
                0 => {
                    let messages = (0..random(12) as i64).map(|i| Message {
                        seq: i * 3 + 1,
                        outgoing: random(2) == 0,
                        text: text(&mut random),
                        state: random(3) as u8,
                        cancelled: random(3) as u8,
                        time: "t".into(),
                        in_mailbox: random(2) == 0,
                        file: None,
                    });
                    let messages = messages.collect();
                    let id = "id".into();
                    let r = Response::History {
                        id,
                        before: None,
                        messages,
                    };
                    f.app.on_daemon(r).unwrap();
                }
                1 => {
                    let all = (0..random(4) as i64).map(|i| request(i + 1, (i % 2) as u8));
                    f.app.on_daemon(Response::Requests(all.collect())).unwrap();
                }
                2 => {
                    let mut c = f.app.contacts.clone();
                    match random(2) {
                        0 => c.truncate(random(3) as usize),
                        _ => c.push(ContactInfo {
                            id: ["id", "id1", "x"][random(3) as usize].into(),
                            name: text(&mut random),
                            addrs: vec![],
                            online: false,
                            approval: Approval::Unknown,
                            unread: 1,
                        }),
                    }
                    f.app.on_daemon(Response::Contacts(c)).unwrap();
                }
                3 => {
                    let (w, h) = (random(100) as u16 + 1, random(40) as u16 + 1);
                    f.term.backend_mut().resize(w, h);
                    f.term.resize(Rect::new(0, 0, w, h)).unwrap();
                }
                4 => drop(f.app.on_event(Event::Paste(text(&mut random))).unwrap()),
                5..=7 => {
                    let b = MouseButton::Left;
                    let kinds = [
                        MouseEventKind::Down(b),
                        MouseEventKind::Drag(b),
                        MouseEventKind::Up(b),
                        MouseEventKind::ScrollUp,
                        MouseEventKind::ScrollDown,
                    ];
                    let e = MouseEvent {
                        kind: kinds[random(5) as usize],
                        column: random(110) as u16,
                        row: random(45) as u16,
                        modifiers: KeyModifiers::NONE,
                    };
                    f.app.on_event(Event::Mouse(e)).unwrap();
                }
                _ => {
                    let m = [KeyModifiers::NONE, KeyModifiers::CONTROL][(random(5) == 0) as usize];
                    let e = KeyEvent::new(KEYS[random(KEYS.len() as u64) as usize], m);
                    f.app.on_event(Event::Key(e)).unwrap();
                }
            }
            // Sometimes more events come before the next drawing.
            if random(4) > 0 {
                redraw(&mut f);
                f.app.mark_read().unwrap();
                f.app.load_more().unwrap();
            }
            for t in [f.app.copy.take(), f.app.alone.take()]
                .into_iter()
                .flatten()
            {
                let bad = |c: char| c.is_control() && c != '\n';
                assert!(!t.is_empty() && !t.contains(bad), "step {step}: {t:?}");
            }
            sent_requests(&mut f);
        }
    }

    fn contact(id: &str) -> ContactInfo {
        ContactInfo {
            id: id.into(),
            name: format!("Name{id}"),
            addrs: vec![],
            online: false,
            approval: Approval::Unknown,
            unread: 0,
        }
    }

    /// The open contact can be removed in another terminal while the user is writing.
    #[test]
    fn text_is_not_sent_to_somebody_else_by_surprise() {
        let mut f = Fake::new(0);
        let both = vec![contact("a"), contact("b")];
        f.app.on_daemon(Response::Contacts(both)).unwrap();
        f.app.select(0).unwrap();
        f.app.insert("secret for a");
        sent_requests(&mut f);
        let rest = vec![contact("b")];
        f.app.on_daemon(Response::Contacts(rest)).unwrap();
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert!(!sent_requests(&mut f).contains("secret"));
        assert!(f.app.error.contains("Nameb"), "{}", f.app.error);
        assert_eq!(f.app.input.len(), 12, "the text is kept");
        // The user has seen it and wants it.
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert!(sent_requests(&mut f).contains("secret"));
        // After that it is a chat like any other.
        f.app.insert("next");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert!(sent_requests(&mut f).contains("next"));
    }

    /// The same if a request disappears while the user looks at it.
    #[test]
    fn withdrawn_request_does_not_redirect_a_text() {
        let mut f = Fake::new(0);
        let waiting = vec![request(5, request_kind::CONTACT)];
        f.app.on_daemon(Response::Requests(waiting)).unwrap();
        f.app.select(0).unwrap();
        assert_eq!(f.app.request, Some(5));
        f.app.insert("hello");
        f.app.on_daemon(Response::Requests(vec![])).unwrap();
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert!(!sent_requests(&mut f).contains("hello"));
        // Choosing a contact is a decision too.
        let both = vec![contact("id"), contact("b")];
        f.app.on_daemon(Response::Contacts(both)).unwrap();
        press(&mut f, KeyCode::Tab, KeyModifiers::NONE);
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        let sent = sent_requests(&mut f);
        assert!(
            sent.contains(r#""Send":{"id":"b","text":"hello"}"#),
            "{sent}"
        );
    }

    /// The answer may come when the user already writes the next message.
    #[test]
    fn unsent_text_comes_back_before_a_newer_one() {
        let mut f = Fake::new(0);
        f.app.insert("first");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert!(f.app.input.is_empty());
        f.app.insert("second");
        press(&mut f, KeyCode::Left, KeyModifiers::NONE);
        let r = Response::NotSent {
            id: "id".into(),
            text: "first".into(),
            error: "disk full".into(),
        };
        f.app.on_daemon(r).unwrap();
        f.app.insert("|");
        assert_eq!(f.app.input.iter().collect::<String>(), "first\nsecon|d");
        assert!(f.app.error.contains("disk full"));
    }

    /// The left window, row by row.
    fn left(f: &Fake) -> Vec<String> {
        let b = f.term.backend().buffer();
        let row = |y| (0..24).map(|x| b[(x, y)].symbol()).collect();
        (0..b.area.height).map(row).collect()
    }

    #[test]
    fn long_contact_list_shows_the_current_one() {
        let mut f = Fake::new(0);
        let all = (0..60).map(|i| ContactInfo {
            name: format!("name{i:02}"),
            unread: u32::from(i == 59),
            ..contact(&format!("id{i}"))
        });
        f.app.on_daemon(Response::Contacts(all.collect())).unwrap();
        f.settle();
        for i in 0..60 {
            let name = format!("name{i:02}");
            assert!(left(&f).concat().contains(&name), "{name} is not visible");
            f.key(KeyCode::Tab);
        }
        assert!(left(&f).concat().contains("name00"), "back at the start");
        let end = left(&f).join("\n");
        assert!(end.contains("more, 1 unread"), "{end}");
    }

    #[test]
    fn long_names_do_not_hide_unread_messages() {
        for name in [
            "krse@a-computer-with-a-long-name",
            &"\u{4e2d}".repeat(40),
            "short",
        ] {
            for unread in [0, 3, 10_000] {
                let mut f = Fake::new(0);
                let c = ContactInfo {
                    name: name.into(),
                    unread,
                    ..contact("id")
                };
                f.app.on_daemon(Response::Contacts(vec![c])).unwrap();
                f.settle();
                let row = &left(&f)[1];
                assert_eq!(row.contains(&format!("({unread})")), unread > 0, "{row}");
                assert_eq!(row.contains('\u{2026}'), name != "short", "{row}");
            }
        }
    }

    /// Characters that take another width together than alone.
    #[test]
    fn emoji_are_not_cut_off() {
        for cluster in [
            "\u{2764}\u{fe0f}",
            "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
            "e\u{301}",
        ] {
            let mut f = chat(&[&cluster.repeat(100)]);
            assert_eq!(f.screen().matches(cluster).count(), 100, "{cluster}");
            f.app.messages.clear();
            f.app.insert(&cluster.repeat(5));
            redraw(&mut f);
            let x = f.term.get_cursor_position().unwrap().x;
            let end = 1 + cluster.width() * 5;
            assert_eq!(usize::from(x), end, "the cursor is after {cluster}");
            f.app.insert(&cluster.repeat(95));
            redraw(&mut f);
            assert_eq!(f.screen().matches(cluster).count(), 100, "{cluster}");
        }
        // Selecting ends where the mouse is.
        let text = format!("{}abc", "\u{2764}\u{fe0f}".repeat(3));
        let mut f = chat(&[&text]);
        let (x, y) = (f.app.pane.x + 2, f.app.pane.y + 1);
        let copied = drag(&mut f, (x + 6, y), (x + 8, y));
        assert_eq!(copied.as_deref(), Some("abc"));
        let copied = drag(&mut f, (x + 2, y), (x + 3, y));
        assert_eq!(copied.as_deref(), Some("\u{2764}\u{fe0f}"));
    }

    fn written(f: &Fake) -> String {
        f.app.input.iter().collect()
    }

    #[test]
    fn every_contact_has_its_own_draft() {
        let mut f = Fake::new(0);
        let three = || ["a", "b", "c"].map(contact).to_vec();
        f.app.on_daemon(Response::Contacts(three())).unwrap();
        f.app.select(0).unwrap();
        f.app.insert("for a");
        f.key(KeyCode::Left);
        f.key(KeyCode::Tab);
        assert_eq!(written(&f), "");
        assert!(left(&f)[1].contains('\u{270e}'), "a is marked");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert!(!sent_requests(&mut f).contains("Send"));
        f.app.insert("for b");
        f.key(KeyCode::Tab);
        f.key(KeyCode::Tab);
        assert_eq!((written(&f).as_str(), f.app.cursor), ("for a", 4));
        assert!(!left(&f)[1].contains('\u{270e}'), "a is shown");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(sent(&mut f), ["for a"]);
        // Once sent it does not come back, and the others stay.
        f.key(KeyCode::Tab);
        assert_eq!(written(&f), "for b");
        f.key(KeyCode::BackTab);
        assert_eq!(written(&f), "");
        // A request has none of them, but what is written there is kept as well.
        let waiting = vec![request(5, request_kind::CONTACT)];
        f.app.on_daemon(Response::Requests(waiting)).unwrap();
        f.app.select(2).unwrap();
        assert_eq!(written(&f), "for b");
        f.app.select(0).unwrap();
        assert_eq!(written(&f), "");
        f.app.insert("hello new");
        f.app.select(1).unwrap();
        assert_eq!(written(&f), "");
        f.app.select(0).unwrap();
        assert_eq!(written(&f), "hello new");
        // After accepting it goes to the new contact.
        f.app.since -= Duration::from_secs(1);
        f.app.answer(true).unwrap();
        let id = f.app.accepted.clone().unwrap();
        let mut four = three();
        four.push(contact(&id));
        f.app.on_daemon(Response::Contacts(four)).unwrap();
        assert_eq!(f.app.current, Some(id));
        assert_eq!(written(&f), "hello new");
        assert!(!f.app.moved, "no second Enter is needed");
    }

    /// A text without its chat meets a draft: nothing is lost.
    #[test]
    fn homeless_text_does_not_replace_a_draft() {
        let mut f = Fake::new(0);
        let both = ["a", "b"].map(contact).to_vec();
        f.app.on_daemon(Response::Contacts(both)).unwrap();
        f.app.select(1).unwrap();
        f.app.insert("draft for b");
        f.app.select(0).unwrap();
        f.app.insert("text for a");
        f.app
            .on_daemon(Response::Contacts(vec![contact("b")]))
            .unwrap();
        assert_eq!(written(&f), "text for a");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert!(!sent_requests(&mut f).contains("Send"), "asks first");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(sent(&mut f), ["text for a"]);
        assert_eq!(written(&f), "draft for b");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(sent(&mut f), ["draft for b"]);
    }

    #[test]
    fn unsent_text_returns_to_its_contact() {
        let mut f = Fake::new(0);
        let both = ["a", "b"].map(contact).to_vec();
        f.app.on_daemon(Response::Contacts(both)).unwrap();
        f.app.select(1).unwrap();
        f.app.insert("for b");
        let r = Response::NotSent {
            id: "a".into(),
            text: "lost".into(),
            error: "disk full".into(),
        };
        f.app.on_daemon(r).unwrap();
        assert_eq!(written(&f), "for b");
        f.app.select(0).unwrap();
        assert_eq!((written(&f).as_str(), f.app.cursor), ("lost", 4));
    }

    /// A chat with a real database: 1000 messages "m0." to "m999." and a needle in message 300.
    fn with_history(name: &str) -> (Fake, PathBuf, mpsc::Receiver<Input>) {
        let dir = std::env::temp_dir().join(format!("chatum-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let db = dir.join("chatum.db");
        let store = Store::open(&db).unwrap();
        let (peer, other) = (PeerId([1; 32]), PeerId([2; 32]));
        store.put_contact(peer, "Jana", &[]).unwrap();
        store.put_contact(other, "Peter", &[]).unwrap();
        for i in 0..1000 {
            let text = match i {
                300 => "m300. tu je \u{10e}ALEK\u{dd} cie\u{13e}".to_string(),
                _ => format!("m{i}."),
            };
            store.receive(peer, &format!("{i:032x}"), i, &text).unwrap();
            if i % 7 == 0 {
                store.queue(other, "something else").unwrap();
            }
        }
        let mut f = Fake::new(0);
        let (tx, rx) = mpsc::channel();
        f.store = Some(store);
        f.app.jobs = Some(tx);
        f.app.db = Some(db);
        let both = [peer, other].map(|p| ContactInfo {
            name: if p == peer { "Jana" } else { "Peter" }.into(),
            ..contact(&p.to_string())
        });
        f.app.on_daemon(Response::Contacts(both.to_vec())).unwrap();
        f.app.select(1).unwrap();
        f.settle();
        (f, dir, rx)
    }

    fn answer_search(f: &mut Fake, rx: &mpsc::Receiver<Input>) {
        let Ok(Input::Found(q, r)) = rx.recv_timeout(Duration::from_secs(20)) else {
            panic!("no result");
        };
        f.app.on_found(q, r);
        f.settle();
    }

    #[test]
    fn searching_and_reading_around() {
        let (mut f, dir, rx) = with_history("search");
        f.app.insert("draft");
        press(&mut f, KeyCode::Char('f'), KeyModifiers::CONTROL);
        f.settle();
        assert!(f.screen().contains("press Enter"));
        f.app
            .on_event(Event::Paste("ciel\r\n dalek".into()))
            .unwrap();
        f.key(KeyCode::Char('y'));
        f.key(KeyCode::Enter);
        answer_search(&mut f, &rx);
        assert!(
            f.screen().contains("\u{10e}ALEK\u{dd} cie\u{13e}"),
            "{}",
            f.screen()
        );
        assert_eq!(f.app.search.as_ref().unwrap().found.len(), 1);
        // The message is shown with its neighbours and the word is marked.
        f.key(KeyCode::Enter);
        assert!(f.app.search.is_none());
        let s = f.screen();
        for i in [300, 301, 302] {
            assert!(s.contains(&format!("m{i}.")), "m{i} in {s}");
        }
        assert!(s.contains("Jana \u{b7} older messages"));
        assert_eq!(f.app.marked().as_deref(), Some("cie\u{13e}"));
        // Nothing hidden below counts as read.
        let scroll = std::mem::take(&mut f.app.scroll);
        f.app.mark_read().unwrap();
        assert_eq!(f.app.marked, 0);
        f.app.scroll = scroll;
        // Down to the newest and up to the oldest without a gap.
        for (key, to) in [(KeyCode::PageDown, 999), (KeyCode::PageUp, 0)] {
            let mut seen = std::collections::HashSet::new();
            for _ in 0..400 {
                let s = f.screen();
                seen.extend((0..1000).filter(|i| s.contains(&format!("m{i}."))));
                f.key(key);
            }
            assert!(seen.contains(&to), "{key:?}");
            let expected = if to == 0 { 0..1000 } else { 300..1000 };
            let missing: Vec<_> = expected.filter(|i| !seen.contains(i)).collect();
            assert!(missing.is_empty(), "{key:?}: {missing:?}");
            assert_eq!(f.app.until, None);
        }
        // The draft for the other contact has waited.
        f.key(KeyCode::Tab);
        assert_eq!(written(&f), "draft");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn leaving_a_found_message() {
        let (mut f, dir, rx) = with_history("leave");
        let open = |f: &mut Fake| {
            f.app.insert("/search m300");
            press(f, KeyCode::Enter, KeyModifiers::NONE);
            answer_search(f, &rx);
            f.key(KeyCode::Enter);
            assert!(f.app.until.is_some() && f.screen().contains("m300."));
        };
        open(&mut f);
        press(&mut f, KeyCode::End, KeyModifiers::CONTROL);
        f.settle();
        assert!(f.app.until.is_none() && f.screen().contains("m999."));
        // Sending goes to the end as well.
        open(&mut f);
        f.app.insert("answer");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        f.settle();
        assert!(f.screen().contains("m999."));
        // A new message does not move the view.
        open(&mut f);
        let before = f.screen();
        let store = f.store.as_ref().unwrap();
        store
            .receive(PeerId([1; 32]), &"f".repeat(32), 5, "new")
            .unwrap();
        f.app.on_daemon(Response::Changed).unwrap();
        f.settle();
        assert_eq!(f.screen(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn search_problems() {
        let (mut f, dir, rx) = with_history("problems");
        let ask = |f: &mut Fake, q: &str| {
            f.app.start_search(q);
            answer_search(f, &rx);
        };
        ask(&mut f, "not there");
        assert!(f.screen().contains("Nothing found."));
        ask(&mut f, "m9");
        assert!(f.screen().contains("the last 100"));
        for _ in 0..200 {
            f.key(KeyCode::Down);
        }
        assert!(f.screen().contains("m900."), "the last one is visible");
        // An answer to a closed search is ignored.
        f.app.start_search("m5");
        f.key(KeyCode::Esc);
        answer_search(&mut f, &rx);
        assert!(f.app.search.is_none());
        // Only spaces, a removed contact, small windows and long queries.
        ask(&mut f, " ");
        assert!(
            f.screen().contains("nothing to search for"),
            "{}",
            f.screen()
        );
        ask(&mut f, "m300");
        f.app.contacts.clear();
        f.key(KeyCode::Enter);
        assert!(f.app.error.contains("removed"));
        for (w, h) in [(30, 8), (5, 4), (1, 1), (80, 24)] {
            f.term.backend_mut().resize(w, h);
            f.term.resize(Rect::new(0, 0, w, h)).unwrap();
            for c in ["x", "\u{4e2d}", "\u{2764}\u{fe0f}"] {
                f.app.on_event(Event::Paste(c.repeat(60))).unwrap();
                redraw(&mut f);
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn snippets_show_the_word() {
        let text = |l: Line| {
            l.spans
                .iter()
                .map(|s| s.content.clone())
                .collect::<String>()
        };
        let words = search_words("needle");
        for before in [0, 5, 30, 200] {
            for after in [0, 5, 200] {
                let t = format!("{}Needle{}", "a ".repeat(before), " b".repeat(after));
                for room in [20, 50] {
                    let l = snippet(&t, &words, room);
                    let shown = text(l.clone());
                    assert!(shown.contains("Needle"), "{shown}");
                    assert!(width(&shown) <= room + 2, "{shown}");
                    assert_eq!(l.spans[2].content, "Needle", "it is marked");
                }
            }
        }
    }

    /// While a request is shown there is no current contact.
    #[test]
    fn unsent_text_does_not_go_to_a_request() {
        let mut f = Fake::new(0);
        let waiting = vec![request(5, request_kind::CONTACT)];
        f.app.on_daemon(Response::Requests(waiting)).unwrap();
        f.app.select(0).unwrap();
        let r = Response::NotSent {
            id: "id".into(),
            text: "lost".into(),
            error: "disk full".into(),
        };
        f.app.on_daemon(r).unwrap();
        assert_eq!(written(&f), "");
        f.app.select(1).unwrap();
        assert_eq!(written(&f), "lost");
    }

    /// The contact was removed in the moment when the user sent something.
    #[test]
    fn unsent_text_of_a_removed_contact_is_not_lost() {
        let mut f = Fake::new(0);
        let both = ["a", "b"].map(contact).to_vec();
        f.app.on_daemon(Response::Contacts(both)).unwrap();
        f.app.select(1).unwrap();
        f.app.insert("for b");
        f.app.select(0).unwrap();
        f.app
            .on_daemon(Response::Contacts(vec![contact("b")]))
            .unwrap();
        assert_eq!(written(&f), "for b");
        let r = Response::NotSent {
            id: "a".into(),
            text: "for a".into(),
            error: "unknown contact".into(),
        };
        f.app.on_daemon(r).unwrap();
        assert_eq!(written(&f), "for a");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert!(!sent_requests(&mut f).contains("Send"), "asks first");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(sent(&mut f), ["for a"]);
        assert_eq!(written(&f), "for b", "the draft has waited");
    }

    /// Xorshift; the seed is shown when something fails.
    fn dice(mut seed: u64) -> impl FnMut(u64) -> u64 {
        move |n| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        }
    }

    /// Whatever happens to contacts and requests, a text neither disappears nor doubles, and it goes
    /// to somebody else only after a warning or if the user went there with it.
    #[test]
    fn random_changes_do_not_lose_texts() {
        for seed in 1..=300 {
            let mut random = dice(seed);
            let mut f = Fake::new(0);
            let mut present = vec!["a", "b"];
            let mut asking: Vec<i64> = vec![];
            let show = |f: &mut Fake, present: &[&str]| {
                let all = present.iter().map(|c| contact(c)).collect();
                f.app.on_daemon(Response::Contacts(all)).unwrap();
            };
            show(&mut f, &present);
            f.app.select(0).unwrap();
            // Texts that must be somewhere, those that may go only to this contact, and history.
            let mut texts: Vec<(String, Option<String>)> = vec![];
            let mut history = vec![];
            for step in 0..60 {
                let what = random(9);
                history.push(what);
                match what {
                    0 | 1 => {
                        let t = format!("<{step}>");
                        f.app.insert(&t);
                        let safe = !f.app.homeless && !f.app.moved;
                        texts.push((t, f.app.current.clone().filter(|_| safe)));
                    }
                    2 => f.key(KeyCode::Tab),
                    3 => f.key(KeyCode::BackTab),
                    4 => {
                        let c = ["a", "b", "c"][random(3) as usize];
                        match present.iter().position(|x| *x == c) {
                            Some(i) => drop(present.remove(i)),
                            None => present.push(c),
                        }
                        present.sort();
                        show(&mut f, &present);
                    }
                    5 => {
                        match asking.is_empty() {
                            true => asking.push(step),
                            false => asking.clear(),
                        }
                        let all = asking.iter().map(|n| request(*n, 0)).collect();
                        f.app.on_daemon(Response::Requests(all)).unwrap();
                    }
                    _ => {
                        sent_requests(&mut f);
                        let warned = f.app.homeless || f.app.moved;
                        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
                        let mut l = String::new();
                        while f.requests.read_line(&mut l).is_ok() {
                            if let Request::Send { id, text } = serde_json::from_str(&l).unwrap() {
                                for (t, to) in &texts {
                                    let wrong = to.as_ref().is_some_and(|to| *to != id);
                                    assert!(
                                        !text.contains(t) || !wrong || warned,
                                        "seed {seed} {history:?}: {t} for {to:?} went to {id}"
                                    );
                                }
                                if random(3) > 0 {
                                    texts.retain(|(t, _)| !text.contains(t));
                                } else {
                                    // The answer may come after other changes.
                                    if random(2) == 0 {
                                        f.key(KeyCode::Tab);
                                    }
                                    // The user has decided for this contact.
                                    for (_, to) in texts.iter_mut().filter(|t| text.contains(&t.0))
                                    {
                                        *to = to.is_some().then(|| id.clone());
                                    }
                                    let error = "full".into();
                                    let r = Response::NotSent { id, text, error };
                                    f.app.on_daemon(r).unwrap();
                                }
                            }
                            l.clear();
                        }
                    }
                }
                let drafts = f.app.drafts.values().map(|d| d.0.iter().collect());
                let all: Vec<String> = drafts.chain([written(&f)]).collect();
                let all = all.join("|");
                for (t, _) in &texts {
                    let n = all.matches(t.as_str()).count();
                    assert_eq!(n, 1, "seed {seed} {history:?}: {t} in {all}");
                }
                assert!(f.app.cursor <= f.app.input.len());
            }
        }
    }

    /// What is shown is always one part of the history without gaps, also while messages arrive.
    #[test]
    fn random_reading_has_no_gaps() {
        let (mut f, dir, rx) = with_history("random");
        f.app.select(0).unwrap();
        f.settle();
        let peer = PeerId([1; 32]);
        let mut real: Vec<i64> = vec![];
        let mut random = dice(7);
        for step in 0..1500 {
            let what = random(12);
            match what {
                0..=2 => f.app.on_event(Event::Key(KeyCode::PageUp.into())).map(drop),
                3..=5 => f
                    .app
                    .on_event(Event::Key(KeyCode::PageDown.into()))
                    .map(drop),
                6 => {
                    let k = KeyEvent::new(KeyCode::End, KeyModifiers::CONTROL);
                    f.app.on_event(Event::Key(k)).map(drop)
                }
                7 | 8 => {
                    let store = f.store.as_ref().unwrap();
                    let mid = format!("{:032x}", 5000 + step);
                    store.receive(peer, &mid, 0, "new").unwrap();
                    f.app.on_daemon(Response::Changed)
                }
                9 => {
                    f.app.start_search(&format!("m{}.", random(1000)));
                    answer_search(&mut f, &rx);
                    f.app.on_event(Event::Key(KeyCode::Enter.into())).map(drop)
                }
                10 => f.app.step(1).and_then(|()| f.app.step(1)),
                _ => Ok(()),
            }
            .unwrap();
            // Sometimes more happens before the answers come.
            if random(3) == 0 {
                continue;
            }
            f.settle();
            let store = f.store.as_ref().unwrap();
            if what == 7 || what == 8 || real.is_empty() || step % 50 == 0 {
                let all = store.history(peer, 100_000).unwrap();
                real = all.iter().map(|m| m.seq).collect();
            }
            let shown: Vec<i64> = f.app.messages.iter().map(|m| m.seq).collect();
            assert!(!shown.is_empty(), "step {step}");
            if real.last() < shown.last() {
                let all = store.history(peer, 100_000).unwrap();
                real = all.iter().map(|m| m.seq).collect();
            }
            let at = real.iter().position(|s| *s == shown[0]);
            let at = at.unwrap_or_else(|| {
                panic!(
                    "step {step} ({what}): {shown:?} {:?} {:?}",
                    f.app.current,
                    real.len()
                )
            });
            assert_eq!(real[at..at + shown.len()], shown, "step {step}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invisible_text_is_not_sent() {
        let mut f = Fake::new(0);
        f.app
            .on_daemon(Response::Contacts(vec![contact("a")]))
            .unwrap();
        f.app.select(0).unwrap();
        sent_requests(&mut f);
        f.app.insert("\u{200b} \u{3164}");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert!(!sent_requests(&mut f).contains("Send"));
        f.app.insert("x");
        press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(sent(&mut f), ["\u{200b} \u{3164}x"]);
    }
}
