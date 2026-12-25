use anyhow::{Context, Result, anyhow, bail};
use chatum::backup;
use chatum::config::{Paths, SendKey, save_send_key};
use chatum::identity::{Identity, PeerId};
use chatum::ipc::{Approval, ContactInfo, Message, Request, RequestInfo, Response};
use chatum::net::files::{MAX_SIZE, hash_file};
use chatum::store::mail::mailbox_state;
use chatum::store::requests::{request_kind, request_state};
use chatum::store::{Store, file_state};
use chatum::text::{clean, printable, size};
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, DisableFocusChange, EnableBracketedPaste, EnableFocusChange,
    Event, KeyCode, KeyEventKind, KeyModifiers, KeyboardEnhancementFlags,
    PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags,
};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use ratatui::layout::{Constraint, Layout, Position};
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{Block, Paragraph};
use ratatui::{DefaultTerminal, Frame};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, BufWriter, IsTerminal, Write, stdout};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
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
In the chat: /file <path>, /accept <number>, /reject <number>. F2 chooses whether Enter or
Ctrl+Enter sends (Alt+Enter works like Ctrl+Enter, also in terminals that cannot tell them apart).
Ctrl+Y accepts and Ctrl+N declines a request shown in the chat.
PgUp and PgDn show the history, Ctrl+X cancels the last waiting message.";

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
                Response::Error(e) => bail!(e),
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

/// Reads a password without showing it, or a line from a pipe.
fn password(prompt: &str) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        let mut l = String::new();
        std::io::stdin().read_line(&mut l)?;
        return Ok(l.trim_end_matches(['\r', '\n']).to_string());
    }
    eprint!("{prompt}: ");
    enable_raw_mode()?;
    let mut s = String::new();
    let r = loop {
        match event::read() {
            Err(e) => break Err(e.into()),
            Ok(Event::Key(k)) if k.kind != KeyEventKind::Release => match k.code {
                KeyCode::Enter => break Ok(()),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    break Err(anyhow!("cancelled"));
                }
                KeyCode::Char(c) => s.push(c),
                KeyCode::Backspace => drop(s.pop()),
                _ => {}
            },
            Ok(_) => {}
        }
    };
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
    let name = r.name.trim().to_lowercase();
    r.kind == request_kind::CONTACT
        && contacts
            .iter()
            .any(|c| c.id != r.id && c.name.trim().to_lowercase() == name)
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
}

/// How many messages are loaded at a time.
const PAGE: usize = 50;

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
    current: Option<String>,
    messages: Vec<Message>,
    input: Vec<char>,
    cursor: usize,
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
    send_key: SendKey,
    /// Where to save the choice of the key.
    config: Option<std::path::PathBuf>,
    /// For jobs in other threads.
    jobs: Option<mpsc::Sender<Input>>,
}

fn tui() -> Result<()> {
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
    let paths = Paths::resolve()?;
    app.send_key = paths.load_config()?.send_key;
    app.config = Some(paths.config);
    let mut term = ratatui::init();
    let _ = execute!(
        stdout(),
        EnableFocusChange,
        EnableBracketedPaste,
        // Tells Ctrl+Enter from Enter. Terminals that cannot do it ignore this.
        PushKeyboardEnhancementFlags(KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES)
    );
    std::thread::spawn(move || {
        while let Ok(e) = event::read() {
            if tx2.send(Input::Term(e)).is_err() {
                return;
            }
        }
        let _ = tx2.send(Input::Lost("the terminal was closed".into()));
    });
    let res = app.run(&mut term, rx);
    let _ = execute!(
        stdout(),
        PopKeyboardEnhancementFlags,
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
            current: None,
            messages: vec![],
            input: vec![],
            cursor: 0,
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
            send_key: SendKey::Enter,
            config: None,
            jobs: None,
        }
    }

    fn run(&mut self, term: &mut DefaultTerminal, rx: mpsc::Receiver<Input>) -> Result<()> {
        send(&mut self.w, &Request::Contacts)?;
        send(&mut self.w, &Request::Requests)?;
        loop {
            term.draw(|f| self.draw(f))?;
            // Only what was really drawn counts as read.
            self.mark_read()?;
            self.load_older()?;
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
                }
                next = rx.try_recv().ok();
            }
        }
    }

    fn mark_read(&mut self) -> Result<()> {
        let Some(id) = &self.current else {
            return Ok(());
        };
        if !self.focused || self.scroll > 0 {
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
            self.asked = if self.scroll == 0 && n > 4 * PAGE {
                PAGE
            } else {
                n.max(PAGE)
            };
            let limit = self.asked as u32;
            send(
                &mut self.w,
                &Request::History {
                    id: id.clone(),
                    before: None,
                    limit,
                },
            )?;
        }
        Ok(())
    }

    fn load_older(&mut self) -> Result<()> {
        if self.loading || !self.more || !self.near_top {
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

    fn on_history(&mut self, before: Option<i64>, mut new: Vec<Message>) {
        if before.is_some() {
            if before == self.messages.first().map(|m| m.seq) {
                self.more = new.len() == PAGE;
                new.append(&mut self.messages);
                self.messages = new;
            }
            return;
        }
        self.more = new.len() == self.asked;
        // Keep the view in place when something arrives while reading older messages.
        if self.scroll > 0
            && let Some(last) = self.messages.last().map(|m| m.seq)
        {
            let added = new.iter().filter(|m| m.seq > last);
            self.scroll += added
                .map(|m| 1 + text_lines(m, self.width).len())
                .sum::<usize>();
        }
        self.messages = new;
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
                    self.select(self.requests.len() + i)?;
                } else if self.request.is_none() && index(&self.current).is_none() {
                    self.select(0)?;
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
        self.request = self.requests.get(i).map(|r| r.seq);
        self.since = Instant::now();
        self.current = i
            .checked_sub(self.requests.len())
            .and_then(|i| self.contacts.get(i))
            .map(|c| c.id.clone());
        self.messages.clear();
        self.more = false;
        self.scroll = 0;
        self.marked = 0;
        self.load()
    }

    fn step(&mut self, by: usize) -> Result<()> {
        let n = self.requests.len() + self.contacts.len();
        if n < 2 {
            return Ok(());
        }
        let ids = self.requests.iter().map(|r| (Some(r.seq), None));
        let mut ids = ids.chain(self.contacts.iter().map(|c| (None, Some(&c.id))));
        let now = (self.request, self.current.as_ref());
        let i = ids.position(|x| x == now).unwrap_or(0);
        self.select((i + by) % n)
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
        for c in clean(&s).chars() {
            self.input.insert(self.cursor, c);
            self.cursor += 1;
        }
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
                self.insert(&s);
                return Ok(false);
            }
            Event::Key(k) if k.kind != KeyEventKind::Release => k,
            _ => return Ok(false),
        };
        self.error.clear();
        let n = self.requests.len() + self.contacts.len();
        match k.code {
            KeyCode::Esc => return Ok(true),
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Ok(true),
            // Not plain letters: the user could be typing when a request appears.
            KeyCode::Char('y') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                self.answer(true)?
            }
            KeyCode::Char('n') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                self.answer(false)?
            }
            KeyCode::Char('x') if k.modifiers.contains(KeyModifiers::CONTROL) => {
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
            KeyCode::F(2) => self.swap_send_key(),
            KeyCode::PageUp => self.scroll += 10,
            KeyCode::PageDown => self.scroll = self.scroll.saturating_sub(10),
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.input.len()),
            KeyCode::Home => self.cursor = self.input_rows()[self.cursor_row()].0,
            KeyCode::End => self.cursor = self.input_rows()[self.cursor_row()].1,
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

    fn enter(&mut self, with_modifier: bool) -> Result<()> {
        if with_modifier == (self.send_key == SendKey::CtrlEnter) {
            return self.submit();
        }
        self.insert("\n");
        Ok(())
    }

    fn swap_send_key(&mut self) {
        self.send_key = match self.send_key {
            SendKey::Enter => SendKey::CtrlEnter,
            SendKey::CtrlEnter => SendKey::Enter,
        };
        if let Some(f) = &self.config
            && let Err(e) = save_send_key(f, self.send_key)
        {
            self.error = format!("cannot save the setting: {e:#}");
        }
    }

    /// Start and end of every displayed row of the text being written.
    fn input_rows(&self) -> Vec<(usize, usize)> {
        let (mut rows, mut start, mut width) = (vec![], 0, 0);
        for (i, c) in self.input.iter().enumerate() {
            if *c == '\n' {
                rows.push((start, i));
                (start, width) = (i + 1, 0);
                continue;
            }
            let w = c.width().unwrap_or(0);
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
        if let Some((start, end)) = now.checked_add_signed(by).and_then(|i| rows.get(i)) {
            self.cursor = (start + self.cursor - rows[now].0).min(*end);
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

    fn submit(&mut self) -> Result<()> {
        let text: String = self.input.iter().collect();
        let Some(id) = self.current.clone() else {
            return Ok(());
        };
        if text.trim().is_empty() {
            return Ok(());
        }
        if self.command(&text, id.clone())? {
            self.input.clear();
            self.cursor = 0;
            return Ok(());
        }
        if text.len() > chatum::ipc::MAX_TEXT {
            self.error = "the message is too long".into();
            return Ok(());
        }
        send(&mut self.w, &Request::Send { id, text })?;
        self.input.clear();
        self.cursor = 0;
        self.scroll = 0;
        Ok(())
    }

    fn draw(&mut self, f: &mut Frame) {
        // Two columns for the border, one for the cursor at the end of a full row.
        self.input_width = (f.area().width as usize).saturating_sub(3).max(2);
        let rows = self.input_rows();
        let most = (f.area().height as usize / 3).clamp(1, 8);
        let height = rows.len().min(most);
        let [top, bottom] =
            Layout::vertical([Constraint::Min(3), Constraint::Length(height as u16 + 2)])
                .areas(f.area());
        let [left, right] =
            Layout::horizontal([Constraint::Length(24), Constraint::Min(20)]).areas(top);

        let current = self
            .contacts
            .iter()
            .find(|c| Some(&c.id) == self.current.as_ref());
        let asking = self.requests.iter().map(|r| {
            let l = Line::from(vec!["? ".yellow().bold(), printable(&r.name).yellow()]);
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
                let mut l = Line::from(vec![dot, c.name.clone().into()]);
                if c.unread > 0 {
                    l.push_span(format!(" ({})", c.unread).yellow().bold());
                }
                if Some(&c.id) == self.current.as_ref() {
                    l.reversed()
                } else {
                    l
                }
            }))
            .collect();
        f.render_widget(
            Paragraph::new(list).block(Block::bordered().title(" Contacts ")),
            left,
        );

        let request = self.requests.iter().find(|r| Some(r.seq) == self.request);
        let title = match (current, request) {
            (Some(c), _) => format!(" {} · {} ", c.name, status(c)),
            (_, Some(_)) => " Request ".into(),
            _ => " chatum ".into(),
        };
        let block = Block::bordered().title(title);
        let inner = block.inner(right);
        self.width = inner.width.saturating_sub(2) as usize;
        let mut lines: Vec<Line> = vec![];
        if let Some(r) = request {
            let mut text = format!("{} {}.\n\nID: {}\n", printable(&r.name), wants(r), r.id);
            if r.kind == request_kind::MAILBOX {
                text += "\nThis computer would hold encrypted messages for them while they are \
                         offline, at most 50 MB. You cannot read them.\n";
            } else {
                text += &format!("Address: {}\n", r.addr);
                if is_imitation(r, &self.contacts) {
                    text += "\nWARNING: you already have a contact with this name. This is another \
                             ID, so it may be somebody else.\n";
                }
                text += "\nThey chose the name themselves. If you are not sure who it is, compare \
                         the ID with what they see in: chatum id\n";
            }
            text += "\nCtrl+Y  accept\nCtrl+N  decline\nTab     decide later";
            lines.extend(wrap(&text, self.width).into_iter().map(Line::from));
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
            lines.push(Line::from(vec![
                format!("{} ", m.time).dark_gray(),
                ratatui::text::Span::styled(who.to_string(), Style::new().fg(color).bold()),
                state(m).dark_gray(),
            ]));
            for l in text_lines(m, self.width) {
                lines.push(format!("  {l}").into());
            }
        }
        let h = inner.height as usize;
        let max = lines.len().saturating_sub(h);
        self.scroll = self.scroll.min(max);
        let from = max - self.scroll;
        self.near_top = from < h;
        let shown: Vec<Line> = lines.into_iter().skip(from).take(h).collect();
        f.render_widget(Paragraph::new(shown).block(block), right);

        let hint = if self.error.is_empty() && request.is_some() {
            " Ctrl+Y accept · Ctrl+N decline · Tab later · Esc quit ".into()
        } else if self.error.is_empty() {
            let (send, line) = match self.send_key {
                SendKey::Enter => ("Enter", "Ctrl/Alt+Enter"),
                SendKey::CtrlEnter => ("Ctrl/Alt+Enter", "Enter"),
            };
            format!(" {send} send · {line} new line · F2 swap · Tab contact · Esc quit ")
        } else {
            format!(" {} ", clean(&self.error))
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
        let before = &self.input[rows[row].0..self.cursor];
        let x = before.iter().map(|c| c.width().unwrap_or(0)).sum::<usize>();
        f.render_widget(Paragraph::new(text).block(block), bottom);
        let at = Position::new(area.x + x as u16, area.y + (row - first) as u16);
        // Not in a window too small for the text.
        if area.contains(at) {
            f.set_cursor_position(at);
        }
    }
}

fn text_lines(m: &Message, width: usize) -> Vec<String> {
    wrap(&clean(&body(m)), width)
}

/// A path as typed, or as a terminal inserts it when a file is dropped on it.
fn dropped_path(arg: &str) -> String {
    let s = arg.trim();
    let quoted = |q| s.len() > 1 && s.starts_with(q) && s.ends_with(q);
    let s = if quoted('\'') || quoted('"') {
        &s[1..s.len() - 1]
    } else {
        s
    };
    match (s.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) => format!("{home}/{rest}"),
        _ => s.to_string(),
    }
}

/// Wraps text to a width, at a space if possible.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(2);
    let mut out = vec![];
    for para in text.split('\n') {
        let (mut line, mut w) = (String::new(), 0);
        for c in para.chars() {
            let cw = c.width().unwrap_or(0);
            if w + cw > width {
                let rest = match line.rfind(' ') {
                    Some(i) if c != ' ' => {
                        let r = line[i + 1..].to_string();
                        line.truncate(i);
                        r
                    }
                    _ => String::new(),
                };
                out.push(std::mem::replace(&mut line, rest));
                w = line.chars().map(|c| c.width().unwrap_or(0)).sum();
                if c == ' ' {
                    continue;
                }
            }
            line.push(c);
            w += cw;
        }
        out.push(line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrapping() {
        assert_eq!(wrap("ahoj svet", 5), ["ahoj", "svet"]);
        assert_eq!(wrap("abcdefg", 3), ["abc", "def", "g"]);
        assert_eq!(wrap("a\nb", 10), ["a", "b"]);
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
                self.app.load_older().unwrap();
                let mut l = String::new();
                if self.requests.read_line(&mut l).is_err() {
                    return;
                }
                if let Request::History { id, before, limit } = serde_json::from_str(&l).unwrap() {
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

    use ratatui::crossterm::event::KeyEvent;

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
        press(&mut f, KeyCode::F(2), KeyModifiers::NONE);
        for (k, m) in others {
            f.app.insert("a");
            press(&mut f, KeyCode::Enter, KeyModifiers::NONE);
            f.app.insert("b");
            assert!(sent(&mut f).is_empty());
            press(&mut f, k, m);
            assert_eq!(sent(&mut f), ["a\nb"]);
        }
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
}
