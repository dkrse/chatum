use anyhow::{Context, Result, bail};
use chatum::config::{MAX_NAME, Paths};
use chatum::identity::{Identity, PeerId};
use chatum::ipc::{ContactInfo, MAX_TEXT, Message, Request, RequestInfo, Response};
use chatum::net::files::MAX_SIZE;
use chatum::net::{Node, Options, with_port};
use chatum::store::mail::mailbox_state;
use chatum::store::requests::{Asked, request_kind, request_state};
use chatum::store::{FileMeta, Store, file_state};
use chatum::text::{clean, is_blank};
use chatum::{backup, discovery, log, notify, process};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::broadcast::error::RecvError;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let paths = Paths::resolve()?;
    paths.prepare()?;
    let cfg = paths.load_config()?;
    let downloads = paths.downloads(&cfg)?;
    let identity = Identity::load_or_create(&paths.data.join("identity.key"))?;

    // Before stopping the running version: it may be newer than this one.
    let db = paths.data.join("chatum.db");
    Store::check_version(&db)?;
    replace_running(&paths.socket).await?;
    backup::remove_leftovers(&paths.data);
    let node = Node::start(
        &identity,
        Store::open(&db)?,
        Options {
            port: cfg.port,
            downloads,
            name: cfg.my_name(),
            requests: cfg.requests,
        },
    )?;

    let _ = std::fs::remove_file(&paths.socket);
    let listener = UnixListener::bind(&paths.socket)
        .with_context(|| format!("cannot create {}", paths.socket.display()))?;
    std::fs::set_permissions(&paths.socket, std::fs::Permissions::from_mode(0o600))?;

    if cfg.lan_discovery {
        tokio::spawn(discovery::run(node.clone(), cfg.port));
    }
    if cfg.notifications {
        tokio::spawn(notify::run(node.clone(), cfg.notification_text));
    }
    log!("chatumd is running, UDP port {}, ID {}", cfg.port, node.id);

    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    loop {
        tokio::select! {
            r = listener.accept() => match r {
                Ok((s, _)) => { tokio::spawn(client(node.clone(), s, cfg.port)); }
                Err(e) => {
                    log!("local socket: {e}");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            },
            _ = term.recv() => break,
            _ = int.recv() => break,
        }
    }
    node.shutdown().await;
    let _ = std::fs::remove_file(&paths.socket);
    Ok(())
}

/// Stops the chatumd that uses the same data, of whatever version, so that this one can take over.
async fn replace_running(socket: &Path) -> Result<()> {
    let Ok(s) = UnixStream::connect(socket).await else {
        return Ok(());
    };
    let pid = s.peer_cred()?.pid().and_then(Pid::from_raw);
    drop(s);
    let pid = pid.context("chatumd is already running and cannot be identified")?;
    let running =
        || process::name(pid.as_raw_nonzero().get()).is_some_and(|name| name == "chatumd");
    if !running() {
        bail!("another program uses {}", socket.display());
    }
    log!(
        "stopping the running chatumd (process {})",
        pid.as_raw_nonzero()
    );
    for (signal, seconds) in [(Signal::TERM, 10), (Signal::KILL, 5)] {
        match kill_process(pid, signal) {
            Err(Errno::SRCH) => return Ok(()),
            r => r.context("cannot stop the running chatumd")?,
        }
        for _ in 0..seconds * 20 {
            if !running() {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    bail!("the running chatumd does not stop");
}

async fn client(node: Arc<Node>, stream: UnixStream, port: u16) {
    let (rx, mut tx) = stream.into_split();
    let mut lines = BufReader::new(rx).lines();
    let mut changed = node.changed.subscribe();
    loop {
        let resp = tokio::select! {
            l = lines.next_line() => match l {
                Ok(Some(l)) => match serde_json::from_str(&l)
                    .context("invalid request")
                    .and_then(|r| handle(&node, r, port))
                {
                    Ok(r) => r,
                    Err(e) => Response::Error(format!("{e:#}")),
                },
                _ => return,
            },
            c = changed.recv() => match c {
                Ok(()) | Err(RecvError::Lagged(_)) => Response::Changed,
                Err(RecvError::Closed) => return,
            },
        };
        let Ok(mut out) = serde_json::to_vec(&resp) else {
            return;
        };
        out.push(b'\n');
        if tx.write_all(&out).await.is_err() {
            return;
        }
    }
}

fn handle(node: &Arc<Node>, req: Request, port: u16) -> Result<Response> {
    let known = |id: &str| -> Result<PeerId> {
        let id: PeerId = id.parse()?;
        if !node.store.contacts()?.iter().any(|c| c.id == id) {
            bail!("unknown contact");
        }
        Ok(id)
    };
    match req {
        Request::Info => {
            return Ok(Response::Info {
                id: node.id.to_string(),
                port,
            });
        }
        Request::Contacts => {
            let list = node.store.contacts()?.into_iter().map(|c| {
                Ok(ContactInfo {
                    online: node.online(c.id),
                    unread: node.store.unread(c.id)?,
                    id: c.id.to_string(),
                    name: c.name,
                    addrs: c.addrs,
                    approval: node.approval(c.id),
                })
            });
            return Ok(Response::Contacts(list.collect::<Result<_>>()?));
        }
        Request::History { id, before, limit } => {
            let peer = known(&id)?;
            let mut messages = node.store.history_before(peer, before, limit)?;
            messages
                .iter_mut()
                .for_each(|m| add_progress(node, peer, m));
            return Ok(Response::History {
                id,
                before,
                messages,
            });
        }
        Request::PutContact { name, id, addrs } => {
            let id: PeerId = id.parse()?;
            if id == node.id {
                bail!("this is your own ID");
            }
            let name = valid_name(&name)?;
            let mut unique = vec![];
            for a in &addrs {
                let a = with_port(a)?;
                if !unique.contains(&a) {
                    unique.push(a);
                }
            }
            node.store.put_contact(id, name, &unique)?;
            node.activate(id);
            node.sync_all();
        }
        Request::Requests => {
            let all = node.store.requests()?.into_iter();
            return Ok(Response::Requests(all.map(request_info).collect()));
        }
        Request::Approve { seq, name } => {
            let r = node.store.request(seq)?;
            if r.kind == request_kind::MAILBOX {
                node.store.host_for(r.peer)?;
                node.hosting_changed(r.peer)?;
            } else {
                let name = match name {
                    Some(n) => valid_name(&n)?.to_string(),
                    None => node.store.free_name(&r.name)?,
                };
                // It came from there, so it can be reached there.
                let addrs: Vec<_> = Some(r.addr).filter(|a| !a.is_empty()).into_iter().collect();
                node.store.put_contact(r.peer, &name, &addrs)?;
                node.activate(r.peer);
                node.sync_all();
            }
        }
        Request::Decline { seq } => {
            let r = node.store.request(seq)?;
            if r.state != request_state::WAITING {
                bail!("this request is not waiting");
            }
            node.store.decline(&r)?;
            if r.kind == request_kind::MAILBOX {
                node.hosting_changed(r.peer)?;
            }
        }
        Request::RemoveContact { id } => {
            let id = known(&id)?;
            let stopped = node.store.remove_contact(id)?;
            node.deactivate(id);
            stopped.iter().for_each(|mid| node.discard_part(id, mid));
            node.hosting_changed(id)?;
            node.hosts_changed()?;
            node.sync_all();
        }
        Request::Send { id, text } => {
            let store = || {
                let peer = known(&id)?;
                if is_blank(&clean(&text)) {
                    bail!("the message is empty");
                }
                if text.len() > MAX_TEXT {
                    bail!("the message is too long (maximum {} KiB)", MAX_TEXT / 1024);
                }
                node.store.queue(peer, &text)?;
                node.wake(peer);
                Ok(())
            };
            if let Err(e) = store() {
                let error = format!("{e:#}");
                return Ok(Response::NotSent { id, text, error });
            }
        }
        Request::SendFile {
            id,
            path,
            size,
            sha256,
        } => {
            let id = known(&id)?;
            let name = path.rsplit('/').next().unwrap_or_default().to_string();
            if !path.starts_with('/') || name.is_empty() || size > MAX_SIZE {
                bail!("this file cannot be sent");
            }
            node.store
                .queue_file(id, &path, &FileMeta { name, size, sha256 })?;
            node.wake(id);
        }
        Request::Mailboxes => {
            let using = node.store.mailboxes()?;
            let hosting = node.store.hosting()?;
            return Ok(Response::Mailboxes {
                using: using.into_iter().map(|(h, s)| (h.to_string(), s)).collect(),
                hosting: hosting
                    .into_iter()
                    .map(|(o, n, b)| (o.to_string(), n, b))
                    .collect(),
            });
        }
        Request::UseMailbox { id, on } => {
            let id = known(&id)?;
            if on {
                node.store.use_mailbox(id)?;
            } else if !node.store.set_mailbox_state(id, mailbox_state::LEAVING)? {
                bail!("this contact is not your mailbox");
            }
            node.sync_all();
        }
        Request::HostMailbox { id, on } => {
            let id = known(&id)?;
            if on {
                node.store.host_for(id)?;
            } else if !node.store.unhost(id)? {
                bail!("you do not host a mailbox for this contact");
            }
            node.hosting_changed(id)?;
        }
        Request::Files => {
            let mut files = node.store.files(50)?;
            for (peer, m) in &mut files {
                add_progress(node, peer.parse()?, m);
            }
            return Ok(Response::Files(files));
        }
        Request::AcceptFile { seq } => {
            let (id, _) = node.store.decide_file(seq, true)?;
            node.files_changed(id);
        }
        Request::RejectFile { seq } => {
            let (id, mid) = node.store.decide_file(seq, false)?;
            node.files_changed(id);
            node.discard_part(id, &mid);
        }
        Request::Cancel { id, all } => {
            let id = known(&id)?;
            let n = node.store.cancel(id, all)?;
            if n == 0 {
                bail!("there is no waiting message to cancel");
            }
            node.wake(id);
            let _ = node.changed.send(());
            return Ok(Response::Cancelled(n));
        }
        Request::MarkRead { id, upto } => {
            let id = known(&id)?;
            if node.store.mark_read(id, upto)? == 0 {
                return Ok(Response::Ok);
            }
            node.wake(id);
        }
    }
    let _ = node.changed.send(());
    Ok(Response::Ok)
}

fn valid_name(name: &str) -> Result<&str> {
    let name = name.trim();
    if is_blank(name) || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        bail!("a name must have 1 to {MAX_NAME} characters");
    }
    Ok(name)
}

fn request_info(r: Asked) -> RequestInfo {
    RequestInfo {
        seq: r.seq,
        id: r.peer.to_string(),
        name: r.name,
        addr: r.addr,
        kind: r.kind,
        state: r.state,
        time: r.time,
    }
}

fn add_progress(node: &Node, peer: PeerId, m: &mut Message) {
    if let Some(f) = &mut m.file
        && !m.outgoing
    {
        f.done = match f.state {
            file_state::DONE => f.size,
            file_state::ACCEPTED | file_state::FAILED => node.progress(peer, &f.mid),
            _ => 0,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(valid_name(" Jana N ").unwrap(), "Jana N");
        assert!(valid_name(&"\u{10d}".repeat(MAX_NAME)).is_ok());
        for bad in ["", "  ", "a\nb", "a\x1b", &"x".repeat(MAX_NAME + 1)] {
            assert!(valid_name(bad).is_err(), "{bad:?}");
        }
    }
}
