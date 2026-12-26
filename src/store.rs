use crate::identity::{PeerId, hex};
use crate::ipc::{FileInfo, Message};
use crate::text::{find_words, size};
use anyhow::{Context, Result, anyhow, bail};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

// States of a sent message: 0 = waiting, 1 = delivered, 2 = read.
// Received message: 0 = unread, 1 = read (receipt waiting), 2 = receipt sent or not needed.
// Cancelled: see `ipc::Message`. A sent message with cancelled > 0 always has state 0.

pub struct Contact {
    pub id: PeerId,
    pub name: String,
    pub addrs: Vec<String>,
}

pub struct Outgoing {
    pub mid: String,
    pub ts: i64,
    pub text: String,
    pub cancelled: bool,
    pub file: Option<FileMeta>,
}

/// What a sender says about a file.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FileMeta {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// An accepted file that is not complete yet.
pub struct Download {
    pub mid: String,
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// States of a file on both sides.
pub mod file_state {
    pub const OFFERED: u8 = 0;
    /// Only at the receiver.
    pub const ACCEPTED: u8 = 1;
    pub const DONE: u8 = 2;
    pub const REJECTED: u8 = 3;
    /// The receiver may accept the file again.
    pub const FAILED: u8 = 4;
}

/// Unread messages of one contact.
pub struct Unread {
    pub peer: PeerId,
    pub count: u32,
    pub last_seq: i64,
    /// The last message was cancelled.
    pub cancelled: bool,
    pub text: String,
}

const VERSION: i64 = 7;
/// How long to wait for another process that uses the database.
const BUSY: std::time::Duration = std::time::Duration::from_secs(5);
/// A contact cannot fill the disk: further messages wait at the sender until some are read.
const MAX_UNREAD: u32 = 10_000;

#[path = "store_mail.rs"]
pub mod mail;
#[path = "store_requests.rs"]
pub mod requests;
use requests::{request_kind, request_state};

/// Columns for `message`.
const MESSAGE: &str = "m.seq,m.outgoing,m.text,m.state,
    coalesce(strftime('%Y-%m-%d %H:%M',m.ts,'unixepoch','localtime'),'?'),
    m.cancelled,f.mid,f.name,f.size,f.state,f.detail,m.outgoing AND m.mailed>=2";

/// CROSS JOIN: SQLite keeps this order, so it searches the few unread messages of every contact
/// instead of going through the whole history.
const UNREAD: &str = "SELECT m.peer,count(*),max(m.seq),m.text,m.cancelled
     FROM contacts c CROSS JOIN messages m ON m.peer=c.id AND m.outgoing=0 AND m.state=0
     GROUP BY m.peer HAVING max(m.seq)>?1 ORDER BY max(m.seq)";

/// See `UNREAD` for the CROSS JOIN: there are far fewer files than messages.
fn files_sql() -> String {
    format!(
        "SELECT {MESSAGE}, m.peer FROM files f CROSS JOIN messages m
         ON f.peer=m.peer AND f.outgoing=m.outgoing AND f.mid=m.mid
         ORDER BY m.seq DESC LIMIT ?1"
    )
}

fn history_sql() -> String {
    format!(
        "SELECT {MESSAGE} FROM messages m LEFT JOIN files f
         ON f.peer=m.peer AND f.outgoing=m.outgoing AND f.mid=m.mid
         WHERE m.peer=?1 AND m.seq<?3 ORDER BY m.seq DESC LIMIT ?2"
    )
}

fn message(r: &Row) -> rusqlite::Result<Message> {
    Ok(Message {
        seq: r.get(0)?,
        outgoing: r.get(1)?,
        text: r.get(2)?,
        state: r.get(3)?,
        time: r.get(4)?,
        cancelled: r.get(5)?,
        in_mailbox: r.get(11)?,
        file: match r.get::<_, Option<String>>(6)? {
            None => None,
            Some(mid) => Some(FileInfo {
                mid,
                name: r.get(7)?,
                size: r.get::<_, i64>(8)? as u64,
                state: r.get(9)?,
                detail: r.get(10)?,
                done: 0,
            }),
        },
    })
}

fn file_text(f: &FileMeta) -> String {
    format!("File: {} ({})", f.name, size(f.size))
}

pub struct Store(Mutex<Connection>);

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        // SQLite gives its -wal and -shm files the same permissions.
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        for suffix in ["", "-wal", "-shm"] {
            let mut p = path.as_os_str().to_owned();
            p.push(suffix);
            match std::fs::set_permissions(&p, Permissions::from_mode(0o600)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        Self::init(Connection::open(path)?)
    }

    /// Lets tests of other modules simulate problems.
    #[cfg(test)]
    pub fn run_sql(&self, sql: &str) {
        self.db().execute_batch(sql).unwrap();
    }

    #[cfg(test)]
    pub fn memory() -> Self {
        Self::init(Connection::open_in_memory().unwrap()).unwrap()
    }

    /// Fails if this version is too old for the database. Changes nothing.
    pub fn check_version(path: &Path) -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        let c = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        c.busy_timeout(BUSY)?;
        let v: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if v > VERSION {
            bail!("the database is from a newer version of chatum");
        }
        Ok(())
    }

    /// For export: works with and without a running daemon and changes nothing.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        if !path.exists() {
            bail!("there is no history yet");
        }
        let c = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        c.busy_timeout(BUSY)?;
        let v: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if v != VERSION {
            bail!("the database is from another version of chatum; start the new chatumd first");
        }
        Ok(Self(Mutex::new(c)))
    }

    fn init(c: Connection) -> Result<Self> {
        c.busy_timeout(BUSY)?;
        // FULL: acknowledge only what is really on disk.
        c.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
             PRAGMA cache_size=-512; PRAGMA secure_delete=ON;",
        )?;
        let v: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if v > VERSION {
            bail!("the database is from a newer version of chatum");
        }
        if v < 1 {
            c.execute_batch(
                "BEGIN;
                 CREATE TABLE contacts(id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
                     addrs TEXT NOT NULL);
                 CREATE TABLE messages(seq INTEGER PRIMARY KEY AUTOINCREMENT, peer TEXT NOT NULL,
                     mid TEXT NOT NULL, outgoing INTEGER NOT NULL, ts INTEGER NOT NULL,
                     text TEXT NOT NULL, state INTEGER NOT NULL DEFAULT 0,
                     UNIQUE(peer, outgoing, mid));
                 CREATE INDEX messages_open ON messages(peer, outgoing, state, seq);
                 PRAGMA user_version=1;
                 COMMIT;",
            )?;
        }
        if v < 2 {
            c.execute_batch(
                "BEGIN;
                 ALTER TABLE messages ADD COLUMN cancelled INTEGER NOT NULL DEFAULT 0;
                 CREATE INDEX messages_queue ON messages(peer, seq)
                     WHERE outgoing=1 AND state=0 AND cancelled<2;
                 CREATE INDEX messages_peer ON messages(peer, seq);
                 PRAGMA user_version=2;
                 COMMIT;",
            )?;
        }
        if v < 3 {
            // told: the sender knows the result.
            c.execute_batch(
                "BEGIN;
                 ALTER TABLE contacts ADD COLUMN verified INTEGER NOT NULL DEFAULT 0;
                 CREATE TABLE files(peer TEXT NOT NULL, outgoing INTEGER NOT NULL,
                     mid TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL,
                     sha256 TEXT NOT NULL, path TEXT NOT NULL DEFAULT '',
                     state INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '',
                     told INTEGER NOT NULL DEFAULT 1,
                     PRIMARY KEY(peer, outgoing, mid)) WITHOUT ROWID;
                 CREATE INDEX files_open ON files(peer, state) WHERE outgoing=0 AND state=1;
                 CREATE INDEX files_told ON files(peer) WHERE outgoing=0 AND told=0;
                 PRAGMA user_version=3;
                 COMMIT;",
            )?;
        }
        if v < 4 {
            // messages.mailed, sent: 1 = parcel made, 2 = parcel on a host, 3 = cancellation made;
            // received (bits): 1 = came by mail, 2 = confirmed, 4 = read receipt made.
            c.execute_batch(
                "BEGIN;
                 ALTER TABLE messages ADD COLUMN mailed INTEGER NOT NULL DEFAULT 0;
                 CREATE INDEX messages_owed ON messages(peer) WHERE outgoing=0 AND mailed&3=1;
                 CREATE INDEX messages_mailed ON messages(peer) WHERE outgoing=1 AND mailed>=2;
                 CREATE TABLE mailboxes(host TEXT PRIMARY KEY, state INTEGER NOT NULL);
                 CREATE TABLE hosting(owner TEXT PRIMARY KEY);
                 CREATE TABLE guests(owner TEXT NOT NULL, guest TEXT NOT NULL,
                     PRIMARY KEY(owner, guest)) WITHOUT ROWID;
                 CREATE TABLE held(seq INTEGER PRIMARY KEY AUTOINCREMENT, box TEXT NOT NULL,
                     sender TEXT NOT NULL, receiver TEXT NOT NULL, id TEXT NOT NULL,
                     ts INTEGER NOT NULL, blob BLOB NOT NULL, UNIQUE(sender, receiver, id));
                 CREATE INDEX held_receiver ON held(receiver, seq);
                 CREATE INDEX held_box ON held(box);
                 CREATE TABLE routes(peer TEXT NOT NULL, host TEXT NOT NULL, addrs TEXT NOT NULL,
                     PRIMARY KEY(peer, host));
                 CREATE TABLE chains_out(peer TEXT PRIMARY KEY, epoch BLOB NOT NULL,
                     chain BLOB NOT NULL, next INTEGER NOT NULL);
                 CREATE TABLE chains_in(peer TEXT NOT NULL, epoch BLOB NOT NULL,
                     chain BLOB NOT NULL, next INTEGER NOT NULL, created INTEGER NOT NULL,
                     PRIMARY KEY(peer, epoch));
                 CREATE TABLE skipped(peer TEXT NOT NULL, epoch BLOB NOT NULL, idx INTEGER NOT NULL,
                     key BLOB NOT NULL, PRIMARY KEY(peer, epoch, idx)) WITHOUT ROWID;
                 CREATE TABLE parcels(seq INTEGER PRIMARY KEY AUTOINCREMENT, peer TEXT NOT NULL,
                     id TEXT NOT NULL, supersedes TEXT, receipt INTEGER NOT NULL,
                     ts INTEGER NOT NULL, blob BLOB NOT NULL);
                 CREATE INDEX parcels_peer ON parcels(peer, seq);
                 CREATE TABLE parcels_sent(parcel INTEGER NOT NULL, host TEXT NOT NULL,
                     PRIMARY KEY(parcel, host)) WITHOUT ROWID;
                 PRAGMA user_version=4;
                 COMMIT;",
            )?;
        }
        if v < 5 {
            // chains_in.known: when the peer confirmed that it has the secret.
            c.execute_batch(
                "BEGIN;
                 ALTER TABLE chains_in ADD COLUMN known INTEGER NOT NULL DEFAULT 0;
                 PRAGMA user_version=5;
                 COMMIT;",
            )?;
        }
        if v < 6 {
            // kind and state: see `requests`.
            c.execute_batch(
                "BEGIN;
                 ALTER TABLE contacts DROP COLUMN verified;
                 CREATE TABLE requests(seq INTEGER PRIMARY KEY AUTOINCREMENT, peer TEXT NOT NULL,
                     kind INTEGER NOT NULL, name TEXT NOT NULL, addr TEXT NOT NULL,
                     state INTEGER NOT NULL, ts INTEGER NOT NULL, UNIQUE(peer, kind));
                 PRAGMA user_version=6;
                 COMMIT;",
            )?;
        }
        if v < 7 {
            // Contacts removed by older versions must not come back as requests (state 2).
            c.execute_batch(
                "BEGIN;
                 INSERT OR IGNORE INTO requests(peer,kind,name,addr,state,ts)
                     SELECT DISTINCT peer,0,substr(peer,1,8),'',2,unixepoch() FROM messages
                     WHERE peer NOT IN (SELECT id FROM contacts);
                 PRAGMA user_version=7;
                 COMMIT;",
            )?;
        }
        // Covers the counting for every new parcel. Without a new version of the database: it changes
        // nothing for older programs.
        c.execute_batch(
            "DROP INDEX IF EXISTS held_box;
             CREATE INDEX IF NOT EXISTS held_size ON held(box, sender, length(blob));",
        )?;
        Ok(Self(Mutex::new(c)))
    }

    /// A consistent copy, also while the daemon is running. `to` must be an empty file.
    pub fn snapshot(&self, to: &Path) -> Result<()> {
        let to = to.to_str().context("the path is not valid UTF-8")?;
        self.db().execute("VACUUM INTO ?1", [to])?;
        // Mailbox keys must be forgotten after use, so a backup must not keep them. Parcels are
        // only copies.
        Connection::open(to)?.execute_batch(
            "DELETE FROM chains_out; DELETE FROM chains_in; DELETE FROM skipped;
             DELETE FROM parcels; DELETE FROM parcels_sent; DELETE FROM held;
             UPDATE messages SET mailed=0 WHERE outgoing=1 AND mailed=1;
             VACUUM;",
        )?;
        Ok(())
    }

    /// Checks a database from a backup.
    pub fn check(path: &Path) -> Result<()> {
        let c = Connection::open(path)?;
        let ok: String = c.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        let v: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if ok != "ok" || v == 0 {
            bail!("the database in the backup is damaged");
        }
        if v > VERSION {
            bail!("the backup is from a newer version of chatum");
        }
        Ok(())
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn contacts(&self) -> Result<Vec<Contact>> {
        let db = self.db();
        let mut st = db.prepare_cached("SELECT id,name,addrs FROM contacts ORDER BY name")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        rows.map(|r| {
            let (id, name, addrs) = r?;
            Ok(Contact {
                id: id.parse()?,
                name,
                addrs: serde_json::from_str(&addrs)?,
            })
        })
        .collect()
    }

    pub fn addrs(&self, id: PeerId) -> Result<Vec<String>> {
        let s: Option<String> = self
            .db()
            .query_row(
                "SELECT addrs FROM contacts WHERE id=?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(s.map(|s| serde_json::from_str(&s))
            .transpose()?
            .unwrap_or_default())
    }

    /// Adds a contact; for a known ID changes the name and addresses.
    pub fn put_contact(&self, id: PeerId, name: &str, addrs: &[String]) -> Result<()> {
        let db = self.db();
        let taken: Option<String> = db
            .query_row("SELECT id FROM contacts WHERE name=?1", [name], |r| {
                r.get(0)
            })
            .optional()?;
        if taken.is_some_and(|t| t != id.to_string()) {
            bail!("the name \"{name}\" is already used by another contact");
        }
        db.execute(
            "INSERT INTO contacts(id,name,addrs) VALUES(?1,?2,?3)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, addrs=excluded.addrs",
            params![id.to_string(), name, serde_json::to_string(addrs)?],
        )?;
        requests::forget(&db, id, request_kind::CONTACT)
    }

    /// Returns the running downloads, which are stopped.
    pub fn remove_contact(&self, id: PeerId) -> Result<Vec<String>> {
        // Waiting messages must not go out unexpectedly if the contact is added again.
        self.cancel(id, true)?;
        let mut db = self.db();
        let tx = db.transaction()?;
        // Otherwise the removed contact would ask again at once.
        let old: Option<(String, String)> = tx
            .query_row(
                "SELECT name, coalesce(addrs->>0,'') FROM contacts WHERE id=?1",
                [id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((name, addr)) = old {
            let kind = request_kind::CONTACT;
            requests::answer(&tx, id, kind, &name, &addr, request_state::REMOVED)?;
        }
        requests::forget(&tx, id, request_kind::MAILBOX)?;
        let id = id.to_string();
        let stopped = tx
            .prepare(
                "UPDATE files SET state=4, detail='the contact was removed', told=1
                 WHERE peer=?1 AND outgoing=0 AND state IN (1,4) RETURNING mid",
            )?
            .query_map([&id], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        tx.execute("DELETE FROM contacts WHERE id=?1", [&id])?;
        for sql in [
            "DELETE FROM mailboxes WHERE host=?1",
            "DELETE FROM hosting WHERE owner=?1",
            "DELETE FROM guests WHERE owner=?1",
            "DELETE FROM held WHERE box=?1",
            "DELETE FROM routes WHERE peer=?1",
            "DELETE FROM chains_out WHERE peer=?1",
            "DELETE FROM chains_in WHERE peer=?1",
            "DELETE FROM skipped WHERE peer=?1",
            "DELETE FROM parcels WHERE peer=?1",
        ] {
            tx.execute(sql, [&id])?;
        }
        tx.commit()?;
        Ok(stopped)
    }

    pub fn queue(&self, peer: PeerId, text: &str) -> Result<()> {
        self.queue_with(peer, text, None)
    }

    /// Queues the offer of the file at `path`.
    pub fn queue_file(&self, peer: PeerId, path: &str, f: &FileMeta) -> Result<()> {
        self.queue_with(peer, &file_text(f), Some((path, f)))
    }

    fn queue_with(&self, peer: PeerId, text: &str, file: Option<(&str, &FileMeta)>) -> Result<()> {
        let mut mid = [0u8; 16];
        SystemRandom::new()
            .fill(&mut mid)
            .map_err(|_| anyhow!("random generator failed"))?;
        let (peer, mid) = (peer.to_string(), hex(&mid));
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute(
            "INSERT INTO messages(peer,mid,outgoing,ts,text) VALUES(?1,?2,1,unixepoch(),?3)",
            params![peer, mid, text],
        )?;
        if let Some((path, f)) = file {
            tx.execute(
                "INSERT INTO files(peer,outgoing,mid,name,size,sha256,path)
                 VALUES(?1,1,?2,?3,?4,?5,?6)",
                params![peer, mid, f.name, f.size as i64, f.sha256, path],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The oldest message to send or cancellation to announce.
    pub fn next_outgoing(&self, peer: PeerId) -> Result<Option<Outgoing>> {
        Ok(self
            .db()
            .prepare_cached(
                "SELECT m.mid,m.ts,m.text,m.cancelled,f.name,f.size,f.sha256 FROM messages m
                 LEFT JOIN files f ON f.peer=m.peer AND f.outgoing=m.outgoing AND f.mid=m.mid
                 WHERE m.peer=?1 AND m.outgoing=1 AND m.state=0 AND m.cancelled<2
                 ORDER BY m.seq LIMIT 1",
            )?
            .query_row([peer.to_string()], |r| {
                Ok(Outgoing {
                    mid: r.get(0)?,
                    ts: r.get(1)?,
                    text: r.get(2)?,
                    cancelled: r.get(3)?,
                    file: match r.get::<_, Option<String>>(4)? {
                        None => None,
                        Some(name) => Some(FileMeta {
                            name,
                            size: r.get::<_, i64>(5)? as u64,
                            sha256: r.get(6)?,
                        }),
                    },
                })
            })
            .optional()?)
    }

    /// The peer has stored the message. If it was cancelled meanwhile, the cancellation follows.
    pub fn delivered(&self, peer: PeerId, mid: &str) -> Result<()> {
        self.db().execute(
            "UPDATE messages SET state=1
             WHERE peer=?1 AND outgoing=1 AND mid=?2 AND state=0 AND cancelled=0",
            params![peer.to_string(), mid],
        )?;
        Ok(())
    }

    /// The peer has read the messages. This beats a cancellation that came too late.
    pub fn read_by_peer(&self, peer: PeerId, mids: &[String]) -> Result<usize> {
        self.each(
            "UPDATE messages SET state=2, cancelled=0
             WHERE peer=?1 AND outgoing=1 AND mid=?2 AND state<2",
            peer,
            mids,
        )
    }

    pub fn receipts_sent(&self, peer: PeerId, mids: &[String]) -> Result<usize> {
        self.each(
            "UPDATE messages SET state=2 WHERE peer=?1 AND outgoing=0 AND mid=?2 AND state=1",
            peer,
            mids,
        )
    }

    fn each(&self, sql: &str, peer: PeerId, mids: &[String]) -> Result<usize> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let mut n = 0;
        for m in mids {
            n += tx
                .prepare_cached(sql)?
                .execute(params![peer.to_string(), m])?;
        }
        tx.commit()?;
        Ok(n)
    }

    /// Cancels the last waiting message or all of them; returns how many.
    pub fn cancel(&self, peer: PeerId, all: bool) -> Result<usize> {
        Ok(self.db().execute(
            "UPDATE messages SET cancelled=1 WHERE seq IN (SELECT seq FROM messages
             WHERE peer=?1 AND outgoing=1 AND state=0 AND cancelled=0 ORDER BY seq DESC LIMIT ?2)",
            params![peer.to_string(), if all { -1 } else { 1 }],
        )?)
    }

    pub fn cancel_sent(&self, peer: PeerId, mid: &str) -> Result<()> {
        self.db().execute(
            "UPDATE messages SET cancelled=2 WHERE peer=?1 AND outgoing=1 AND mid=?2 AND cancelled=1",
            params![peer.to_string(), mid],
        )?;
        Ok(())
    }

    /// The sender cancelled a message. An unread copy (its ack was lost) is withdrawn, a read one
    /// stays and the sender learns about it from the read receipt.
    pub fn receive_cancel(&self, peer: PeerId, mid: &str, ts: i64) -> Result<bool> {
        self.check_quota(peer, mid)?;
        let mut db = self.db();
        let tx = db.transaction()?;
        let n = tx.execute(
            "INSERT INTO messages(peer,mid,outgoing,ts,text,cancelled) VALUES(?1,?2,0,?3,'',1)
             ON CONFLICT(peer,outgoing,mid) DO UPDATE SET text='', cancelled=1
                 WHERE state=0 AND cancelled=0",
            params![peer.to_string(), mid, ts],
        )?;
        if n > 0 {
            tx.execute(
                "DELETE FROM files WHERE peer=?1 AND outgoing=0 AND mid=?2",
                params![peer.to_string(), mid],
            )?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Writes contacts and the whole history, including removed contacts, as JSON.
    pub fn export(&self, me: PeerId, out: &mut impl Write) -> Result<usize> {
        let contacts = self.contacts()?;
        let db = self.db();
        write!(out, "{{\n\"my_id\": \"{me}\",\n\"contacts\": ")?;
        let list: Vec<_> = contacts
            .iter()
            .map(|c| json!({"id": c.id.to_string(), "name": c.name, "addresses": c.addrs}))
            .collect();
        serde_json::to_writer(&mut *out, &list)?;
        write!(out, ",\n\"messages\": [")?;
        let mut st = db.prepare(
            "SELECT m.peer,c.name,m.mid,m.outgoing,m.text,m.state,m.cancelled,m.ts,
                    strftime('%Y-%m-%dT%H:%M:%SZ',m.ts,'unixepoch'),
                    f.name,f.size,f.sha256,f.state,f.detail
             FROM messages m LEFT JOIN contacts c ON c.id=m.peer
             LEFT JOIN files f ON f.peer=m.peer AND f.outgoing=m.outgoing AND f.mid=m.mid
             ORDER BY m.seq",
        )?;
        let mut rows = st.query([])?;
        let mut n = 0;
        while let Some(r) = rows.next()? {
            let (sent, state, cancelled): (bool, u8, u8) = (r.get(3)?, r.get(5)?, r.get(6)?);
            let status = match (sent, state, cancelled) {
                (_, _, 1..) => "cancelled",
                (true, 0, _) => "waiting",
                (true, 1, _) => "delivered",
                (false, 0, _) => "unread",
                _ => "read",
            };
            let file = match r.get::<_, Option<String>>(9)? {
                None => None,
                Some(name) => Some(json!({
                    "name": name,
                    "size": r.get::<_, i64>(10)?,
                    "sha256": r.get::<_, String>(11)?,
                    "status": match r.get(12)? {
                        file_state::OFFERED => "offered",
                        file_state::ACCEPTED => "receiving",
                        file_state::DONE => "received",
                        file_state::REJECTED => "rejected",
                        _ => "failed",
                    },
                    "detail": r.get::<_, String>(13)?,
                })),
            };
            let m = json!({
                "file": file,
                "contact_id": r.get::<_, String>(0)?,
                "contact_name": r.get::<_, Option<String>>(1)?,
                "message_id": r.get::<_, String>(2)?,
                "direction": if sent { "sent" } else { "received" },
                "text": r.get::<_, String>(4)?,
                "status": status,
                "timestamp": r.get::<_, i64>(7)?,
                "time_utc": r.get::<_, Option<String>>(8)?,
            });
            out.write_all(if n == 0 { b"\n" } else { b",\n" })?;
            serde_json::to_writer(&mut *out, &m)?;
            n += 1;
        }
        out.write_all(b"\n]\n}\n")?;
        Ok(n)
    }

    /// Stores a received message. Ignores a repeated delivery of the same ID (returns false).
    pub fn receive(&self, peer: PeerId, mid: &str, ts: i64, text: &str) -> Result<bool> {
        self.check_quota(peer, mid)?;
        Ok(self.db().execute(
            "INSERT INTO messages(peer,mid,outgoing,ts,text) VALUES(?1,?2,0,?3,?4)
             ON CONFLICT(peer,outgoing,mid) DO NOTHING",
            params![peer.to_string(), mid, ts, text],
        )? > 0)
    }

    /// Stores a file offer. Ignores a repeated or already cancelled one (returns false).
    pub fn receive_file(&self, peer: PeerId, mid: &str, ts: i64, f: &FileMeta) -> Result<bool> {
        self.check_quota(peer, mid)?;
        let mut db = self.db();
        let tx = db.transaction()?;
        let peer = peer.to_string();
        let n = tx.execute(
            "INSERT INTO messages(peer,mid,outgoing,ts,text) VALUES(?1,?2,0,?3,?4)
             ON CONFLICT(peer,outgoing,mid) DO NOTHING",
            params![peer, mid, ts, file_text(f)],
        )?;
        if n > 0 {
            tx.execute(
                "INSERT INTO files(peer,outgoing,mid,name,size,sha256) VALUES(?1,0,?2,?3,?4,?5)",
                params![peer, mid, f.name, f.size as i64, f.sha256],
            )?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// The user's decision about a received offer, which also counts as reading it.
    pub fn decide_file(&self, seq: i64, accept: bool) -> Result<(PeerId, String)> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let found: Option<(String, String, u8)> = tx
            .query_row(
                "SELECT m.peer,m.mid,f.state FROM messages m
                 JOIN files f ON f.peer=m.peer AND f.outgoing=0 AND f.mid=m.mid
                 JOIN contacts c ON c.id=m.peer
                 WHERE m.seq=?1 AND m.outgoing=0 AND m.cancelled=0",
                [seq],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((peer, mid, state)) = found else {
            bail!("there is no received file #{seq}");
        };
        use file_state::*;
        match state {
            DONE => bail!("file #{seq} has already been received"),
            REJECTED => bail!("file #{seq} has already been rejected"),
            ACCEPTED if accept => bail!("file #{seq} is already being received"),
            _ => {}
        }
        // An accepted file has no result yet, so there is nothing to tell the sender.
        tx.execute(
            "UPDATE files SET state=?3, told=?4, detail=''
             WHERE peer=?1 AND outgoing=0 AND mid=?2",
            params![peer, mid, if accept { ACCEPTED } else { REJECTED }, accept],
        )?;
        tx.execute(
            "UPDATE messages SET state=1 WHERE seq=?1 AND state=0",
            [seq],
        )?;
        tx.commit()?;
        Ok((peer.parse()?, mid))
    }

    pub fn next_download(&self, peer: PeerId) -> Result<Option<Download>> {
        Ok(self
            .db()
            .prepare_cached(
                "SELECT f.mid,f.name,f.size,f.sha256 FROM files f
                 JOIN messages m ON m.peer=f.peer AND m.outgoing=0 AND m.mid=f.mid
                 WHERE f.peer=?1 AND f.outgoing=0 AND f.state=1 ORDER BY m.seq LIMIT 1",
            )?
            .query_row([peer.to_string()], |r| {
                Ok(Download {
                    mid: r.get(0)?,
                    name: r.get(1)?,
                    size: r.get::<_, i64>(2)? as u64,
                    sha256: r.get(3)?,
                })
            })
            .optional()?)
    }

    pub fn file_finished(&self, peer: PeerId, mid: &str, state: u8, detail: &str) -> Result<()> {
        self.db().execute(
            "UPDATE files SET state=?3, detail=?4, told=0
             WHERE peer=?1 AND outgoing=0 AND mid=?2 AND state=1",
            params![peer.to_string(), mid, state, detail],
        )?;
        Ok(())
    }

    /// A result the sender does not know yet.
    pub fn next_result(&self, peer: PeerId) -> Result<Option<(String, u8)>> {
        Ok(self
            .db()
            .prepare_cached(
                "SELECT mid,state FROM files WHERE peer=?1 AND outgoing=0 AND told=0 LIMIT 1",
            )?
            .query_row([peer.to_string()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?)
    }

    pub fn result_told(&self, peer: PeerId, mid: &str, state: u8) -> Result<()> {
        self.db().execute(
            "UPDATE files SET told=1 WHERE peer=?1 AND outgoing=0 AND mid=?2 AND state=?3",
            params![peer.to_string(), mid, state],
        )?;
        Ok(())
    }

    /// The receiver of our file reports the result.
    pub fn result_from_peer(&self, peer: PeerId, mid: &str, state: u8) -> Result<bool> {
        Ok(self.db().execute(
            "UPDATE files SET state=?3 WHERE peer=?1 AND outgoing=1 AND mid=?2 AND state IN (0,4)",
            params![peer.to_string(), mid, state],
        )? > 0)
    }

    /// Path and size of a file this contact may download.
    pub fn offered_file(&self, peer: PeerId, mid: &str) -> Result<Option<(String, u64)>> {
        Ok(self
            .db()
            .query_row(
                "SELECT f.path,f.size FROM files f
                 JOIN messages m ON m.peer=f.peer AND m.outgoing=1 AND m.mid=f.mid
                 WHERE f.peer=?1 AND f.outgoing=1 AND f.mid=?2 AND f.state IN (0,4)
                     AND m.cancelled=0",
                params![peer.to_string(), mid],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)),
            )
            .optional()?)
    }

    /// The last file messages of all contacts, the newest last.
    pub fn files(&self, limit: u32) -> Result<Vec<(String, Message)>> {
        let db = self.db();
        let mut st = db.prepare_cached(&files_sql())?;
        let mut v: Vec<_> = st
            .query_map([limit], |r| Ok((r.get(12)?, message(r)?)))?
            .collect::<Result<_, _>>()?;
        v.reverse();
        Ok(v)
    }

    fn check_quota(&self, peer: PeerId, mid: &str) -> Result<()> {
        if self.unread(peer)? >= MAX_UNREAD {
            let known: bool = self.db().query_row(
                "SELECT EXISTS(SELECT 1 FROM messages WHERE peer=?1 AND outgoing=0 AND mid=?2)",
                params![peer.to_string(), mid],
                |r| r.get(0),
            )?;
            if !known {
                bail!("too many unread messages");
            }
        }
        Ok(())
    }

    pub fn mark_read(&self, peer: PeerId, upto: i64) -> Result<usize> {
        Ok(self.db().execute(
            "UPDATE messages SET state=CASE WHEN cancelled THEN 2 ELSE 1 END
             WHERE peer=?1 AND outgoing=0 AND state=0 AND seq<=?2",
            params![peer.to_string(), upto],
        )?)
    }

    pub fn pending_receipts(&self, peer: PeerId) -> Result<Vec<String>> {
        let db = self.db();
        let mut st = db.prepare_cached(
            "SELECT mid FROM messages WHERE peer=?1 AND outgoing=0 AND state=1 ORDER BY seq LIMIT 200",
        )?;
        let v = st
            .query_map([peer.to_string()], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        Ok(v)
    }

    pub fn unread(&self, peer: PeerId) -> Result<u32> {
        Ok(self.db().query_row(
            "SELECT count(*) FROM messages WHERE peer=?1 AND outgoing=0 AND state=0",
            [peer.to_string()],
            |r| r.get(0),
        )?)
    }

    /// Contacts with something unread after `seq`; `text` is from the last message.
    pub fn unread_after(&self, seq: i64) -> Result<Vec<Unread>> {
        let db = self.db();
        // With max() SQLite guarantees that text comes from the row with the largest seq.
        let mut st = db.prepare_cached(UNREAD)?;
        let rows = st.query_map([seq], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
            ))
        })?;
        rows.map(|r| {
            let (peer, count, last_seq, text, cancelled) = r?;
            Ok(Unread {
                peer: peer.parse()?,
                count,
                last_seq,
                text,
                cancelled,
            })
        })
        .collect()
    }

    /// The last `limit` messages with all these words, the newest first, with their contacts.
    pub fn search(&self, words: &[String], limit: usize) -> Result<Vec<(String, Message)>> {
        let sql = format!(
            "SELECT {MESSAGE}, m.peer FROM messages m LEFT JOIN files f
             ON f.peer=m.peer AND f.outgoing=m.outgoing AND f.mid=m.mid
             WHERE m.seq<?1 ORDER BY m.seq DESC LIMIT 500"
        );
        let (mut found, mut before) = (vec![], i64::MAX);
        loop {
            // In parts: a long reading would keep the daemon from emptying its log.
            let part: Vec<(String, Message)> = self
                .db()
                .prepare_cached(&sql)?
                .query_map([before], |r| Ok((r.get(12)?, message(r)?)))?
                .collect::<Result<_, _>>()?;
            let Some((_, last)) = part.last() else {
                return Ok(found);
            };
            before = last.seq;
            for m in part {
                if find_words(&m.1.text, words).is_some() {
                    found.push(m);
                    if found.len() == limit {
                        return Ok(found);
                    }
                }
            }
        }
    }

    /// The number of the message that follows `n` messages after `seq`; None if there is none.
    pub fn later(&self, peer: PeerId, seq: i64, n: usize) -> Result<Option<i64>> {
        Ok(self
            .db()
            .prepare_cached(
                "SELECT seq FROM messages WHERE peer=?1 AND seq>?2 ORDER BY seq LIMIT 1 OFFSET ?3",
            )?
            .query_row(params![peer.to_string(), seq, n as i64], |r| r.get(0))
            .optional()?)
    }

    pub fn history(&self, peer: PeerId, limit: u32) -> Result<Vec<Message>> {
        self.history_before(peer, None, limit)
    }

    /// The last `limit` messages, or the last ones older than `before`, in order.
    pub fn history_before(
        &self,
        peer: PeerId,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let db = self.db();
        let mut st = db.prepare_cached(&history_sql())?;
        let mut v: Vec<Message> = st
            .query_map(
                params![peer.to_string(), limit, before.unwrap_or(i64::MAX)],
                message,
            )?
            .collect::<Result<_, _>>()?;
        v.reverse();
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const P: PeerId = PeerId([1; 32]);
    fn store() -> Store {
        Store::init(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn next(s: &Store) -> Outgoing {
        s.next_outgoing(P).unwrap().unwrap()
    }

    #[test]
    fn queue_order_and_states() {
        let s = store();
        s.queue(P, "a").unwrap();
        s.queue(P, "b").unwrap();
        let a = next(&s);
        assert_eq!(a.text, "a");
        // A read receipt may overtake the delivery ack; the state must not go back.
        s.read_by_peer(P, std::slice::from_ref(&a.mid)).unwrap();
        s.delivered(P, &a.mid).unwrap();
        assert_eq!(next(&s).text, "b");
        assert_eq!(s.history(P, 10).unwrap()[0].state, 2);
    }

    #[test]
    fn cancel_before_delivery() {
        let s = store();
        s.queue(P, "a").unwrap();
        s.queue(P, "b").unwrap();
        assert_eq!(s.cancel(P, false).unwrap(), 1);
        let a = next(&s);
        assert!(!a.cancelled);
        s.delivered(P, &a.mid).unwrap();
        let b = next(&s);
        assert!(b.cancelled);
        assert_eq!(s.cancel(P, true).unwrap(), 0);
        s.cancel_sent(P, &b.mid).unwrap();
        assert!(s.next_outgoing(P).unwrap().is_none());
    }

    #[test]
    fn cancel_racing_with_delivery_and_reading() {
        let s = store();
        s.queue(P, "a").unwrap();
        let a = next(&s);
        s.cancel(P, false).unwrap();
        s.delivered(P, &a.mid).unwrap();
        assert!(next(&s).cancelled, "the cancellation must still be sent");
        s.read_by_peer(P, std::slice::from_ref(&a.mid)).unwrap();
        s.cancel_sent(P, &a.mid).unwrap();
        let m = &s.history(P, 1).unwrap()[0];
        assert_eq!(
            (m.state, m.cancelled),
            (2, 0),
            "a read message is not cancelled"
        );
    }

    #[test]
    fn receiving_cancellations() {
        let s = store();
        // Never delivered: a placeholder; a late copy of the message is ignored.
        assert!(s.receive_cancel(P, "m1", 0).unwrap());
        assert!(!s.receive_cancel(P, "m1", 0).unwrap());
        assert!(!s.receive(P, "m1", 0, "late").unwrap());
        // Delivered but unread: withdrawn.
        s.receive(P, "m2", 0, "x").unwrap();
        assert!(s.receive_cancel(P, "m2", 0).unwrap());
        assert_eq!(s.unread(P).unwrap(), 2);
        s.mark_read(P, i64::MAX).unwrap();
        assert!(s.pending_receipts(P).unwrap().is_empty());
        // Already read: stays.
        s.receive(P, "m3", 0, "y").unwrap();
        s.mark_read(P, i64::MAX).unwrap();
        assert!(!s.receive_cancel(P, "m3", 0).unwrap());
        let h = s.history(P, 10).unwrap();
        let v: Vec<_> = h.iter().map(|m| (m.text.as_str(), m.cancelled)).collect();
        assert_eq!(v, [("", 1), ("", 1), ("y", 0)]);
    }

    #[test]
    fn migration_keeps_history() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE contacts(id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, addrs TEXT NOT NULL);
             CREATE TABLE messages(seq INTEGER PRIMARY KEY AUTOINCREMENT, peer TEXT NOT NULL,
                 mid TEXT NOT NULL, outgoing INTEGER NOT NULL, ts INTEGER NOT NULL,
                 text TEXT NOT NULL, state INTEGER NOT NULL DEFAULT 0, UNIQUE(peer, outgoing, mid));
             CREATE INDEX messages_open ON messages(peer, outgoing, state, seq);
             PRAGMA user_version=1;",
        )
        .unwrap();
        c.execute(
            "INSERT INTO messages(peer,mid,outgoing,ts,text) VALUES(?1,'m',1,0,'old')",
            [P.to_string()],
        )
        .unwrap();
        let s = Store::init(c).unwrap();
        assert_eq!(next(&s).text, "old");
        // This contact was removed before there were requests.
        let asked = s.ask_contact(P, "x", "10.0.0.1:5".parse().unwrap());
        assert_eq!(asked.unwrap(), Some((request_state::REMOVED, false)));
    }

    #[test]
    fn duplicates_and_receipts() {
        let s = store();
        s.put_contact(P, "p", &[]).unwrap();
        assert!(s.receive(P, "m1", 0, "x").unwrap());
        assert!(!s.receive(P, "m1", 0, "x").unwrap());
        assert_eq!(s.unread(P).unwrap(), 1);
        s.receive(P, "m2", 0, "y").unwrap();
        let u = s.unread_after(0).unwrap();
        assert_eq!((u.len(), u[0].count, u[0].text.as_str()), (1, 2, "y"));
        assert!(s.unread_after(u[0].last_seq).unwrap().is_empty());
        let seq = s.history(P, 10).unwrap()[0].seq;
        assert_eq!(s.mark_read(P, seq).unwrap(), 1);
        assert_eq!(s.unread(P).unwrap(), 1);
        assert_eq!(s.pending_receipts(P).unwrap(), ["m1"]);
        s.receipts_sent(P, &["m1".into()]).unwrap();
        assert!(s.pending_receipts(P).unwrap().is_empty());
    }

    #[test]
    fn history_pages() {
        let s = store();
        for i in 0..25 {
            s.receive(P, &i.to_string(), 0, &i.to_string()).unwrap();
            s.receive(PeerId([2; 32]), &i.to_string(), 0, "other")
                .unwrap();
        }
        let (mut before, mut all) = (None, vec![]);
        loop {
            let mut page = s.history_before(P, before, 10).unwrap();
            let Some(first) = page.first() else { break };
            before = Some(first.seq);
            page.append(&mut all);
            all = page;
        }
        let texts: Vec<_> = all.iter().map(|m| m.text.clone()).collect();
        assert_eq!(texts, (0..25).map(|i| i.to_string()).collect::<Vec<_>>());
    }

    #[test]
    fn contact_cannot_fill_the_disk() {
        let s = store();
        for i in 0..MAX_UNREAD {
            s.receive(P, &i.to_string(), 0, "x").unwrap();
        }
        assert!(s.receive(P, "new", 0, "x").is_err());
        assert!(s.receive_cancel(P, "new", 0).is_err());
        // Repeated deliveries and other contacts still work.
        assert!(!s.receive(P, "1", 0, "x").unwrap());
        assert!(s.receive(PeerId([2; 32]), "new", 0, "x").unwrap());
        s.mark_read(P, i64::MAX).unwrap();
        assert!(s.receive(P, "new", 0, "x").unwrap());
    }

    #[test]
    fn peer_cannot_touch_foreign_messages() {
        let s = store();
        s.queue(P, "a").unwrap();
        let m = next(&s).mid;
        assert_eq!(s.read_by_peer(PeerId([2; 32]), &[m]).unwrap(), 0);
    }

    fn meta() -> FileMeta {
        FileMeta {
            name: "a.txt".into(),
            size: 5,
            sha256: "0".repeat(64),
        }
    }

    #[test]
    fn file_decisions() {
        use file_state::*;
        let s = store();
        s.put_contact(P, "p", &[]).unwrap();
        assert!(s.receive_file(P, "f", 0, &meta()).unwrap());
        assert!(!s.receive_file(P, "f", 0, &meta()).unwrap());
        let seq = s.history(P, 1).unwrap()[0].seq;
        assert!(s.next_download(P).unwrap().is_none(), "not accepted yet");
        assert!(s.decide_file(seq + 1, true).is_err());
        s.decide_file(seq, true).unwrap();
        assert!(s.decide_file(seq, true).is_err(), "already accepted");
        assert_eq!(s.pending_receipts(P).unwrap(), ["f"], "counts as reading");
        assert_eq!(s.next_download(P).unwrap().unwrap().size, 5);
        assert!(s.next_result(P).unwrap().is_none());
        // A failed one can be tried again; an old answer does not hide a new result.
        s.file_finished(P, "f", FAILED, "why").unwrap();
        assert_eq!(s.next_result(P).unwrap(), Some(("f".into(), FAILED)));
        s.decide_file(seq, true).unwrap();
        s.file_finished(P, "f", DONE, "/x").unwrap();
        s.result_told(P, "f", FAILED).unwrap();
        assert_eq!(s.next_result(P).unwrap(), Some(("f".into(), DONE)));
        s.result_told(P, "f", DONE).unwrap();
        assert!(s.next_result(P).unwrap().is_none());
        assert!(s.decide_file(seq, true).is_err() && s.decide_file(seq, false).is_err());
    }

    #[test]
    fn removing_a_contact_stops_everything() {
        let s = store();
        s.put_contact(P, "p", &["10.0.0.1:5".into()]).unwrap();
        s.receive_file(P, "f", 0, &meta()).unwrap();
        s.decide_file(s.history(P, 1).unwrap()[0].seq, true)
            .unwrap();
        s.queue(P, "waiting").unwrap();
        assert_eq!(s.remove_contact(P).unwrap(), ["f"]);
        assert!(s.contacts().unwrap().is_empty() && s.addrs(P).unwrap().is_empty());
        assert!(s.next_download(P).unwrap().is_none());
        // Added again: the old message is only announced as cancelled.
        s.put_contact(P, "p", &[]).unwrap();
        assert!(next(&s).cancelled);
        assert_eq!(s.history(P, 10).unwrap().len(), 2, "history is kept");
    }

    #[test]
    fn contact_names_are_unique() {
        let s = store();
        s.put_contact(P, "p", &[]).unwrap();
        assert!(s.put_contact(PeerId([2; 32]), "p", &[]).is_err());
        s.put_contact(P, "q", &["10.0.0.1:5".into()]).unwrap();
        s.put_contact(PeerId([2; 32]), "p", &[]).unwrap();
        assert_eq!(s.addrs(P).unwrap(), ["10.0.0.1:5"]);
    }

    #[test]
    fn newer_database_is_refused_and_untouched() {
        let dir = std::env::temp_dir().join(format!("chatum-newer-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let db = dir.join("chatum.db");
        Store::check_version(&db).unwrap();
        assert!(!db.exists() && Store::open_read_only(&db).is_err());
        drop(Store::open(&db).unwrap());
        Store::check_version(&db).unwrap();
        Store::check(&db).unwrap();
        Store::open_read_only(&db).unwrap();
        let sql = format!("PRAGMA user_version={}", VERSION + 1);
        Connection::open(&db).unwrap().execute_batch(&sql).unwrap();
        assert!(Store::check_version(&db).is_err() && Store::check(&db).is_err());
        assert!(Store::open(&db).is_err() && Store::open_read_only(&db).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// These run in the only thread of the daemon, so they must not read the whole history.
    #[test]
    fn frequent_queries_do_not_scan_messages() {
        let s = store();
        let db = s.db();
        for sql in [UNREAD, &files_sql(), &history_sql()] {
            let mut st = db.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let n = st.parameter_count();
            let plan: Vec<String> = st
                .query_map(rusqlite::params_from_iter(vec![1; n]), |r| r.get(3))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let scans = |p: &String| p.starts_with("SCAN m") || p.starts_with("SCAN messages");
            assert!(!plan.iter().any(scans), "{sql}: {plan:?}");
        }
    }

    #[test]
    fn unread_of_each_contact_in_order() {
        let s = store();
        let q = PeerId([2; 32]);
        s.put_contact(P, "p", &[]).unwrap();
        s.put_contact(q, "q", &[]).unwrap();
        s.receive(P, "1", 0, "old").unwrap();
        s.receive(q, "1", 0, "q").unwrap();
        s.receive(P, "2", 0, "new").unwrap();
        s.receive(PeerId([3; 32]), "1", 0, "removed contact")
            .unwrap();
        s.queue(q, "mine").unwrap();
        let v = s.unread_after(0).unwrap();
        let v: Vec<_> = v
            .iter()
            .map(|u| (u.peer, u.count, u.text.as_str()))
            .collect();
        assert_eq!(v, [(q, 1, "q"), (P, 2, "new")]);
    }

    #[test]
    fn last_files_in_order() {
        let s = store();
        for i in 0..5 {
            s.receive(P, &format!("m{i}"), 0, "x").unwrap();
            s.receive_file(P, &format!("f{i}"), 0, &meta()).unwrap();
        }
        let mids = |n| -> Vec<String> {
            let v = s.files(n).unwrap();
            v.into_iter().map(|(_, m)| m.file.unwrap().mid).collect()
        };
        assert_eq!(mids(2), ["f3", "f4"]);
        assert_eq!(mids(50).len(), 5);
    }
}
