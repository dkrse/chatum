//! File transfer. The sender only offers a file; after the user accepts, the receiver asks for
//! the data from the position it already has, so an interrupted transfer simply continues.
use super::*;
use crate::store::{Download, FileMeta, file_state};
use crate::text::clean;
use ring::digest::{Context as Digest, SHA256};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

pub const MAX_SIZE: u64 = 1 << 40;
const BLOCK: usize = 256 * 1024;
const STALL: Duration = Duration::from_secs(30);
const READY: u8 = 0;
const UNAVAILABLE: u8 = 1;
/// The sender closes the stream with this if it cannot read the file.
const UNREADABLE: u32 = 2;

/// A file name from a peer: no directories, hidden files, options or control characters.
pub fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let s: String = clean(base)
        .chars()
        .map(|c| {
            if matches!(c, '\n' | '\u{fffd}') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let s = s.trim();
    let mut s = match s.chars().next() {
        None => "file".to_string(),
        Some('.' | '-' | '~') => format!("_{s}"),
        _ => s.to_string(),
    };
    // Leave room for " (1)" within the usual limit of 255 bytes.
    const MAX: usize = 200;
    if s.len() > MAX {
        let ext = match s.rfind('.') {
            Some(i) if s.len() - i <= 16 => s[i..].to_string(),
            _ => String::new(),
        };
        let mut end = MAX - ext.len();
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s += &ext;
    }
    s
}

/// Size and SHA-256 of a regular file.
pub fn hash_file(path: &Path) -> std::io::Result<(u64, String)> {
    let mut f = std::fs::File::open(path)?;
    let mut d = Digest::new(&SHA256);
    let mut buf = vec![0; BLOCK];
    let mut size = 0;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                d.update(&buf[..n]);
                size += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok((size, crate::identity::hex(d.finish().as_ref())))
}

/// Moves a finished file to its name; never replaces an existing file.
fn publish(part: &Path, dir: &Path, name: &str) -> std::io::Result<PathBuf> {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    for i in 0..10_000 {
        let dest = match i {
            0 => dir.join(name),
            _ => dir.join(format!("{stem} ({i}){ext}")),
        };
        // Reserve the name first; the rename then replaces only our own empty file.
        let reserved = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&dest);
        match reserved {
            Ok(_) => {
                std::fs::rename(part, &dest).inspect_err(|_| {
                    let _ = std::fs::remove_file(&dest);
                })?;
                std::fs::File::open(dir)?.sync_all()?;
                return Ok(dest);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("too many files with this name"))
}

/// Why the data did not come.
fn interrupted(e: quinn::ReadError) -> Stop {
    match e {
        // Asking again and again would also hold up the other files of this contact.
        quinn::ReadError::Reset(code) if code == VarInt::from_u32(UNREADABLE) => {
            Stop::Failed("the sender cannot read the file".into())
        }
        e => Stop::Later(e.into()),
    }
}

/// Why a download stopped.
enum Stop {
    /// Something changed (new connection, rejected file): look again now.
    Again,
    /// A network problem: try again later.
    Later(anyhow::Error),
    /// Trying again would not help; tell both users.
    Failed(String),
}

impl From<std::io::Error> for Stop {
    fn from(e: std::io::Error) -> Self {
        Self::Failed(e.to_string())
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(std::io::Error::other)?
}

impl Node {
    pub(super) fn part(&self, peer: PeerId, mid: &str) -> PathBuf {
        let id = &peer.to_string()[..16];
        self.downloads.join(format!(".chatum-{id}-{mid}.part"))
    }

    /// Bytes of an unfinished download that are already here.
    pub fn progress(&self, peer: PeerId, mid: &str) -> u64 {
        std::fs::metadata(self.part(peer, mid)).map_or(0, |m| m.len())
    }

    pub fn discard_part(&self, peer: PeerId, mid: &str) {
        let _ = std::fs::remove_file(self.part(peer, mid));
    }

    /// A file was accepted or rejected.
    pub fn files_changed(&self, id: PeerId) {
        if let Some(p) = self.peer(id) {
            p.fetch.notify_one();
            p.refetch.notify_one();
        }
        self.wake(id);
    }

    pub(super) async fn fetch_loop(self: Arc<Self>, peer: Arc<Peer>) {
        loop {
            peer.fetch.notified().await;
            loop {
                // Old signals are pointless: the state is read right after this.
                tokio::select! {
                    biased;
                    _ = peer.refetch.notified() => {}
                    _ = std::future::ready(()) => {}
                }
                let Some(conn) = peer.live() else { break };
                let file = match self.store.next_download(peer.id) {
                    Ok(Some(f)) => f,
                    Ok(None) => break,
                    Err(e) => {
                        log!("cannot read downloads: {e:#}");
                        break;
                    }
                };
                let (state, detail) = match self.download(&peer, &conn, &file).await {
                    Ok(path) => (file_state::DONE, path.to_string_lossy().into_owned()),
                    Err(Stop::Again) => continue,
                    Err(Stop::Later(e)) => {
                        log!("download from {} interrupted: {e:#}", peer.id);
                        sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                    Err(Stop::Failed(why)) => (file_state::FAILED, crate::text::printable(&why)),
                };
                // Not back to the start: that would download the file again and again.
                while let Err(e) = self.store.file_finished(peer.id, &file.mid, state, &detail) {
                    log!("cannot store the result of a download: {e:#}");
                    sleep(Duration::from_secs(5)).await;
                }
                peer.flush.notify_one();
                self.notify();
            }
        }
    }

    async fn download(
        &self,
        peer: &Peer,
        conn: &Connection,
        file: &Download,
    ) -> Result<PathBuf, Stop> {
        let part = self.part(peer.id, &file.mid);
        if !self.downloads.is_dir() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.downloads)?;
        }
        let mut out = tokio::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&part)
            .await?;
        let mut have = out.metadata().await?.len();
        if have > file.size {
            out.set_len(0).await?;
            have = 0;
        }
        let continued = have > 0;
        let result = self.receive_data(peer, conn, file, have, &mut out).await;
        // Always wait for the disk, so that the next attempt sees the right length.
        out.flush().await?;
        result?;
        out.sync_all().await?;
        drop(out);

        let (p, dir, name) = (part.clone(), self.downloads.clone(), file.name.clone());
        let (size, sha256) = blocking(move || hash_file(&p)).await?;
        if size != file.size || sha256 != file.sha256 {
            let _ = std::fs::remove_file(&part);
            if continued {
                // What was here before may be damaged, for example by a power failure.
                log!("an unfinished download is damaged, starting again");
                return Err(Stop::Again);
            }
            return Err(Stop::Failed("the content does not match the offer".into()));
        }
        Ok(blocking(move || publish(&part, &dir, &name)).await?)
    }

    async fn receive_data(
        &self,
        peer: &Peer,
        conn: &Connection,
        file: &Download,
        mut have: u64,
        out: &mut tokio::fs::File,
    ) -> Result<(), Stop> {
        let later = |e: anyhow::Error| Stop::Later(e);
        let get = Frame::Get {
            mid: file.mid.clone(),
            offset: have,
        };
        let get = serde_json::to_vec(&get).map_err(|e| later(e.into()))?;
        let ask = async {
            let (mut tx, mut rx) = conn.open_bi().await.map_err(|e| later(e.into()))?;
            tx.write_all(&get).await.map_err(|e| later(e.into()))?;
            let _ = tx.finish();
            let mut status = [0];
            match rx.read_exact(&mut status).await {
                Ok(()) => Ok((rx, status[0])),
                Err(quinn::ReadExactError::ReadError(e)) => Err(interrupted(e)),
                Err(e) => Err(Stop::Later(e.into())),
            }
        };
        // The sender decides when a stream may be opened, so even that can take forever.
        let answer = tokio::select! {
            r = timeout(STALL, ask) => r,
            _ = peer.refetch.notified() => return Err(Stop::Again),
        };
        let mut rx = match answer {
            Ok(Ok((rx, READY))) => rx,
            Ok(Ok(_)) => {
                return Err(Stop::Failed(
                    "the file is no longer available at the sender".into(),
                ));
            }
            Ok(Err(stop)) => return Err(stop),
            Err(_) => return Err(later(anyhow!("the sender does not respond"))),
        };
        // Only now: more than all file streams together, so that they cannot block messages.
        conn.set_receive_window(VarInt::from_u32((MAX_UPLOADS as u32 + 1) * STREAM_WINDOW));
        let mut buf = vec![0; BLOCK];
        let mut shown = std::time::Instant::now();
        loop {
            // Collect a block, or whatever came before the transfer was interrupted.
            let mut n = 0;
            let mut stop = None;
            // One byte more than expected shows a sender that sends too much.
            let want = (file.size - have + 1).min(BLOCK as u64) as usize;
            let mut end = false;
            while n < want {
                let r = tokio::select! {
                    r = timeout(STALL, rx.read(&mut buf[n..want])) => r,
                    _ = peer.refetch.notified() => {
                        stop = Some(Stop::Again);
                        break;
                    }
                };
                match r {
                    Ok(Ok(Some(k))) => n += k,
                    Ok(Ok(None)) => {
                        end = true;
                        break;
                    }
                    Ok(Err(e)) => {
                        stop = Some(interrupted(e));
                        break;
                    }
                    Err(_) => {
                        stop = Some(later(anyhow!("the transfer has stalled")));
                        break;
                    }
                }
            }
            if have + n as u64 > file.size {
                out.set_len(0).await?;
                return Err(Stop::Failed("the sender sent more than it offered".into()));
            }
            out.write_all(&buf[..n]).await?;
            have += n as u64;
            if let Some(s) = stop {
                return Err(s);
            }
            if end {
                return match have == file.size {
                    true => Ok(()),
                    false => Err(later(anyhow!("the sender stopped early"))),
                };
            }
            if shown.elapsed() >= Duration::from_secs(1) {
                shown = std::time::Instant::now();
                self.notify();
            }
        }
    }

    /// Answers a request for file data. Only files offered to this very contact are served.
    pub(super) async fn send_file(
        self: Arc<Self>,
        peer: Arc<Peer>,
        mid: String,
        offset: u64,
        mut tx: quinn::SendStream,
    ) {
        let Ok(_slot) = peer.uploads.clone().try_acquire_owned() else {
            let _ = tx.reset(VarInt::from_u32(1));
            return;
        };
        // Chat messages go first.
        let _ = tx.set_priority(-1);
        let file = match self.store.offered_file(peer.id, &mid) {
            Ok(Some((path, size))) if offset <= size => open_source(&path, size, offset).await,
            _ => None,
        };
        let Some(mut file) = file else {
            let _ = tx.write_all(&[UNAVAILABLE]).await;
            let _ = tx.finish();
            return;
        };
        let mut buf = vec![READY];
        loop {
            match timeout(2 * STALL, tx.write_all(&buf)).await {
                Ok(Ok(())) => {}
                _ => return,
            }
            buf.resize(BLOCK, 0);
            match file.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => buf.truncate(n),
                Err(e) => {
                    log!("cannot read a file for {}: {e}", peer.id);
                    let _ = tx.reset(VarInt::from_u32(UNREADABLE));
                    return;
                }
            }
        }
        let _ = tx.finish();
    }

    pub(super) fn receive_offer(&self, peer: &Peer, mid: &str, ts: i64, f: FileMeta) -> Result<()> {
        if !valid_mid(mid)
            || f.size > MAX_SIZE
            || f.name.len() > 1024
            || f.sha256.len() != 64
            || !f
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            bail!("invalid file offer");
        }
        let f = FileMeta {
            name: safe_name(&f.name),
            ..f
        };
        if self.store.receive_file(peer.id, mid, ts, &f)? {
            self.received.notify_one();
            self.notify();
        }
        Ok(())
    }
}

async fn open_source(path: &str, size: u64, offset: u64) -> Option<tokio::fs::File> {
    // Checked first: opening a pipe would block.
    let m = tokio::fs::metadata(path).await.ok()?;
    if !m.is_file() || m.len() != size {
        return None;
    }
    let mut f = tokio::fs::File::open(path).await.ok()?;
    f.seek(std::io::SeekFrom::Start(offset)).await.ok()?;
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_harmless() {
        for (bad, good) in [
            ("a.txt", "a.txt"),
            ("../../etc/passwd", "passwd"),
            ("/root/.ssh/authorized_keys", "authorized_keys"),
            ("C:\\x\\evil.exe", "evil.exe"),
            (".bashrc", "_.bashrc"),
            ("-rf", "_-rf"),
            ("..", "_.."),
            (".", "_."),
            ("", "file"),
            ("dir/", "file"),
            ("  ", "file"),
            ("a\nb\x1b[2J\0", "a_b_[2J_"),
            ("exe\u{202e}gpj.sh", "exe_gpj.sh"),
        ] {
            assert_eq!(safe_name(bad), good, "{bad:?}");
        }
        let long = safe_name(&format!("{}.tar.gz", "\u{10d}".repeat(500)));
        assert!(long.len() <= 200 && long.ends_with(".gz"));
        assert!(safe_name(&"x.".repeat(500)).len() <= 200);
    }

    #[test]
    fn publishing_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("chatum-publish-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        for (content, name) in [("1", "a.txt"), ("2", "a (1).txt"), ("3", "a (2).txt")] {
            let part = dir.join(".part");
            std::fs::write(&part, content).unwrap();
            assert_eq!(publish(&part, &dir, "a.txt").unwrap(), dir.join(name));
            assert_eq!(std::fs::read_to_string(dir.join(name)).unwrap(), content);
        }
        assert_eq!(std::fs::read_to_string(dir.join("a.txt")).unwrap(), "1");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
