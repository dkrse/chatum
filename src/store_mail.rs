//! Mailboxes: encrypted parcels for contacts that are offline.
//!
//! Every contact gives us a random secret over a direct connection. Each parcel uses the next key
//! derived from it, and both sides forget used keys. A copy of a parcel is therefore useless even
//! to someone who steals the keys later. Parcels are only copies: the sender keeps the message
//! until the receiver confirms it, so a lost or damaged parcel only means a later delivery.
use super::*;
use crate::log;
use crate::net::Frame;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use std::collections::HashSet;

pub const MAX_BLOB: usize = 128 * 1024;
/// One mailbox owner on a host, and one sender within it.
const MAX_BOX: i64 = 50 * 1024 * 1024;
const MAX_SENDER: i64 = 10 * 1024 * 1024;
const MAX_PARCELS: i64 = 20_000;
const MAX_SENDER_PARCELS: i64 = 2000;
/// Counted for every parcel besides its content.
const OVERHEAD: i64 = 256;
/// Days: parcels on a host, and keys after the sender has got newer ones (longer, so that every
/// parcel can be opened).
const KEEP_PARCELS: i64 = 30;
const KEEP_CHAINS: i64 = 40;
/// How many parcels may be missing before one that arrives.
const MAX_SKIP: u64 = 1000;
/// Secrets kept for one contact.
const MAX_CHAINS: i64 = 20;
const HEADER: usize = 16 + 8 + 12;
/// Without any content, only the authentication tag.
pub const MIN_BLOB: usize = HEADER + 16;

pub mod mailbox_state {
    /// Not confirmed by the host yet.
    pub const NEW: u8 = 0;
    pub const READY: u8 = 1;
    pub const REFUSED: u8 = 2;
    /// The user stopped using it, the host does not know yet.
    pub const LEAVING: u8 = 3;
    /// The user of the host has not decided yet.
    pub const ASKED: u8 = 4;
}

pub struct Parcel {
    pub seq: i64,
    pub id: String,
    /// An earlier parcel this one makes pointless.
    pub drop: Option<String>,
    pub blob: Vec<u8>,
}

pub struct Held {
    pub seq: i64,
    pub from: PeerId,
    pub blob: Vec<u8>,
}

/// What to forget after an opened parcel has been processed.
pub struct Opened {
    peer: PeerId,
    epoch: Vec<u8>,
    index: u64,
    skipped: Vec<(u64, [u8; 32])>,
    next: Option<([u8; 32], u64)>,
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow!("random generator failed"))?;
    Ok(b)
}

fn derive(chain: &[u8], label: u8) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, chain);
    hmac::sign(&k, &[label]).as_ref().try_into().unwrap()
}

/// The key for this parcel and the chain key for the following ones.
fn step(chain: &[u8]) -> ([u8; 32], [u8; 32]) {
    (derive(chain, 1), derive(chain, 2))
}

fn aad(from: PeerId, to: PeerId, epoch: &[u8], index: u64) -> Aad<Vec<u8>> {
    Aad::from(
        [
            &b"chatum mail v1"[..],
            &from.0,
            &to.0,
            epoch,
            &index.to_be_bytes(),
        ]
        .concat(),
    )
}

fn aead(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).unwrap())
}

fn seal(
    key: &[u8; 32],
    from: PeerId,
    to: PeerId,
    epoch: &[u8],
    index: u64,
    frame: &Frame,
) -> Result<Vec<u8>> {
    let mut data = serde_json::to_vec(frame)?;
    // Hide the exact length; JSON ignores trailing spaces.
    data.resize(data.len().next_multiple_of(256), b' ');
    // Random, so that even a key repeated after restoring an old disk image is no disaster.
    let nonce: [u8; 12] = random()?;
    aead(key)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            aad(from, to, epoch, index),
            &mut data,
        )
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok([epoch, &index.to_be_bytes(), &nonce, &data].concat())
}

impl Store {
    // ---- My mailboxes on other computers

    pub fn mailboxes(&self) -> Result<Vec<(PeerId, u8)>> {
        let db = self.db();
        let mut st = db.prepare_cached("SELECT host,state FROM mailboxes ORDER BY rowid")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))?;
        rows.map(|r| {
            let (h, s) = r?;
            Ok((h.parse()?, s))
        })
        .collect()
    }

    pub fn use_mailbox(&self, host: PeerId) -> Result<()> {
        let others = self.mailboxes()?;
        if others.iter().filter(|(h, _)| *h != host).count() >= crate::net::mail::MAX_HOSTS {
            bail!(
                "you can use at most {} mailboxes",
                crate::net::mail::MAX_HOSTS
            );
        }
        self.db().execute(
            "INSERT INTO mailboxes(host,state) VALUES(?1,0)
             ON CONFLICT(host) DO UPDATE SET state=0 WHERE state=3",
            [host.to_string()],
        )?;
        Ok(())
    }

    pub fn set_mailbox_state(&self, host: PeerId, state: u8) -> Result<bool> {
        Ok(self.db().execute(
            "UPDATE mailboxes SET state=?2 WHERE host=?1 AND state<>?2",
            params![host.to_string(), state],
        )? > 0)
    }

    /// The host's answer. It may come after the user has stopped using the mailbox.
    pub fn mailbox_answer(&self, host: PeerId, state: u8) -> Result<bool> {
        Ok(self.db().execute(
            "UPDATE mailboxes SET state=?2 WHERE host=?1 AND state NOT IN (?2,3)",
            params![host.to_string(), state],
        )? > 0)
    }

    pub fn forget_mailbox(&self, host: PeerId) -> Result<()> {
        self.db().execute(
            "DELETE FROM mailboxes WHERE host=?1 AND state=3",
            [host.to_string()],
        )?;
        Ok(())
    }

    // ---- Mailboxes of others on this computer

    pub fn host_for(&self, owner: PeerId) -> Result<()> {
        let db = self.db();
        db.execute(
            "INSERT INTO hosting(owner) VALUES(?1) ON CONFLICT DO NOTHING",
            [owner.to_string()],
        )?;
        requests::forget(&db, owner, request_kind::MAILBOX)
    }

    /// Stops hosting and deletes what was held.
    pub fn unhost(&self, owner: PeerId) -> Result<bool> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let o = owner.to_string();
        let n = tx.execute("DELETE FROM hosting WHERE owner=?1", [&o])?;
        tx.execute("DELETE FROM guests WHERE owner=?1", [&o])?;
        tx.execute("DELETE FROM held WHERE box=?1", [&o])?;
        if n > 0 {
            // The owner still wants it and would ask again at once.
            let kind = request_kind::MAILBOX;
            requests::answer(&tx, owner, kind, "", "", request_state::DECLINED)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Owners with the number and size of held parcels.
    pub fn hosting(&self) -> Result<Vec<(PeerId, u32, u64)>> {
        let db = self.db();
        let mut st = db.prepare(
            "SELECT owner,count(h.seq),coalesce(sum(length(h.blob)),0) FROM hosting
             LEFT JOIN held h ON h.box=owner GROUP BY owner",
        )?;
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get(1)?, r.get::<_, i64>(2)?))
        })?;
        rows.map(|r| {
            let (o, n, size) = r?;
            Ok((o.parse()?, n, size as u64))
        })
        .collect()
    }

    /// The owner says who may use the mailbox; None empties it. False if we do not host it.
    pub fn set_guests(&self, owner: PeerId, guests: Option<&[PeerId]>) -> Result<bool> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let o = owner.to_string();
        let hosted: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM hosting WHERE owner=?1)",
            [&o],
            |r| r.get(0),
        )?;
        tx.execute("DELETE FROM guests WHERE owner=?1", [&o])?;
        match guests {
            None => {
                tx.execute("DELETE FROM held WHERE box=?1", [&o])?;
            }
            Some(guests) if hosted => {
                for g in guests {
                    tx.prepare_cached("INSERT OR IGNORE INTO guests VALUES(?1,?2)")?
                        .execute(params![o, g.to_string()])?;
                }
            }
            _ => {}
        }
        tx.commit()?;
        Ok(hosted)
    }

    pub fn guests(&self) -> Result<HashSet<PeerId>> {
        let db = self.db();
        let mut st = db.prepare("SELECT DISTINCT guest FROM guests")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|r| r?.parse()).collect()
    }

    /// Holds a parcel for a mailbox owner, or an owner's receipt for a guest.
    pub fn deposit(
        &self,
        from: PeerId,
        to: PeerId,
        id: &str,
        drop: Option<&str>,
        blob: &[u8],
    ) -> Result<bool> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let (from, to) = (from.to_string(), to.to_string());
        let owner: Option<String> = tx
            .prepare_cached(
                "SELECT owner FROM guests WHERE (owner=?2 AND guest=?1) OR (owner=?1 AND guest=?2)
                 ORDER BY owner=?2 DESC LIMIT 1",
            )?
            .query_row([&from, &to], |r| r.get(0))
            .optional()?;
        let Some(owner) = owner else {
            return Ok(false);
        };
        if let Some(d) = drop {
            tx.execute(
                "DELETE FROM held WHERE sender=?1 AND receiver=?2 AND id=?3",
                [&from, &to, d],
            )?;
        }
        // Repeated because our answer was lost: it needs no more space.
        let held: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM held WHERE sender=?1 AND receiver=?2 AND id=?3)",
            [from.as_str(), &to, id],
            |r| r.get(0),
        )?;
        if held {
            tx.commit()?;
            return Ok(true);
        }
        let (count, size, by_sender, count_sender): (i64, i64, i64, i64) = tx.query_row(
            "SELECT count(*), coalesce(sum(length(blob)),0),
                    coalesce(sum(CASE WHEN sender=?2 THEN length(blob) END),0),
                    count(CASE WHEN sender=?2 THEN 1 END)
             FROM held WHERE box=?1",
            [&owner, &from],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let len = blob.len() as i64 + OVERHEAD;
        if count >= MAX_PARCELS
            || count_sender >= MAX_SENDER_PARCELS
            || size + count * OVERHEAD + len > MAX_BOX
            || by_sender + count_sender * OVERHEAD + len > MAX_SENDER
        {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO held(box,sender,receiver,id,ts,blob) VALUES(?1,?2,?3,?4,unixepoch(),?5)
             ON CONFLICT(sender,receiver,id) DO NOTHING",
            params![owner, from, to, id, blob],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// The first parcel for `to` that is not from one of the senders in `skip`.
    pub fn next_held(&self, to: PeerId, skip: &[PeerId]) -> Result<Option<Held>> {
        let row = self
            .db()
            .prepare_cached(
                "SELECT seq,sender,blob FROM held WHERE receiver=?1
                     AND sender NOT IN (SELECT value FROM json_each(?2)) ORDER BY seq LIMIT 1",
            )?
            .query_row(
                params![
                    to.to_string(),
                    json!(skip.iter().map(|p| p.to_string()).collect::<Vec<_>>()).to_string()
                ],
                |r| Ok((r.get(0)?, r.get::<_, String>(1)?, r.get(2)?)),
            )
            .optional()?;
        row.map(|(seq, from, blob)| {
            Ok(Held {
                seq,
                from: from.parse()?,
                blob,
            })
        })
        .transpose()
    }

    pub fn held_done(&self, seq: i64) -> Result<()> {
        self.db().execute("DELETE FROM held WHERE seq=?1", [seq])?;
        Ok(())
    }

    // ---- Keys and routes

    /// The secret for parcels from `peer` to us; a new one once the current one has been used.
    pub fn issue_chain(&self, peer: PeerId) -> Result<([u8; 16], [u8; 32])> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let p = peer.to_string();
        let current: Option<([u8; 16], [u8; 32])> = tx
            .query_row(
                "SELECT epoch,chain FROM chains_in
                 WHERE peer=?1 AND next=0 AND created>unixepoch()-7*86400
                 ORDER BY rowid DESC LIMIT 1",
                [&p],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some(c) = current {
            return Ok(c);
        }
        let new = (random()?, random()?);
        tx.execute(
            "INSERT INTO chains_in(peer,epoch,chain,next,created) VALUES(?1,?2,?3,0,unixepoch())",
            params![p, new.0, new.1],
        )?;
        // Unconfirmed messages are sent again over this connection, so old parcels hardly matter.
        tx.execute(
            "DELETE FROM chains_in WHERE peer=?1 AND rowid NOT IN
                 (SELECT rowid FROM chains_in WHERE peer=?1 ORDER BY rowid DESC LIMIT ?2)",
            params![p, MAX_CHAINS],
        )?;
        tx.commit()?;
        Ok(new)
    }

    /// The peer has got this secret, so older ones will soon be pointless.
    pub fn chain_known(&self, peer: PeerId, epoch: &[u8; 16]) -> Result<()> {
        self.db().execute(
            "UPDATE chains_in SET known=unixepoch() WHERE peer=?1 AND epoch=?2 AND known=0",
            params![peer.to_string(), epoch],
        )?;
        Ok(())
    }

    /// Where `peer` can be reached when offline, and the secret for parcels to them.
    pub fn set_route(
        &self,
        peer: PeerId,
        hosts: &[(PeerId, Vec<String>)],
        epoch: &[u8; 16],
        secret: &[u8; 32],
    ) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let p = peer.to_string();
        tx.execute("DELETE FROM routes WHERE peer=?1", [&p])?;
        for (h, addrs) in hosts {
            tx.execute(
                "INSERT OR IGNORE INTO routes(peer,host,addrs) VALUES(?1,?2,?3)",
                params![p, h.to_string(), serde_json::to_string(addrs)?],
            )?;
        }
        // The same secret again must not rewind the chain: keys are used once.
        tx.execute(
            "INSERT INTO chains_out(peer,epoch,chain,next) VALUES(?1,?2,?3,0)
             ON CONFLICT(peer) DO UPDATE
             SET epoch=excluded.epoch, chain=excluded.chain, next=0 WHERE epoch<>excluded.epoch",
            params![p, epoch, secret],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn route(&self, peer: PeerId) -> Result<Vec<(PeerId, Vec<String>)>> {
        let db = self.db();
        let mut st =
            db.prepare_cached("SELECT host,addrs FROM routes WHERE peer=?1 ORDER BY rowid")?;
        let rows = st.query_map([peer.to_string()], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        rows.map(|r| {
            let (h, a) = r?;
            Ok((h.parse()?, serde_json::from_str(&a)?))
        })
        .collect()
    }

    // ---- Sending

    /// Encrypts everything new for an offline contact.
    pub fn seal_pending(&self, me: PeerId, peer: PeerId) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let p = peer.to_string();
        let chain: Option<([u8; 16], [u8; 32], i64)> = tx
            .query_row(
                "SELECT epoch,chain,next FROM chains_out WHERE peer=?1",
                [&p],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((epoch, mut chain, mut next)) = chain else {
            return Ok(());
        };
        let start = next;
        let mut add = |id: &str, drop: Option<&str>, receipt: bool, f: &Frame| -> Result<()> {
            let (key, following) = step(&chain);
            let blob = seal(&key, me, peer, &epoch, next as u64, f)?;
            chain = following;
            next += 1;
            tx.execute(
                "INSERT INTO parcels(peer,id,supersedes,receipt,ts,blob)
                 VALUES(?1,?2,?3,?4,unixepoch(),?5)",
                params![p, id, drop, receipt, blob],
            )?;
            Ok(())
        };

        // File offers wait: the data needs both computers anyway.
        let messages: Vec<(i64, String, i64, String, bool)> = tx
            .prepare_cached(
                "SELECT seq,mid,ts,text,cancelled FROM messages m
                 WHERE peer=?1 AND outgoing=1 AND state=0 AND cancelled<2
                     AND mailed < CASE WHEN cancelled THEN 3 ELSE 1 END
                     AND NOT EXISTS(SELECT 1 FROM files f
                         WHERE f.peer=m.peer AND f.outgoing=1 AND f.mid=m.mid)
                 ORDER BY seq",
            )?
            .query_map([&p], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<Result<_, _>>()?;
        for (seq, mid, ts, text, cancelled) in messages {
            if cancelled {
                tx.execute("DELETE FROM parcels WHERE peer=?1 AND id=?2", [&p, &mid])?;
                let id = hex(&random::<16>()?);
                let f = Frame::Cancel {
                    mid: mid.clone(),
                    ts,
                };
                add(&id, Some(&mid), false, &f)?;
            } else {
                add(&mid.clone(), None, false, &Frame::Msg { mid, ts, text })?;
            }
            tx.execute(
                "UPDATE messages SET mailed=?2 WHERE seq=?1",
                params![seq, if cancelled { 3 } else { 1 }],
            )?;
        }

        loop {
            let (delivered, cancelled) = unconfirmed(&tx, &p)?;
            if delivered.is_empty() && cancelled.is_empty() {
                break;
            }
            for m in delivered.iter().chain(&cancelled) {
                confirmed(&tx, &p, m)?;
            }
            let id = hex(&random::<16>()?);
            add(
                &id,
                None,
                true,
                &Frame::Delivered {
                    delivered,
                    cancelled,
                },
            )?;
        }
        loop {
            let mids: Vec<String> = tx
                .prepare_cached(
                    "SELECT mid FROM messages WHERE peer=?1 AND outgoing=0 AND state=1
                     AND mailed&4=0 ORDER BY seq LIMIT 200",
                )?
                .query_map([&p], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            if mids.is_empty() {
                break;
            }
            for m in &mids {
                tx.prepare_cached(
                    "UPDATE messages SET mailed=mailed|4 WHERE peer=?1 AND outgoing=0 AND mid=?2",
                )?
                .execute([&p, m])?;
            }
            add(&hex(&random::<16>()?), None, true, &Frame::Read { mids })?;
        }
        if next > start {
            tx.execute(
                "UPDATE chains_out SET chain=?2, next=?3 WHERE peer=?1",
                params![p, chain, next],
            )?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Parcels for `peer` that `host` does not have yet.
    pub fn parcels(&self, peer: PeerId, host: PeerId, receipts_only: bool) -> Result<Vec<Parcel>> {
        let db = self.db();
        let mut st = db.prepare_cached(
            "SELECT seq,id,supersedes,blob FROM parcels WHERE peer=?1 AND receipt>=?3
                 AND NOT EXISTS(SELECT 1 FROM parcels_sent s WHERE s.parcel=seq AND s.host=?2)
             ORDER BY seq LIMIT 100",
        )?;
        let v = st
            .query_map(
                params![peer.to_string(), host.to_string(), receipts_only],
                |r| {
                    Ok(Parcel {
                        seq: r.get(0)?,
                        id: r.get(1)?,
                        drop: r.get(2)?,
                        blob: r.get(3)?,
                    })
                },
            )?
            .collect::<Result<_, _>>()?;
        Ok(v)
    }

    pub fn parcel_sent(&self, peer: PeerId, host: PeerId, parcel: &Parcel) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO parcels_sent VALUES(?1,?2)",
            params![parcel.seq, host.to_string()],
        )?;
        tx.execute(
            "UPDATE messages SET mailed=2 WHERE peer=?1 AND outgoing=1 AND mid=?2 AND mailed=1",
            params![peer.to_string(), parcel.id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// True while the peer's hosts may have receipts for us.
    pub fn awaits_receipts(&self, peer: PeerId) -> Result<bool> {
        Ok(self.db().query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE peer=?1 AND outgoing=1 AND mailed>=2
                 AND state<2 AND cancelled<2 AND ts>unixepoch()-?2*86400)",
            params![peer.to_string(), KEEP_PARCELS],
            |r| r.get(0),
        )?)
    }

    /// A direct connection is up and delivers everything itself.
    pub fn clear_parcels(&self, peer: PeerId) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let p = peer.to_string();
        if tx.execute("DELETE FROM parcels WHERE peer=?1", [&p])? > 0 {
            tx.execute(
                "DELETE FROM parcels_sent WHERE parcel NOT IN (SELECT seq FROM parcels)",
                [],
            )?;
            // Sealed but possibly never handed over: seal again if the connection breaks.
            tx.execute(
                "UPDATE messages SET mailed=CASE mailed WHEN 1 THEN 0 ELSE 2 END
                 WHERE peer=?1 AND outgoing=1 AND state=0 AND mailed IN (1,3)",
                [&p],
            )?;
            tx.execute(
                "UPDATE messages SET mailed=mailed&~4 WHERE peer=?1 AND outgoing=0 AND state=1",
                [&p],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    // ---- Receiving

    /// Decrypts a parcel. None if it is damaged, forged, repeated or its keys are gone.
    pub fn open_parcel(
        &self,
        me: PeerId,
        from: PeerId,
        blob: &[u8],
    ) -> Result<Option<(Vec<u8>, Opened)>> {
        if blob.len() < HEADER {
            return Ok(None);
        }
        let epoch = &blob[..16];
        let index = u64::from_be_bytes(blob[16..24].try_into()?);
        let nonce: [u8; 12] = blob[24..HEADER].try_into()?;
        let db = self.db();
        let p = from.to_string();
        let found: Option<([u8; 32], i64)> = db
            .query_row(
                "SELECT chain,next FROM chains_in WHERE peer=?1 AND epoch=?2",
                params![p, epoch],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((mut chain, next)) = found else {
            log!("dropped a parcel from {from}: its keys are gone");
            return Ok(None);
        };
        let mut next = next as u64;
        let mut opened = Opened {
            peer: from,
            epoch: epoch.to_vec(),
            index,
            skipped: vec![],
            next: None,
        };
        let key = if index < next {
            let old: Option<[u8; 32]> = db
                .query_row(
                    "SELECT key FROM skipped WHERE peer=?1 AND epoch=?2 AND idx=?3",
                    params![p, epoch, index as i64],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(k) = old else {
                return Ok(None); // a copy from another mailbox
            };
            k
        } else {
            if index - next > MAX_SKIP {
                log!("dropped a parcel from {from}: too many are missing before it");
                return Ok(None);
            }
            loop {
                let (key, following) = step(&chain);
                chain = following;
                next += 1;
                if next > index {
                    opened.next = Some((chain, next));
                    break key;
                }
                opened.skipped.push((next - 1, key));
            }
        };
        let mut data = blob[HEADER..].to_vec();
        let plain = aead(&key).open_in_place(
            Nonce::assume_unique_for_key(nonce),
            aad(from, me, epoch, index),
            &mut data,
        );
        Ok(match plain {
            Ok(p) => Some((p.to_vec(), opened)),
            Err(_) => {
                log!("dropped a damaged or forged parcel from {from}");
                None
            }
        })
    }

    /// Forgets the used key. Only after the content is stored: until then the host repeats it.
    pub fn parcel_done(&self, o: Opened) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let p = o.peer.to_string();
        if let Some((chain, next)) = o.next {
            tx.execute(
                "UPDATE chains_in SET chain=?3, next=?4 WHERE peer=?1 AND epoch=?2",
                params![p, o.epoch, chain, next as i64],
            )?;
        }
        for (i, key) in o.skipped {
            tx.prepare_cached("INSERT INTO skipped VALUES(?1,?2,?3,?4)")?
                .execute(params![p, o.epoch, i as i64, key])?;
        }
        tx.execute(
            "DELETE FROM skipped WHERE peer=?1 AND epoch=?2 AND (idx=?3 OR idx<?4)",
            params![
                p,
                o.epoch,
                o.index as i64,
                o.index as i64 - 2 * MAX_SKIP as i64
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The message or cancellation came by mail, so the sender does not know we have it.
    pub fn owe_confirmation(&self, peer: PeerId, mid: &str) -> Result<()> {
        self.db().execute(
            "UPDATE messages SET mailed=(mailed|1)&~2 WHERE peer=?1 AND outgoing=0 AND mid=?2",
            params![peer.to_string(), mid],
        )?;
        Ok(())
    }

    pub fn owed_confirmations(&self, peer: PeerId) -> Result<(Vec<String>, Vec<String>)> {
        unconfirmed(&self.db(), &peer.to_string())
    }

    pub fn confirmations_sent(&self, peer: PeerId, mids: &[&String]) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        for m in mids {
            confirmed(&tx, &peer.to_string(), m)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The receiver of mailed messages confirms them.
    pub fn confirmed_by_peer(
        &self,
        peer: PeerId,
        delivered: &[String],
        cancelled: &[String],
    ) -> Result<usize> {
        let n = self.each(
            "UPDATE messages SET state=1
             WHERE peer=?1 AND outgoing=1 AND mid=?2 AND state=0 AND cancelled=0",
            peer,
            delivered,
        )?;
        let m = self.each(
            "UPDATE messages SET cancelled=2
             WHERE peer=?1 AND outgoing=1 AND mid=?2 AND state=0 AND cancelled=1",
            peer,
            cancelled,
        )?;
        self.each(
            "DELETE FROM parcels WHERE peer=?1 AND id=?2",
            peer,
            delivered,
        )?;
        Ok(n + m)
    }

    // ---- Housekeeping

    /// Used keys also stay in the write-ahead log until it is emptied. False if somebody reads the
    /// database, for example an export: waiting for them would stop the whole daemon.
    pub fn empty_log(&self) -> Result<bool> {
        let db = self.db();
        db.busy_timeout(std::time::Duration::ZERO)?;
        let busy = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            r.get::<_, i64>(0)
        });
        db.busy_timeout(BUSY)?;
        match busy {
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::DatabaseBusy =>
            {
                Ok(false)
            }
            busy => Ok(busy? == 0),
        }
    }

    pub fn route_hosts(&self) -> Result<HashSet<PeerId>> {
        let db = self.db();
        let mut st = db.prepare("SELECT DISTINCT host FROM routes")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|r| r?.parse()).collect()
    }

    pub fn prune_mail(&self) -> Result<()> {
        // Not BEGIN and COMMIT in the batch: after an error the transaction would stay open and
        // swallow everything stored later.
        // A message whose parcel no host ever got is sealed again.
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute_batch(&format!(
            "DELETE FROM held WHERE ts<unixepoch()-{KEEP_PARCELS}*86400;
             DELETE FROM parcels WHERE ts<unixepoch()-{KEEP_PARCELS}*86400;
             DELETE FROM parcels_sent WHERE parcel NOT IN (SELECT seq FROM parcels);
             UPDATE messages SET mailed=0 WHERE outgoing=1 AND state=0 AND cancelled<2 AND mailed=1
                 AND NOT EXISTS(SELECT 1 FROM parcels p WHERE p.peer=messages.peer
                     AND p.id=messages.mid);
             DELETE FROM chains_in WHERE EXISTS(SELECT 1 FROM chains_in n WHERE n.peer=chains_in.peer
                 AND n.rowid>chains_in.rowid AND n.known>0
                 AND n.known<unixepoch()-{KEEP_CHAINS}*86400);
             DELETE FROM skipped WHERE NOT EXISTS(SELECT 1 FROM chains_in c
                 WHERE c.peer=skipped.peer AND c.epoch=skipped.epoch);"
        ))?;
        tx.commit()?;
        Ok(())
    }
}

fn unconfirmed(db: &Connection, peer: &str) -> Result<(Vec<String>, Vec<String>)> {
    let mut st = db.prepare_cached(
        "SELECT mid,cancelled FROM messages WHERE peer=?1 AND outgoing=0 AND mailed&3=1
             AND (state=0 OR cancelled) ORDER BY seq LIMIT 200",
    )?;
    let all: Vec<(String, bool)> = st
        .query_map([peer], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let (c, d): (Vec<_>, Vec<_>) = all.into_iter().partition(|(_, c)| *c);
    let mids = |v: Vec<(String, bool)>| v.into_iter().map(|(m, _)| m).collect();
    Ok((mids(d), mids(c)))
}

fn confirmed(db: &Connection, peer: &str, mid: &str) -> Result<()> {
    db.prepare_cached(
        "UPDATE messages SET mailed=mailed|2 WHERE peer=?1 AND outgoing=0 AND mid=?2",
    )?
    .execute([peer, mid])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two stores that have exchanged routes: a sends to b through host H.
    const A: PeerId = PeerId([1; 32]);
    const B: PeerId = PeerId([2; 32]);
    const H: PeerId = PeerId([3; 32]);

    fn pair() -> (Store, Store) {
        let (a, b) = (Store::memory(), Store::memory());
        a.put_contact(B, "b", &[]).unwrap();
        b.put_contact(A, "a", &[]).unwrap();
        reroute(&a, &b);
        (a, b)
    }

    fn reroute(a: &Store, b: &Store) {
        let (e, s) = b.issue_chain(A).unwrap();
        a.set_route(B, &[(H, vec![])], &e, &s).unwrap();
        b.chain_known(A, &e).unwrap();
        let (e, s) = a.issue_chain(B).unwrap();
        b.set_route(A, &[], &e, &s).unwrap();
    }

    fn blobs(s: &Store, me: PeerId, peer: PeerId) -> Vec<Vec<u8>> {
        s.seal_pending(me, peer).unwrap();
        let v = s.parcels(peer, H, false).unwrap();
        v.iter().for_each(|p| s.parcel_sent(peer, H, p).unwrap());
        v.into_iter().map(|p| p.blob).collect()
    }

    fn open(b: &Store, blob: &[u8]) -> Option<String> {
        let (plain, o) = b.open_parcel(B, A, blob).unwrap()?;
        b.parcel_done(o).unwrap();
        match serde_json::from_slice(&plain).unwrap() {
            Frame::Msg { text, .. } => Some(text),
            _ => panic!("not a message"),
        }
    }

    #[test]
    fn parcels_open_once_and_in_any_order() {
        let (a, b) = pair();
        for i in 0..6 {
            a.queue(B, &i.to_string()).unwrap();
        }
        let v = blobs(&a, A, B);
        assert_eq!(v.len(), 6);
        assert!(blobs(&a, A, B).is_empty(), "nothing is sealed twice");
        for i in [2, 0, 5, 1, 4, 3] {
            assert_eq!(open(&b, &v[i]).unwrap(), i.to_string());
            assert!(open(&b, &v[i]).is_none(), "the key is gone");
        }
        let left: i64 = b
            .db()
            .query_row("SELECT count(*) FROM skipped", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn changed_or_misdirected_parcels_do_not_open() {
        let (a, b) = pair();
        a.queue(B, "x").unwrap();
        let good = blobs(&a, A, B).remove(0);
        assert!(!good.windows(3).any(|w| w == b"Msg"));
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(b.open_parcel(B, A, &bad).unwrap().is_none(), "byte {i}");
        }
        for n in [0, 10, HEADER, good.len() - 1] {
            assert!(b.open_parcel(B, A, &good[..n]).unwrap().is_none());
        }
        assert!(
            b.open_parcel(B, H, &good).unwrap().is_none(),
            "wrong sender"
        );
        assert!(
            b.open_parcel(H, A, &good).unwrap().is_none(),
            "wrong receiver"
        );
        let mut far = good.clone();
        far[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(b.open_parcel(B, A, &far).unwrap().is_none());
        assert_eq!(open(&b, &good).unwrap(), "x", "failures use up nothing");
    }

    #[test]
    fn stolen_keys_do_not_open_old_parcels() {
        let (a, b) = pair();
        a.queue(B, "secret").unwrap();
        let old = blobs(&a, A, B).remove(0);
        open(&b, &old).unwrap();
        // Everything both sides still know.
        let keys = |s: &Store, sql: &str| -> Vec<[u8; 32]> {
            let db = s.db();
            let mut st = db.prepare(sql).unwrap();
            st.query_map([], |r| r.get(0))
                .unwrap()
                .map(|k| k.unwrap())
                .collect()
        };
        let mut known = keys(&a, "SELECT chain FROM chains_out");
        known.extend(keys(
            &b,
            "SELECT chain FROM chains_in UNION SELECT key FROM skipped",
        ));
        for mut k in known {
            for _ in 0..50 {
                let (key, next) = step(&k);
                for key in [k, key] {
                    let mut data = old[HEADER..].to_vec();
                    let n = Nonce::assume_unique_for_key(old[24..HEADER].try_into().unwrap());
                    let r = aead(&key).open_in_place(n, aad(A, B, &old[..16], 0), &mut data);
                    assert!(r.is_err());
                }
                k = next;
            }
        }
    }

    #[test]
    fn repeated_secret_does_not_rewind() {
        let (a, b) = pair();
        a.queue(B, "1").unwrap();
        let one = blobs(&a, A, B).remove(0);
        // The receiver has not seen the parcel, so it announces the same secret again.
        reroute(&a, &b);
        a.queue(B, "2").unwrap();
        let two = blobs(&a, A, B).remove(0);
        assert_eq!(one[..16], two[..16]);
        assert_ne!(one[16..24], two[16..24], "a key is never used twice");
        assert_eq!(open(&b, &two).unwrap(), "2");
        // Now it is used, so the next announcement brings a new one; the old still opens.
        reroute(&a, &b);
        a.queue(B, "3").unwrap();
        let three = blobs(&a, A, B).remove(0);
        assert_ne!(one[..16], three[..16]);
        assert_eq!(open(&b, &three).unwrap(), "3");
        assert_eq!(open(&b, &one).unwrap(), "1");
    }

    #[test]
    fn length_is_hidden() {
        let (a, _b) = pair();
        for t in ["a", "a much longer message than the one before"] {
            a.queue(B, t).unwrap();
        }
        let v = blobs(&a, A, B);
        assert_eq!(v[0].len(), v[1].len());
    }

    #[test]
    fn a_late_answer_does_not_undo_a_stop() {
        let s = Store::memory();
        let h = PeerId([1; 32]);
        s.use_mailbox(h).unwrap();
        assert!(s.mailbox_answer(h, mailbox_state::READY).unwrap());
        assert!(!s.mailbox_answer(h, mailbox_state::READY).unwrap());
        s.set_mailbox_state(h, mailbox_state::LEAVING).unwrap();
        assert!(!s.mailbox_answer(h, mailbox_state::READY).unwrap());
        assert_eq!(s.mailboxes().unwrap(), [(h, mailbox_state::LEAVING)]);
    }

    #[test]
    fn only_owner_and_guests_use_a_box() {
        let h = Store::memory();
        let stranger = PeerId([9; 32]);
        let put = |f, t, id: &str| h.deposit(f, t, id, None, b"x").unwrap();
        assert!(!h.set_guests(B, Some(&[A])).unwrap(), "not hosted");
        assert!(!put(A, B, "1"));
        h.host_for(B).unwrap();
        assert!(h.set_guests(B, Some(&[A])).unwrap());
        assert!(put(A, B, "1"));
        assert!(put(B, A, "2"), "receipts of the owner");
        assert!(!put(stranger, B, "3") && !put(A, stranger, "3") && !put(stranger, A, "3"));
        assert_eq!(h.hosting().unwrap(), [(B, 2, 2)]);
        assert!(put(A, B, "1"), "repeating is harmless");
        assert_eq!(h.hosting().unwrap(), [(B, 2, 2)]);
        assert!(h.next_held(stranger, &[]).unwrap().is_none());
        assert_eq!(h.next_held(A, &[]).unwrap().unwrap().from, B);
        // Someone else cannot drop a parcel by its ID.
        h.set_guests(B, Some(&[A, stranger])).unwrap();
        h.deposit(stranger, B, "4", Some("1"), b"x").unwrap();
        assert_eq!(h.next_held(B, &[]).unwrap().unwrap().from, A);
        h.unhost(B).unwrap();
        assert!(h.next_held(B, &[]).unwrap().is_none() && h.next_held(A, &[]).unwrap().is_none());
        assert!(!put(A, B, "5") && h.guests().unwrap().is_empty());
    }

    #[test]
    fn a_guest_cannot_fill_the_box() {
        let h = Store::memory();
        let other = PeerId([9; 32]);
        h.host_for(B).unwrap();
        h.set_guests(B, Some(&[A, other])).unwrap();
        let blob = vec![0; MAX_BLOB];
        let mut n = 0;
        while h.deposit(A, B, &n.to_string(), None, &blob).unwrap() {
            n += 1;
        }
        assert_eq!(n, MAX_SENDER / (MAX_BLOB as i64 + OVERHEAD));
        assert!(h.deposit(other, B, "x", None, &blob).unwrap());
    }

    #[test]
    fn keys_do_not_pile_up_and_the_last_ones_stay() {
        let (a, b) = pair();
        let count = |t: &str| -> i64 {
            let sql = format!("SELECT count(*) FROM {t}");
            b.db().query_row(&sql, [], |r| r.get(0)).unwrap()
        };
        // A sender that leaves out as much as possible.
        for round in 0..5 {
            let first = round * 1000;
            b.parcel_done(Opened {
                peer: A,
                epoch: a
                    .db()
                    .query_row("SELECT epoch FROM chains_out", [], |r| r.get(0))
                    .unwrap(),
                index: first + 999,
                skipped: (0..999).map(|i| (first + i, [0; 32])).collect(),
                next: None,
            })
            .unwrap();
        }
        assert!(count("skipped") <= 3 * MAX_SKIP as i64);
        for i in 0..50 {
            reroute(&a, &b);
            a.queue(B, &i.to_string()).unwrap();
            assert_eq!(open(&b, &blobs(&a, A, B)[0]).unwrap(), i.to_string());
        }
        assert_eq!(count("chains_in"), MAX_CHAINS);
        // Years later, without any direct connection, the current keys still work.
        b.db()
            .execute("UPDATE chains_in SET known=1 WHERE known>0", [])
            .unwrap();
        b.prune_mail().unwrap();
        assert_eq!((count("chains_in"), count("skipped")), (1, 0));
        a.queue(B, "late").unwrap();
        assert_eq!(open(&b, &blobs(&a, A, B)[0]).unwrap(), "late");
    }

    #[test]
    fn backup_has_no_mail_keys() {
        let (a, b) = pair();
        a.queue(B, "x").unwrap();
        blobs(&a, A, B);
        b.deposit(A, B, "1", None, b"x").unwrap();
        let dir = std::env::temp_dir().join(format!("chatum-mail-{}", std::process::id()));
        a.snapshot(&dir).unwrap();
        let c = Connection::open(&dir).unwrap();
        for t in ["chains_in", "chains_out", "skipped", "parcels"] {
            let n: i64 = c
                .query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0, "{t}");
        }
        std::fs::remove_file(dir).unwrap();
    }

    #[test]
    fn a_guest_cannot_fill_the_box_with_small_parcels() {
        let h = Store::memory();
        let other = PeerId([9; 32]);
        h.host_for(B).unwrap();
        h.set_guests(B, Some(&[A, other])).unwrap();
        let mut n = 0;
        while h
            .deposit(A, B, &n.to_string(), None, &[0; MIN_BLOB])
            .unwrap()
        {
            n += 1;
        }
        assert_eq!(n, MAX_SENDER_PARCELS);
        assert!(h.deposit(other, B, "x", None, b"x").unwrap());
    }

    /// A host keeps a parcel back and the message arrives another way.
    #[test]
    fn keys_of_withheld_parcels_expire() {
        let (a, b) = pair();
        a.queue(B, "x").unwrap();
        a.queue(B, "y").unwrap();
        let v = blobs(&a, A, B);
        open(&b, &v[1]).unwrap();
        // Never confirmed by the sender: the old secret must stay.
        b.issue_chain(A).unwrap();
        b.db()
            .execute("UPDATE chains_in SET created=0", [])
            .unwrap();
        b.prune_mail().unwrap();
        assert!(b.open_parcel(B, A, &v[0]).unwrap().is_some());
        reroute(&a, &b);
        b.prune_mail().unwrap();
        assert!(
            b.open_parcel(B, A, &v[0]).unwrap().is_some(),
            "still on its way"
        );
        b.db()
            .execute("UPDATE chains_in SET known=1 WHERE known>0", [])
            .unwrap();
        b.prune_mail().unwrap();
        assert!(b.open_parcel(B, A, &v[0]).unwrap().is_none());
    }

    #[test]
    fn used_keys_are_not_left_on_disk() {
        let (a, mem) = pair();
        let dir = std::env::temp_dir().join(format!("chatum-wal-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let b = Store::open(&dir.join("chatum.db")).unwrap();
        b.put_contact(A, "a", &[]).unwrap();
        reroute(&a, &b);
        let secret: [u8; 32] = b
            .db()
            .query_row("SELECT chain FROM chains_in", [], |r| r.get(0))
            .unwrap();
        let on_disk = || {
            std::fs::read_dir(&dir).unwrap().any(|f| {
                let d = std::fs::read(f.unwrap().path()).unwrap();
                d.windows(32).any(|w| w == secret)
            })
        };
        a.queue(B, "x").unwrap();
        let blob = blobs(&a, A, B).remove(0);
        assert!(on_disk());
        open(&b, &blob).unwrap();
        b.empty_log().unwrap();
        assert!(!on_disk());
        drop((b, mem));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn repeating_the_last_parcel_that_fits_is_harmless() {
        let h = Store::memory();
        h.host_for(B).unwrap();
        h.set_guests(B, Some(&[A])).unwrap();
        for i in 0..MAX_SENDER_PARCELS {
            assert!(h.deposit(A, B, &i.to_string(), None, b"x").unwrap());
        }
        let last = (MAX_SENDER_PARCELS - 1).to_string();
        // The answer to the first attempt was lost.
        assert!(h.deposit(A, B, &last, None, b"x").unwrap());
        assert!(!h.deposit(A, B, "new", None, b"x").unwrap());
        assert_eq!(h.hosting().unwrap()[0].1 as i64, MAX_SENDER_PARCELS);
    }

    /// Otherwise everything stored later would be lost with the next restart.
    #[test]
    fn failed_cleaning_leaves_no_open_transaction() {
        let (a, _b) = pair();
        a.db()
            .execute_batch(
                "INSERT INTO held(box,sender,receiver,id,ts,blob) VALUES('b','s','r','i',0,x'00');
                 CREATE TRIGGER broken BEFORE DELETE ON held
                 BEGIN SELECT RAISE(ABORT, 'disk problem'); END;",
            )
            .unwrap();
        assert!(a.prune_mail().is_err());
        assert!(a.db().is_autocommit());
        a.queue(B, "x").unwrap();
    }

    #[test]
    fn old_parcels_are_removed() {
        let (a, b) = pair();
        a.queue(B, "x").unwrap();
        blobs(&a, A, B);
        b.host_for(H).unwrap();
        b.set_guests(H, Some(&[A])).unwrap();
        b.deposit(A, H, "old", None, b"x").unwrap();
        for s in [&a, &b] {
            s.prune_mail().unwrap();
        }
        assert_eq!(b.hosting().unwrap(), [(H, 1, 1)], "still fresh");
        for (s, t) in [(&a, "parcels"), (&b, "held")] {
            s.db()
                .execute_batch(&format!("UPDATE {t} SET ts=ts-31*86400"))
                .unwrap();
            s.prune_mail().unwrap();
        }
        assert_eq!(b.hosting().unwrap(), [(H, 0, 0)]);
        for t in ["parcels", "parcels_sent"] {
            let sql = format!("SELECT count(*) FROM {t}");
            let n: i64 = a.db().query_row(&sql, [], |r| r.get(0)).unwrap();
            assert_eq!(n, 0, "{t}");
        }
    }

    /// For example while the history is being exported.
    #[test]
    fn a_long_reading_does_not_stop_the_daemon() {
        let dir = std::env::temp_dir().join(format!("chatum-log-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let db = dir.join("chatum.db");
        let s = Store::open(&db).unwrap();
        s.put_contact(A, "a", &[]).unwrap();
        s.queue(A, "1").unwrap();
        let reader = Store::open_read_only(&db).unwrap();
        let count = |sql: &str| {
            reader.db().execute_batch(sql).unwrap();
            reader.history(A, 9).unwrap().len()
        };
        assert_eq!(count("BEGIN"), 1);
        s.queue(A, "2").unwrap();
        let t = std::time::Instant::now();
        assert!(!s.empty_log().unwrap(), "has to be tried again");
        assert!(t.elapsed().as_millis() < 1000, "{:?}", t.elapsed());
        assert_eq!(count("COMMIT"), 2);
        assert!(s.empty_log().unwrap());
        let log = std::fs::metadata(dir.join("chatum.db-wal")).unwrap();
        assert_eq!(log.len(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// No mailbox could be reached for a month.
    #[test]
    fn expired_parcel_that_was_never_handed_over_is_made_again() {
        let (a, b) = pair();
        for t in ["waits", "handed over"] {
            a.queue(B, t).unwrap();
        }
        a.seal_pending(A, B).unwrap();
        let second = a.parcels(B, H, false).unwrap().remove(1);
        a.parcel_sent(B, H, &second).unwrap();
        a.run_sql("UPDATE parcels SET ts=ts-31*86400");
        a.prune_mail().unwrap();
        let v = blobs(&a, A, B);
        assert_eq!(v.len(), 1);
        assert_eq!(open(&b, &v[0]).unwrap(), "waits");
    }
}
