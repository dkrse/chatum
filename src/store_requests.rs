//! Requests of others that the user has to approve: to become a contact, or to use this computer
//! as a mailbox.
use super::*;

/// All strangers together, and those from one address.
const MAX_WAITING: u32 = 50;
const MAX_WAITING_PER_IP: u32 = 5;

pub mod request_kind {
    pub const CONTACT: u8 = 0;
    pub const MAILBOX: u8 = 1;
}

pub mod request_state {
    pub const WAITING: u8 = 0;
    pub const DECLINED: u8 = 1;
    /// The user removed the contact, who is not told.
    pub const REMOVED: u8 = 2;
    /// Taken back by the one who asked.
    pub const WITHDRAWN: u8 = 3;
}

pub struct Asked {
    pub seq: i64,
    pub peer: PeerId,
    pub kind: u8,
    pub state: u8,
    /// The contact's name, or what a stranger calls itself.
    pub name: String,
    pub addr: String,
    pub time: String,
}

/// Forgets the answer: the user has decided otherwise.
pub(super) fn forget(db: &Connection, peer: PeerId, kind: u8) -> Result<()> {
    db.execute(
        "DELETE FROM requests WHERE peer=?1 AND kind=?2",
        params![peer.to_string(), kind],
    )?;
    Ok(())
}

/// Remembers an answer, so that the same request does not come back.
pub(super) fn answer(
    db: &Connection,
    peer: PeerId,
    kind: u8,
    name: &str,
    addr: &str,
    state: u8,
) -> Result<()> {
    db.execute(
        "INSERT INTO requests(peer,kind,name,addr,state,ts) VALUES(?1,?2,?3,?4,?5,unixepoch())
         ON CONFLICT(peer,kind) DO UPDATE SET state=excluded.state",
        params![peer.to_string(), kind, name, addr, state],
    )?;
    Ok(())
}

impl Store {
    /// A stranger wants to be a contact. Returns the state of the request and whether it is new;
    /// None if there are too many.
    pub fn ask_contact(
        &self,
        peer: PeerId,
        name: &str,
        addr: std::net::SocketAddr,
    ) -> Result<Option<(u8, bool)>> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let p = peer.to_string();
        let known: Option<u8> = tx
            .query_row(
                "SELECT state FROM requests WHERE peer=?1 AND kind=0",
                [&p],
                |r| r.get(0),
            )
            .optional()?;
        let accepted: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM contacts WHERE id=?1)",
            [&p],
            |r| r.get(0),
        )?;
        if accepted {
            return Ok(Some((request_state::WAITING, false)));
        }
        if let Some(state) = known {
            // Rarely: a stranger must not keep the disk busy.
            tx.execute(
                "UPDATE requests SET name=?2, addr=?3, ts=unixepoch()
                 WHERE peer=?1 AND kind=0 AND state=0 AND (name<>?2 OR addr<>?3)
                     AND ts NOT BETWEEN unixepoch()-60 AND unixepoch()",
                params![p, name, addr.to_string()],
            )?;
            tx.commit()?;
            return Ok(Some((state, false)));
        }
        let (all, same): (u32, u32) = tx.query_row(
            "SELECT count(*), coalesce(sum(addr LIKE ?1 || ':%'),0) FROM requests
             WHERE kind=0 AND state=0",
            [addr.ip().to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if all >= MAX_WAITING || same >= MAX_WAITING_PER_IP {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO requests(peer,kind,name,addr,state,ts) VALUES(?1,0,?2,?3,0,unixepoch())",
            params![p, name, addr.to_string()],
        )?;
        tx.commit()?;
        Ok(Some((request_state::WAITING, true)))
    }

    /// A contact wants to use this computer as a mailbox.
    pub fn ask_mailbox(&self, peer: PeerId) -> Result<(u8, bool)> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let new = tx.execute(
            "INSERT INTO requests(peer,kind,name,addr,state,ts)
             SELECT id,1,'','',0,unixepoch() FROM contacts WHERE id=?1
             ON CONFLICT(peer,kind) DO NOTHING",
            [peer.to_string()],
        )? > 0;
        // Asked again after taking it back; the user is told at most once an hour.
        let again: Option<bool> = tx
            .prepare_cached(
                "UPDATE requests SET state=0 WHERE peer=?1 AND kind=1 AND state=3
                 RETURNING ts NOT BETWEEN unixepoch()-3600 AND unixepoch()",
            )?
            .query_row([peer.to_string()], |r| r.get(0))
            .optional()?;
        let again = again == Some(true);
        if again {
            // With a new number: notifications skip those already shown.
            requests::forget(&tx, peer, request_kind::MAILBOX)?;
            requests::answer(
                &tx,
                peer,
                request_kind::MAILBOX,
                "",
                "",
                request_state::WAITING,
            )?;
        }
        let state = tx
            .query_row(
                "SELECT state FROM requests WHERE peer=?1 AND kind=1",
                [peer.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        tx.commit()?;
        Ok((state.unwrap_or(request_state::DECLINED), new || again))
    }

    /// The contact does not want the mailbox any more. A refusal stays.
    pub fn withdraw_mailbox_request(&self, peer: PeerId) -> Result<()> {
        self.db().execute(
            "UPDATE requests SET state=3 WHERE peer=?1 AND kind=1 AND state=0",
            [peer.to_string()],
        )?;
        Ok(())
    }

    /// Waiting requests, the oldest first, then the last ones that were refused.
    pub fn requests(&self) -> Result<Vec<Asked>> {
        let db = self.db();
        let mut st = db.prepare_cached(
            "SELECT r.seq,r.peer,r.kind,r.state,coalesce(c.name,r.name),r.addr,
                    coalesce(strftime('%Y-%m-%d %H:%M',r.ts,'unixepoch','localtime'),'?')
             FROM requests r LEFT JOIN contacts c ON c.id=r.peer WHERE r.state<>3
             ORDER BY r.state<>0, CASE r.state WHEN 0 THEN r.seq ELSE -r.seq END LIMIT 100",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(1)?,
                Asked {
                    seq: r.get(0)?,
                    peer: PeerId([0; 32]),
                    kind: r.get(2)?,
                    state: r.get(3)?,
                    name: r.get(4)?,
                    addr: r.get(5)?,
                    time: r.get(6)?,
                },
            ))
        })?;
        rows.map(|r| {
            let (id, mut a) = r?;
            a.peer = id.parse()?;
            Ok(a)
        })
        .collect()
    }

    pub fn request(&self, seq: i64) -> Result<Asked> {
        let all = self.requests()?;
        all.into_iter()
            .find(|r| r.seq == seq)
            .with_context(|| format!("there is no request number {seq}"))
    }

    pub fn decline(&self, r: &Asked) -> Result<()> {
        self.db().execute(
            "UPDATE requests SET state=1 WHERE seq=?1 AND state=0",
            [r.seq],
        )?;
        Ok(())
    }

    /// The name, or with a number if another contact has it.
    pub fn free_name(&self, name: &str) -> Result<String> {
        let taken = self.contacts()?;
        let free = |n: &String| !taken.iter().any(|c| c.name == *n);
        let numbered = (2..).map(|i| {
            let end = format!(" {i}");
            let start: String = name.chars().take(40 - end.len()).collect();
            start + &end
        });
        let mut all = std::iter::once(name.to_string()).chain(numbered);
        Ok(all.find(free).expect("endless"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use request_state::*;

    fn id(i: u8) -> PeerId {
        PeerId([i; 32])
    }

    fn at(s: &str) -> std::net::SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn strangers_cannot_flood() {
        let s = Store::memory();
        for i in 0..200 {
            s.ask_contact(id(i), "x", at("10.0.0.1:5")).unwrap();
        }
        assert_eq!(s.requests().unwrap().len(), MAX_WAITING_PER_IP as usize);
        // 10.0.0.1 is not counted as 10.0.0.11.
        assert!(
            s.ask_contact(id(250), "x", at("10.0.0.11:5"))
                .unwrap()
                .is_some()
        );
        for i in 0..200 {
            s.ask_contact(id(i), "x", at(&format!("10.0.1.{i}:5")))
                .unwrap();
        }
        assert_eq!(s.requests().unwrap().len(), MAX_WAITING as usize);
        // One that waits already is still answered.
        assert_eq!(
            s.ask_contact(id(0), "y", at("10.0.0.1:6")).unwrap(),
            Some((WAITING, false))
        );
        assert_eq!(s.requests().unwrap()[0].name, "x", "not so soon");
        s.db()
            .execute_batch("UPDATE requests SET ts=ts-61")
            .unwrap();
        s.ask_contact(id(0), "y", at("10.0.0.1:6")).unwrap();
        assert_eq!(s.requests().unwrap()[0].name, "y");
    }

    #[test]
    fn answers_are_remembered() {
        let s = Store::memory();
        let a = at("10.0.0.1:5");
        let ask = || s.ask_contact(id(1), "x", a).unwrap().unwrap();
        assert_eq!(ask(), (WAITING, true));
        s.decline(&s.requests().unwrap()[0]).unwrap();
        assert_eq!(ask(), (DECLINED, false));
        s.put_contact(id(1), "x", &[]).unwrap();
        assert!(s.requests().unwrap().is_empty());
        assert_eq!(ask(), (WAITING, false));
        assert!(s.requests().unwrap().is_empty(), "already a contact");
        s.remove_contact(id(1)).unwrap();
        assert_eq!(ask(), (REMOVED, false));
    }

    #[test]
    fn mailbox_requests() {
        let s = Store::memory();
        assert_eq!(s.ask_mailbox(id(1)).unwrap(), (DECLINED, false), "stranger");
        s.put_contact(id(1), "x", &[]).unwrap();
        assert_eq!(s.ask_mailbox(id(1)).unwrap(), (WAITING, true));
        assert_eq!(s.ask_mailbox(id(1)).unwrap(), (WAITING, false));
        s.withdraw_mailbox_request(id(1)).unwrap();
        assert!(s.requests().unwrap().is_empty());
        assert_eq!(s.ask_mailbox(id(1)).unwrap(), (WAITING, false), "too soon");
        assert_eq!(s.requests().unwrap()[0].seq, 1, "the same number");
        s.withdraw_mailbox_request(id(1)).unwrap();
        s.db()
            .execute_batch("UPDATE requests SET ts=ts-3601")
            .unwrap();
        assert_eq!(s.ask_mailbox(id(1)).unwrap(), (WAITING, true));
        s.host_for(id(1)).unwrap();
        assert!(s.requests().unwrap().is_empty());
        // Stopping also refuses the request that comes right after it.
        assert!(s.unhost(id(1)).unwrap());
        assert_eq!(s.ask_mailbox(id(1)).unwrap(), (DECLINED, false));
        s.withdraw_mailbox_request(id(1)).unwrap();
        assert_eq!(s.ask_mailbox(id(1)).unwrap(), (DECLINED, false));
        s.remove_contact(id(1)).unwrap();
        assert_eq!(s.requests().unwrap().len(), 1, "only the removed contact");
    }

    #[test]
    fn names_do_not_collide() {
        let s = Store::memory();
        let long = "\u{10d}".repeat(40);
        for (i, want) in ["jana", "jana 2", "jana 3"].iter().enumerate() {
            let n = s.free_name("jana").unwrap();
            assert_eq!(n, *want);
            s.put_contact(id(i as u8), &n, &[]).unwrap();
        }
        s.put_contact(id(9), &long, &[]).unwrap();
        assert_eq!(s.free_name(&long).unwrap().chars().count(), 40);
    }

    /// Notifications skip numbers they have already shown.
    #[test]
    fn repeated_mailbox_request_gets_a_new_number() {
        let s = Store::memory();
        s.put_contact(id(1), "x", &[]).unwrap();
        s.ask_mailbox(id(1)).unwrap();
        // A later request, already answered and forgotten.
        s.ask_contact(id(2), "y", at("10.0.0.1:5")).unwrap();
        let shown = s.requests().unwrap().last().unwrap().seq;
        s.put_contact(id(2), "y", &[]).unwrap();
        s.withdraw_mailbox_request(id(1)).unwrap();
        s.db()
            .execute_batch("UPDATE requests SET ts=ts-3601")
            .unwrap();
        assert_eq!(s.ask_mailbox(id(1)).unwrap(), (WAITING, true));
        let r = s.requests().unwrap();
        assert_eq!((r.len(), r[0].state, r[0].peer), (1, WAITING, id(1)));
        assert!(r[0].seq > shown, "{} was already shown", r[0].seq);
    }
}
