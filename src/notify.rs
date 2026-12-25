//! Desktop notifications over D-Bus (org.freedesktop.Notifications).
use crate::identity::PeerId;
use crate::log;
use crate::net::Node;
use crate::store::Unread;
use crate::store::requests::{request_kind, request_state};
use crate::text::clean;
use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{sleep, timeout};
use zbus::Variant;

const PREVIEW: usize = 200;

#[derive(Default)]
struct Desktop {
    bus: Option<zbus::Connection>,
    /// Last notification of each contact; a new one replaces it so they do not pile up.
    shown: HashMap<PeerId, u32>,
}

pub async fn run(node: Arc<Node>, with_text: bool) {
    let mut desktop = Desktop::default();
    let mut last = 0;
    let mut last_request = 0;
    let mut failing = false;
    loop {
        // Gives an open chat time to mark the message as read first.
        sleep(Duration::from_secs(1)).await;
        let shown = async {
            show(&node, &mut desktop, &mut last, with_text).await?;
            show_requests(&node, &mut desktop, &mut last_request).await
        };
        match shown.await {
            Ok(()) => {
                failing = false;
                node.received.notified().await;
            }
            Err(e) => {
                // For example before desktop login; unread messages are announced later.
                if !failing {
                    log!("cannot show a notification, will retry: {e:#}");
                }
                failing = true;
                desktop = Desktop::default();
                sleep(Duration::from_secs(30)).await;
            }
        }
    }
}

async fn show(node: &Node, desktop: &mut Desktop, last: &mut i64, with_text: bool) -> Result<()> {
    let contacts = node.store.contacts()?;
    for u in node.store.unread_after(*last)? {
        if let Some(c) = contacts.iter().find(|c| c.id == u.peer) {
            let body = body(&u, with_text);
            timeout(Duration::from_secs(5), desktop.send(u.peer, &c.name, &body)).await??;
        }
        *last = u.last_seq;
    }
    Ok(())
}

async fn show_requests(node: &Node, desktop: &mut Desktop, last: &mut i64) -> Result<()> {
    for r in node.store.requests()? {
        if r.state != request_state::WAITING || r.seq <= *last {
            continue;
        }
        let what = match r.kind {
            request_kind::MAILBOX => "wants to use this computer as a mailbox",
            _ => "wants to chat with you",
        };
        let body = format!("{} {what}. Open chatum to decide.", preview(&r.name));
        // All requests share one notification.
        timeout(
            Duration::from_secs(5),
            desktop.send(node.id, "chatum", &body),
        )
        .await??;
        *last = r.seq;
    }
    Ok(())
}

fn body(u: &Unread, with_text: bool) -> String {
    let mut s = match (with_text, u.count) {
        (_, 1) if u.cancelled => return "Message cancelled by sender".into(),
        (true, 1) => return preview(&u.text),
        (false, 1) => return "New message".into(),
        (_, n) => format!("Unread messages: {n}"),
    };
    if with_text && !u.cancelled {
        s.push('\n');
        s.push_str(&preview(&u.text));
    }
    s
}

/// Shortens the text and escapes markup the desktop could interpret.
fn preview(text: &str) -> String {
    let text = clean(text);
    let mut s: String = text.chars().take(PREVIEW).collect();
    if text.chars().nth(PREVIEW).is_some() {
        s.push('\u{2026}');
    }
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

impl Desktop {
    async fn send(&mut self, peer: PeerId, title: &str, body: &str) -> Result<()> {
        let bus = match &self.bus {
            Some(b) => b.clone(),
            None => self.bus.insert(zbus::Connection::session().await?).clone(),
        };
        let replaces = self.shown.get(&peer).copied().unwrap_or(0);
        let hints = HashMap::from([("category", Variant::from("im.received"))]);
        let none: &[&str] = &[];
        let reply = bus
            .call_method(
                Some("org.freedesktop.Notifications"),
                "/org/freedesktop/Notifications",
                Some("org.freedesktop.Notifications"),
                "Notify",
                &(
                    "chatum",
                    replaces,
                    "mail-unread",
                    title,
                    body,
                    none,
                    hints,
                    -1i32,
                ),
            )
            .await?;
        self.shown.insert(peer, reply.body().deserialize()?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bodies() {
        let mut u = Unread {
            peer: PeerId([1; 32]),
            count: 1,
            cancelled: false,
            last_seq: 1,
            text: "<b>&".into(),
        };
        assert_eq!(body(&u, true), "&lt;b&gt;&amp;");
        assert_eq!(body(&u, false), "New message");
        u.count = 3;
        assert_eq!(body(&u, false), "Unread messages: 3");
        assert_eq!(preview(&"\u{10d}".repeat(300)).chars().count(), PREVIEW + 1);
    }
}
