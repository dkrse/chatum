//! Local daemon <-> client protocol: one JSON object per line over a Unix socket.
use serde::{Deserialize, Serialize};

/// Maximum message text length in bytes.
pub const MAX_TEXT: usize = 16 * 1024;

#[derive(Serialize, Deserialize, Debug)]
pub enum Request {
    Info,
    Contacts,
    PutContact {
        name: String,
        id: String,
        addrs: Vec<String>,
    },
    RemoveContact {
        id: String,
    },
    /// The last messages, or the last ones older than `before`, in order.
    History {
        id: String,
        before: Option<i64>,
        limit: u32,
    },
    Send {
        id: String,
        text: String,
    },
    MarkRead {
        id: String,
        upto: i64,
    },
    /// Cancel the last waiting message, or all of them.
    Cancel {
        id: String,
        all: bool,
    },
    /// Offer a file. The client has already read it and computed the hash.
    SendFile {
        id: String,
        path: String,
        size: u64,
        sha256: String,
    },
    /// The last file offers of all contacts.
    Files,
    AcceptFile {
        seq: i64,
    },
    RejectFile {
        seq: i64,
    },
    /// What others want from the user.
    Requests,
    /// `name`: how to call the new contact; by default what it calls itself.
    Approve {
        seq: i64,
        name: Option<String>,
    },
    Decline {
        seq: i64,
    },
    Mailboxes,
    /// Use a contact's computer as my mailbox, or stop.
    UseMailbox {
        id: String,
        on: bool,
    },
    /// Let a contact use this computer as a mailbox, or stop.
    HostMailbox {
        id: String,
        on: bool,
    },
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Response {
    Ok,
    Error(String),
    /// The answer to `Send` if the message was not stored. The user gets the text back.
    NotSent {
        id: String,
        text: String,
        error: String,
    },
    Info {
        id: String,
        port: u16,
    },
    Contacts(Vec<ContactInfo>),
    History {
        id: String,
        before: Option<i64>,
        messages: Vec<Message>,
    },
    /// Pushed by the daemon: something changed, reload.
    Changed,
    Cancelled(usize),
    /// Waiting ones first.
    Requests(Vec<RequestInfo>),
    Mailboxes {
        /// Contact ID and `store::mail::mailbox_state`.
        using: Vec<(String, u8)>,
        /// Contact ID, number and size of held parcels.
        hosting: Vec<(String, u32, u64)>,
    },
    /// Contact IDs with file messages, the newest last.
    Files(Vec<(String, Message)>),
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ContactInfo {
    pub id: String,
    pub name: String,
    pub addrs: Vec<String>,
    pub online: bool,
    pub approval: Approval,
    pub unread: u32,
}

/// What a contact that we have added thinks about it, as far as we know.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Approval {
    #[default]
    Unknown,
    Waiting,
    Declined,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RequestInfo {
    pub seq: i64,
    pub id: String,
    pub name: String,
    pub addr: String,
    /// See `store::requests::request_kind` and `request_state`.
    pub kind: u8,
    pub state: u8,
    pub time: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Message {
    pub seq: i64,
    pub outgoing: bool,
    pub text: String,
    pub state: u8,
    /// 0 = no; sent: 1 = peer not informed yet, 2 = peer informed; received: 1 = cancelled.
    pub cancelled: u8,
    pub time: String,
    /// A sent message waits in a mailbox of the receiver.
    pub in_mailbox: bool,
    pub file: Option<FileInfo>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FileInfo {
    pub mid: String,
    pub name: String,
    pub size: u64,
    /// See `store::file_state`.
    pub state: u8,
    /// Where a received file is, or why a transfer failed.
    pub detail: String,
    /// Bytes received so far.
    pub done: u64,
}
