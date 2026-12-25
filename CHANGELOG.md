# Changelog

## 0.5.2 - 2026-12-25

Works with 0.3 to 0.5.1. Nothing important changes on Linux.

### Added
- FreeBSD 14 on amd64, with the same `install.sh`. It starts the daemon from the user's crontab.
- `build-release.sh` also builds on FreeBSD.

### Changed
- `install.sh` refuses an archive for another operating system.
- Running processes are recognized without `/proc` on FreeBSD, when a new `chatumd` takes over and when
  leftovers of an interrupted backup are deleted.

## 0.5.1 - 2026-12-25

Fixes from an audit. Works with 0.3 to 0.5.0. Update mailbox hosts first. Changes the database: 0.5.0
and older cannot use it afterwards.

### Security
- A mailbox host that kept changing its answer could make us send updates to all contacts without end.
- The host learns your contacts only after it has approved the mailbox, not with the request.
- A request from somebody with the name of one of your contacts is marked with a warning.
- A stranger could keep the disk busy by repeating a request with changes.
- A contact could repeat a mailbox request, and its notification, without limit.
- A held or repeated Ctrl+Y or Ctrl+N cannot answer the next request before you have seen it.

### Fixed
- If the log could not be written, for example on a full disk, a contact could stay unreachable until
  a restart.
- Contacts removed by an older version came back as requests. (Those without any messages still can,
  because nothing is left to recognize them by.)
- If `identity.key` is missing next to an existing history, no new identity is created.

## 0.5.0 - 2026-12-25

Works with 0.3 and 0.4, but requests need 0.5 on both sides. Changes the database: older versions
cannot use it afterwards.

### Added
- Requests: only one side adds the other, who accepts or declines (in the chat, or with `requests`,
  `approve`, `decline`). The same for using a computer as a mailbox.
- `rename` changes the name of a contact.
- `name` and `requests` in the configuration.

### Changed
- The one who added a contact sees whether the other side still has to accept or has declined.

### Removed
- `verify` and the mark for verified contacts. It changed nothing about how messages are sent;
  compare IDs instead.

### Fixed
- A person who may leave messages in a mailbox and also added its host saw the host as online.
- `mailbox stop` could be lost when the host answered at the same moment.
- A starting `chatumd` could give up because the old one had ended but was still listed.

## 0.4.1 - 2026-12-25

Fixes from a security audit. Works with 0.3 and 0.4.0. Update mailbox hosts first.

### Added
- Messages with more lines: F2 in the chat chooses whether Enter or Ctrl+Enter (Alt+Enter) sends;
  the other one starts a new line. Pasted text keeps its lines.
- `install.sh` in the archive installs chatum for the user on any Linux with glibc 2.27, replaces an
  older version (it stops every running chatumd first), and uninstalls it with `remove`. It replaces
  `chatum setup` and the .deb package.
- A starting `chatumd` stops the running one, also an older one, and takes over.
- An incompatible version of the other side is explained in the log.

### Security
- A contact could make a mailbox host send the same refused messages forever and block others.
- A contact could fill a mailbox with empty messages.
- Strangers named by a mailbox owner could use up the memory of the host.
- A slow or hostile mailbox host could keep a contact from using the others.
- Keys of messages that a host never delivers expire; used keys are also removed from the
  database log.
- Forged LAN announcements cost less and cannot hide a mailbox host.
- A contact can no longer make us look up names or contact services on this computer.
- Unencrypted temporary files of an interrupted backup or restore are deleted at the next start.
- The documentation says what a mailbox host and people on the same network can see.

## 0.4.0 - 2026-12-25

Works with 0.3, but mailboxes need 0.4 on all three computers.

### Added
- Mailboxes: a contact's computer that is always on can hold encrypted messages and receipts for
  you while you are offline (`mailbox use`, `stop`, `host`, `unhost`).
- The state `in mailbox` of a sent message.

### Changed
- The program and documentation speak of any VPN instead of one product.

### Security
- Every message in a mailbox has its own key, deleted after use. Backups do not contain these keys.
- Deleted data is overwritten in the database file.


## 0.3.0 - 2026-12-25

Does not connect to older versions: update both sides.

### Added
- File transfer: `sendfile`, `files`, `accept`, `reject`, and `/file`, `/accept`, `/reject` in the
  chat. Interrupted transfers continue, the content is checked with SHA-256.
- `verify`: a 40-digit code to compare with a contact, and a mark for verified contacts.
- `backup` and `restore`: identity, contacts and history in one encrypted file.
- `download_dir` in the configuration.
- The export contains files and verified contacts.

### Security
- A contact can read only files offered to it, and only until they are received or refused.
- File names from a peer cannot leave the download directory, hide files or replace existing ones.
- At most two simultaneous uploads per contact; unread uploads cannot block messages.

### Changed
- Larger network windows for faster transfers over distant connections.

## 0.2.1 - 2026-12-25

### Added
- The chat loads history in pages of 50 messages and keeps its place when a message arrives.

### Security
- Text from a peer can no longer control the terminal through the log of `chatumd`.
- A message can no longer imitate another one in `chatum log`.
- Strangers can no longer use up all slots for incoming connections.
- Forged LAN announcements can no longer hide a contact or cause constant dialing.
- Limits for unread messages and receipts from one contact.
- The key and the database are private even if the directory is not.

## 0.2.0 - 2026-12-25

Does not connect to 0.1.

### Added
- Builds for ARM (aarch64) and older systems with glibc 2.27.
- `cancel` and Ctrl+X: cancel a waiting message; the other side is told.
- `export`: the whole history as zipped JSON.
- `remove` accepts an ID; `id` works without the daemon.
- The reason of a failed connection is logged.

### Changed
- The program and documentation are in English.

### Fixed
- Messages waited about 15 seconds after the other side crashed and restarted.
- The client did not find a daemon started from another kind of session (ssh, su, systemd).

## 0.1.0 - 2026-12-25

### Added
- Encrypted 1:1 chat over the local network and VPNs, with a background daemon and a terminal
  client.
- Offline queue, delivery and read receipts, LAN discovery, desktop notifications.
