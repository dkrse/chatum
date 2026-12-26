# chatum

A small encrypted 1:1 chat for Linux and FreeBSD without its own server. Computers find each other on the
local network; elsewhere they connect over any VPN.

![The chat with contacts, read receipts, a link and a received file](docs/chat.png)

## Install or update

Unpack the archive for your processor (`uname -m`) and install it for your user, without sudo:

    tar -xzf chatum-0.7.2-aarch64.tar.gz
    cd chatum-0.7.2-aarch64
    ./install.sh

It works on Debian, Ubuntu, Fedora, Arch and other systems with glibc 2.27 or newer (not on Alpine),
puts the programs into `~/.local/bin` and runs the daemon in the background: with systemd it also
starts with the computer, without it when you log in to a desktop. `./install.sh remove` uninstalls
chatum and keeps your data.

On FreeBSD use `chatum-0.7.2-freebsd-amd64.tar.gz` (FreeBSD 14 or newer) in the same way. The daemon
starts with the computer from a line in your crontab, which `remove` deletes again, and once more when
you log in to a desktop: only then can it show notifications. On a server without a desktop look for
requests with `chatum requests`.

The same command updates: it stops every running chatumd of your user, even one that hangs, replaces
the programs and starts the new version. Your ID, contacts and history stay. A new version can change
the database so that an older one cannot use it: copy `~/.local/share/chatum` before an update if you
may want to go back.

To try it without installing, run `./chatumd` in the unpacked directory. It also stops a running
chatumd of the same user and takes over.

Then, in the unpacked directory or without `./` once installed:

    ./chatum id                               # one side tells its ID to the other
    ./chatum add krse <ID>                    # the other adds it: local network
    ./chatum add krse <ID> 10.8.0.5           # or with an address or host name in a VPN
    ./chatum                                  # open the chat, on both sides

`./chatum help` lists all commands.

## Requests

Only one side has to add the other. The other side gets a request with a notification, and sees it
when it opens the chat: Ctrl+Y accepts, Ctrl+N declines, Tab leaves it for later. Without the chat:

    ./chatum requests                   # numbers, IDs and addresses
    ./chatum approve 3                  # or: approve 3 Jana, to choose the name
    ./chatum decline 3

![A request from a new person](docs/request.png)

- Before you accept, the other side can send you nothing but the request. Its messages wait there.
- The name in a request is chosen by the sender. If you are not sure who it is, compare the ID with
  the one they see in `chatum id`. You get a warning if one of your contacts has the same name.
- `chatum rename krse Kristian` changes the name of a contact, only for you.
- The one who asks sees whether you have accepted or declined.
- A declined request does not come back. A contact you removed is not told, and new requests from it
  are ignored without a notification. `chatum requests` lists both, and `approve` allows them again.
- A request to use your computer as a mailbox (see below) works the same way.
- Both sides need version 0.5 or newer. With 0.3 and 0.4 both still have to add each other.

## Messages

- States: waiting, in mailbox (see below), delivered, read. A waiting message is stored on the
  sender's disk until the other side connects and has accepted the sender.
- `chatum cancel <contact>` or Ctrl+Z in the chat cancels the last waiting message. The other
  side sees that a message was cancelled, not its text. If the message was already read,
  it is shown as read instead.
- `chatum remove <contact>` disconnects the contact and cancels waiting messages. History is
  kept. The contact is not told, and still gets messages that are already in a mailbox.
- In the chat F1 or `/help` shows all keys, and Ctrl+X quits. (Some terminals keep F1 for themselves.)
- Enter sends and Ctrl+Enter starts a new line. Many terminals cannot tell
  Ctrl+Enter from Enter; Alt+Enter does the same in them.
- If a message cannot be stored, for example on a full disk, its text comes back to the input line.
- What you write stays with its contact. After Tab the next contact has its own text, and ✎ in the list
  marks those with an unsent one. These texts are not stored: they are gone when you close the chat.
- If the open contact is removed in another terminal while you write, the chat shows another one and
  keeps your text in sight. The first Enter then only tells you who it is, the second one sends.
- Tab goes through requests and contacts. If there are more than fit into the window, the list moves with
  you and shows below how many are hidden, and how many of them have unread messages.
- The chat loads the last 50 messages; older ones load while you scroll up with PgUp or the mouse
  wheel.
- `chatum export` writes a ZIP with `chatum-export.json`. **The export is not encrypted.**

### Searching

Ctrl+F or `/search <words>` in the chat searches the messages of all contacts. Enter opens a found message
among those around it, and Ctrl+End goes back to the newest one. Without the chat:

    ./chatum search meeting friday

![Messages found in all chats](docs/search.png)

The pencil ✎ next to `krse` in the picture has nothing to do with searching: it marks a contact to whom you
have started to write something and have not sent it yet (see [Messages](#messages)).

- A message is found if it contains all the words, in any order, also as parts of longer words. Case and
  accents do not matter: `dakujem` finds `Ďakujem`.
- You get the last 100 matches. File names are searched too, the content of files is not.
- `chatum search` also finds messages of removed contacts, and works without the daemon.

### Copying text and links

A long link takes several rows in the chat, but it is copied as one line. Line ends are copied only
where the sender wrote them.

![A long link copied with a double click](docs/copy.png)

- With the mouse: select the text, it is copied when you release the button. A double click copies a
  whole link or word. The selection stays in the window with messages.
- Without a mouse: F3, then Up and Down choose a message, Left and Right the whole message or only a
  link in it. Ctrl+C copies it, Esc goes back.
- Paste as usual. Ctrl+Shift+C is not needed: most terminals keep it for their own selection, and there
  is none, because the mouse belongs to the chat.
- The chat sets the clipboard of the desktop itself; no other program is needed. Over ssh it can only ask
  the terminal, and not every terminal does it. The chat then says "Perhaps not copied": press F3 and V.
  This shows the message alone, so that you can select it and copy it with the terminal, usually with
  Ctrl+Shift+C.
- While you hold Shift, most terminals use the mouse as they do without chatum, for example to paste with
  the middle button.

## Mailbox: messages while you are offline

Without a mailbox a message waits at the sender until both of you are online. A mailbox is a contact's
computer that is always on, for example your own small server with its own chatum ID. It holds
messages for you until you connect:

    ./chatum mailbox use odroid         # on your computer; you choose your own mailboxes, up to 3
    ./chatum requests                   # on that computer: shows the request
    ./chatum approve 1                  # nothing is held without this
    ./chatum mailbox                    # state on either side

On that computer `chatum mailbox host krse` allows it without a request, also after declining.

![A message to an offline contact waits in a mailbox](docs/mailbox.png)

- Your contacts learn about it when they are next connected to you, and use it when you are offline.
- The sender sees `in mailbox`; delivery and read receipts come back the same way.
- Once it has approved, the host learns the IDs of all your contacts, who writes to whom, when, the
  approximate size, and that a message was cancelled, but not the text.
- The host cannot change or invent messages, only lose or delay them. The sender keeps every message
  until it is confirmed.
- Every message has its own key, which is deleted after use, or about 40 days after newer keys were
  exchanged if the message never comes. Keys stolen later do not open copies of old messages. (File
  systems and SSDs may keep deleted data for a while; use disk encryption.)
- The host keeps at most 50 MB for one person (10 MB or 2,000 messages from one sender) for 30 days.
- The mailbox must be reachable by both sides (LAN or VPN). Files are not sent through it.
- To receive answers while you are offline as well, both of you need a mailbox.
- `mailbox stop` and `mailbox unhost` end it. What the host still holds is deleted.

## Files

    ./chatum sendfile krse photo.jpg    # or /file photo.jpg in the chat
    ./chatum files                      # numbers and progress
    ./chatum accept 12                  # or /accept 12 in the chat
    ./chatum reject 12                  # refuse, or stop receiving

- Nothing is downloaded before you accept. Files go directly between the two computers.
- An interrupted transfer continues where it stopped. The SHA-256 of the result is checked. If the
  unfinished part was damaged, for example by a power failure, the file is downloaded again.
- If the sender cannot read the file, the transfer fails and you can accept it again later.
- The sender must keep the file unchanged until it is received; chatum does not copy it.
- Received files are in `~/chatum-files` (see `download_dir`). Existing files are never replaced.

## Backup

    ./chatum backup                     # asks for a password, at least 10 characters
    ./chatum restore <file>             # on a new computer, before the first start of chatumd

- The backup holds the identity, contacts, requests and history, but not received files or the configuration.
- It is encrypted with ChaCha20-Poly1305 and a key made from the password by Argon2id. A forgotten
  password cannot be recovered.
- **Never run the same identity on two computers at once.** Messages would reach only one of them.

## Network

- UDP 47700: encrypted connections (QUIC, TLS 1.3), accepted only from private IPv4 addresses (10/8,
  172.16/12, 192.168/16, 169.254/16, 100.64/10) and this computer. Any VPN that uses them works.
- UDP 47701: LAN announcement (multicast 239.255.71.7) with the public key and port. It goes to every
  network with a private address, so computers find each other also while a VPN is on, or with Wi-Fi and
  a cable at once.
- With a firewall, allow these ports on at least one of the two computers.

Optional settings in `~/.config/chatum/config.json`:

    {
      "port": 47700,
      "lan_discovery": true,
      "notifications": true,
      "notification_text": true,
      "download_dir": "~/chatum-files",
      "name": "krse",
      "requests": true
    }

- `name` is how you are introduced to people you add. Without it they see your user and computer name,
  like `krse@laptop`.
- With `"requests": false` strangers cannot ask; then both sides have to add each other.

Restart the daemon after a change: `systemctl --user restart chatumd`, or without systemd run `install.sh` again.

## Data

`~/.local/share/chatum/` holds `identity.key` (private key, never share it) and `chatum.db`.
History on disk is not encrypted, only protected by file permissions. Use disk encryption (LUKS).
Keep the two files together: without its key, chatum refuses to start with an existing history.

If something does not work, look at the log: `journalctl --user -u chatumd -n 50`, or without systemd and on FreeBSD
`~/.local/share/chatum/chatumd.log`.

## Security

- Only contacts you added or accepted can send you anything; both sides prove their Ed25519 key in
  TLS 1.3 with a post-quantum key exchange. Everything depends on having the right ID: get it in
  person or over a channel you trust, and check the ID in a request before you accept it.
- Anyone who can reach UDP port 47700 can send you a request. At most 50 wait at once, 5 from one
  address. `"requests": false` turns them off, but then a stranger can test whether you know a
  given ID.
- Anyone in the same LAN, or in a VPN that passes on multicast, can see your public key and that chatum is
  running. `"lan_discovery": false`
  only stops the announcements: anyone who can reach UDP port 47700 still gets your public key. Block
  the port on networks you do not trust.
- Direct connections use new keys every time, but not for every message.
- A contact can have at most 10,000 unread messages with you; more wait at the sender. Read messages
  are not limited.
- Programs running under your user account can read your key and history.

## Development

    cargo test                      # unit and end-to-end tests
    packaging/build-release.sh      # Linux: archives for x86_64 and aarch64, glibc 2.27+
                                    # FreeBSD: archive for that computer
    packaging/test-install.sh       # Linux: installs and removes the built archive in a sandbox
    packaging/test-clipboard.py     # Linux: copies from the chat in a real GNOME without a screen
    packaging/test-lan.sh           # Linux: two computers find each other in a simulated network

On FreeBSD one test is skipped, because it needs more loopback addresses than 127.0.0.1.
The scripts in `packaging` do not touch your chatum, clipboard or network. `test-install.sh` and
`test-clipboard.py` need `bwrap` (package bubblewrap), `test-clipboard.py` also GNOME. Run `cargo build` before
the last two.
On Linux `build-release.sh` needs `zig` and `cargo-zigbuild` (for example `pip install ziglang cargo-zigbuild`).

## License

MIT, see [LICENSE](LICENSE). Author: krse.
