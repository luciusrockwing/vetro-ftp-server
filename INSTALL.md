# USB FTP Server for Vetro — install & use

FTP server plugin (Vetro Shard) for Samsung Tizen TVs running Vetro. Serves the USB
HDD plugged into the TV over the LAN. Pure Node (`net` + `fs`), no binaries, no
dependencies, no `exec` permission. Built and tested against the plugin API in
`app/docs/plugins.md` (vetro 0.5.x, API 1).

## Files

```
ftp-server/                      plugin source (manifest.json, index.js, README.md)
dist/                            build output of scripts/pack.js — ftp-server-0.2.1.vplugin
scripts/pack.js                  repack from source; reproduces the bundle byte-for-byte
README.md                        project readme
INSTALL.md                       this file
```

Bundle SHA-256 (0.2.1):
`16a520a408c2c88980052f613e904da78269674bd0b2e7edceccdc8efefb72df`

## What changed in 0.2.1 (the third implementation's audit, merged)

A third review (Gemini's, covering both this plugin and Claude's `ftp-usb`)
was read line by line like the others, and everything that held up was folded
in. Two review agents then audited the merged code, and it passed 75 functional
checks driven over real sockets (login, listings, uploads, downloads, resume
in both directions, active mode PORT/EPRT, jail attempts including the
dangling-symlink write, ABOR ordering, lockouts, settings routes):

- **Dangling-symlink write hole closed**: a symlink on the drive pointing at a
  missing file outside the root used to let `STOR` create that file outside
  the jail. A leaf whose `realpath` fails is now checked with `lstat` and
  refused if it is a symlink. (Both earlier implementations had this hole.)
- Drive detection reads `/proc/mounts` first (real filesystems on `/dev/sd*`
  or under the known bases, virtual ones skipped), then falls back to scanning
  `/dtv/usb` (the Samsung classic), `/opt/media/USBDrive*` (newer Tizen),
  `/media`, `/mnt`. Empty drives count; results are cached for 2 seconds so
  status polling stays cheap.
- The passive reply IP defaults to the address of the control connection
  itself, so a multi-homed TV answers with the right interface (the manual
  Reply IP override remains for NAT).
- Listings are streamed one line at a time under write/drain backpressure -
  no 2000-entry stat burst, no full-listing string in RAM. Entries are
  `lstat`-ed; symlinks pointing outside the root (or dangling) are skipped,
  so a listing no longer leaks their target's metadata. Sorted, capped at
  4000 entries.
- `ABOR` mid-transfer answers `426` (transfer aborted) and then `226` (abort
  OK), in that order; a lone Telnet IAC split across TCP segments no longer
  eats the following abort byte.
- `REST` now also resumes uploads (`REST` + `STOR` writes in place from the
  offset), and the offset survives an intervening `PASV`/`PORT`/`TYPE`; a
  failed `RETR` no longer leaves a stale offset behind.
- `EPRT` (extended active mode, IPv4) with the same anti-bounce rules as
  `PORT` (the client's own address, ports 1024+).
- Idle data connections are reaped after 2 minutes of silence, so a vanished
  client cannot pin a session and its client slot forever; a stalled disk
  write after the client has sent everything gets the same grace.
- A refused or rate-limited connection can no longer crash the host process
  when the peer resets it: the early-refuse paths had no `error` listener,
  and the plugin runs inside the Vetro dashboard, so an unhandled socket
  error would have taken the whole dashboard down (reproduced, then fixed).
- The PBKDF2 call adapts to Node 6's swapped `keylen`/`iterations` order, so
  password hashing is correct on old and new TVs alike.
- Settings: a port change restarts the listener live (the save button
  reports the outcome; no more Shard toggle), the config is written to disk
  before it is applied in memory, `pwHash`/`pwSalt` in a settings POST are
  ignored, and a hashed config never carries the legacy plaintext alongside.
- The FTP tab shows a small recent-events log, the connect address
  (`ftp://TV_IP:port`), and refreshes its status line right after saving.
- Manual root paths naming a whole system area (`/etc`, `/usr`, ...) are
  rejected at save time; `RNFR` on the root is refused; `TYPE A` is honestly
  answered `504` (every transfer is binary); streams use 32 KiB watermarks;
  the 300-error transfer paths now also close a dangling passive listener.

Still deliberately NOT taken: refusing login until a password is set (the
`tv`/`tv` defaults keep working, with the warning in the status line), and a
passive-only switch (active `PORT`/`EPRT` stays, pinned to the client's own
address and unprivileged ports). Gemini's claim that the settings page was
held in RAM permanently did not hold for this code (it is rebuilt per
request); the password-plaintext re-store it flagged did hold and is fixed.

## What changed in 0.2.0 (learned from auditing a second implementation)

A second, independent FTP plugin for the same brief was reviewed line by line
(Claude's `ftp-usb-0.1.0`); the ideas that held up were folded in here:

- The saved password is stored only as a salted PBKDF2 hash, never as text.
  A config saved by 0.1.1 keeps working as-is and is re-stored hashed on the
  next settings save. Blank password still keeps the current one.
- Failed logins are also counted per address across connections (10 in a
  5-minute window); a burned address gets `421` before the banner instead of
  free retry slots. A successful login clears the record.
- Telnet IAC escapes are stripped from the raw bytes before UTF-8 decoding,
  so FileZilla's out-of-band abort (IAC IP + IAC DM before `ABOR`) lands as a
  real abort (`426`) instead of being mangled into junk.
- `REST` and `RNFR` state is cleared by every unrelated command in dispatch,
  so a stale resume offset or rename source can never leak into a later
  transfer (the normal PASV → REST → RETR resume order is untouched).
- `EPSV ALL` is answered `200` per RFC 2428.
- Settings save now rejects instead of silently fixing: password 4–64 chars
  without control characters, username charset, control port inside the
  passive range, passive spans over 256 ports, and spans smaller than the
  client cap. The save response no longer echoes the hash back.
- Status line shows a default-credentials warning only while the password is
  actually still the default.

What was deliberately NOT taken: passive-only design (active `PORT` stays,
with its anti-bounce checks), streaming listings without a cap (listings stay
bounded and sorted here), and refusing login until a password is set (the
defaults keep working, with the warning in the status line instead).

## What changed in 0.1.1 (code review pass)

Two reviewers audited the 0.1.0 code (FTP protocol correctness, ES5/Node 4.4,
resource lifetime, Vetro API compliance, security). Fixes shipped in 0.1.1:

- Crash on disconnect while a transfer was waiting for its data connection.
- The idle timeout no longer kills transfers longer than the idle setting.
- Symlinks on the drive can no longer serve or write outside the root
  (`fs.realpath` containment on top of the lexical chroot).
- `PORT` anti-bounce: data target must match the client's address, privileged
  ports refused; passive data connections pinned to the same address.
- Pipelined transfer commands can no longer interleave into one data socket.
- `REST` can no longer leak an offset into a later `STOR`/`RETR`.
- Filenames containing CR/LF can no longer forge lines in listings.
- UTF-8 filenames split across TCP chunks no longer mangle commands.
- Login failures are delayed and lock the connection out after 5 tries.
- Settings GET no longer returns the password; blank password keeps the current one.
- Listings are capped (2000 entries) and sent in sorted order; `MDTM` is UTC.

## Install

### A. From the dashboard (recommended)

1. Build the bundle first — one command, Node only, no dependencies:
   `node scripts/pack.js ftp-server dist`
2. Vetro → **Vetro Shards** → **Add a plugin** → switch on **Developer mode** when asked.
3. **or from a file** → pick `dist/ftp-server-0.2.1.vplugin` → install. Updating over
   an installed older version keeps user, password and every setting.
4. The plugin installs **switched off** — flip it on.

### B. Copy by hand

Copy the `ftp-server/` folder to the TV, into Vetro's plugin folder
(the path is also shown on the Shards page):

```
/opt/usr/home/owner/share/vetro-plugins/ftp-server/
```

(`scp ftp-server/ root@TV_IP:/opt/usr/home/owner/share/vetro-plugins/` or use the
Shell Shard to extract a tar). Restart Vetro — hand-copied folders load at start,
then switch the plugin on.

## Configure — the FTP tab

With the plugin running, open **Vetro Shards → FTP**:

- **User / Password** — defaults are `tv` / `tv`. Change them before real use. Saving a
  blank password keeps the current one. A saved password is stored only as a salted
  PBKDF2 hash in the config, never as text (4–64 characters, no control characters).
- **Port** — default `2121`. `21` works too (Vetro's service binds it fine); a port
  change saves live and restarts the FTP listener on the spot (connected
  clients reconnect).
- **Reply IP (PASV)** — what the server quotes in `227` replies. Empty = auto-detect
  from the TV's interfaces; set it if the client sits on another subnet (NAT) and
  passive mode cannot connect.
- **Root path** — `auto` picks the first mounted drive under `/dtv/usb/` (the Samsung
  mount point), then `/media`, `/mnt`. Press **Detect USB** to list mounts; you can
  also paste a path, e.g. `/dtv/usb/sda1`.
- **Read-only** — uploads/deletes/rename blocked, downloads keep working.
- **Passive ports** — `0` = any free port (fine on a plain home LAN). Set a range
  like `50000-50100` if there is a firewall between you and the TV, and allow it there.
- **Max clients / Idle timeout** — RAM guards: connections beyond the cap are refused
  (`421`), idle control connections are dropped after the timeout (`0` = never).

Changes save live (user, password, root, read-only, passive range, limits, port);
the port change restarts the listener itself, everything else applies at once.

## How FTP works here (30-second version)

Two connections per session: the **control** channel (the port setting — browsing,
commands) and one **data** channel per transfer. In **passive** mode — what every
browser, FileZilla and curl use by default — the client asks (`PASV`/`EPSV`) and the
TV opens a temporary data port and tells the client its number. In **active** mode
(`PORT`) the TV connects out to the client instead. It is plain FTP, no encryption:
anyone on the LAN with the password can read and write the drive, so keep it LAN-only
and change the default password. The USB drive only exists while it is mounted; if the
TV was just switched on, give it a few seconds.

## Connect

- **FileZilla**: Host = TV IP, Port = 2121, Logon = normal, user/password from the tab.
- **Windows Explorer**: `ftp://tv@TV_IP:2121/` in the address bar.
- **macOS Finder**: Connect to Server → `ftp://tv@TV_IP:2121/`.
- **curl**: upload `curl -T file.mp4 "ftp://tv:tv@TV_IP:2121/"`, list `curl "ftp://tv:tv@TV_IP:2121/"`.

The TV IP: status line of the FTP tab, the router, or TV Settings → Network.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `530 Login incorrect` | wrong user or password — check the FTP tab |
| `421 Too many failed logins from your address` | the address burned its 10 tries in 5 minutes — stop guessing, wait out the window |
| `425 No data connection` | passive data port blocked — set a fixed passive range and allow it in the firewall, or use active mode |
| `550 No USB drive found` | drive not mounted yet (TV just booted) or unplugged — replug, check the FTP tab mounts line |
| Login banner says no drive found | same: mounts appear under `/dtv/usb/*` once Tizen mounts the disk |
| Files missing / wrong folder | root path wrong — press Detect USB and pick the real mount |
| `421 Too many connections` | max clients cap hit — close an idle client or raise the cap |
| TV IP changed | DHCP reassignment — reserve the TV's IP in the router |
| Port 21 in use / refused | something else on the TV binds it — stay on 2121 |

## Supported commands

USER, PASS, QUIT, SYST, FEAT, HELP, NOOP, OPTS UTF8, TYPE, MODE, STRU, STAT, PWD,
CWD, CDUP, PASV, EPSV, PORT, LIST, NLST, SIZE, MDTM, REST, RETR, STOR, APPE, DELE,
MKD, RMD, RNFR, RNTO, ABOR, ALLO, AUTH. Binary mode only (`TYPE A` is accepted but
every transfer is binary); UTF-8 names; resume via `REST STREAM`.

## Build from source

Needs Node only (no npm packages):

```
node scripts/pack.js ftp-server dist
```

`pack.js` follows Vetro's official packing rules and reproduces the 0.2.1 bundle
byte-for-byte; it prints the SHA-256 so you can compare against the value above. For the same manifest validation the TV runs at install time,
use Vetro's own tooling from the Vetro repo:

```
node scripts/vetro-plugin.cjs check ftp-server    # same checks the TV runs
node scripts/vetro-plugin.cjs pack  ftp-server    # ftp-server-0.2.1.vplugin + SHA-256
```

`check` was run against this source on the vetro repo's own tooling — result:
`OK ftp-server 0.2.1 · 2 files · 81121 bytes`. The code is strict ES5 (verified with
acorn, ecmaVersion 5) so it runs on the Node 4.4 that older TVs ship, and on Node 10/12
that newer models like the Q65B use.
