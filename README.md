# Vetro FTP Server

![version](https://img.shields.io/badge/version-0.2.1-0078d4) ![node](https://img.shields.io/badge/node-%E2%89%A54.4_(ES5)-339933) ![dependencies](https://img.shields.io/badge/dependencies-none-orange) ![permissions](https://img.shields.io/badge/permissions-none-green)

A Vetro Shard that serves the USB drive plugged into a Samsung Tizen TV over FTP. Pure Node (`net` + `fs`), no binaries, no dependencies, no `exec` permission — one small file that runs comfortably inside the TV's dashboard. Transfers are streamed, so a 40 GB copy costs about the RAM of a few sockets, not the size of a file.

> [!IMPORTANT]
> This is plain FTP, not FTPS or SFTP — traffic is unencrypted. Anyone on the LAN with the password can read and write the drive. Keep it LAN-only, and change the default `tv` / `tv` credentials before real use.

## Download

The ready-made bundle is attached to the [v0.2.1 release](https://github.com/luciusrockwing/vetro-ftp-server/releases/tag/v0.2.1) — no build step needed:

[ftp-server-0.2.1.vplugin](https://github.com/luciusrockwing/vetro-ftp-server/releases/download/v0.2.1/ftp-server-0.2.1.vplugin) — SHA-256 `16a520a408c2c88980052f613e904da78269674bd0b2e7edceccdc8efefb72df`

Prefer building it yourself? [Build from source](#build-from-source) — the output is byte-for-byte identical.

## Features

- One FTP user + password; the saved password is stored only as a salted PBKDF2 hash, never as text
- USB root auto-detected from `/proc/mounts` first, then a scan of `/dtv/usb`, `/opt/media/USBDrive*`, `/media`, `/mnt` — with manual override and a safety guard
- Passive (`PASV`/`EPSV`) and active (`PORT`/`EPRT`) mode, with an optional fixed passive port range for firewalls and a NAT reply-IP override
- Full command set: `LIST` `NLST` `SIZE` `MDTM` `RETR` `STOR` `APPE` `DELE` `MKD` `RMD` `RNFR`/`RNTO` `REST` (resume downloads **and** uploads), `ABOR`, `STAT`, `HELP`, and more
- Path safety: lexical chroot plus `fs.realpath` containment, symlink-aware listings, data peers pinned to the control connection's address, `PORT` anti-bounce checks, per-address login lockout
- RAM discipline: streamed transfers (32 KiB watermarks), listings sent line-by-line under backpressure and capped, idle-timeout reaping for dead data connections
- Settings page in the Vetro dashboard (the **FTP** tab): credentials, port, root, read-only switch, passive range, client cap, idle timeout, plus a recent-events log — every change applies live, a port change restarts the listener on the spot
- Runs on old and new TVs alike: strict ES5, verified against Node 4.4 and the Node 10/12 that newer models ship

## How it works here

Two connections per session: the **control** channel (the port setting — browsing, commands) and one **data** channel per transfer. In passive mode — what FileZilla, browsers and curl use by default — the TV opens a temporary data port and tells the client its number; in active mode the TV connects out to the client instead, pinned to the client's own address. See [INSTALL.md](INSTALL.md) for the 30-second version with pictures of the settings page fields.

## Requirements

| | |
|---|---|
| TV | Samsung Tizen model (built and tested on a QA43Q65BAKXXT, Tizen 6.5) |
| Framework | Vetro 0.5.x or later, plugin API 1 |
| Runtime | Node 4.4 or newer on the TV (code is strict ES5) |
| Drive | any USB HDD or flash stick the TV mounts |

## Install

**A. From the dashboard (recommended)**

1. Build the installable bundle first — one command, Node only, no dependencies:
   ```
   node scripts/pack.js ftp-server dist
   ```
2. Vetro → **Vetro Shards** → **Add a plugin** → switch on **Developer mode** when asked.
3. **or from a file** → pick `dist/ftp-server-0.2.1.vplugin` → install.
4. The plugin installs **switched off** — flip it on, then configure in the **FTP** tab.

**B. Copy by hand**

Copy the `ftp-server/` folder to the TV into Vetro's plugin folder and restart Vetro:

```
/opt/usr/home/owner/share/vetro-plugins/ftp-server/
```

> [!TIP]
> Updating over an older version keeps the user, password and every setting. Step-by-step instructions, the rollback bundles and the full changelog are in [INSTALL.md](INSTALL.md).

## Configure — the FTP tab

| Setting | Default | Notes |
|---|---|---|
| User / Password | `tv` / `tv` | change before real use; blank password on save keeps the current one |
| Port | `2121` | a change restarts the listener live |
| Reply IP (PASV) | auto | set it only if the client sits behind NAT / another subnet |
| Root path | auto | first mounted USB drive; press **Detect USB** to list mounts |
| Read-only | off | uploads, deletes and rename blocked; downloads keep working |
| Passive ports | `0` (any) | set a range like `50000-50100` if a firewall sits in between |
| Max clients / Idle timeout | `4` / `120s` | RAM guards; beyond the cap connections get `421` |

## Connect

- **FileZilla**: Host = TV IP, Port = 2121, Logon = normal, user/password from the FTP tab
- **Windows Explorer / macOS Finder**: `ftp://tv@TV_IP:2121/`
- **curl**: upload `curl -T file.mp4 "ftp://tv:tv@TV_IP:2121/"`, list `curl "ftp://tv:tv@TV_IP:2121/"`

The TV IP shows in the status line of the FTP tab, the router, or TV Settings → Network.

## Build from source

Needs Node only — no npm packages:

```
node scripts/pack.js ftp-server dist
```

`pack.js` follows Vetro's official packing rules and reproduces the released 0.2.1
bundle byte-for-byte (SHA-256 included in the output — compare with the value in
[INSTALL.md](INSTALL.md)). For the same manifest validation the TV performs at
install time, run Vetro's own `node scripts/vetro-plugin.cjs check ftp-server`
from the Vetro repo.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `530 Login incorrect` | wrong user or password — check the FTP tab |
| `421 Too many failed logins from your address` | the address burned its 10 tries in 5 minutes — stop guessing, wait out the window |
| `425 No data connection` | passive data port blocked — set a fixed passive range, or use active mode |
| `550 No USB drive found` | drive not mounted yet (TV just booted) or unplugged — replug, check the mounts line |
| Files missing / wrong folder | root path wrong — press **Detect USB** and pick the real mount |
| `421 Too many connections` | max clients cap hit — close an idle client or raise the cap |
| TV IP changed | DHCP reassignment — reserve the TV's IP in the router |
| Port 21 in use / refused | something else on the TV binds it — stay on `2121` |

More in [INSTALL.md](INSTALL.md#troubleshooting).

## Hardening history

This plugin was written, then audited against two other independent implementations of the same brief, folding in everything that held up: v0.1.1 shipped the first review fixes (jail escapes, anti-bounce, lockout), v0.2.0 took the strongest ideas from auditing a second implementation, and v0.2.1 merged a third review — including closing a dangling-symlink write hole that both earlier implementations shared. The merged build passed 75 functional checks driven over real sockets. The full story is in [INSTALL.md](INSTALL.md).

---

Maintained by [@luciusrockwing](https://github.com/luciusrockwing). Use at your own risk; hacking your own TV is your business, not your warranty's.
