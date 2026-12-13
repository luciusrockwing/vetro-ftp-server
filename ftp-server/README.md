# USB FTP Server (Vetro Shard)

Serves the TV's USB drive over FTP on the LAN. Pure Node (`net` + `fs`), no binaries,
no dependencies, no `exec` permission, one small file. Transfers are streamed, so a
40 GB copy costs about the RAM of a few sockets, not the size of a file.

## What it does

- One FTP user + password (defaults `tv` / `tv`, change them in the FTP tab). A saved
  password is stored only as a salted PBKDF2 hash in the config file, never as text.
- USB root auto-detected: `/proc/mounts` first (real filesystems on `/dev/sd*` or under
  the known bases), then a directory scan of `/dtv/usb` (the Samsung classic),
  `/opt/media/USBDrive*` (newer Tizen), `/media`, `/mnt` - even when the drive is empty.
  Manual path override with a safety guard. 2-second scan cache.
- Passive (`PASV`/`EPSV`) and active (`PORT`/`EPRT`) mode; optional fixed passive port range for
  firewalls; the passive reply IP defaults to the control connection's own address.
- Path safety: lexical chroot plus `fs.realpath` containment (a symlink planted on the
  drive cannot lead out, and a write through a dangling symlink is refused outright),
  data peers pinned to the control connection's address,
  login failures delayed and capped per connection and per address, `REST` never leaks
  between commands, Telnet IAC escapes stripped so out-of-band aborts still land.
- `LIST`/`NLST`/`SIZE`/`MDTM`/`RETR`/`STOR`/`APPE`/`DELE`/`MKD`/`RMD`/`RNFR`+`RNTO`/`REST` (resume
  downloads AND uploads).
- Read-only switch, max clients cap, idle timeout. Settings page in the dashboard (FTP tab)
  with a recent-events log; a port change restarts the listener live.
- RAM discipline: streamed transfers (32 KiB watermarks), listings sent line-by-line under
  write/drain backpressure, capped clients, idle drop, dead data connections reaped after
  2 minutes of silence.

## Install

1. Vetro → Vetro Shards → **Add a plugin** → **or from a file** → pick `ftp-server-0.2.1.vplugin`
   (Developer mode on). Or copy this folder to `/opt/usr/home/owner/share/vetro-plugins/ftp-server/`
   and restart Vetro. Updating over 0.1.1 or 0.2.0 keeps the settings.
2. Switch it on. Configure in the **FTP** tab.

Build/repack from source with Vetro's tooling:

```
node scripts/vetro-plugin.cjs check ftp-server    # same checks the TV runs
node scripts/vetro-plugin.cjs pack  ftp-server    # ftp-server-0.2.1.vplugin + SHA-256
```

## Connect

- FileZilla: host = TV IP, port = 2121 (configurable), user/password from the FTP tab.
- Windows Explorer / macOS Finder: `ftp://tv@TV_IP:2121/`.
- `curl -T file "ftp://tv:tv@TV_IP:2121/"` (passive + EPSV).

Plain FTP means unencrypted: anyone on the LAN with the password can read/write the drive.
Keep it LAN-only and change the default password.
