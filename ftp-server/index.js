'use strict';
// USB FTP Server - a Vetro Shard.
//
// Minimal FTP server for the TV's USB drive. Pure Node: "net" + "fs" + "os" +
// string_decoder, no binaries, no dependencies, no exec permission. Runs inside
// Vetro's own process.
//
// ES5 on purpose: the Vetro host targets Node 4.4 (older TVs), so no arrow
// functions, no let/const, no template strings, no classes, no includes(),
// no padStart(), no Buffer.from(). Verified with acorn ecmaVersion 5.
//
// RAM discipline:
//   - file transfers use fs streams (32 KiB watermarks), files are never
//     buffered whole;
//   - listings walk sequentially and honour the socket's backpressure
//     (write/drain), so a directory costs the readdir result, not the listing;
//   - maxClients caps control connections, idle sockets are closed by timeout,
//     data connections have their own inactivity timeout.
//
// Security model: plain FTP (no TLS), one user/password from the settings tab,
// everything served under the configured root only (lexical chroot plus
// fs.realpath containment - a symlink planted on the drive cannot lead out,
// and a write through a dangling symlink is refused outright), data peers
// (passive and active) pinned to the control connection's address, login
// failures delayed and capped (per connection and per address), the saved
// password stored only as a salted PBKDF2 hash, Telnet IAC escapes stripped
// so out-of-band ABOR still arrives as a command. LAN use.

var net = require('net');
var fs = require('fs');
var path = require('path');
var os = require('os');
var crypto = require('crypto');
var StringDecoder = require('string_decoder').StringDecoder;

var DEFAULTS = {
    user: 'tv',
    password: 'tv',     // legacy plaintext, consulted only when pwHash is empty (configs saved before 0.2.0)
    pwSalt: '',         // 0.2.0+: a saved password is a salted PBKDF2 hash, never text
    pwHash: '',
    port: 2121,
    ip: '',               // PASV reply IP; empty = the address the client is connected to
    root: 'auto',         // 'auto' = first USB mount (see listMounts), or an explicit path
    readOnly: false,
    pasvFrom: 0,          // 0 = ephemeral port per transfer
    pasvTo: 0,
    maxClients: 3,
    idleSec: 300          // idle control connections are dropped; 0 = never
};

var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
var DATA_WAIT_MS = 30000;        // waiting for the data connection to appear
var DATA_IDLE_MS = 120000;       // 2 minutes without a byte on a live data connection kills it
var PW_ITER = 12000, PW_BYTES = 32, PW_DIGEST = 'sha256';
var IP_FAIL_LIMIT = 10, IP_FAIL_WINDOW_MS = 300000, IP_FAIL_MAX_KEYS = 64;
var LIST_CAP = 4000;             // entries per listing: bounds walk time on huge folders
var STREAM_HWM = 32768;          // 32 KiB stream watermarks, friendly to the TV's RAM

// USB mount detection: /proc/mounts first (the truth), then the classic
// directories as a fallback. Scan order doubles as priority for 'auto'.
var SCAN_BASES = ['/dtv/usb', '/opt/media', '/media', '/mnt'];
var MOUNT_PREFIXES = ['/opt/media/', '/dtv/usb/', '/media/', '/mnt/'];
var USB_DEV_RE = /^\/dev\/(?:block\/)?sd[a-z]+\d*$/;
var OPT_MEDIA_RE = /^USBDrive/;
var VIRTUAL_FS = {
    proc: 1, sysfs: 1, tmpfs: 1, devtmpfs: 1, devpts: 1, cgroup: 1, cgroup2: 1,
    pstore: 1, securityfs: 1, debugfs: 1, configfs: 1, fusectl: 1, overlay: 1,
    squashfs: 1, romfs: 1, ecryptfs: 1, ramfs: 1
};
// a manual root must point at a mount folder, never a whole system area
var BLOCKED_TOP = { proc: 1, sys: 1, dev: 1, etc: 1, bin: 1, sbin: 1, lib: 1, lib64: 1, usr: 1, boot: 1, root: 1, var: 1, run: 1, tmp: 1 };

function clampInt(v, min, max, dflt) {
    var n = parseInt(v, 10);
    if (isNaN(n) || n < min || n > max) n = dflt;
    return n;
}

function padL(s, n, ch) {
    s = String(s);
    while (s.length < n) s = ch + s;
    return s;
}

// Classic ls -l date: "Jan  1 12:34" when recent, "Jan  1  2024" otherwise.
function fmtLsDate(ms, now) {
    var d = new Date(ms);
    var base = MONTHS[d.getMonth()] + ' ' + padL(d.getDate(), 2, ' ');
    var sixMonths = 183 * 24 * 3600 * 1000;
    if (ms > now + 1000 || now - ms > sixMonths) return base + '  ' + d.getFullYear();
    return base + ' ' + padL(d.getHours(), 2, '0') + ':' + padL(d.getMinutes(), 2, '0');
}

// rwxr-xr-x style, from st.mode (decimal masks: 256=0400 ... 1=0001).
function modeStr(st) {
    var out = st.isDirectory() ? 'd' : '-';
    var mask = [256, 128, 64, 32, 16, 8, 4, 2, 1];
    var chars = 'rwxrwxrwx';
    var m = st.mode || 0;
    for (var i = 0; i < mask.length; i++) out += (m & mask[i]) ? chars.charAt(i) : '-';
    return out;
}

// Filenames go out over the data socket one per line: strip control characters
// so a name holding CR/LF cannot forge extra lines in a listing.
function ftpName(name) {
    return String(name).replace(/[\r\n]/g, '?');
}

function lsLine(st, name, now) {
    return modeStr(st) + '  1 tv tv ' + padL(st.size, 10, ' ') + ' ' + fmtLsDate(st.mtime, now) + ' ' + ftpName(name);
}

function fmtMdtm(ms) {
    var d = new Date(ms);
    return '' + d.getUTCFullYear() + padL(d.getUTCMonth() + 1, 2, '0') + padL(d.getUTCDate(), 2, '0') +
        padL(d.getUTCHours(), 2, '0') + padL(d.getUTCMinutes(), 2, '0') + padL(d.getUTCSeconds(), 2, '0');
}

// ---- password storage (0.2.0) --------------------------------------------
//
// The password is saved as a salted PBKDF2 hash in the config file, never as
// text. A config saved before 0.2.0 carries the old plaintext: it still logs
// in, and the next settings save re-stores it as a hash.
//
// Node 6.0 swapped pbkdf2Sync's keylen/iterations arguments; on Node 4.x the
// (password, salt, KEYLEN, ITERATIONS) form applies and no digest exists (sha1
// there). Detect the order once and derive accordingly, so one TV always hashes
// and checks consistently with its own Node.

var PBKDF2_OLD_ORDER;
try { PBKDF2_OLD_ORDER = crypto.pbkdf2Sync('a', 'b', 2, 1).length === 2; }   // 2 bytes = keylen-first
catch (e) { PBKDF2_OLD_ORDER = false; }

function deriveHex(pw, salt) {
    if (PBKDF2_OLD_ORDER) return crypto.pbkdf2Sync(String(pw), String(salt), PW_BYTES, PW_ITER).toString('hex');
    return crypto.pbkdf2Sync(String(pw), String(salt), PW_ITER, PW_BYTES, PW_DIGEST).toString('hex');
}

function hashPassword(pw) {
    var salt = crypto.randomBytes(16).toString('hex');
    return { salt: salt, hash: deriveHex(pw, salt) };
}

// length-independent comparison, so a wrong guess gains no timing
function sameHex(a, b) {
    a = String(a || '');
    b = String(b || '');
    var diff = a.length ^ b.length, i;
    for (i = 0; i < a.length; i++) diff |= (a.charCodeAt(i) ^ (b.charCodeAt(i) || 0));
    return diff === 0;
}

function pwMatch(pw, cfg) {
    if (cfg.pwSalt && cfg.pwHash) {
        return sameHex(deriveHex(pw, cfg.pwSalt), cfg.pwHash);
    }
    return String(pw) === String(cfg.password);   // legacy config: plaintext compare
}

// Hard rules for a fixed passive port range (0 = auto needs none of these).
function pasvRangeError(c2) {
    var span = c2.pasvTo - c2.pasvFrom + 1;
    if (span > 256) return 'Passive port range is too wide: 256 ports max';
    if (span < c2.maxClients) return 'Passive port range needs at least one port per allowed client (' + c2.maxClients + ')';
    if (c2.port >= c2.pasvFrom && c2.port <= c2.pasvTo) return 'The FTP port must stay outside the passive port range';
    return '';
}

// A manual root path has to be a real folder, not a whole system area:
// at least two segments, and the first one outside the blocked list.
function rootPathError(p) {
    if (typeof p !== 'string' || p.length > 256 || p.indexOf('\u0000') >= 0) return 'Root path is not valid';
    if (p.charAt(0) !== '/') return 'Root path must start with /';
    var parts = p.split('/').filter(function (x) { return x && x !== '.'; });
    if (parts.length < 2) return 'Root path is too broad: point it at the USB mount folder, not a whole system area';
    if (BLOCKED_TOP[parts[0].toLowerCase()]) return 'Root path cannot sit under /' + parts[0];
    return '';
}

// Strip Telnet IAC escapes from a raw chunk before UTF-8 decoding. Clients
// that abort mid-transfer send urgent data: IAC IP + IAC DM before "ABOR".
// Decoded as text, those 0xFF bytes mangle the line and the abort is lost.
// 0xFF never occurs inside a multi-byte UTF-8 sequence, so byte-level
// stripping before decoding is safe. A lone trailing IAC (its command byte
// still in the next TCP segment) sets st.pending; the caller reattaches the
// 0xFF to the next chunk so split escapes survive too.
var FF_BYTE = typeof Buffer.alloc === 'function' ? Buffer.alloc(1) : new Buffer(1);   // numeric form is safe on every Node
FF_BYTE[0] = 0xff;

function stripTelnet(buf, st) {
    var i, j, n = buf.length, out = [], piece = 0, cut;
    for (i = 0; i < n; i++) {
        if (buf[i] !== 0xff) continue;
        if (piece < i) out.push(buf.slice(piece, i));
        if (i + 1 >= n) { piece = n; if (st) st.pending = true; break; }     // lone IAC at the end: next chunk continues it
        if (buf[i + 1] === 0xff) { piece = i + 1; i += 1; continue; }    // IAC IAC = literal 0xFF
        if (buf[i + 1] === 0xfa) {                                       // IAC SB: skip to IAC SE
            cut = -1;
            for (j = i + 2; j + 1 < n; j++) {
                if (buf[j] === 0xff && buf[j + 1] === 0xf0) { cut = j + 2; break; }
            }
            i = cut < 0 ? n : cut;
            piece = i;
            i -= 1;
            continue;
        }
        piece = i + 2;                                                   // IAC + command byte: dropped
        i += 1;
    }
    if (piece === 0) return buf;                                         // no escapes: unchanged
    if (piece < n) out.push(buf.slice(piece));
    return out.length ? Buffer.concat(out) : buf.slice(0, 0);
}

module.exports = function (ctx) {
    var cfg = mixConfig(ctx.config.get());
    var server = null;
    var conns = [];
    var rootCache = null;
    var usbCache = [];
    var mountsAt = 0;            // mount scan cache: a 2s window, so polling is cheap
    var mountsBusy = null;       // in-flight dedup: concurrent status polls trigger one scan
    var lastError = null;
    var startedAt = 0;
    var ipFails = Object.create(null);   // peer address -> { n, t }: failed logins across connections
    var events = [];                     // last 30 notable lines, newest last, shown in the FTP tab

    function log(msg) {
        var d = new Date();
        events.push(padL(d.getMonth() + 1, 2, '0') + '-' + padL(d.getDate(), 2, '0') + ' ' +
            padL(d.getHours(), 2, '0') + ':' + padL(d.getMinutes(), 2, '0') + ':' + padL(d.getSeconds(), 2, '0') + '  ' + msg);
        if (events.length > 30) events.shift();
    }

    function noteIpFail(peer) {
        if (!peer) return;
        var now = Date.now();
        if (Object.keys(ipFails).length > IP_FAIL_MAX_KEYS) ipFails = Object.create(null);
        var rec = ipFails[peer];
        if (!rec || now - rec.t > IP_FAIL_WINDOW_MS) rec = ipFails[peer] = { n: 0, t: now };
        rec.n += 1;
        rec.t = now;
    }

    function ipFailBlocked(peer) {
        var rec = peer ? ipFails[peer] : null;
        return !!(rec && rec.n >= IP_FAIL_LIMIT && Date.now() - rec.t < IP_FAIL_WINDOW_MS);
    }

    // ---- config -----------------------------------------------------------

    function mixConfig(saved) {
        var s = saved || {};
        var out = {};
        var k;
        for (k in DEFAULTS) {
            if (DEFAULTS.hasOwnProperty(k)) out[k] = (s[k] === undefined || s[k] === null || s[k] === '') ? DEFAULTS[k] : s[k];
        }
        out.user = String(out.user).replace(/\s+/g, '').slice(0, 32) || DEFAULTS.user;
        out.password = String(out.password).slice(0, 64) || DEFAULTS.password;
        if (out.pwSalt && out.pwHash) out.password = '';   // a hashed config never carries plaintext alongside
        out.port = clampInt(out.port, 1, 65535, DEFAULTS.port);
        out.ip = String(out.ip || '').replace(/\s+/g, '').slice(0, 64);
        out.root = String(out.root).slice(0, 512);
        if (out.root && out.root !== 'auto' &&
            (out.root.charAt(0) !== '/' || rootPathError(out.root))) out.root = 'auto';
        out.readOnly = out.readOnly === true || out.readOnly === 'true' || out.readOnly === 1;
        out.pasvFrom = clampInt(out.pasvFrom, 0, 65535, 0);
        out.pasvTo = clampInt(out.pasvTo, 0, 65535, 0);
        if (out.pasvFrom > out.pasvTo || (out.pasvFrom > 0) !== (out.pasvTo > 0)) { out.pasvFrom = 0; out.pasvTo = 0; }
        out.maxClients = clampInt(out.maxClients, 1, 8, DEFAULTS.maxClients);
        out.idleSec = clampInt(out.idleSec, 0, 86400, DEFAULTS.idleSec);
        return out;
    }

    // ---- USB root ---------------------------------------------------------

    // Rank a mount by base priority: /dtv/usb (the Samsung classic) first,
    // then /opt/media (newer Tizen), then the generic bases. Unknown = last.
    function rankMount(p) {
        var i;
        for (i = 0; i < SCAN_BASES.length; i++) if (p === SCAN_BASES[i]) return i + SCAN_BASES.length;   // the parent itself ranks last
        for (i = 0; i < SCAN_BASES.length; i++) if (p.indexOf(SCAN_BASES[i] + '/') === 0) return i;
        return SCAN_BASES.length;
    }

    function unescapeMount(s) {
        // octal escapes in /proc/mounts, e.g. spaces as \040
        return s.replace(/\\([0-7]{3})/g, function (m, oct) { return String.fromCharCode(parseInt(oct, 8)); });
    }

    // cb(list of mount-point strings, best first). /proc/mounts is the truth
    // (real filesystems on /dev/sd* or under the known bases, virtual ones
    // skipped); the directory scans catch what a quirky /proc/mounts hides.
    // Empty drives count too (the scan only needs the folder to exist).
    // Results are cached for 2 seconds, concurrent callers share one scan.
    function listMounts(force, cb) {
        if (typeof force === 'function') { cb = force; force = false; }
        var now = Date.now();
        if (!force && now - mountsAt < 2000) return cb(usbCache.slice());
        if (mountsBusy) { mountsBusy.push(cb); return; }
        mountsBusy = [cb];
        runDetect(function (list) {
            usbCache = list;
            mountsAt = Date.now();
            var q = mountsBusy;
            mountsBusy = null;
            for (var i = 0; i < q.length; i++) q[i](list.slice());
        });
    }

    function runDetect(done) {
        var found = [], seen = Object.create(null);
        function push(mount) {
            if (!mount || seen[mount]) return;
            seen[mount] = true;
            found.push(mount);
        }
        fs.readFile('/proc/mounts', 'utf8', function (err, text) {
            var cands = [];
            if (!err && text) {
                String(text).split('\n').forEach(function (line) {
                    var f = line.split(' ');
                    if (f.length < 3) return;
                    var device = f[0], mount = unescapeMount(f[1]), type = f[2];
                    if (VIRTUAL_FS[type]) return;
                    var ok = USB_DEV_RE.test(device);
                    if (!ok) {
                        for (var i = 0; i < MOUNT_PREFIXES.length; i++) {
                            if (mount.indexOf(MOUNT_PREFIXES[i]) === 0) { ok = true; break; }
                        }
                    }
                    if (ok) cands.push({ device: device, mount: mount });
                });
            }
            cands.sort(function (a, b) { return rankMount(a.mount) - rankMount(b.mount); });
            var devSeen = Object.create(null);
            cands.forEach(function (m) {
                // the same disk mounted at two points: keep the better-ranked mount
                if (m.device && m.device !== 'none' && devSeen[m.device]) return;
                if (m.device && m.device !== 'none') devSeen[m.device] = 1;
                push(m.mount);
            });
            scanBases(0, push, function () {
                found.sort(function (a, b) { return rankMount(a) - rankMount(b); });
                done(found);
            });
        });
    }

    function scanBases(base, push, cb) {
        if (base >= SCAN_BASES.length) return cb();
        var dir = SCAN_BASES[base];
        fs.readdir(dir, function (err, entries) {
            if (err || !entries || !entries.length) return scanBases(base + 1, push, cb);
            var pend = entries.length + 1;
            function tick() { if (--pend === 0) scanBases(base + 1, push, cb); }
            for (var i = 0; i < entries.length; i++) {
                (function (name) {
                    if (dir === '/opt/media' && !OPT_MEDIA_RE.test(name)) return tick();   // only USBDrive* there
                    var full = path.join(dir, name);
                    fs.stat(full, function (e2, st) {
                        if (!e2 && st.isDirectory()) push(full);
                        tick();
                    });
                })(entries[i]);
            }
            tick();
        });
    }

    function resolveRoot(p, cb) {
        fs.realpath(p, function (err, real) { cb(err ? null : real); });
    }

    // cb(realRoot|null). The cached root is fs.realpath-resolved, so the
    // containment checks below cannot be fooled by a symlinked mount point.
    // In auto mode a vanished mount (drive replugged) forces a re-scan.
    function getRoot(force, cb) {
        if (!(cfg.root && cfg.root !== 'auto')) {
            if (rootCache && !force) {
                fs.stat(rootCache, function (err) {
                    if (!err) return cb(rootCache);
                    rootCache = null;
                    listMounts(function (found) {
                        if (!found.length) return cb(null);
                        resolveRoot(found[0], function (r) { if (r) rootCache = r; cb(rootCache); });
                    });
                });
                return;
            }
            listMounts(function (found) {
                if (!found.length) return cb(rootCache);
                resolveRoot(found[0], function (r) { if (r) rootCache = r; cb(rootCache); });
            });
            return;
        }
        if (rootCache && !force) return cb(rootCache);
        resolveRoot(cfg.root, function (r) { if (r) rootCache = r; cb(rootCache); });
    }

    // Resolve an FTP path with chroot semantics: the root is '/', '..' at the
    // root clamps to the root, and no combination can climb above it (each path
    // segment either pops the virtual stack or is a literal name).
    function resolveFtp(root, cwd, p) {
        if (!root) return null;
        var v = String(p || '/');
        if (v.charAt(0) !== '/') {
            v = (cwd === '/' ? '' : cwd) + '/' + v;
        }
        var parts = v.split('/');
        var out = [];
        for (var i = 0; i < parts.length; i++) {
            var seg = parts[i];
            if (!seg || seg === '.') continue;
            if (seg === '..') {
                if (out.length) out.pop();
                continue;
            }
            out.push(seg);
        }
        if (!out.length) return root;
        return path.join(root, out.join('/'));
    }

    function relOf(root, full) {
        var rel = path.relative(root, full);
        if (!rel) return '/';
        return '/' + rel.split(path.sep).join('/');
    }

    // fs.realpath containment. resolveFtp is lexical; a symlink ON the drive
    // (written on another machine) would otherwise serve or write files outside
    // the root. `root` is already realpath-resolved (see getRoot). The leaf may
    // not exist yet (STOR/MKD/RNTO): the parent must exist and stay inside the
    // root, and an existing leaf must resolve inside it too. A leaf that is
    // itself a dangling symlink (its realpath fails) is refused: writing
    // through it would create the target file OUTSIDE the root. cb(realPath|null).
    function safePath(root, full, cb) {
        if (full === root) return cb(root);
        var parent = path.dirname(full);
        var base = path.basename(full);
        if (parent === root) return leafCheck(root, base, root, cb);
        fs.realpath(parent, function (err, rp) {
            if (err) return cb(null);
            if (rp !== root && rp.slice(0, root.length + 1) !== root + '/') return cb(null);
            leafCheck(root, base, rp, cb);
        });
    }

    function leafCheck(root, base, rp, cb) {
        var real = path.join(rp, base);
        fs.realpath(real, function (err, rl) {
            if (err) {
                // The leaf does not resolve. If it exists as a symlink it is
                // dangling: refuse - a write through it would land outside.
                fs.lstat(real, function (e2, lst) {
                    if (!e2 && lst && lst.isSymbolicLink && lst.isSymbolicLink()) return cb(null);
                    cb(real);   // plain missing leaf, parent verified inside: safe to create
                });
                return;
            }
            if (rl !== root && rl.slice(0, root.length + 1) !== root + '/') return cb(null);
            cb(rl);
        });
    }

    // ---- low-level helpers ------------------------------------------------

    function reply(c, text) {
        if (c.socket && !c.socket.destroyed) c.socket.write(text + '\r\n');
    }

    // The IP quoted in the PASV reply: an explicit override first (NAT case),
    // then the address the client is actually talking to (right on multi-homed
    // TVs), then any LAN interface as a last resort.
    function pasvIp(sock) {
        if (cfg.ip && /^\d+\.\d+\.\d+\.\d+$/.test(cfg.ip)) return cfg.ip;
        var la = sock && sock.localAddress ? String(sock.localAddress).replace(/^::ffff:/, '') : '';
        if (/^\d+\.\d+\.\d+\.\d+$/.test(la)) return la;
        var ifs = os.networkInterfaces();
        for (var name in ifs) {
            if (ifs.hasOwnProperty(name)) {
                var arr = ifs[name];
                for (var i = 0; i < arr.length; i++) {
                    if (arr[i].family === 'IPv4' && !arr[i].internal) return arr[i].address;
                }
            }
        }
        return '127.0.0.1';
    }

    function clearDataTimer(c) {
        if (c.dataTimer) { clearTimeout(c.dataTimer); c.dataTimer = null; }
    }

    function killDataLater(s) {
        // a live data connection that goes silent for 2 minutes is dead:
        // without this a vanished client pins the session and the slot forever
        // (the control socket's idle timeout is suppressed during transfers)
        try { s.setTimeout(DATA_IDLE_MS, function () { try { s.destroy(); } catch (e) { /* gone */ } }); }
        catch (e) { /* not supported: harmless */ }
    }

    // Destroy the data connection, close the passive server, fail any waiter.
    // The waiter receives null on teardown; withData treats that as a failed
    // data connection instead of touching it (it used to crash on disconnect).
    function closeData(c) {
        clearDataTimer(c);
        c.onAbort = null;
        var w = c.dataWaiter;
        c.dataWaiter = null;
        if (w) w(null);
        if (c.transfer) { var t = c.transfer; c.transfer = null; try { t.destroy(); } catch (e) { /* gone */ } }
        if (c.dataSocket) {
            var s = c.dataSocket;
            c.dataSocket = null;
            try { s.destroy(); } catch (e) { /* already gone */ }
        }
        if (c.pasvServer) {
            var sv = c.pasvServer;
            c.pasvServer = null;
            sv.vtClosed = true;   // a retry loop still in flight must not rebind
            try { sv.close(); } catch (e) { /* not listening */ }
        }
        c.dataMode = null;
    }

    function onPasvConn(c, s) {
        // only the control connection's peer may open the data channel
        var peer = String(s.remoteAddress || '').replace(/^::ffff:/, '');
        var ctrl = String((c.socket && c.socket.remoteAddress) || '').replace(/^::ffff:/, '');
        if (c.dataSocket || !peer || peer !== ctrl) { s.destroy(); return; }
        s.setNoDelay(true);
        killDataLater(s);
        c.dataSocket = s;
        s.on('error', function () { /* the transfer handlers report failures */ });
        var w = c.dataWaiter;
        c.dataWaiter = null;
        clearDataTimer(c);
        if (w) w(s);
    }

    // Passive listener: one-shot port in the configured range (or ephemeral).
    function openPassive(c, cb) {
        closeData(c);
        c.dataMode = 'pasv';
        var srv = net.createServer(function (s) { onPasvConn(c, s); });
        c.pasvServer = srv;
        var from = cfg.pasvFrom;
        var to = cfg.pasvTo;
        var at = from > 0 ? from : 0;
        function attempt() {
            srv.once('error', function (e) {
                if (to > 0 && at < to) {
                    at += 1;
                    attempt();
                    return;
                }
                c.pasvServer = null;
                try { srv.close(); } catch (e2) { /* not running */ }
                cb(e || new Error('listen failed'));
            });
            srv.listen(at, '0.0.0.0', function () {
                if (srv.vtClosed) { try { srv.close(); } catch (e2) { /* race lost */ } return; }
                srv.removeAllListeners('error');
                srv.on('error', function () { /* late listener errors are harmless here */ });
                cb(null, srv.address().port);
            });
        }
        attempt();
    }

    // Active mode: connect out to the client now, transfers wait for it.
    function openPort(c, ip, port, res) {
        closeData(c);
        var s;
        try { s = net.connect(port, ip); } catch (e) { return res('501 Bad address'); }
        c.dataMode = 'port';
        c.dataSocket = s;
        s.vtPending = true;
        s.on('connect', function () {
            s.vtPending = false;
            killDataLater(s);
            var w = c.dataWaiter;
            c.dataWaiter = null;
            clearDataTimer(c);
            if (w) w(s);
        });
        s.on('error', function () {
            s.vtPending = false;
            var w = c.dataWaiter;
            c.dataWaiter = null;
            clearDataTimer(c);
            c.dataSocket = null;
            if (w) w(null);
        });
        res(null);
    }

    // Run a transfer once a data connection exists. onReady(socket) or onFail().
    // closeData() and socket errors may resolve the waiter with null or a dead
    // socket: that is a failed connection, never a crash.
    function withData(c, onReady, onFail) {
        var settled = false;
        function ready(s) {
            if (settled) { if (s) { try { s.destroy(); } catch (e) { /* gone */ } } return; }
            if (!s || s.destroyed) return fail();
            settled = true;
            clearDataTimer(c);
            c.busy = true;   // re-arm: an ABOR in the pre-transfer window must not leave this unset
            onReady(s);
        }
        function fail() {
            if (settled) return;
            settled = true;
            clearDataTimer(c);
            c.busy = false;
            onFail();
            closeData(c);
        }
        var s = c.dataSocket;
        if (s && !s.destroyed && !s.vtPending) return ready(s);
        if (c.pasvServer || (s && !s.destroyed)) {
            c.dataWaiter = ready;
            c.busy = true;   // the wait window counts as busy: a second transfer gets 450
            c.dataTimer = setTimeout(fail, DATA_WAIT_MS);
            return;
        }
        fail();
    }

    // ---- control connection ----------------------------------------------

    function onConnection(socket) {
        socket.setNoDelay(true);
        // first statement on every path: an 'error' with no listener throws,
        // and this plugin runs inside the dashboard host - a reset during the
        // early-refuse paths below must not kill the whole process
        socket.on('error', function () { try { socket.destroy(); } catch (e) { /* gone */ } });
        var peer = String(socket.remoteAddress || '').replace(/^::ffff:/, '');
        if (ipFailBlocked(peer)) {
            // this address burned itself with failed logins: refuse before the banner
            try { socket.end('421 Too many failed logins from your address, try again later\r\n'); } catch (e) { /* gone */ }
            var bt = setTimeout(function () { try { socket.destroy(); } catch (e2) { /* gone */ } }, 500);
            if (bt.unref) bt.unref();
            return;
        }
        var idle = cfg.idleSec * 1000;
        if (idle > 0) socket.setTimeout(idle);
        if (conns.length >= cfg.maxClients) {
            try { socket.write('421 Too many connections, try again later\r\n'); } catch (e) { /* gone */ }
            try { socket.destroySoon(); } catch (e) { try { socket.destroy(); } catch (e2) { /* gone */ } }
            return;
        }
        var c = {
            socket: socket, buf: '', user: null, authed: false, cwd: '/', peer: peer,
            rest: 0, renameFrom: null, busy: false, transfer: null, passFails: 0, onAbort: null,
            dataMode: null, pasvServer: null, dataSocket: null, dataWaiter: null, dataTimer: null
        };
        conns.push(c);
        var dec = new StringDecoder('utf8');   // keeps multibyte chars split over TCP chunks intact
        var iacPending = false;                 // a lone trailing IAC continues in the next chunk
        socket.on('data', function (chunk) {
            var b = chunk;
            if (iacPending) { b = Buffer.concat([FF_BYTE, chunk]); iacPending = false; }
            var st = { pending: false };
            var clean = stripTelnet(b, st);
            iacPending = st.pending;
            c.buf += dec.write(clean);   // Telnet escapes out first, see stripTelnet
            if (c.buf.length > 8192) {
                // drop only the offending line; what follows it stays readable
                var nl = c.buf.indexOf('\n');
                c.buf = nl < 0 ? '' : c.buf.slice(nl + 1);
                reply(c, '500 Command line too long');
                if (nl < 0) return;
            }
            var idx;
            while ((idx = c.buf.indexOf('\n')) >= 0) {
                var line = c.buf.slice(0, idx);
                c.buf = c.buf.slice(idx + 1);
                if (line.charAt(line.length - 1) === '\r') line = line.slice(0, -1);
                if (line.length) dispatch(c, line);
            }
        });
        socket.on('timeout', function () {
            // a transfer keeps the control socket silent for hours; only idle means idle
            if (c.busy || c.dataWaiter) { if (idle > 0) socket.setTimeout(idle); return; }
            reply(c, '421 Idle timeout, closing connection');
            closeData(c);
            socket.destroy();
        });
        socket.on('error', function () {
            closeData(c);
            dropConn(c);
            try { socket.destroy(); } catch (e) { /* gone */ }
        });
        socket.on('close', function () {
            closeData(c);
            dropConn(c);
        });
        reply(c, '220 USB FTP Server (Vetro Shard) ready');
    }

    function dropConn(c) {
        var i = conns.indexOf(c);
        if (i >= 0) conns.splice(i, 1);
    }

    var PRE_AUTH = {
        USER: 1, PASS: 1, QUIT: 1, NOOP: 1, HELP: 1, FEAT: 1, SYST: 1,
        OPTS: 1, AUTH: 1, TYPE: 1, MODE: 1, STRU: 1
    };

    // Commands that do not disturb a pending REST offset: clients legitimately
    // send REST, then PASV/PORT/TYPE, then RETR/STOR.
    var REST_KEEP = { REST: 1, RETR: 1, STOR: 1, APPE: 1, PASV: 1, EPSV: 1, PORT: 1, EPRT: 1, TYPE: 1, MODE: 1, STRU: 1, NOOP: 1, ALLO: 1 };

    function dispatch(c, line) {
        var sp = line.indexOf(' ');
        var verb = (sp < 0 ? line : line.slice(0, sp)).toUpperCase();
        var arg = sp < 0 ? '' : line.slice(sp + 1);
        var h = CMDS[verb];
        if (!h) return reply(c, '502 Command not implemented');
        if (!c.authed && !PRE_AUTH[verb]) return reply(c, '530 Please log in with USER and PASS');
        if (!REST_KEEP[verb]) c.rest = 0;                          // stale offset never leaks into a later transfer
        if (verb !== 'RNFR' && verb !== 'RNTO') c.renameFrom = null;   // stale RNFR never leaks into a later rename
        try {
            h(c, arg);
        } catch (e) {
            reply(c, '500 Command error: ' + (e && e.message ? e.message : e));
        }
    }

    // ---- shared transfer helpers ------------------------------------------

    // One transfer, one finisher: clears busy, wipes the abort hook, destroys
    // the stream, closes the data side, replies exactly once.
    function finOf(c) {
        var told = false;
        return function (code) {
            if (told) return;
            told = true;
            c.busy = false;
            c.onAbort = null;
            var t = c.transfer;
            c.transfer = null;
            if (t) { try { t.destroy(); } catch (e) { /* gone */ } }
            closeData(c);
            reply(c, code);
        };
    }

    // flags: 'w' (STOR), 'a' (APPE). A REST offset before STOR resumes in place
    // (r+ from the offset); APPE always appends to the end.
    function storeOr(c, arg, flags) {
        if (c.busy) return reply(c, '450 Transfer already in progress');
        var rest = flags === 'w' ? (c.rest || 0) : 0;
        c.rest = 0;
        if (cfg.readOnly) return reply(c, '550 Server is read-only');
        // busy from ENTRY: a pipelined command must hit 450, not race the async
        // root/stat steps and interleave into the same data socket. Every exit
        // path below goes through drop() or fin(), which clear busy.
        c.busy = true;
        function drop(code) { c.busy = false; closeData(c); reply(c, code); }   // also drops a dangling PASV listener
        getRoot(false, function (root) {
            var full = root && resolveFtp(root, c.cwd, arg);
            if (!full) return drop('550 No USB drive found');
            if (full === root) return drop('550 Cannot overwrite the drive root');
            safePath(root, full, function (safe) {
                if (!safe) return drop('550 No such file or directory');
                fs.stat(safe, function (err, st) {
                    if (!err && !st.isFile()) return drop('550 Not a plain file');
                    if (rest > 0) {
                        if (err) return drop('550 Cannot resume: the file does not exist');
                        if (rest > st.size) return drop('554 Resume offset is past the end of the file');
                    }
                    withData(c, function (sock) {
                        reply(c, '150 Ok to receive data');
                        var over = false;
                        var stallT = null;
                        var fin0 = finOf(c);
                        function fin(code) {
                            if (over) return;
                            over = true;
                            if (stallT) { clearTimeout(stallT); stallT = null; }
                            fin0(code);
                        }
                        var sawEnd = false;      // client sent everything (FIN)
                        var finished = false;   // ws finish flushed
                        var opts = { flags: flags, highWaterMark: STREAM_HWM };
                        if (rest > 0) { opts.flags = 'r+'; opts.start = rest; }
                        c.onAbort = function () { fin('426 Transfer aborted'); };   // replies 426; ABOR then sends 226
                        var ws = fs.createWriteStream(safe, opts);
                        c.transfer = ws;
                        ws.on('error', function () { finished = true; fin('451 Write failed'); });
                        ws.on('finish', function () { finished = true; fin('226 Transfer complete'); });
                        sock.pipe(ws);
                        sock.on('end', function () { sawEnd = true; });
                        sock.on('close', function () {
                            if (finished) return;
                            if (sawEnd) {
                                // everything is received; the disk still owes ws its
                                // 'finish'. Bound that wait: a stalled write stream
                                // (unplugged drive) must not pin the session forever.
                                stallT = setTimeout(function () { if (!finished) fin('451 Write stalled'); }, DATA_IDLE_MS);
                                if (stallT.unref) stallT.unref();
                                return;
                            }
                            fin('426 Connection closed, transfer aborted');
                        });
                        ws.on('close', function () {
                            if (!over && sawEnd) fin('226 Transfer complete');
                        });
                    }, function () {
                        drop('425 No data connection');
                    });
                });
            });
        });
    }

    // LIST/NLST. One line at a time, waiting for the socket to drain before the
    // next stat: no stat burst, no whole-listing buffer, no unbounded write
    // queue. Symlinks are resolved: ones pointing outside the root (or
    // dangling) are skipped from the listing instead of leaking their target's
    // metadata. Names are sorted; the walk is capped (LIST_CAP).
    function listOr(c, arg, long) {
        if (c.busy) return reply(c, '450 Transfer already in progress');
        c.rest = 0;
        c.busy = true;   // from entry, see storeOr: no race window for pipelined commands
        function drop(code) { c.busy = false; closeData(c); reply(c, code); }   // also drops a dangling PASV listener
        var p = String(arg || '');
        if (p.charAt(0) === '-') {          // strip "-la" style flags
            var toks = p.split(/\s+/);
            var keep = [];
            for (var i = 0; i < toks.length; i++) {
                if (toks[i].charAt(0) !== '-') keep.push(toks[i]);
            }
            p = keep.join(' ');
        }
        getRoot(false, function (root) {
            var full = root && resolveFtp(root, c.cwd, p || c.cwd);
            if (!full) return drop('550 No USB drive found');
            safePath(root, full, function (safe) {
                if (!safe) return drop('550 No such file or directory');
                fs.stat(safe, function (err, st) {
                    if (err) return drop('550 No such file or directory');
                    withData(c, function (sock) {
                        reply(c, '150 Here comes the directory listing');
                        var over = false;
                        var fin0 = finOf(c);
                        function fin(code) { if (over) return; over = true; fin0(code); }
                        var dead = false;    // socket broke or the transfer was aborted
                        var built = false;   // walk finished: everything was queued
                        c.onAbort = function () { fin('426 Transfer aborted'); };   // synchronous 426, ABOR then sends 226
                        sock.on('error', function () { dead = true; });
                        sock.on('close', function () {
                            if (built && !dead) { fin('226 Directory send ok'); return; }
                            fin('426 Transfer aborted');
                        });
                        if (st.isFile()) {
                            built = true;
                            sock.end((long ? lsLine(st, path.basename(safe), Date.now()) : ftpName(path.basename(safe))) + '\r\n');
                            return;
                        }
                        fs.readdir(safe, function (e2, names) {
                            if (e2) { fin('451 Read failed'); return; }
                            names.sort();
                            if (names.length > LIST_CAP) names = names.slice(0, LIST_CAP);
                            var at = 0;
                            var now = Date.now();
                            function next() {
                                if (dead || over) return;
                                if (at >= names.length) { built = true; sock.end(); return; }
                                var name = names[at++];
                                if (/[\r\n]/.test(name)) return next();   // cannot be one line
                                if (!long) return emit(ftpName(name) + '\r\n');   // NLST: names only, no stats
                                var full2 = path.join(safe, name);
                                fs.lstat(full2, function (e3, lst) {
                                    if (e3 || dead || over) return next();
                                    if (lst.isSymbolicLink && lst.isSymbolicLink()) {
                                        fs.realpath(full2, function (e4, rp) {
                                            if (e4 || dead || over) return next();   // dangling: skip
                                            if (rp !== root && rp.slice(0, root.length + 1) !== root + '/') return next();   // outside: skip
                                            fs.stat(rp, function (e5, tgt) {
                                                if (e5 || dead || over) return next();
                                                emit(lsLine(tgt, name, now) + '\r\n');
                                            });
                                        });
                                        return;
                                    }
                                    emit(lsLine(lst, name, now) + '\r\n');
                                });
                            }
                            function emit(line) {
                                if (dead || over) return;
                                if (sock.write(line)) next();
                                else sock.once('drain', next);   // backpressure: wait for the client
                            }
                            next();
                        });
                    }, function () {
                        drop('425 No data connection');
                    });
                });
            });
        });
    }

    // ---- command table -----------------------------------------------------

    var CMDS = {

        USER: function (c, arg) {
            c.user = arg;
            c.authed = false;
            reply(c, '331 Password required for ' + (arg || 'user'));
        },

        PASS: function (c, arg) {
            if (!c.user) return reply(c, '503 Send USER first');
            if (c.user === cfg.user && pwMatch(arg, cfg)) {
                c.authed = true;
                c.cwd = '/';
                c.rest = 0;
                c.renameFrom = null;
                if (c.peer) delete ipFails[c.peer];   // a real login wipes the address record
                log('login ok from ' + c.peer);
                getRoot(false, function (root) {
                    if (!root) reply(c, '230 Logged in. No USB drive found yet, the FTP tab shows mounts when one appears');
                    else reply(c, '230 Logged in');
                });
                return;
            }
            // small delay + strike cap so LAN brute force is not free
            c.passFails += 1;
            noteIpFail(c.peer);
            log('login failed from ' + c.peer);
            if (c.passFails >= 5) {
                reply(c, '421 Too many failed logins, closing connection');
                closeData(c);
                try { c.socket.end(); } catch (e) { /* gone */ }
                return;
            }
            var t = setTimeout(function () { reply(c, '530 Login incorrect'); }, 1000);
            if (t.unref) t.unref();
        },

        QUIT: function (c) {
            reply(c, '221 Bye');
            closeData(c);
            try { c.socket.end(); } catch (e) { /* gone */ }
        },

        NOOP: function (c) { reply(c, '200 NOOP ok'); },

        SYST: function (c) { reply(c, '215 UNIX Type: L8'); },

        FEAT: function (c) {
            reply(c, '211-Features:\r\n UTF8\r\n SIZE\r\n MDTM\r\n REST STREAM\r\n EPRT\r\n EPSV\r\n211 End');
        },

        HELP: function (c) {
            reply(c, '214 Supported: USER PASS SYST FEAT HELP PWD CWD CDUP TYPE MODE STRU OPTS AUTH ALLO ' +
                'PASV EPSV PORT EPRT LIST NLST SIZE MDTM REST RETR STOR APPE DELE MKD RMD ' +
                'RNFR RNTO STAT ABOR NOOP QUIT');
        },

        OPTS: function (c, arg) {
            if (/^utf8/i.test(arg)) return reply(c, '200 UTF8 mode ' + (/off/i.test(arg) ? 'off' : 'on'));
            reply(c, '501 Option not understood');
        },

        AUTH: function (c) { reply(c, '502 TLS not supported, this server is plain FTP'); },

        TYPE: function (c, arg) {
            if (String(arg).toUpperCase() === 'I' || arg === '') return reply(c, '200 Type set to I');
            reply(c, '504 Only binary mode (TYPE I) is supported');
        },

        MODE: function (c, arg) {
            if (String(arg).toUpperCase() === 'S') return reply(c, '200 Mode set to S');
            reply(c, '504 Only stream mode is supported');
        },

        STRU: function (c, arg) {
            if (String(arg).toUpperCase() === 'F') return reply(c, '200 Structure set to F');
            reply(c, '504 Only file structure is supported');
        },

        ALLO: function (c) { reply(c, '202 ALLO is ignored'); },

        STAT: function (c, arg) {
            if (arg) return reply(c, '504 STAT with an argument is not implemented');
            reply(c, '211-USB FTP Server\r\n Port: ' + cfg.port + '\r\n Clients: ' + conns.length +
                '\r\n Root: ' + (rootCache || 'none') + (cfg.readOnly ? '\r\n Read-only' : '') +
                '\r\n211 End of status');
        },

        PWD: function (c) { reply(c, '257 "' + c.cwd.replace(/"/g, '""') + '" is the current directory'); },

        CWD: function (c, arg) {
            getRoot(false, function (root) {
                var full = resolveFtp(root, c.cwd, arg || '/');
                if (!full) return reply(c, '550 No USB drive found');
                safePath(root, full, function (safe) {
                    if (!safe) return reply(c, '550 No such directory');
                    fs.stat(safe, function (err, st) {
                        if (err || !st.isDirectory()) return reply(c, '550 No such directory');
                        c.cwd = relOf(root, safe);
                        c.rest = 0;
                        reply(c, '250 Ok, current directory is ' + c.cwd);
                    });
                });
            });
        },

        CDUP: function (c) { CMDS.CWD(c, '..'); },

        MKD: function (c, arg) {
            if (cfg.readOnly) return reply(c, '550 Server is read-only');
            getRoot(false, function (root) {
                var full = resolveFtp(root, c.cwd, arg);
                if (!full) return reply(c, '550 No USB drive found');
                safePath(root, full, function (safe) {
                    if (!safe) return reply(c, '550 Cannot create directory');
                    fs.mkdir(safe, function (err) {
                        if (err) return reply(c, '550 Cannot create directory: ' + (err.code || 'error'));
                        reply(c, '257 "' + relOf(root, safe).replace(/"/g, '""') + '" created');
                    });
                });
            });
        },

        RMD: function (c, arg) {
            if (cfg.readOnly) return reply(c, '550 Server is read-only');
            getRoot(false, function (root) {
                var full = resolveFtp(root, c.cwd, arg);
                if (!full) return reply(c, '550 No USB drive found');
                if (full === root) return reply(c, '550 Cannot remove the drive root');
                safePath(root, full, function (safe) {
                    if (!safe) return reply(c, '550 Cannot remove directory');
                    fs.rmdir(safe, function (err) {
                        if (err) return reply(c, '550 Cannot remove directory: ' + (err.code || 'error'));
                        reply(c, '250 Directory removed');
                    });
                });
            });
        },

        DELE: function (c, arg) {
            if (cfg.readOnly) return reply(c, '550 Server is read-only');
            getRoot(false, function (root) {
                var full = resolveFtp(root, c.cwd, arg);
                if (!full) return reply(c, '550 No USB drive found');
                safePath(root, full, function (safe) {
                    if (!safe) return reply(c, '550 Cannot delete');
                    fs.unlink(safe, function (err) {
                        if (err) return reply(c, '550 Cannot delete: ' + (err.code || 'error'));
                        reply(c, '250 File deleted');
                    });
                });
            });
        },

        RNFR: function (c, arg) {
            if (cfg.readOnly) return reply(c, '550 Server is read-only');
            getRoot(false, function (root) {
                var full = resolveFtp(root, c.cwd, arg);
                if (!full) return reply(c, '550 No USB drive found');
                if (full === root) return reply(c, '550 Cannot rename the drive root');
                safePath(root, full, function (safe) {
                    if (!safe) return reply(c, '550 No such file or directory');
                    fs.stat(safe, function (err) {
                        if (err) return reply(c, '550 No such file or directory');
                        c.renameFrom = safe;
                        reply(c, '350 Ready for RNTO');
                    });
                });
            });
        },

        RNTO: function (c, arg) {
            if (cfg.readOnly) return reply(c, '550 Server is read-only');
            if (!c.renameFrom) return reply(c, '503 Send RNFR first');
            getRoot(false, function (root) {
                var to = resolveFtp(root, c.cwd, arg);
                if (!to) return reply(c, '550 No USB drive found');
                safePath(root, to, function (safe) {
                    if (!safe || safe === root) {
                        c.renameFrom = null;
                        return reply(c, '550 Rename failed');
                    }
                    fs.rename(c.renameFrom, safe, function (err) {
                        c.renameFrom = null;
                        if (err) return reply(c, '550 Rename failed: ' + (err.code || 'error'));
                        reply(c, '250 Rename ok');
                    });
                });
            });
        },

        SIZE: function (c, arg) {
            getRoot(false, function (root) {
                var full = resolveFtp(root, c.cwd, arg);
                if (!full) return reply(c, '550 No USB drive found');
                safePath(root, full, function (safe) {
                    if (!safe) return reply(c, '550 No such file');
                    fs.stat(safe, function (err, st) {
                        if (err || !st.isFile()) return reply(c, '550 No such file');
                        reply(c, '213 ' + st.size);
                    });
                });
            });
        },

        MDTM: function (c, arg) {
            getRoot(false, function (root) {
                var full = resolveFtp(root, c.cwd, arg);
                if (!full) return reply(c, '550 No USB drive found');
                safePath(root, full, function (safe) {
                    if (!safe) return reply(c, '550 No such file');
                    fs.stat(safe, function (err, st) {
                        if (err) return reply(c, '550 No such file');
                        reply(c, '213 ' + fmtMdtm(st.mtime));
                    });
                });
            });
        },

        REST: function (c, arg) {
            var n = parseInt(arg, 10);
            if (isNaN(n) || n < 0) n = 0;
            c.rest = n;
            reply(c, '350 Restarting at ' + n + '. Send RETR or STOR to resume');
        },

        PASV: function (c) {
            if (c.busy) return reply(c, '450 Transfer already in progress');
            openPassive(c, function (err, port) {
                if (err) return reply(c, '425 Cannot open data connection: ' + (err.code || 'error'));
                var q = pasvIp(c.socket).split('.');
                reply(c, '227 Entering Passive Mode (' + q[0] + ',' + q[1] + ',' + q[2] + ',' + q[3] + ',' +
                    Math.floor(port / 256) + ',' + (port % 256) + ')');
            });
        },

        EPSV: function (c, arg) {
            if (/^all$/i.test(String(arg || ''))) return reply(c, '200 EPSV ALL accepted');
            if (c.busy) return reply(c, '450 Transfer already in progress');
            openPassive(c, function (err, port) {
                if (err) return reply(c, '425 Cannot open data connection: ' + (err.code || 'error'));
                reply(c, '229 Entering Extended Passive Mode (|||' + port + '|)');
            });
        },

        PORT: function (c, arg) {
            if (c.busy) return reply(c, '450 Transfer already in progress');
            var parts = String(arg).split(',');
            if (parts.length !== 6) return reply(c, '501 Bad PORT syntax');
            var n = [];
            for (var i = 0; i < 6; i++) {
                var v = parseInt(parts[i], 10);
                if (isNaN(v) || v < 0 || v > 255) return reply(c, '501 Bad PORT syntax');
                n.push(v);
            }
            var port = n[4] * 256 + n[5];
            if (port < 1024 || port > 65535) return reply(c, '501 PORT to that port is not allowed');
            var ip = n[0] + '.' + n[1] + '.' + n[2] + '.' + n[3];
            var peer = String(c.socket.remoteAddress || '').replace(/^::ffff:/, '');
            if (ip !== peer) return reply(c, '501 PORT must match the address the client connected from');
            openPort(c, ip, port, function (err) {
                reply(c, err || '200 PORT command ok');
            });
        },

        // RFC 2428 extended active mode, IPv4 only, same anti-bounce rules as PORT.
        EPRT: function (c, arg) {
            if (c.busy) return reply(c, '450 Transfer already in progress');
            var m = /^\|(\d+)\|([^|]*)\|(\d+)\|?$/.exec(String(arg || '').trim());
            if (!m) return reply(c, '501 Bad EPRT syntax');
            if (m[1] !== '1') return reply(c, '522 Network protocol not supported, use (1)');
            var ip = m[2];
            var oct = ip.split('.');
            if (oct.length !== 4) return reply(c, '501 Bad EPRT address');
            for (var i = 0; i < 4; i++) {
                if (!/^\d{1,3}$/.test(oct[i]) || Number(oct[i]) > 255) return reply(c, '501 Bad EPRT address');
            }
            var port = parseInt(m[3], 10);
            if (isNaN(port) || port < 1024 || port > 65535) return reply(c, '501 EPRT to that port is not allowed');
            var peer = String(c.socket.remoteAddress || '').replace(/^::ffff:/, '');
            if (ip !== peer) return reply(c, '501 EPRT must match the address the client connected from');
            openPort(c, ip, port, function (err) {
                reply(c, err || '200 EPRT command ok');
            });
        },

        RETR: function (c, arg) {
            if (c.busy) return reply(c, '450 Transfer already in progress');
            var offset = c.rest || 0;   // captured at entry: a failed RETR must not leave a stale offset behind
            c.rest = 0;
            c.busy = true;   // from entry, see storeOr: no race window for pipelined commands
            function drop(code) { c.busy = false; closeData(c); reply(c, code); }   // also drops a dangling PASV listener
            getRoot(false, function (root) {
                var full = root && resolveFtp(root, c.cwd, arg);
                if (!full) return drop('550 No USB drive found');
                safePath(root, full, function (safe) {
                    if (!safe) return drop('550 No such file');
                    fs.stat(safe, function (err, st) {
                        if (err || !st.isFile()) return drop('550 No such file');
                        if (offset > st.size) return drop('550 Offset beyond end of file');
                        withData(c, function (sock) {
                            reply(c, '150 Opening BINARY mode data connection');
                            var over = false;
                            var fin0 = finOf(c);
                            function fin(code) { if (over) return; over = true; fin0(code); }
                            var ended = false;
                            var sockErr = false;
                            c.onAbort = function () { fin('426 Transfer aborted'); };   // replies 426; ABOR then sends 226
                            var rs = fs.createReadStream(safe, { start: offset, highWaterMark: STREAM_HWM });
                            c.transfer = rs;
                            rs.on('error', function () { fin('451 Read failed'); });
                            rs.on('end', function () { ended = true; });
                            rs.pipe(sock);
                            sock.on('error', function () { sockErr = true; });
                            sock.on('close', function () {
                                if (ended && !sockErr) return fin('226 Transfer complete');
                                fin('426 Connection closed, transfer aborted');
                            });
                        }, function () {
                            drop('425 No data connection');
                        });
                    });
                });
            });
        },

        STOR: function (c, arg) { storeOr(c, arg, 'w'); },
        APPE: function (c, arg) { storeOr(c, arg, 'a'); },

        LIST: function (c, arg) { listOr(c, arg, true); },
        NLST: function (c, arg) { listOr(c, arg, false); },

        ABOR: function (c) {
            if (c.busy) {
                if (c.onAbort) {
                    c.onAbort();          // the transfer answers 426 itself
                    reply(c, '226 Abort OK');
                    return;
                }
                var hadData = !!(c.dataWaiter || c.dataSocket || c.pasvServer);
                closeData(c);
                if (!hadData) {
                    // pre-transfer async window: the still-running command
                    // clears busy (and replies) itself - leave the flag alone
                    reply(c, '225 No transfer in progress');
                }
                return;
            }
            reply(c, '225 No transfer in progress');
        }

    };

    // ---- lifecycle ----------------------------------------------------------

    function start(cb) {
        if (server) stop();   // idempotent: a second start must not orphan a listener
        cfg = mixConfig(ctx.config.get());
        lastError = null;
        startedAt = Date.now();
        server = net.createServer(onConnection);
        var told = false;
        function fin(err) { if (told) return; told = true; if (cb) cb(err || null); }
        server.on('error', function (e) {
            lastError = 'listen: ' + (e && e.code ? e.code : (e && e.message ? e.message : 'error'));
            log(lastError);
            fin(lastError);
        });
        server.listen(cfg.port, '0.0.0.0', function () {
            lastError = null;
            log('listening on port ' + cfg.port);
            fin(null);
        });
        getRoot(true, function () { /* warm the USB cache for status() */ });
    }

    function stop() {
        var i, live;
        if (server) {
            try { server.close(); } catch (e) { /* not listening */ }
            server = null;
        }
        live = conns.slice();
        conns = [];
        for (i = 0; i < live.length; i++) {
            closeData(live[i]);
            try { live[i].socket.destroy(); } catch (e) { /* gone */ }
        }
        log('stopped');
    }

    function status() {
        var st = {
            state: lastError ? 'error' : 'listening',
            user: cfg.user,
            port: cfg.port,
            readOnly: cfg.readOnly === true,
            defaultCreds: cfg.user === 'tv' && !cfg.pwHash && String(cfg.password) === 'tv',
            root: rootCache,
            usb: usbCache,
            clients: conns.length,
            passive: cfg.pasvFrom > 0 ? cfg.pasvFrom + '-' + cfg.pasvTo : 'auto',
            uptimeSec: startedAt ? Math.floor((Date.now() - startedAt) / 1000) : 0,
            events: events.slice().reverse(),   // newest first
            error: lastError
        };
        listMounts(function (found) {
            if (!rootCache && cfg.root === 'auto' && found.length) {
                resolveRoot(found[0], function (r) { if (r) rootCache = r; });
            }
        });
        if (!rootCache && cfg.root && cfg.root !== 'auto') {
            resolveRoot(cfg.root, function (r) { if (r) rootCache = r; });   // show it before the first FTP command
        }
        return st;
    }

    // ---- settings tab --------------------------------------------------------

    function sendJson(res, code, obj) {
        res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(obj));
    }

    // settings without the password; the UI keeps the current one when blank
    function publicCfg() {
        var o = {}, k;
        for (k in cfg) { if (cfg.hasOwnProperty(k) && k !== 'password' && k !== 'pwSalt' && k !== 'pwHash') o[k] = cfg[k]; }
        o.hasPassword = !!(cfg.pwHash || (cfg.password && cfg.password !== DEFAULTS.password));
        return o;
    }

    function readBody(req, cb) {
        var body = '';
        var dec = new StringDecoder('utf8');   // multibyte-safe across chunks
        var done = false;
        function finish(err) {
            if (done) return;
            done = true;
            cb(err || null, err ? null : body);
        }
        req.on('data', function (d) {
            body += dec.write(d);
            if (body.length > 100000) {
                // node 4.x has no req.destroy: fall back to the socket
                try {
                    if (req.destroy) req.destroy();
                    else if (req.socket && req.socket.destroy) req.socket.destroy();
                } catch (e) { /* gone */ }
                try { req.pause(); } catch (e2) { /* gone */ }
                finish('Body too large');
            }
        });
        req.on('end', function () { finish(null); });
        req.on('error', function () { finish('Read error'); });
    }

    function saveSettings(body, res) {
        var p;
        try { p = JSON.parse(body); } catch (e) { return sendJson(res, 400, { ok: false, error: 'Invalid JSON' }); }
        if (!p || typeof p !== 'object' || Array.isArray(p)) return sendJson(res, 400, { ok: false, error: 'Send a JSON object' });
        var src = {};
        var k;
        for (k in cfg) { if (cfg.hasOwnProperty(k)) src[k] = cfg[k]; }
        if (typeof p.password === 'string' && !p.password) delete p.password;   // blank = keep current
        if (typeof p.password === 'string' && p.password &&
            (p.password.length < 4 || p.password.length > 64 || /[\u0000-\u001f\u007f]/.test(p.password))) {
            return sendJson(res, 400, { ok: false, error: 'Password must be 4 to 64 characters without control characters' });
        }
        if (p.user !== undefined && !/^[A-Za-z0-9._-]{1,32}$/.test(String(p.user))) {
            return sendJson(res, 400, { ok: false, error: 'User must be 1 to 32 letters, digits, dot, dash or underscore' });
        }
        if (p.root !== undefined && p.root !== '' && p.root !== 'auto') {
            var rerr = rootPathError(String(p.root).trim());
            if (rerr) return sendJson(res, 400, { ok: false, error: rerr });
        }
        for (k in p) {
            if (!DEFAULTS.hasOwnProperty(k)) continue;
            // numeric fields arrive as strings from the UI; only garbage objects/arrays are refused
            if (k !== 'readOnly' && (typeof p[k] === 'object' || typeof p[k] === 'function')) {
                return sendJson(res, 400, { ok: false, error: 'Wrong type for ' + k });
            }
            if (k === 'password') {
                var hp = hashPassword(String(p[k]));   // store the hash, never the typed password
                src.pwSalt = hp.salt;
                src.pwHash = hp.hash;
                delete src.password;
                continue;
            }
            if (k === 'pwSalt' || k === 'pwHash') continue;   // never client-supplied
            src[k] = p[k];
        }
        // a legacy plaintext password (a config saved by 0.1.x, not the default
        // one) migrates to a hash on the first save after upgrading
        if (!src.pwHash && src.password && String(src.password) !== DEFAULTS.password) {
            var mh = hashPassword(String(src.password));
            src.pwSalt = mh.salt;
            src.pwHash = mh.hash;
            delete src.password;
        }
        var next = mixConfig(src);
        if (next.pasvFrom > 0) {
            var bad = pasvRangeError(next);
            if (bad) return sendJson(res, 400, { ok: false, error: bad });
        }
        var portChanged = next.port !== cfg.port;
        var rootChanged = String(next.root) !== String(cfg.root);
        try {
            ctx.config.set(next);   // persist first: on failure nothing in memory changes
        } catch (e) {
            return sendJson(res, 500, { ok: false, error: 'Could not save config: ' + (e && e.message ? e.message : e) });
        }
        cfg = next;   // only now applied
        if (rootChanged) {
            rootCache = null;   // a new root (or auto again) takes effect at once
            if (cfg.root && cfg.root !== 'auto') {
                resolveRoot(cfg.root, function (r) { if (r) rootCache = r; });   // warm it for the next status/commands
            }
        }
        log('settings saved' + (portChanged ? ' (port ' + cfg.port + ')' : ''));
        if (portChanged) {
            // a live listener restart (start() is idempotent and stops the old
            // listener itself), reported back to the save button
            start(function (err) {
                if (err) return sendJson(res, 200, { ok: false, error: 'Saved, but port ' + cfg.port + ' did not open: ' + err, config: publicCfg() });
                sendJson(res, 200, { ok: true, restarted: true, config: publicCfg() });
            });
            return;
        }
        sendJson(res, 200, { ok: true, config: publicCfg() });
    }

    // The settings page. Plain HTML, no external assets, relative URLs only
    // (the host serves it in a sandboxed frame with a session token in the URL).
    function uiPage(res) {
        var html = [
            '<!doctype html><html><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width,initial-scale=1">',
            '<meta name="color-scheme" content="light dark">',
            '<title>FTP</title>',
            '<style>',
            'body{font:14px/1.5 system-ui,sans-serif;margin:16px;max-width:760px}',
            'h2,h3{margin:.7em 0 .25em}',
            'table{border-collapse:collapse}',
            'td{padding:3px 10px 3px 0;vertical-align:middle}',
            'input,button{font:inherit;padding:4px 8px}',
            'button{cursor:pointer}',
            '.small{opacity:.7}',
            'code{background:rgba(127,127,127,.18);padding:1px 4px}',
            '#msg{font-weight:bold;color:#2a7}',
            '.st{opacity:.85;white-space:pre-wrap}',
            '#events{white-space:pre-wrap;word-break:break-word;font:12px/1.4 monospace;opacity:.8;max-height:180px;overflow:auto;margin:.3em 0}',
            '</style></head><body>',
            '<h2>USB FTP Server</h2>',
            '<div id="status" class="st">loading...</div>',
            '<h3>Settings</h3>',
            '<form id="f"><table>',
            '<tr><td>User</td><td><input id="user" size="16"></td></tr>',
            '<tr><td>Password</td><td><input id="password" type="password" size="16" placeholder="(unchanged)"></td></tr>',
            '<tr><td></td><td><span id="pwnote" class="small"></span></td></tr>',
            '<tr><td>Port</td><td><input id="port" size="6"> <span class="small">changing it restarts the FTP server</span></td></tr>',
            '<tr><td>Reply IP (PASV)</td><td><input id="ip" size="16"> <span class="small">empty = auto</span></td></tr>',
            '<tr><td>Root path</td><td><input id="root" size="34"> <button type="button" id="usb">Detect USB</button></td></tr>',
            '<tr><td>Read-only</td><td><input type="checkbox" id="readOnly"></td></tr>',
            '<tr><td>Passive ports</td><td><input id="pasvFrom" size="6"> to <input id="pasvTo" size="6"> <span class="small">0 = auto</span></td></tr>',
            '<tr><td>Max clients</td><td><input id="maxClients" size="4"></td></tr>',
            '<tr><td>Idle timeout, s</td><td><input id="idleSec" size="6"> <span class="small">0 = never</span></td></tr>',
            '</table><p><button type="submit">Save</button> <span id="msg"></span></p></form>',
            '<h3>Recent events</h3>',
            '<div id="events" class="small">loading...</div>',
            '<h3>How FTP works here</h3>',
            '<p>FTP uses two connections: the <b>control</b> one (the Port setting, always open while you browse) ' +
            'and a <b>data</b> one per transfer. In <b>passive</b> mode - what every browser, FileZilla and curl use by default - ' +
            'the TV opens the data port when the client asks and tells it the number. Passive ports on "auto" means any free port: ' +
            'fine on a home LAN, but if a firewall sits between you and the TV, set a fixed range here (for example 50000-50100) ' +
            'and allow it there. <b>Active</b> mode works too: the TV connects out to the client instead.</p>',
            '<p>It is plain FTP, no encryption: anyone on the LAN with this user and password can read and write the USB drive. ' +
            'Change the default password before real use, and use Read-only when you only want to fetch files. ' +
            'The USB drive keeps its mount only while it is plugged in; if the TV was off, give it a moment to mount.</p>',
            '<p>Connect: FileZilla - host = the TV IP, port = the Port setting, user and password as here. ' +
            'Windows Explorer - <code>ftp://user@TV_IP:2121/</code> in the address bar. ' +
            'macOS Finder - <code>ftp://user@TV_IP:2121/</code> via Connect to Server. ' +
            'Upload one file with curl: <code>curl -T movie.mp4 "ftp://user:pass@TV_IP:2121/"</code>. ' +
            'The TV IP is in the status line above, or in the router, or TV Settings - Network.</p>',
            '<script>',
            'var FIELDS=["user","password","port","ip","root","pasvFrom","pasvTo","maxClients","idleSec"];',
            'function jget(u,cb){fetch(u).then(function(r){return r.json()}).then(cb).catch(function(e){cb({error:String(e)})})}',
            'function renderStatus(s){var el=document.getElementById("status");',
            'if(!s||s.error){el.textContent=s&&s.error?("Error: "+s.error):"no status";',
            'document.getElementById("events").textContent="";return}',
            'el.textContent="Port "+s.port+" · user "+s.user+(s.defaultCreds?" (default credentials - change them below)":"")+" · clients "+s.clients+" · root "+(s.root||"none")+" · passive "+s.passive+" · up "+s.uptimeSec+"s · ftp://"+location.hostname+":"+s.port;',
            'el.textContent+=" · mounts: "+(s.usb&&s.usb.length?s.usb.join(", "):"none");',
            'var ev=document.getElementById("events");',
            'ev.textContent=s.events&&s.events.length?s.events.join("\\n"):"nothing yet"}',
            'function fill(c){FIELDS.forEach(function(id){var el=document.getElementById(id);if(!el)return;' +
            'if(id==="password"){el.value="";return}el.value=c[id]!==undefined?c[id]:""});',
            'document.getElementById("readOnly").checked=c.readOnly===true||c.readOnly==="true";',
            'document.getElementById("pwnote").textContent=c.hasPassword?' +
            '"A password is set - leave blank to keep it.":"Defaults are tv / tv - set a password before real use."}',
            'function refreshAll(){jget("status",renderStatus)}',
            'jget("settings",fill);',
            'refreshAll();',
            'document.getElementById("usb").onclick=function(){jget("usb",function(d){',
            'if(d&&d.mounts&&d.mounts.length){document.getElementById("root").value=d.mounts[0];',
            'document.getElementById("status").textContent="Mounts: "+d.mounts.join(", ")}',
            'else document.getElementById("status").textContent="No USB mount found - is the drive plugged in?"})};',
            'document.getElementById("f").onsubmit=function(ev){ev.preventDefault();',
            'var o={};FIELDS.forEach(function(id){o[id]=document.getElementById(id).value});',
            'o.readOnly=document.getElementById("readOnly").checked;',
            'fetch("settings",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(o)})',
            '.then(function(r){return r.json()}).then(function(r){var m=document.getElementById("msg");',
            'if(r&&r.ok){m.textContent=r.restarted?"Saved - the FTP server restarted on the new port.":"Saved.";' +
            'jget("settings",fill);refreshAll()}',
            'else m.textContent="Error: "+(r&&r.error?r.error:"unknown")})',
            '.catch(function(e){document.getElementById("msg").textContent="Error: "+String(e)});return false};',
            '</script>',
            '</body></html>'
        ].join('\n');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
    }

    // ---- plugin routes --------------------------------------------------------

    function route(req, res, sub) {
        try {
            if (sub === 'ui' && req.method === 'GET') { uiPage(res); return true; }
            if (sub === 'status') {
                if (req.method !== 'GET') { sendJson(res, 405, { error: 'GET only' }); return true; }
                sendJson(res, 200, status());
                return true;
            }
            if (sub === 'usb') {
                if (req.method !== 'GET') { sendJson(res, 405, { error: 'GET only' }); return true; }
                listMounts(true, function (found) {   // forced: the button means "look now"
                    sendJson(res, 200, { mounts: found, current: rootCache });
                });
                return true;
            }
            if (sub === 'settings') {
                if (req.method === 'GET') { sendJson(res, 200, publicCfg()); return true; }
                if (req.method === 'POST') {
                    readBody(req, function (err, body) {
                        if (err) return sendJson(res, 400, { ok: false, error: err });
                        saveSettings(body, res);
                    });
                    return true;
                }
                sendJson(res, 405, { error: 'GET or POST' });
                return true;
            }
            return false;
        } catch (e) {
            try { sendJson(res, 500, { error: String(e && e.message ? e.message : e) }); } catch (e2) { /* socket gone */ }
            return true;
        }
    }

    return {
        start: start,
        stop: stop,
        status: status,
        route: route
    };
};
