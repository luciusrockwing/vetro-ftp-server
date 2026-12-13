#!/usr/bin/env node
// Standalone repack helper for the USB FTP Server Vetro Shard.
//
// Produces the exact bundle format the TV installs:
//   { "format": "vetro-plugin", "version": 1, "manifest": {...},
//     "files": { "<relative path>": "<file text>" } }
// and follows Vetro's official packing rules: text files only; dotfiles,
// node_modules and config.json are skipped; stable (sorted) file order so the
// output is byte-for-byte reproducible.
//
// Usage:    node scripts/pack.js [plugin-folder] [out-dir]
// Default:  node scripts/pack.js ftp-server dist
// Output:   dist/ftp-server-<version>.vplugin  (+ SHA-256, byte size)
//
// For the full manifest validation the TV performs, also run Vetro's own
// `node scripts/vetro-plugin.cjs check ftp-server` from the Vetro repo.

'use strict';

var fs = require('fs');
var path = require('path');
var crypto = require('crypto');

var BUNDLE_MAX_FILES = 20;          // same limits the TV enforces on install
var BUNDLE_MAX_BYTES = 512 * 1024;
var MANIFEST_KEYS = ['id', 'name', 'version', 'apiVersion'];

function sha256(text) {
    return crypto.createHash('sha256').update(text).digest('hex');
}

function fail(msg) {
    console.error(msg);
    process.exit(1);
}

function pack(folder, outDir) {
    var manifest;
    try {
        manifest = JSON.parse(fs.readFileSync(path.join(folder, 'manifest.json'), 'utf8'));
    } catch (e) {
        throw new Error(path.join(folder, 'manifest.json') + ' is missing or not valid JSON');
    }
    for (var i = 0; i < MANIFEST_KEYS.length; i++) {
        if (!manifest[MANIFEST_KEYS[i]]) {
            throw new Error('manifest.json is missing the "' + MANIFEST_KEYS[i] + '" field');
        }
    }

    var files = {};
    var skipped = [];
    (function walk(dir, prefix) {
        var names = fs.readdirSync(dir).sort();   // stable order, like the official tool
        for (var j = 0; j < names.length; j++) {
            var n = names[j];
            var full = path.join(dir, n);
            var rel = prefix + n;
            if (n.charAt(0) === '.' || n === 'node_modules' || n === 'config.json') { skipped.push(rel); continue; }
            if (fs.statSync(full).isDirectory()) { walk(full, rel + '/'); continue; }
            if (rel === 'manifest.json') continue;   // the manifest travels in its own bundle key
            var buf = fs.readFileSync(full);
            if (buf.indexOf(0) !== -1) throw new Error(rel + ' is a binary file; a bundle holds text only');
            files[rel] = buf.toString('utf8');
        }
    })(folder, '');

    var keys = Object.keys(files);
    if (keys.length > BUNDLE_MAX_FILES) throw new Error('too many files (' + keys.length + ' > ' + BUNDLE_MAX_FILES + ')');
    var bundle = { format: 'vetro-plugin', version: 1, manifest: manifest, files: files };
    var text = JSON.stringify(bundle) + '\n';
    var size = Buffer.byteLength(text);
    if (size > BUNDLE_MAX_BYTES) throw new Error('bundle is ' + size + ' bytes, over the ' + BUNDLE_MAX_BYTES + ' limit');

    var out = path.join(outDir, manifest.id + '-' + manifest.version + '.vplugin');
    if (!fs.existsSync(outDir)) fs.mkdirSync(outDir);
    fs.writeFileSync(out, text);
    console.log(out);
    console.log('sha256 ' + sha256(text));
    console.log(size + ' bytes, ' + keys.length + ' files');
    if (skipped.length) console.log('skipped: ' + skipped.join(', '));
}

var folder = process.argv[2] || 'ftp-server';
var outDir = process.argv[3] || 'dist';
if (!fs.existsSync(path.join(folder, 'manifest.json'))) {
    fail('usage: node scripts/pack.js [plugin-folder] [out-dir]   (default: ftp-server dist)');
}
try {
    pack(folder, outDir);
} catch (e) {
    fail(String(e && e.message ? e.message : e));
}
