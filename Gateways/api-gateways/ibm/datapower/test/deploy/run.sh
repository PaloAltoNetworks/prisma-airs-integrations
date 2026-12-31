#!/usr/bin/env bash
# Offline tests for package/deploy.sh. Each scenario runs the real deploy.sh, with the real src/config/airs.cfg and
# package/example.env, against a stand-in for curl that answers as DataPower's REST management interface would, from a
# state file, and notes anything deploy.sh must never do. deploy.sh runs with a clean environment and a PATH of
# logging wrappers only, so every program it starts is seen with its arguments. No network, no DataPower.
#
#   bash test/deploy/run.sh            exit 0 when every check passes
#
# Needs: bash, node and jq; openssl when present (real test certificates; without it, text stand-ins). The test text
# is harmless: made-up keys and a made-up password that carry the marker AIRSIBM-MARKER. It is written for macOS's
# bash 3.2 and for a Linux bash 5; so far only bash 3.2 has run these tests (deploy.sh itself ran on Amazon Linux 2023).
set -euo pipefail
export LC_ALL=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BASH_BIN="$(command -v bash)"; NODE="$(command -v node || true)"; JQ="$(command -v jq || true)"
[[ -n "$NODE" && -n "$JQ" ]] || { echo "run.sh needs node and jq on PATH" >&2; exit 2; }
OPENSSL="$(command -v openssl || true)"; REAL_CURL="$(command -v curl || true)"
T="$(mktemp -d "${TMPDIR:-/tmp}/airs-deploy-test.XXXXXX")"
trap 'rm -rf "$T"' EXIT
STATE="$T/state.json"; ARGLOG="$T/args.log"
mkdir -p "$T/bin" "$T/pki" "$T/home" "$T/env" "$T/pkg/package" "$T/pkg/src/config" "$T/pkg/src/gatewayscript"

# ----- the package under test, with stand-in scripts (the real ones are not needed to deploy) ----------------------
# deploy.sh and example.env: in package/ (the source tree), or beside src/ (the package as shipped)
PKG_DIR="$ROOT/package"; [[ -f "$PKG_DIR/deploy.sh" ]] || PKG_DIR="$ROOT"
[[ -f "$PKG_DIR/deploy.sh" && -f "$PKG_DIR/example.env" ]] || { echo "run.sh: no deploy.sh and example.env in $ROOT/package or $ROOT" >&2; exit 2; }
cp "${DEPLOY_SH:-$PKG_DIR/deploy.sh}" "$T/pkg/package/deploy.sh"   # DEPLOY_SH: another copy, to test the tests
cp "$PKG_DIR/example.env" "$T/pkg/package/"
cp "${AIRS_CFG:-$ROOT/src/config/airs.cfg}" "$T/pkg/src/config/airs.cfg"   # AIRS_CFG: another copy, the same way
GS="$T/pkg/src/gatewayscript"
for f in airs-core.js airs-request.js airs-response.js airs-error.js airs-streams.js; do
  printf '// %s: a stand-in for the deploy tests (AIRSIBM-MARKER)\n' "$f" > "$GS/$f"
done
printf '{\n  "failOpen": false,\n  "maxScanChars": 100000\n}\n' > "$GS/airs-config.json"

# ----- made-up secrets, and test certificates ------------------------------------------------------------------------
KEY='AIRSIBM-MARKER-key-7Hq2Zp9Lw4Xc8Vb1Nm6Rt3Ys'
KEY2='AIRSIBM-MARKER-new-key-Qw8Er5Ty1Ui4Op7As0Df3GhJk'   # the next key, for --key-only
PW='AIRSIBM pw "a\b" $c `d` 7'
DPUSER='admin-test'
BASIC="$(printf '%s:%s' "$DPUSER" "$PW" | base64 | tr -d '\r\n')"
if [[ -n "$OPENSSL" ]]; then
  mk() { "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$T/pki/$1.key" -out "$T/pki/$1.pem" -subj "/CN=$2" -days 2 >/dev/null 2>&1; }
  mk ca-airs "AIRSIBM-MARKER root A"; mk ca-backend "AIRSIBM-MARKER root B"; mk front localhost; mk other "AIRSIBM-MARKER other"
else
  for n in ca-airs ca-backend front other; do
    printf -- '-----BEGIN CERTIFICATE-----\nQUlSU0lCTS1NQVJLRVIgdGVzdCBjZXJ0aWZpY2F0ZSAgICAg%s\n-----END CERTIFICATE-----\n' "$n" > "$T/pki/$n.pem"
    printf -- '-----BEGIN PRIVATE KEY-----\nQUlSU0lCTS1NQVJLRVIgdGVzdCBrZXkgICAgICAgICAgICAgICAg%s\n-----END PRIVATE KEY-----\n' "$n" > "$T/pki/$n.key"
  done
fi
cat "$T/pki/ca-airs.pem" "$T/pki/ca-backend.pem" > "$T/pki/two.pem"
cat "$T/pki/ca-airs.pem" "$T/pki/ca-airs.key" > "$T/pki/keycert.pem"
cat "$T/pki/front.key" "$T/pki/other.key" > "$T/pki/two.key"
printf -- '-----BEGIN ENCRYPTED PRIVATE KEY-----\nQUlSU0lCTS1NQVJLRVIgbm90IGEga2V5\n-----END ENCRYPTED PRIVATE KEY-----\n' > "$T/pki/enc.key"
FRONT_KEY_LINE="$(sed -n '2p' "$T/pki/front.key")"
printf '%s\n' "$KEY" "$KEY2" "$PW" "$BASIC" "$FRONT_KEY_LINE" > "$T/secrets.txt"

# The stand-in also asks the real curl how it reads the -K file (its --libcurl listing, for a file:// URL). A curl
# built without --libcurl or file:// (a minimal Linux build, say) can't answer: then the stand-in alone reads the file.
CURL_NOTE=""
if [[ -n "$REAL_CURL" ]]; then
  printf 'header = "X-AIRSIBM-Probe: 1"\n' > "$T/probe.cfg"
  probe="$("$REAL_CURL" -sS -K "$T/probe.cfg" --libcurl - -o /dev/null file:///dev/null 2>/dev/null || true)"
  if [[ "$probe" != *'"X-AIRSIBM-Probe: 1"'* ]]; then REAL_CURL=""; CURL_NOTE="; this curl has no --libcurl listing, so the stand-in alone reads the -K file"; fi
fi

# ----- the PATH deploy.sh gets: a logging wrapper for each program it may start, and the curl stand-in -------------
for name in jq base64 tr mktemp rm sleep cat openssl; do
  real="$(command -v "$name" || true)"
  [[ -n "$real" ]] || continue
  { printf '#!%s\n' "$BASH_BIN"
    printf 'printf "%%s\\n" "%s $*" >> "$STUB_ARGLOG"\n' "$name"
    printf 'exec "%s" "$@"\n' "$real"; } > "$T/bin/$name"
  chmod +x "$T/bin/$name"
done
{ printf '#!%s\n' "$NODE"; cat <<'STUB'
'use strict';
// A stand-in for curl, for test/deploy/run.sh. It reads the arguments deploy.sh gives curl and answers as DataPower's
// REST management interface would, from the state file STUB_STATE names, and notes in that state anything deploy.sh
// must never do (violations). It never opens a network connection.
const fs = require('fs');
const path = require('path');
const statePath = process.env.STUB_STATE;
const st = JSON.parse(fs.readFileSync(statePath, 'utf8'));
const argv = process.argv.slice(2);
fs.appendFileSync(process.env.STUB_ARGLOG, 'curl ' + argv.join(' ') + '\n');
function bad(what) { if (st.violations.indexOf(what) < 0) { st.violations.push(what); } }

if (argv[0] !== '-q') { bad("a call that reads the machine's own curl settings file"); }
let method = 'GET', out = null, wfmt = '', cfg = null, data = null, insecure = false, url = null;
const headers = [];
for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-q') { if (i !== 0) { bad('curl reads its own settings file before a -q that is not first'); } continue; }
    if (a === '-sS' || a === '-s' || a === '-S') { continue; }
    if (a === '-K' || a === '--config') { cfg = argv[++i]; continue; }
    if (a === '-X' || a === '--request') { method = argv[++i]; continue; }
    if (a === '-o' || a === '--output') { out = argv[++i]; continue; }
    if (a === '-w' || a === '--write-out') { wfmt = argv[++i]; continue; }
    if (a === '-H' || a === '--header') { headers.push(argv[++i]); continue; }
    if (a === '--data-binary') { data = argv[++i]; continue; }
    if (a === '-k' || a === '--insecure') { insecure = true; continue; }
    if (a === '--connect-timeout' || a === '--max-time') { i++; continue; }
    if (a.startsWith('-')) { bad('a curl option the stand-in does not know: ' + a); continue; }
    url = a;
}
const joined = argv.join(' ');
for (const s of [st.key, st.key2, st.password, st.basic, st.keyline]) { if (s && joined.indexOf(s) >= 0) { bad("a secret in curl's arguments"); } }

function finish(code, body, stderr, exit) {
    const text = body === undefined || body === null ? '' : (typeof body === 'string' ? body : JSON.stringify(body, null, 1));
    if (out) { fs.writeFileSync(out, text); } else { process.stdout.write(text); }
    fs.writeFileSync(statePath, JSON.stringify(st, null, 1));
    if (stderr) { process.stderr.write(stderr); }
    process.stdout.write(wfmt.split('%{http_code}').join(String(code)));
    process.exit(exit || 0);
}

// The credentials come only from the -K file, which must be private.
let cred = null;
if (!cfg) { bad('a call without a -K file'); } else {
    try {
        const sf = fs.statSync(cfg), sd = fs.statSync(path.dirname(cfg));
        if ((sf.mode & 0o777) !== 0o600) { bad('the -K file is not mode 600'); }
        if ((sd.mode & 0o077) !== 0) { bad("the -K file's folder is open to others"); }
        const m = /^header = "Authorization: Basic ([A-Za-z0-9+/=]+)"$/m.exec(fs.readFileSync(cfg, 'utf8'));
        if (m) { cred = Buffer.from(m[1], 'base64').toString('utf8'); } else { bad('the -K file holds no Basic header'); }
    } catch (e) { bad('the -K file can not be read'); }
    // The real curl must read that file the same way: its --libcurl listing shows the header it would send (a file://
    // URL, so nothing leaves the machine).
    if (process.env.STUB_REAL_CURL) {
        let listing = '';
        try {
            listing = require('child_process').execFileSync(process.env.STUB_REAL_CURL,
                ['-sS', '-K', cfg, '--libcurl', '-', '-o', '/dev/null', 'file:///dev/null'], { encoding: 'utf8' });
        } catch (e) { listing = ''; }
        if (listing.indexOf('"Authorization: Basic ' + st.basic + '"') < 0) { bad('the real curl does not read the -K file as the stand-in does'); }
    }
}
let body = null;
if (data !== null) {
    if (data !== '@-') { bad('a request body outside standard input'); body = {}; } else {
        const raw = fs.readFileSync(0, 'utf8');
        if (headers.indexOf('Content-Type: application/json') < 0) { bad('a body without Content-Type: application/json'); }
        try { body = JSON.parse(raw); } catch (e) { bad('a body that is not JSON'); body = {}; }
    }
}
const base = st.base + '/mgmt/';
if (!url || url.indexOf(base) !== 0) { bad('a URL outside the management interface'); finish(404, { error: 'stub: not the management interface' }); }
const p = url.slice(base.length);
const call = { m: method, p: p, k: insecure };
st.calls.push(call);
if (st.fault === 'refuse') { finish('000', null, 'curl: (7) Failed to connect to dp.test.invalid port 5554 after 1 ms: Could not connect to server\n', 7); }
if (cred !== st.user + ':' + st.password) { finish(401, { error: 'Authentication failure' }); }

const CLASS = { certificate: 'CryptoCertificate', key: 'CryptoKey', idcred: 'CryptoIdentCred', valcred: 'CryptoValCred',
    'ssl-client': 'SSLClientProfile', 'ssl-server': 'SSLServerProfile', 'user-agent': 'HTTPUserAgent', 'xml-manager': 'XMLManager',
    'source-http': 'HTTPSourceProtocolHandler', 'source-https': 'HTTPSSourceProtocolHandler', matching: 'Matching',
    action: 'StylePolicyAction', rule: 'StylePolicyRule', stylepolicy: 'StylePolicy', mpgw: 'MultiProtocolGateway' };
function dom(n) { const d = st.domains[n]; return d && d.exists ? d : null; }
function find(d, type, n) { return d.objects.find(function (o) { return o.type === type && o.Name === n; }) || null; }
function save(d, k, content) {
    const text = Buffer.from(String(content || ''), 'base64').toString('utf8');
    if (text.indexOf(st.key) >= 0 || text.indexOf(st.key2) >= 0 || text.indexOf(st.password) >= 0) { bad('the key or the password in an uploaded file: ' + k); }
    d.files[k] = content;
}
function create(d, type, n, indent) {
    const same = d.objects.find(function (o) { return o.Name === n; });
    if (same) { bad('made ' + n + ' again without removing it first'); return same; }
    const o = { type: type, Class: CLASS[type], Name: n, OpState: 'up', AdminState: 'enabled', ErrorCode: '', props: [], refs: [], policies: [], indent: indent };
    d.objects.push(o);
    return o;
}
function remove(d, type, n) {
    const i = d.objects.findIndex(function (o) { return o.type === type && o.Name === n; });
    if (i < 0) { return false; }
    d.objects.splice(i, 1);
    const user = d.objects.find(function (o) { return o.refs.indexOf(n) >= 0; });
    if (user) { bad('removed ' + n + ' while ' + user.Name + ' still names it'); }
    return true;
}
function prop(o, t) {
    o.props.push(t);
    let m = /^(front-protocol|stylepolicy|xml-manager|ssl-client|ssl-server|valcred|idcred|user-agent|action|certificate) "([^"]+)"$/.exec(t);
    if (m) { o.refs.push(m[2]); }
    m = /^match "([^"]+)" "([^"]+)"$/.exec(t);
    if (m) { o.refs.push(m[1], m[2]); }
    m = /^add-header-policy "([^"]*)" "([^"]*)" "([^"]*)"$/.exec(t);
    if (m && o.type === 'user-agent') { o.policies.push({ RegExp: m[1], AddHeader: m[2], AddValue: m[3] }); }
}
// ExecConfig: a small reading of DataPower's CLI, enough to follow what deploy.sh sends: objects made and removed,
// their properties and the objects they name. A line it can't place is a 400, as DataPower's own would be.
function execConfig(d, url) {
    if (st.fault === 'exec400') { return [400, { _links: {}, error: ['Unknown command or macro: use-sni', 'Bad request.', ' exec ' + url] }]; }
    const m = /^local:\/\/\/(.+)$/.exec(url || '');
    const b64 = m ? d.files['local/' + m[1]] : undefined;
    if (b64 === undefined) { return [400, { error: ['Bad request.', 'Cannot read ' + url] }]; }
    const text = Buffer.from(b64, 'base64').toString('utf8');
    st.execs.push(text);
    const lines = text.split('\n');
    // Measured on DataPower: `no` lines in a file that also makes objects fail ("Cannot be deleted. In use by ..."), since a
    // removal inside one file doesn't free what the removed object named. deploy.sh removes with REST DELETE instead.
    const hasNo = lines.some(function (l) { return /^\s*no [a-z-]+ "/.test(l); });
    const hasMake = lines.some(function (l) { return /^\s*(?!no )[a-z-]+ "[^"]+"/.test(l) && !/^\s*(no |exit|#)/.test(l); });
    if (hasNo && hasMake) { bad('no lines and new objects in one ExecConfig file (DataPower fails these)'); return [400, { _links: {}, error: ['Bad request.', 'Cannot be deleted. In use by: (stub)', ' exec ' + url] }]; }
    const first = lines.find(function (l) { return l.trim() !== ''; }) || '';
    if (/^top;/.test(first.trim())) { return [400, { error: ['Bad request.', ' exec ' + url] }]; }
    let inCrypto = false, cur = null, n = 0, mm;
    function err(msg) { return [400, { _links: {}, error: ['line ' + n + ': ' + msg, 'Bad request.', ' exec ' + url] }]; }
    for (const raw of lines) {
        n++;
        const line = raw.replace(/\s+$/, '');
        const t = line.trim();
        if (t === '' || t.startsWith('#')) { continue; }
        const depth = line.length - line.replace(/^ +/, '').length;
        if (cur) {
            if (depth === cur.indent && t === 'exit') { cur = null; continue; }
            if (depth > cur.indent) { prop(cur, t); continue; }
            return err('a line out of place inside ' + cur.Name + ': ' + t);
        }
        if (inCrypto) {
            if (depth === 0 && t === 'exit') { inCrypto = false; continue; }
            if (depth !== 2) { return err('a crypto line out of place: ' + t); }
            if ((mm = /^no (certificate|key|idcred|valcred|ssl-client|ssl-server) "([^"]+)"$/.exec(t))) {
                if (!remove(d, mm[1], mm[2])) { return err('Cannot find ' + mm[1] + ' ' + mm[2]); }
                continue;
            }
            if ((mm = /^(certificate|key) "([^"]+)" "cert:\/\/\/([^"]+)"$/.exec(t))) {
                const o = create(d, mm[1], mm[2], 2);
                if (d.files['cert/' + mm[3]] === undefined) { o.OpState = 'down'; o.ErrorCode = 'stub: no file cert:///' + mm[3]; }
                continue;
            }
            if ((mm = /^idcred "([^"]+)" "([^"]+)" "([^"]+)"$/.exec(t))) { create(d, 'idcred', mm[1], 2).refs.push(mm[2], mm[3]); continue; }
            if ((mm = /^(valcred|ssl-client|ssl-server) "([^"]+)"$/.exec(t))) { cur = create(d, mm[1], mm[2], 2); continue; }
            return err('Unknown command or macro: ' + t);
        }
        if (depth !== 0) { return err('Unknown command or macro: ' + t); }
        if (t === 'crypto') { inCrypto = true; continue; }
        if ((mm = /^no ([a-z-]+) "([^"]+)"$/.exec(t))) {
            if (!CLASS[mm[1]] || !remove(d, mm[1], mm[2])) { return err('Cannot find ' + mm[1] + ' ' + mm[2]); }
            continue;
        }
        if ((mm = /^([a-z-]+) "([^"]+)"$/.exec(t)) && CLASS[mm[1]]) { cur = create(d, mm[1], mm[2], 0); continue; }
        return err('Unknown command or macro: ' + t);
    }
    if (cur || inCrypto) { return err('the file ends inside a block'); }
    for (const o of d.objects) {
        for (const r of o.refs) {
            if (!d.objects.find(function (x) { return x.Name === r; })) { o.OpState = 'down'; o.ErrorCode = 'stub: names ' + r + ', which is missing'; }
        }
    }
    if (st.fault === 'down') {
        const o = d.objects.find(function (x) { return x.Name === st.downName; });
        if (o) { o.OpState = 'down'; o.ErrorCode = 'stub: port 8000 is in use'; }
    }
    return [200, { _links: {}, ExecConfig: 'Operation completed.', 'script-log': st.scriptLog || '' }];
}
function rows(d) {
    const fixed = [{ Class: 'XMLManager', Name: 'default' }, { Class: 'HTTPUserAgent', Name: 'default' }];
    if (d === st.domains.default) {
        Object.keys(st.domains).forEach(function (n) {
            const x = st.domains[n];
            if (x.exists) { fixed.push({ Class: 'Domain', Name: n, ConfigStateIs: n === 'default' || x.savedInDefault !== false ? 'saved' : 'new' }); }
        });
    }
    return fixed.map(function (r) {
        const row = Object.assign({ OpState: 'up', AdminState: 'enabled', EventCode: '0x00000000', ErrorCode: '', ConfigState: r.ConfigStateIs || 'saved' }, r);
        delete row.ConfigStateIs;
        return row;
    })
        .concat(Object.keys(d.logTargets || {}).map(function (n) {
            const down = st.fault === 'logDown';
            return { Class: 'LogTarget', OpState: down ? 'down' : 'up', AdminState: 'enabled', Name: n, EventCode: '0x00000000', ErrorCode: down ? 'stub: the file can not be written' : '', ConfigState: 'modified' };
        }))
        .concat(d.objects.map(function (o) {
            return { Class: o.Class, OpState: o.OpState, AdminState: o.AdminState, Name: o.Name, EventCode: o.OpState === 'up' ? '0x00000000' : '0x00b30001', ErrorCode: o.ErrorCode, ConfigState: 'modified' };
        }));
}
function route() {
    let m, d;
    if ((m = /^config\/default\/Domain\/([^/]+)$/.exec(p)) && method === 'GET') {
        return dom(m[1]) ? [200, { Domain: { name: m[1], mAdminState: 'enabled' } }] : [404, { error: 'Cannot find configuration object' }];
    }
    if (p === 'config/default/Domain' && method === 'POST') {
        const dd = body && body.Domain, n = dd && dd.name;
        call.a = n;
        if (typeof n !== 'string' || dom(n)) { return [400, { error: 'stub: no name, or the domain exists' }]; }
        if (!Array.isArray(dd.NeighborDomain) || dd.NeighborDomain.indexOf('default') < 0) { bad('a domain made without NeighborDomain default'); }
        if (dd.mAdminState !== 'enabled') { bad('a domain made disabled'); }
        st.domains[n] = { exists: true, files: {}, dirs: {}, objects: [], notReady: st.readyAfter || 0, savedInDefault: false };
        return [201, { [n]: 'Configuration was created.' }];
    }
    if ((m = /^filestore\/([^/]+)\/(cert|local)$/.exec(p))) {
        if (!(d = dom(m[1]))) { return [404, { error: 'no such domain' }]; }
        if (method === 'GET') {
            if (d.notReady > 0) { d.notReady--; return [404, { error: 'stub: the domain is starting' }]; }
            return [200, { filestore: { location: { name: m[2] + ':' } } }];
        }
        if (method === 'POST' && m[2] === 'local' && body && body.directory) {
            call.a = body.directory.name;
            if (d.dirs['local/' + call.a]) { return [409, { error: 'Resource already exists.' }]; }
            d.dirs['local/' + call.a] = true;
            return [201, { result: 'Directory was created.' }];
        }
        if (method === 'POST' && m[2] === 'cert' && body && body.file) {
            call.a = body.file.name;
            if (d.files['cert/' + call.a] !== undefined) { return [409, { error: 'Resource already exists.' }]; }
            save(d, 'cert/' + call.a, body.file.content);
            return [201, { result: 'File was created.' }];
        }
    }
    if ((m = /^filestore\/([^/]+)\/cert\/([^/]+)$/.exec(p)) && method === 'PUT') {
        if (!(d = dom(m[1]))) { return [404, { error: 'no such domain' }]; }
        if (!body || !body.file || body.file.name !== m[2]) { bad("a PUT whose file name is not the path's"); }
        const had = d.files['cert/' + m[2]] !== undefined;
        save(d, 'cert/' + m[2], body && body.file && body.file.content);
        return [had ? 200 : 201, { result: 'File was updated.' }];
    }
    if ((m = /^filestore\/([^/]+)\/local\/([^/]+)$/.exec(p))) {
        if (!(d = dom(m[1]))) { return [404, { error: 'no such domain' }]; }
        if (method === 'GET') { return d.dirs['local/' + m[2]] ? [200, { filestore: { location: { name: 'local:/' + m[2] } } }] : [404, { error: 'not found' }]; }
        if (method === 'POST' && body && body.file) {
            call.a = body.file.name;
            if (!d.dirs['local/' + m[2]]) { return [404, { error: 'no such directory' }]; }
            const k = 'local/' + m[2] + '/' + call.a;
            if (d.files[k] !== undefined) { return [409, { error: 'Resource already exists.' }]; }
            save(d, k, body.file.content);
            return [201, { result: 'File was created.' }];
        }
    }
    if ((m = /^filestore\/([^/]+)\/local\/([^/]+)\/([^/]+)$/.exec(p)) && method === 'PUT') {
        if (!(d = dom(m[1]))) { return [404, { error: 'no such domain' }]; }
        if (!d.dirs['local/' + m[2]]) { return [404, { error: 'no such directory' }]; }
        if (!body || !body.file || body.file.name !== m[3]) { bad("a PUT whose file name is not the path's"); }
        const k = 'local/' + m[2] + '/' + m[3], had = d.files[k] !== undefined;
        save(d, k, body && body.file && body.file.content);
        return [had ? 200 : 201, { result: 'File was updated.' }];
    }
    if ((m = /^status\/([^/]+)\/ObjectStatus$/.exec(p)) && method === 'GET') {
        if (!(d = dom(m[1]))) { return [404, { error: 'no such domain' }]; }
        if (m[1] === 'default' && st.defaultStatus) { return [st.defaultStatus, { error: ['stub: default\'s status answers ' + st.defaultStatus] }]; }
        return [200, { _links: {}, ObjectStatus: rows(d) }];
    }
    if ((m = /^actionqueue\/([^/]+)$/.exec(p)) && method === 'POST') {
        if (!(d = dom(m[1]))) { return [404, { error: 'no such domain' }]; }
        const a = body ? Object.keys(body)[0] : undefined, arg = a ? body[a] : undefined;
        call.a = a;
        if (a === 'ExecConfig') { return execConfig(d, arg && arg.URL); }
        if (a === 'FlushStylesheetCache') {
            if (!find(d, 'xml-manager', arg && arg.XMLManager)) { return [400, { error: ['No XML manager ' + (arg && arg.XMLManager)] }]; }
            return [200, { FlushStylesheetCache: 'Operation completed.' }];
        }
        if (a === 'SaveConfig') {
            st.saveOrder.push(m[1]);
            if (m[1] === 'default') { Object.keys(st.domains).forEach(function (n) { st.domains[n].savedInDefault = true; }); }
            return [200, { SaveConfig: 'Operation completed.' }];
        }
        return [400, { error: ['stub: no action ' + a] }];
    }
    if ((m = /^config\/([^/]+)\/([A-Za-z]+)\/([^/]+)$/.exec(p)) && method === 'DELETE') {
        if (!(d = dom(m[1]))) { return [404, { error: 'no such domain' }]; }
        call.a = undefined;
        const i = d.objects.findIndex(function (o) { return o.Class === m[2] && o.Name === m[3]; });
        if (i < 0) { return [404, { error: ['Resource not found.'] }]; }
        const user = d.objects.find(function (o) { return o.Name !== m[3] && o.refs.indexOf(m[3]) >= 0; });
        // held: a removed TLS profile that pooled connections keep alive holds the valcred for st.heldFor more calls
        // (st.heldClass and st.heldBy name another held object and its gone holder, in DataPower's own words)
        const heldClass = st.heldClass || 'CryptoValCred', heldBy = st.heldBy || 'ssl-client(airs-tls)';
        if (!user && m[2] === heldClass && st.heldFor > 0) { st.heldFor--; return [409, { error: ['Conflict.', 'Cannot be deleted. In use by:  ' + heldBy] }]; }
        if (user) {
            if (!user.external) { bad('removed ' + m[3] + ' while ' + user.Name + ' still names it'); }
            return [409, { error: ['Conflict.', 'Cannot be deleted. In use by:  ' + user.type + '(' + user.Name + ')', 'Cannot remove referenced configuration object'] }];
        }
        d.objects.splice(i, 1);
        return [200, { [m[3]]: 'Configuration was deleted.' }];
    }
    if ((m = /^config\/([^/]+)\/LogTarget\/([^/]+)$/.exec(p)) && method === 'PUT') {
        if (!(d = dom(m[1]))) { return [404, { error: 'no such domain' }]; }
        const lt = body && body.LogTarget;
        if (!lt || lt.name !== m[2] || lt.Type !== 'file' || !lt.LogEvents || lt.LogEvents.Class !== 'gatewayscript-user' || lt.LogEvents.Priority !== 'info') { return [400, { error: ['stub: not the log target deploy.sh should make'] }]; }
        d.logTargets = d.logTargets || {}; const had = !!d.logTargets[m[2]]; d.logTargets[m[2]] = lt;
        return [had ? 200 : 201, { [m[2]]: had ? 'Configuration was updated.' : 'Configuration was created.' }];
    }
    if ((m = /^config\/([^/]+)\/HTTPUserAgent\/([^/]+)$/.exec(p))) {
        if (!(d = dom(m[1]))) { return [404, { error: 'no such domain' }]; }
        const ua = find(d, 'user-agent', m[2]);
        if (!ua) { return [404, { error: 'Cannot find configuration object' }]; }
        if (method === 'GET') {
            // As DataPower: a list of one comes as the object itself. Fault uaPattern: the pattern reads back changed.
            const shown = ua.policies.map(function (e) { return st.fault === 'uaPattern' ? Object.assign({}, e, { RegExp: e.RegExp.replace('/*', '*') }) : e; });
            return [200, { _links: {}, HTTPUserAgent: { name: ua.Name, mAdminState: 'enabled', MaxRedirects: 8, Timeout: 300,
                AddHeaderPolicies: shown.length === 1 ? shown[0] : shown } }];
        }
        if (method === 'PUT') {
            const u = body && body.HTTPUserAgent;
            if (!u || u.name !== ua.Name || !Array.isArray(u.AddHeaderPolicies)) { return [400, { error: ['stub: not this user agent, or no list of policies'] }]; }
            for (const e of u.AddHeaderPolicies) {
                const ks = Object.keys(e).sort().join(',');
                if (ks !== 'AddHeader,AddValue,RegExp') { bad('a header policy with other fields: ' + ks); }
            }
            if (st.fault === 'uaPut400') { return [400, { error: ["Invalid value '" + u.AddHeaderPolicies[0].AddValue + "' for property AddValue."] }]; }
            if (st.fault === 'uaDown') { ua.OpState = 'down'; ua.ErrorCode = 'stub: the user agent did not come up'; }
            ua.policies = u.AddHeaderPolicies;
            return [200, { [ua.Name]: 'Configuration was updated.' }];
        }
    }
    if ((m = /^config\/([^/]+)\/([A-Za-z]+)\/([^/]+)$/.exec(p)) && method === 'GET') {
        if (!(d = dom(m[1]))) { return [404, { error: 'no such domain' }]; }
        const o = d.objects.find(function (x) { return x.Class === m[2] && x.Name === m[3]; });
        return o ? [200, { _links: {}, [m[2]]: { name: o.Name, mAdminState: 'enabled' } }] : [404, { error: ['Resource not found.'] }];
    }
    bad('a call the stand-in does not expect: ' + method + ' ' + p);
    return [404, { error: 'stub: no such resource' }];
}
const r = route();
finish(r[0], r[1]);
STUB
} > "$T/bin/curl"
chmod +x "$T/bin/curl"

# ----- helpers -------------------------------------------------------------------------------------------------------
new_state() {   # [JQ-FILTER]: a DataPower with only its default domain, changed by the filter
  KEY="$KEY" KEY2="$KEY2" PW="$PW" BASIC="$BASIC" KEYLINE="$FRONT_KEY_LINE" DPUSER="$DPUSER" "$JQ" -n '{
    base: "https://dp.test.invalid:5554", user: env.DPUSER, password: env.PW, key: env.KEY, key2: env.KEY2, basic: env.BASIC,
    keyline: env.KEYLINE, fault: null, readyAfter: 1, downName: null, heldFor: 0,
    domains: {default: {exists: true, files: {}, dirs: {}, objects: [], notReady: 0}},
    calls: [], violations: [], execs: [], saveOrder: []}' > "$STATE"
  if (( $# )); then "$JQ" "$1" "$STATE" > "$STATE.tmp"; mv "$STATE.tmp" "$STATE"; fi
}
reuse_state() {   # FILE [JQ-FILTER]: DataPower as an earlier run left it, with the call log emptied, changed by the filter
  "$JQ" '.calls = [] | .violations = [] | .execs = [] | .saveOrder = [] | .fault = null | .downName = null' "$1" > "$STATE"
  if (( $# > 1 )); then
    # A filter fails only on a state an earlier failed scenario left: say so, and let this scenario's checks fail.
    if ! "$JQ" "$2" "$STATE" > "$STATE.tmp" 2>/dev/null; then echo "    note: the state could not be changed (did an earlier scenario fail?)"; cp "$STATE" "$STATE.tmp"; fi
    mv "$STATE.tmp" "$STATE"
  fi
}
make_env() {   # FILE [NAME=VALUE | -NAME]...: valid settings, changed (a value may not hold a single quote)
  local f="$1" a line keep; shift
  {
    echo "DP_MGMT_URL=https://dp.test.invalid:5554"
    echo "DP_USER=$DPUSER"
    printf "DP_PASSWORD='%s'\n" "$PW"
    printf "AIRS_API_KEY='%s'\n" "$KEY"
    echo "AIRS_PROFILE=lab-profile"
    echo "LLM_FRONT_PORT=8000"
    echo "LLM_BACKEND_URL=https://bedrock-runtime.us-west-2.amazonaws.com"
    echo "FRONT_TLS_CERT_PEM='$T/pki/front.pem'"
    echo "FRONT_TLS_KEY_PEM='$T/pki/front.key'"
    echo "CA_AIRS_PEM='$T/pki/ca-airs.pem'"
    echo "CA_BACKEND_PEM='$T/pki/ca-backend.pem'"
  } > "$f.base"
  : > "$f"
  while IFS= read -r line; do
    keep=yes
    for a in "$@"; do
      case "$a" in
        -*)  if [[ "$line" == "${a#-}="* ]]; then keep=no; fi ;;
        *=*) if [[ "$line" == "${a%%=*}="* ]]; then keep=no; fi ;;
      esac
    done
    if [[ "$keep" == yes ]]; then printf '%s\n' "$line" >> "$f"; fi
  done < "$f.base"
  for a in "$@"; do
    case "$a" in -*) ;; *=*) printf "%s='%s'\n" "${a%%=*}" "${a#*=}" >> "$f" ;; esac
  done
  rm -f "$f.base"
}
deploy() {   # ENV-FILE [ARGS...]: runs deploy.sh against the stand-in; RC, output in $T/out and $T/err
  : > "$ARGLOG"; rm -rf "$T/dtmp"; mkdir -p "$T/dtmp"
  set +e
  env -i PATH="$T/bin" HOME="$T/home" TMPDIR="$T/dtmp" STUB_STATE="$STATE" STUB_ARGLOG="$ARGLOG" STUB_REAL_CURL="$REAL_CURL" \
    "$BASH_BIN" "$T/pkg/package/deploy.sh" "--env-file=$1" "${@:2}" > "$T/out" 2> "$T/err"
  RC=$?
  set -e
}

PASS=0; FAIL=0; SCEN=0; SCEN_FAILED=0; SCEN_OK=1; CURRENT=""; FAILED_NAMES=""
scenario() { SCEN=$((SCEN + 1)); SCEN_OK=1; CURRENT="$1"; printf '%2d. %s\n' "$SCEN" "$1"; }
end_scenario() {
  if (( SCEN_OK )); then echo "    pass"; return 0; fi
  SCEN_FAILED=$((SCEN_FAILED + 1)); FAILED_NAMES="$FAILED_NAMES"$'\n'"    $SCEN. $CURRENT"
  echo "    FAILED; deploy.sh's last error output:"
  sed -n '1,15p' "$T/err" | sed 's/^/      | /'
}
check() {   # WHAT COMMAND...: one check, passed when the command succeeds
  local what="$1"; shift
  if "$@"; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); SCEN_OK=0; echo "    not ok: $what"; fi
}
not() { ! "$@"; }
rc_is() { [[ "$RC" == "$1" ]]; }
out_has() { grep -F -q -- "$1" "$T/out"; }
err_has() { grep -F -q -- "$1" "$T/err"; }
no_calls() { ! grep -q '^curl ' "$ARGLOG"; }
n_calls_is() { [[ "$("$JQ" '.calls | length' "$STATE")" == "$1" ]]; }
calls() { "$JQ" -r '.calls[] | "\(.m) \(.p)\(if .a then " " + .a else "" end)"' "$STATE"; }
calls_are() {
  if [[ "$(calls)" == "$1" ]]; then return 0; fi
  diff <(printf '%s\n' "$1") <(calls) | sed 's/^/      /' || true
  return 1
}
calls_lack() { ! calls | grep -F -q -- "$1"; }
calls_have() { [[ "$(calls | grep -F -c -- "$1")" -gt 0 ]]; }
calls_has() { calls | grep -F -x -q -- "$1"; }
last_call_is() { [[ "$(calls | tail -n 1)" == "$1" ]]; }
all_calls_k() { [[ "$("$JQ" --argjson k "$1" '[.calls[] | select(.k != $k)] | length' "$STATE")" == 0 ]]; }
saves_are() { [[ "$("$JQ" -r '.saveOrder | join(" ")' "$STATE")" == "$1" ]]; }
no_violations() {
  [[ "$("$JQ" '.violations | length' "$STATE")" == 0 ]] && return 0
  "$JQ" -r '.violations[]' "$STATE" | sed 's/^/      violation: /'
  return 1
}
# Never in an argument of any program deploy.sh started, in its output, or in a file it left behind.
no_secrets() { ! grep -F -q -f "$T/secrets.txt" "$ARGLOG" "$T/out" "$T/err" && [[ -z "$(ls -A "$T/dtmp")" ]]; }
last_exec() { "$JQ" -r '.execs[-1] // ""' "$STATE" > "$T/exec.cfg"; }
exec_has() { grep -F -x -q -- "$1" "$T/exec.cfg"; }
block() { awk -v s="$1" '$0 == s { on = 1 } on { print } on && $0 == "exit" { exit }' "$T/exec.cfg"; }
block_has() { local b; b="$(block "$1")"; [[ -n "$b" && "$b" == *"$2"* ]]; }
block_lacks() { local b; b="$(block "$1")"; [[ -n "$b" && "$b" != *"$2"* ]]; }
block_line() { block "$1" | grep -F -x -q -- "$2"; }   # BLOCK LINE: the block holds LINE, whole
feature_on() {   # BLOCK FEATURE: the handler's allowed-features names FEATURE
  local f; f="$(block "$1" | sed -n 's/^  allowed-features "\(.*\)"$/\1/p')"
  [[ -n "$f" && "+$f+" == *"+$2+"* ]]
}
dry_cfg() { deploy "$@" --dry-run; cp "$T/out" "$T/exec.cfg"; }   # ENV-FILE [ARGS...]: a dry run; its airs.cfg for block
objects_in() { "$JQ" -r --arg d "$1" '.domains[$d].objects[].Name' "$STATE"; }
object_is_made() { objects_in "${2:-airs}" | grep -F -x -q -- "$1"; }
ua_holds_key() {   # HOST [KEY [DOMAIN]]: airs-ua's only header policy adds x-pan-token, with KEY, to calls to https://HOST/ only
  KEY="${2:-$KEY}" "$JQ" -e --arg re "https://$1/*" --arg d "${3:-airs}" '[.domains[$d].objects[] | select(.Name == "airs-ua") | .policies] | .[0]
    | length == 1 and .[0].RegExp == $re and .[0].AddHeader == "x-pan-token" and .[0].AddValue == env.KEY' "$STATE" >/dev/null
}
same_objects() {   # FILE: domain airs holds the objects and files it held in FILE (the user agent's key apart)
  local f='[.domains.airs.objects[] | [.Name, .Class, .props, .refs, .OpState]], .domains.airs.files'
  [[ "$("$JQ" -c "$f" "$1")" == "$("$JQ" -c "$f" "$STATE")" ]]
}
n_execs_is() { [[ "$("$JQ" '.execs | length' "$STATE")" == "$1" ]]; }
stored_is() {   # STORE-PATH FILE: the file the stand-in holds there is FILE, byte for byte
  "$NODE" -e 'const fs = require("fs"); const s = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const b = s.domains.airs.files[process.argv[2]];
    process.exit(b !== undefined && Buffer.from(b, "base64").equals(fs.readFileSync(process.argv[3])) ? 0 : 1);' "$STATE" "$1" "$2"
}
stored_json() {   # STORE-PATH JQ-TEST: the JSON file the stand-in holds there passes the test
  "$NODE" -e 'const fs = require("fs"); const s = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    process.stdout.write(Buffer.from(s.domains.airs.files[process.argv[2]] || "", "base64").toString("utf8"));' "$STATE" "$1" \
    | "$JQ" -e "$2" >/dev/null
}
is_placeholder() { [[ "$1" == your-* || "$1" == /path/to/* || "$1" == *example.com* || "$1" == *'"your-'* ]]; }

FRESH_CALLS='GET config/default/Domain/airs
POST config/default/Domain airs
GET filestore/airs/local
GET filestore/airs/local
POST filestore/airs/cert airs-ca-airs.pem
POST filestore/airs/cert airs-ca-backend.pem
POST filestore/airs/cert airs-front.pem
POST filestore/airs/cert airs-front.key
GET filestore/airs/local/airs
POST filestore/airs/local airs
POST filestore/airs/local/airs airs-config.json
POST filestore/airs/local/airs airs-core.js
POST filestore/airs/local/airs airs-error.js
POST filestore/airs/local/airs airs-request.js
POST filestore/airs/local/airs airs-response.js
POST filestore/airs/local/airs airs-streams.js
GET status/airs/ObjectStatus
POST filestore/airs/local/airs airs.cfg
POST actionqueue/airs ExecConfig
GET config/airs/HTTPUserAgent/airs-ua
PUT config/airs/HTTPUserAgent/airs-ua
GET config/airs/HTTPUserAgent/airs-ua
PUT config/airs/LogTarget/airs-log
POST actionqueue/airs FlushStylesheetCache
GET status/airs/ObjectStatus
GET status/default/ObjectStatus
POST actionqueue/airs SaveConfig
POST actionqueue/default SaveConfig'
RERUN_CALLS='GET config/default/Domain/airs
POST filestore/airs/cert airs-ca-airs.pem
PUT filestore/airs/cert/airs-ca-airs.pem
POST filestore/airs/cert airs-ca-backend.pem
PUT filestore/airs/cert/airs-ca-backend.pem
POST filestore/airs/cert airs-front.pem
PUT filestore/airs/cert/airs-front.pem
POST filestore/airs/cert airs-front.key
PUT filestore/airs/cert/airs-front.key
GET filestore/airs/local/airs
POST filestore/airs/local/airs airs-config.json
PUT filestore/airs/local/airs/airs-config.json
POST filestore/airs/local/airs airs-core.js
PUT filestore/airs/local/airs/airs-core.js
POST filestore/airs/local/airs airs-error.js
PUT filestore/airs/local/airs/airs-error.js
POST filestore/airs/local/airs airs-request.js
PUT filestore/airs/local/airs/airs-request.js
POST filestore/airs/local/airs airs-response.js
PUT filestore/airs/local/airs/airs-response.js
POST filestore/airs/local/airs airs-streams.js
PUT filestore/airs/local/airs/airs-streams.js
GET status/airs/ObjectStatus
@@RERUN_DELETES@@POST filestore/airs/local/airs airs.cfg
PUT filestore/airs/local/airs/airs.cfg
POST actionqueue/airs ExecConfig
GET config/airs/HTTPUserAgent/airs-ua
PUT config/airs/HTTPUserAgent/airs-ua
GET config/airs/HTTPUserAgent/airs-ua
PUT config/airs/LogTarget/airs-log
POST actionqueue/airs FlushStylesheetCache
GET status/airs/ObjectStatus
GET status/default/ObjectStatus
POST actionqueue/airs SaveConfig'
HOST=service.api.aisecurity.paloaltonetworks.com
KEYONLY_CALLS='GET config/airs/HTTPUserAgent/airs-ua
PUT config/airs/HTTPUserAgent/airs-ua
GET config/airs/HTTPUserAgent/airs-ua
GET status/airs/ObjectStatus
POST actionqueue/airs SaveConfig'
echo "deploy.sh offline tests (stand-in DataPower; $("$BASH_BIN" -c 'echo "bash $BASH_VERSION"'); openssl: ${OPENSSL:-none, text certificates}$CURL_NOTE)"

# ----- scenarios -----------------------------------------------------------------------------------------------------
scenario "dry run: checks and renders, calls nothing"
new_state; make_env "$T/env/a.env"
deploy "$T/env/a.env" --dry-run
check "exit 0" rc_is 0
check "no call to DataPower" no_calls
check "the LLM gateway is rendered" out_has 'mpgw "airs-llm"'
check "TLS checks host names" out_has '    hostname-validation-fail'
check "the key's placeholder, never the key" out_has '"x-pan-token" "airs-key-placeholder"'
check "the key goes to the Prisma AIRS host only" out_has "add-header-policy \"https://$HOST/*\""
check "every placeholder filled" not grep -F -q '@@' "$T/out"
check "no 'top; co' line" not grep -q '^top' "$T/out"
check "no MCP gateway without MCP_BACKEND_URL" not grep -F -q 'airs-mcp' "$T/out"
check "airs-config.json gets the profile and the host" out_has '"currentProfile": "lab-profile"'
check "airs-config.json keeps its own settings" out_has '"failOpen": false'
check "no secret anywhere" no_secrets
end_scenario

scenario "placeholders: example.env's are refused, each by name, before any call"
new_state
deploy "$T/pkg/package/example.env"
check "example.env as shipped: exit 1" rc_is 1
check "example.env as shipped: a placeholder named" err_has "still holds example.env's placeholder"
check "example.env as shipped: no call" no_calls
seen=" "
re_line='^(# )?([A-Z_]+)=(.*)$'
while IFS= read -r line; do
  [[ "$line" =~ $re_line ]] || continue
  name="${BASH_REMATCH[2]}"; value="${BASH_REMATCH[3]}"; value="${value#\'}"; value="${value%\'}"
  is_placeholder "$value" || continue
  extra=()
  case "$name" in MCP_*) extra=(MCP_FRONT_PORT=8001 MCP_BACKEND_URL=http://mcp.test.invalid:8080) ;; esac
  make_env "$T/env/p.env" ${extra[@]+"${extra[@]}"} "$name=$value"
  deploy "$T/env/p.env"
  check "$name=$value: exit 1" rc_is 1
  check "$name: refused by name" err_has "$name still holds example.env's placeholder"
  check "$name: no call" no_calls
  seen="$seen$name "
done < "$T/pkg/package/example.env"
for name in DP_MGMT_URL DP_PASSWORD AIRS_API_KEY AIRS_PROFILE LLM_BACKEND_URL CA_AIRS_PEM CA_BACKEND_PEM FRONT_TLS_CERT_PEM FRONT_TLS_KEY_PEM MCP_BACKEND_URL; do
  check "example.env has a placeholder for $name" test "${seen/ $name /}" != "$seen"
done
end_scenario

scenario "fresh install: domain, files, ExecConfig, key, flush, status and saves, in that order"
new_state; make_env "$T/env/a.env"
deploy "$T/env/a.env"
check "exit 0" rc_is 0
check "the calls, in order" calls_are "$FRESH_CALLS"
check "no violation (private -K file, bodies on stdin, NeighborDomain default)" no_violations
check "no secret anywhere" no_secrets
check "airs-ua adds the key for the Prisma AIRS host only" ua_holds_key "$HOST"
check "CA_AIRS_PEM uploaded as given" stored_is cert/airs-ca-airs.pem "$T/pki/ca-airs.pem"
check "CA_BACKEND_PEM uploaded as given" stored_is cert/airs-ca-backend.pem "$T/pki/ca-backend.pem"
check "the front key uploaded as given" stored_is cert/airs-front.key "$T/pki/front.key"
check "a script uploaded as given" stored_is local/airs/airs-request.js "$GS/airs-request.js"
check "airs-config.json: host, profile, and its own settings" stored_json local/airs/airs-config.json \
  ".prismaAirsEndpoint == \"$HOST\" and .currentProfile == \"lab-profile\" and .failOpen == false and .maxScanChars == 100000"
check "saved in airs, then in default (the domain's definition there was new)" saves_are "airs default"
check "and said why" out_has "domain airs's definition in default is new: default is saved too"
check "the management certificate is checked on every call" all_calls_k false
check "every object up, and said so" out_has "all 21 objects are up"
check "the key's length only" out_has "(${#KEY} characters)"
last_exec
check "the size cap pinned, 25600 KB when unset" block_line 'mpgw "airs-llm"' '  max-message-size 25600'
check "and said so" out_has "A request or reply over 25600 KB (MAX_MESSAGE_KB) gets the error rule's answer"
check "how to change the key later" out_has "--key-only (only airs-ua changes, with no ExecConfig)"
check "the scripts' log target made" "$JQ" -e '.domains.airs.logTargets["airs-log"].LocalFile == "logtemp:///airs-scan.log"' "$STATE"
end_scenario
cp "$STATE" "$T/after-fresh.json"

scenario "a second run: the first run's objects are removed first, newest first; files replaced"
reuse_state "$T/after-fresh.json"
deploy "$T/env/a.env"
check "exit 0" rc_is 0
dels="$("$JQ" -r '[.domains.airs.objects[]? | "DELETE config/airs/\(.Class)/\(.Name)"] | reverse | .[]' "$T/after-fresh.json")"
want_calls="${RERUN_CALLS/@@RERUN_DELETES@@/$dels$'\n'}"
check "the calls, in order" calls_are "$want_calls"
check "no violation (nothing made twice, nothing removed while named)" no_violations
check "no secret anywhere" no_secrets
last_exec
want="$("$JQ" -r '[.domains.airs.objects[]?.Name] | reverse | .[]' "$T/after-fresh.json")"   # []?: no crash when 3 failed
got="$(calls | sed -n 's#^DELETE config/airs/[A-Za-z]*/##p')"
check "the REST deletes: every earlier object, newest first" test "$got" == "$want"
check "saved in the domain only: its definition in default was saved already" calls_lack "POST actionqueue/default SaveConfig"
check "no no lines in the ExecConfig file" not grep -E -q '^ *no [a-z-]+ "' "$T/exec.cfg"
check "said so" out_has "20 objects from an earlier run removed first (REST, newest first)"
check "the key written again" ua_holds_key "$HOST"
end_scenario

scenario "MCP gateway: its objects, apiFormat mcp, each gateway's own settings, TLS only to an https backend"
new_state
make_env "$T/env/m.env" LLM_BACKEND_URL=http://llm.test.invalid:8080 MCP_FRONT_PORT=8001 MCP_BACKEND_URL=https://mcp.test.invalid:8443 \
  'LLM_SETTINGS={"applyDlpMasking":"true","appName":"LLM gateway","allowDocumentReferences":"true"}' 'MCP_SETTINGS={"currentProfile":"mcp-profile","failOpen":false}'
deploy "$T/env/m.env"
check "exit 0" rc_is 0
check "no violation" no_violations
check "no secret anywhere" no_secrets
last_exec
check "airs-llm: no TLS client lines for an http backend" block_lacks 'mpgw "airs-llm"' 'ssl-client'
check "airs-llm: the backend URL" block_has 'mpgw "airs-llm"' 'backend-url "http://llm.test.invalid:8080"'
check "airs-mcp: TLS client lines for an https backend" block_has 'mpgw "airs-mcp"' 'ssl-client "airs-tls"'
check "airs-mcp: its own port" block_has 'source-https "airs-mcp-https"' 'port 8001'
check "MCP actions: apiFormat mcp" block_has 'action "airs-mcp-request"' 'parameter "apiFormat" "mcp"'
check "MCP actions: MCP_SETTINGS" block_has 'action "airs-mcp-error"' 'parameter "currentProfile" "mcp-profile"'
check "a JSON false becomes the text false" block_has 'action "airs-mcp-response"' 'parameter "failOpen" "false"'
check "LLM actions: LLM_SETTINGS" block_has 'action "airs-llm-response"' 'parameter "appName" "LLM gateway"'
check "LLM actions: allowDocumentReferences, a setting a gateway may set" block_has 'action "airs-llm-request"' 'parameter "allowDocumentReferences" "true"'
check "LLM actions: none of MCP's" block_lacks 'action "airs-llm-request"' 'apiFormat'
check "every object up" out_has "all 31 objects are up"
end_scenario
cp "$STATE" "$T/after-mcp.json"

scenario "a second run while DataPower still holds the valcred (pooled connections): it waits, says so, then goes on"
reuse_state "$T/after-fresh.json"
"$JQ" '.heldFor = 6' "$STATE" > "$STATE.tmp" && mv "$STATE.tmp" "$STATE"
deploy "$T/env/a.env"
check "exit 0" rc_is 0
check "said so, once, naming the holder" test "$(grep -c 'is still held by ssl-client(airs-tls), which is gone' "$T/out")" == 1
check "and read the holder's configuration (gone) before each wait" test "$(calls | grep -c '^GET config/airs/SSLClientProfile/airs-tls$')" == 6
check "the valcred tried 7 times" test "$(calls | grep -c '^DELETE config/airs/CryptoValCred/airs-valcred$')" == 7
check "all objects up" out_has "all 21 objects are up"
end_scenario

scenario "the user agent held by the removed XML manager, named as DataPower names it (xmlmgr): it waits, then goes on"
reuse_state "$T/after-fresh.json"
"$JQ" '.heldFor = 6 | .heldClass = "HTTPUserAgent" | .heldBy = "xmlmgr(airs-xmlmgr)"' "$STATE" > "$STATE.tmp" && mv "$STATE.tmp" "$STATE"
deploy "$T/env/a.env"
check "exit 0" rc_is 0
check "said so, once, naming the holder" test "$(grep -c 'is still held by xmlmgr(airs-xmlmgr), which is gone' "$T/out")" == 1
check "and read the holder's configuration (gone) before each wait" test "$(calls | grep -c '^GET config/airs/XMLManager/airs-xmlmgr$')" == 6
check "the user agent tried 7 times" test "$(calls | grep -c '^DELETE config/airs/HTTPUserAgent/airs-ua$')" == 7
check "all objects up" out_has "all 21 objects are up"
end_scenario

scenario "a 409 from an object deploy.sh did not make (an operator's gateway names airs-xmlmgr): the run stops at once"
reuse_state "$T/after-fresh.json"
"$JQ" '.domains.airs.objects += [{type: "mpgw", Class: "MultiProtocolGateway", Name: "ops-gw", OpState: "up", AdminState: "enabled", ErrorCode: "", props: [], refs: ["airs-xmlmgr"], policies: [], indent: 0, external: true}]' "$STATE" > "$STATE.tmp" && mv "$STATE.tmp" "$STATE"
deploy "$T/env/a.env"
check "exit 1" rc_is 1
check "one try, no wait" test "$(calls | grep -c '^DELETE config/airs/XMLManager/airs-xmlmgr$')" == 1
check "DataPower's line shown" err_has "In use by:  mpgw(ops-gw)"
check "no wait note" not grep -F -q 'is still held by' "$T/out"
end_scenario

scenario "a first install that made the domain and stopped (an object down): the rerun saves default too"
new_state '.fault = "down" | .downName = "airs-llm-https"'; make_env "$T/env/a.env"
deploy "$T/env/a.env"
check "the first run fails" rc_is 1
check "having made the domain" calls_have "POST config/default/Domain"
check "and saved nothing" calls_lack SaveConfig
"$JQ" '.fault = null | .downName = null' "$STATE" > "$STATE.tmp" && mv "$STATE.tmp" "$STATE"
deploy "$T/env/a.env"
check "the rerun: exit 0" rc_is 0
check "it found the domain" out_has "it exists"
check "saved in airs, then in default: the domain's definition there was new" saves_are "airs default"
end_scenario

scenario "a rerun whose domain state in default can't be read (HTTP 500): default is saved too, and said so"
reuse_state "$T/after-fresh.json" '.defaultStatus = 500'; make_env "$T/env/a.env"
deploy "$T/env/a.env"
check "exit 0" rc_is 0
check "said so" out_has "domain airs's definition in default is of unknown state: default is saved too"
check "saved in airs, then in default" saves_are "airs default"
end_scenario

scenario "MCP turned off on a later run: its objects are removed and not made again"
reuse_state "$T/after-mcp.json"; make_env "$T/env/a.env"
deploy "$T/env/a.env"
check "exit 0" rc_is 0
check "no violation" no_violations
last_exec
check "removed" calls_has 'DELETE config/airs/MultiProtocolGateway/airs-mcp'
check "not made" not object_is_made airs-mcp
check "nor its handler" not object_is_made airs-mcp-https
check "airs-llm: TLS client lines again for its https backend" block_has 'mpgw "airs-llm"' 'ssl-client "airs-tls"'
end_scenario

scenario "http backends only: CA_BACKEND_PEM left at example.env's placeholder is not used, and said so"
new_state; make_env "$T/env/hb.env" LLM_BACKEND_URL=http://llm.test.invalid:8080 "CA_BACKEND_PEM=/path/to/Amazon_Root_CA_1.pem"
deploy "$T/env/hb.env"
check "exit 0" rc_is 0
check "said so" out_has "CA_BACKEND_PEM is not used: every backend is http"
check "no backend root uploaded" calls_lack "airs-ca-backend.pem"
check "no violation" no_violations
end_scenario

scenario "FRONT_TLS=false on a later run: https handlers and the front TLS objects go, http handlers come"
reuse_state "$T/after-fresh.json"
make_env "$T/env/h.env" FRONT_TLS=false -FRONT_TLS_CERT_PEM -FRONT_TLS_KEY_PEM
deploy "$T/env/h.env"
check "exit 0" rc_is 0
check "no violation" no_violations
last_exec
check "the https handler removed" calls_has 'DELETE config/airs/HTTPSSourceProtocolHandler/airs-llm-https'
check "the front TLS profile removed" calls_has 'DELETE config/airs/SSLServerProfile/airs-front-tls'
check "an http handler made" object_is_made airs-llm-http
check "the MPGW names it" block_has 'mpgw "airs-llm"' 'front-protocol "airs-llm-http"'
check "no front key or certificate sent" calls_lack 'filestore/airs/cert airs-front'
check "every object up" out_has "all 17 objects are up"
end_scenario

scenario "ExecConfig answers 400: the run fails with DataPower's lines and saves nothing"
new_state '.fault = "exec400"'; make_env "$T/env/a.env"
deploy "$T/env/a.env"
check "exit 1" rc_is 1
check "DataPower's error line shown" err_has "Unknown command or macro: use-sni"
check "the status shown" err_has "ExecConfig of local:///airs/airs.cfg: HTTP 400"
check "says nothing was saved" err_has "nothing was saved"
check "ExecConfig was the last call" last_call_is "POST actionqueue/airs ExecConfig"
check "no key written" calls_lack HTTPUserAgent
check "no save" calls_lack SaveConfig
check "no secret anywhere" no_secrets
end_scenario

scenario "an object down after ExecConfig: the run fails and names it"
new_state '.fault = "down" | .downName = "airs-llm-https"'; make_env "$T/env/a.env"
deploy "$T/env/a.env"
check "exit 1" rc_is 1
check "names the object and its state" err_has "HTTPSSourceProtocolHandler airs-llm-https: down, enabled"
check "with DataPower's error" err_has "stub: port 8000 is in use"
check "the status read once before ExecConfig, then three times" test "$(calls | grep -c 'GET status/airs/ObjectStatus')" == 4
check "nothing saved, so a restart brings back what was saved before" calls_lack SaveConfig
check "and said so, files included" err_has "nothing was saved: a restart brings back the saved objects, with the files this run uploaded"
check "no secret anywhere" no_secrets
end_scenario

scenario "writing the key fails and DataPower's answer quotes it: the run fails, the key stays hidden"
new_state '.fault = "uaPut400"'; make_env "$T/env/a.env"
deploy "$T/env/a.env"
check "exit 1" rc_is 1
check "says what failed" err_has "writing the key into airs-ua: HTTP 400"
check "DataPower's line shown, the key replaced" err_has "Invalid value '[the key]' for property AddValue."
check "no secret anywhere" no_secrets
check "no save" calls_lack SaveConfig
end_scenario

scenario "DataPower refuses the credentials: one call and a plain message"
new_state '.password = "AIRSIBM-MARKER-another-password"'; make_env "$T/env/a.env"
deploy "$T/env/a.env"
check "exit 1" rc_is 1
check "the message" err_has "DataPower refused DP_USER and DP_PASSWORD (HTTP 401)"
check "one call" n_calls_is 1
check "no secret anywhere" no_secrets
end_scenario

scenario "no answer from the management interface"
new_state '.fault = "refuse"'; make_env "$T/env/a.env"
deploy "$T/env/a.env"
check "exit 1" rc_is 1
check "the message, with curl's reason" err_has "no answer from https://dp.test.invalid:5554 (GET /mgmt/config/default/Domain/airs): curl: (7)"
check "one call" n_calls_is 1
end_scenario

scenario "DP_INSECURE_TLS=true: every call skips the management certificate check, and says so"
new_state '.scriptLog = "AIRSIBM-MARKER line from ExecConfig"'; make_env "$T/env/i.env" DP_INSECURE_TLS=true
deploy "$T/env/i.env"
check "exit 0" rc_is 0
check "-k on every call" all_calls_k true
check "said so" out_has "is not checked (DP_INSECURE_TLS=true)"
check "ExecConfig's script-log shown as a note" out_has "note: ExecConfig: AIRSIBM-MARKER line from ExecConfig"
end_scenario

scenario "DP_DOMAIN=default: no domain made, one save"
new_state; make_env "$T/env/d.env" DP_DOMAIN=default
deploy "$T/env/d.env"
check "exit 0" rc_is 0
check "no domain made" calls_lack "POST config/default/Domain"
check "saved once, in default" saves_are "default"
check "no violation" no_violations
end_scenario

scenario "a regional Prisma AIRS host: the key's policy and airs-config.json follow it"
new_state; make_env "$T/env/r.env" AIRS_ENDPOINT=service-de.api.aisecurity.paloaltonetworks.com
deploy "$T/env/r.env" --dry-run
check "exit 0" rc_is 0
check "the policy's host" out_has 'add-header-policy "https://service-de.api.aisecurity.paloaltonetworks.com/*"'
check "the settings' host" out_has '"prismaAirsEndpoint": "service-de.api.aisecurity.paloaltonetworks.com"'
make_env "$T/env/frmod.env" AIRS_ENDPOINT=service-frmod.api.aisecurity.paloaltonetworks.com
deploy "$T/env/frmod.env" --dry-run
check "FedRAMP Moderate: accepted" rc_is 0
check "FedRAMP Moderate: the policy's host" out_has 'add-header-policy "https://service-frmod.api.aisecurity.paloaltonetworks.com/*"'
end_scenario

scenario "values deploy.sh refuses before any call"
refused() {   # MESSAGE-PART OVERRIDES...: deploy.sh refuses these settings, saying MESSAGE-PART, calling nothing
  local part="$1"; shift
  new_state; make_env "$T/env/b.env" "$@"; deploy "$T/env/b.env"
  check "$* -> exit 1" rc_is 1
  check "$* -> says: $part" err_has "$part"
  check "$* -> no call" no_calls
  check "$* -> no secret" no_secrets
}
refused "Missing LLM_FRONT_PORT" -LLM_FRONT_PORT
refused "Missing AIRS_API_KEY" -AIRS_API_KEY
refused "LLM_FRONT_PORT: a port from 1 to 65535" LLM_FRONT_PORT=0
refused "LLM_FRONT_PORT: a port from 1 to 65535" LLM_FRONT_PORT=70000
refused "LLM_FRONT_PORT: port 5554 is the management interface's" LLM_FRONT_PORT=5554
refused "MCP_FRONT_PORT: the LLM gateway has port 8000 already" MCP_FRONT_PORT=8000 MCP_BACKEND_URL=http://mcp.test.invalid:8080
refused "set both for the MCP gateway, or neither" MCP_FRONT_PORT=8001
refused "there is no MCP gateway without MCP_BACKEND_URL" 'MCP_SETTINGS={"failOpen":"true"}'
refused "with no path, query or user name" LLM_BACKEND_URL=https://bedrock-runtime.us-west-2.amazonaws.com/v1
refused "with no path, query or user name" 'LLM_BACKEND_URL=https://llm.test.invalid?x=1'
refused "with no path, query or user name" LLM_BACKEND_URL=https://user@llm.test.invalid
refused "LLM_BACKEND_URL: http://host[:port] or https://host[:port]" LLM_BACKEND_URL=ftp://llm.test.invalid
refused "a Prisma AIRS host can't be a backend" LLM_BACKEND_URL=https://service.api.aisecurity.paloaltonetworks.com
refused "DP_MGMT_URL: https://host[:port]" DP_MGMT_URL=http://dp.test.invalid:5554
refused "DP_MGMT_URL: https://host[:port]" DP_MGMT_URL=https://dp.test.invalid:5554/mgmt
refused "AIRS_ENDPOINT: the host name only" AIRS_ENDPOINT=https://service.api.aisecurity.paloaltonetworks.com
refused "AIRS_ENDPOINT: service.api.aisecurity.paloaltonetworks.com, or" AIRS_ENDPOINT=api.test.invalid
refused "AIRS_API_KEY: not a Prisma AIRS key" AIRS_API_KEY=AIRSIBM-short
refused "AIRS_API_KEY: not a Prisma AIRS key" 'AIRS_API_KEY=AIRSIBM MARKER with spaces in it'
refused "DP_USER: up to 128 printable characters, with no space or colon" DP_USER=admin:test
refused "DP_DOMAIN: letters, digits" 'DP_DOMAIN=two words'
refused "DP_INSECURE_TLS: true or false" DP_INSECURE_TLS=maybe
refused "FRONT_TLS: true or false" FRONT_TLS=yes
refused "Missing FRONT_TLS_KEY_PEM" -FRONT_TLS_KEY_PEM
refused "CA_AIRS_PEM: no readable file" "CA_AIRS_PEM=$T/pki/missing.pem"
refused "CA_AIRS_PEM: $T/pki/keycert.pem holds a private key" "CA_AIRS_PEM=$T/pki/keycert.pem"
refused "must hold exactly one PEM certificate (it holds 2)" "CA_AIRS_PEM=$T/pki/two.pem"
refused "FRONT_TLS_KEY_PEM: the key in $T/pki/enc.key is encrypted" "FRONT_TLS_KEY_PEM=$T/pki/enc.key"
refused "FRONT_TLS_KEY_PEM: $T/pki/front.pem holds no PEM private key" "FRONT_TLS_KEY_PEM=$T/pki/front.pem"
refused "must hold exactly one PEM private key (it holds 2)" "FRONT_TLS_KEY_PEM=$T/pki/two.key"
refused "FRONT_TLS_CERT_PEM: $T/pki/front.key holds a private key" "FRONT_TLS_CERT_PEM=$T/pki/front.key"
if [[ -n "$OPENSSL" ]]; then
  refused "that key does not belong to the certificate" "FRONT_TLS_KEY_PEM=$T/pki/other.key"
fi
refused "Missing CA_BACKEND_PEM (an https backend" -CA_BACKEND_PEM
refused "LLM_SETTINGS: a JSON object" 'LLM_SETTINGS=[1,2]'
refused "LLM_SETTINGS: a JSON object" 'LLM_SETTINGS={"appName":{"a":1}}'
refused "set AIRS_ENDPOINT" 'LLM_SETTINGS={"prismaAirsEndpoint":"service-de.api.aisecurity.paloaltonetworks.com"}'
refused "LLM_SETTINGS: scanRetries is not in this release" 'LLM_SETTINGS={"scanRetries":1}'
refused "LLM_SETTINGS: failopen is not a setting this release reads" 'LLM_SETTINGS={"failopen":"true"}'
refused "LLM_SETTINGS: type is each script's own leg" 'LLM_SETTINGS={"type":"both"}'
refused "airsDescriptions is a JSON object" 'LLM_SETTINGS={"airsDescriptions":"x"}'
refused "the value of appName must be printable text without" 'LLM_SETTINGS={"appName":"a\"b"}'
refused "the value of appName must be printable text without" 'LLM_SETTINGS={"appName":"a\\b"}'
refused "the MCP gateway's apiFormat is mcp" MCP_FRONT_PORT=8001 MCP_BACKEND_URL=http://mcp.test.invalid:8080 'MCP_SETTINGS={"apiFormat":"openai-chat"}'
refused "BACK_TIMEOUT: whole seconds from 1 to 86400" BACK_TIMEOUT=0
refused "FRONT_TIMEOUT: whole seconds from 1 to 86400" FRONT_TIMEOUT=100000
for v in 0 25 1023 1048577 25MB 25600.5 025600 -25600; do
  refused "MAX_MESSAGE_KB: whole kilobytes from 1024 to 1048576 (1 MB to 1 GB)" "MAX_MESSAGE_KB=$v"
done
end_scenario

scenario "command line and env file: what deploy.sh refuses there"
new_state; make_env "$T/env/a.env"
deploy "$T/env/a.env" "--airs-api-key=$KEY"
check "the key on the command line: exit 1" rc_is 1
check "the key on the command line: refused" err_has "The key is not accepted on the command line"
check "the key on the command line: not echoed" not err_has "$KEY"
deploy "$T/env/a.env" --dp-password=AIRSIBM-MARKER-pw
check "the password on the command line: refused" err_has "The password is not accepted on the command line"
deploy "$T/env/a.env" --unknown=AIRSIBM-MARKER-optvalue
check "an unknown option: named" err_has "Unknown option: --unknown"
check "an unknown option: its value not echoed" not err_has "optvalue"
deploy "$T/env/none.env"
check "no env file: refused" err_has "No env file at $T/env/none.env"
printf 'DP_USER=admin-test\r\n' > "$T/env/crlf.env"
deploy "$T/env/crlf.env"
check "Windows line endings: refused" err_has "has Windows line endings"
make_env "$T/env/ro.env" UA_NAME=another-user-agent
deploy "$T/env/ro.env"
check "an env file can't change deploy.sh's own names" err_has "the name there is not one of deploy.sh's settings"
check "... and the run stops" rc_is 1
check "nothing called in any of these" no_calls
make_env "$T/env/ro2.env" KEY_ONLY=yes
deploy "$T/env/ro2.env"
check "nor the mode the command line chose" err_has "the name there is not one of deploy.sh's settings"
check "... and that run stops too, calling nothing" rc_is 1
check "... calling nothing" no_calls
end_scenario

scenario "the env file is read as text: a password may hold any character, in quotes or not, and nothing in the file runs"
pw_reads() {   # WHAT LINE WANTED: with this DP_PASSWORD line the run logs in with WANTED, and prints no part of it
  new_state ".password = $(printf '%s' "$3" | "$JQ" -Rs .)"
  make_env "$T/env/pw.env" -DP_PASSWORD; printf '%s\n' "$2" >> "$T/env/pw.env"
  deploy "$T/env/pw.env"
  check "$1: exit 0" rc_is 0
  check "$1: nothing of it printed" not grep -F -q -e "Pass9" "$T/out" "$T/err"
}
odd='Made&Up;Pass9 $x (9) #1 `id` \\ "q" | < > * ? ! ~ %'
pw_reads "every shell character, no quotes" "DP_PASSWORD=${odd/ #/#}" "${odd/ #/#}"
pw_reads "every shell character, single quotes" "DP_PASSWORD='$odd'" "$odd"
pw_reads "a single quote inside single quotes" "DP_PASSWORD='Made'\\''Up-Pass9'" "Made'Up-Pass9"
pw_reads "double quotes: a backslash keeps the next quote, dollar or backslash" 'DP_PASSWORD="Made\"Up\$x\\Pass9 \n"' 'Made"Up$x\Pass9 \n'
pw_reads "a comment after a value, and export before the name" "export DP_PASSWORD='Made Up-Pass9'   # the admin's" "Made Up-Pass9"
pw_reads "a comment after a value without quotes" "DP_PASSWORD=Made#Up-Pass9 # the admin's" "Made#Up-Pass9"
new_state; make_env "$T/env/run.env" -AIRS_PROFILE
printf '%s\n' "AIRS_PROFILE=\$(touch $T/ran)\`touch $T/ran\`" >> "$T/env/run.env"
deploy "$T/env/run.env" --dry-run
check "a command in a value is text, not run" test ! -e "$T/ran"
for bad in "DP_PASSWORD='Made-Up-Pass9" 'DP_PASSWORD="Made-Up-Pass9' "DP_PASSWORD='Made-Up'Pass9" "touch $T/ran" "DP_PASSWORD = Made-Up-Pass9"; do
  new_state; make_env "$T/env/bad.env" -DP_PASSWORD; n=$(( $(wc -l < "$T/env/bad.env") + 1 )); printf '%s\n' "$bad" >> "$T/env/bad.env"
  deploy "$T/env/bad.env"
  check "${bad%%Made*}: refused" rc_is 1
  check "${bad%%Made*}: by its line number" err_has "line $n"
  check "${bad%%Made*}: without the value" not grep -F -q -e "Pass9" "$T/out" "$T/err"
  check "${bad%%Made*}: nothing called" no_calls
done
check "no line of the file ran" test ! -e "$T/ran"
make_env "$T/env/typo.env" AIRS_PROFLE=lab-profile; n=$(wc -l < "$T/env/typo.env" | tr -d ' ')
deploy "$T/env/typo.env"
check "a misspelled name is refused, by its line number" err_has "line $n: the name there is not one of deploy.sh's settings"
for slipped in AIRSIBMkeyPass9Hq2Zp9Lw4Xc8Vb1Nm6Rt3Ys= AIRSIBM_Pass9=1; do
  make_env "$T/env/slip.env" -AIRS_API_KEY; printf 'AIRS_API_KEY=\n%s\n' "$slipped" >> "$T/env/slip.env"
  deploy "$T/env/slip.env"
  check "a secret that slipped onto the line after its name: refused" rc_is 1
  check "... by its line number, without a part of it" not grep -F -q -e "Pass9" "$T/out" "$T/err"
done
end_scenario

scenario "the log target airs-log is checked too: one that stays down fails the run, and nothing is saved"
new_state '.fault = "logDown"'; make_env "$T/env/a.env"
deploy "$T/env/a.env"
check "exit 1" rc_is 1
check "named" err_has "LogTarget airs-log: down"
check "nothing saved" saves_are ""
new_state; make_env "$T/env/nolog.env" LOG_TARGET=none
deploy "$T/env/nolog.env"
check "with LOG_TARGET=none: exit 0" rc_is 0
end_scenario

scenario "the package's own files: a script airs.cfg runs, and airs-config.json"
new_state; make_env "$T/env/a.env"
mv "$GS/airs-error.js" "$T/airs-error.js.aside"
deploy "$T/env/a.env"
check "a missing script: exit 1" rc_is 1
check "a missing script: named" err_has "airs-error.js (airs.cfg runs it)"
mv "$T/airs-error.js.aside" "$GS/airs-error.js"
cp "$GS/airs-config.json" "$T/airs-config.json.aside"; printf '[1]\n' > "$GS/airs-config.json"
deploy "$T/env/a.env"
check "airs-config.json not an object: refused" err_has "airs-config.json: not a JSON object"
printf '{"_note": "ours", "scanMessageRole": "user,system"}\n' > "$GS/airs-config.json"
deploy "$T/env/a.env" --dry-run
check "a name in airs-config.json that is no setting: refused, before any call" err_has "airs-config.json: scanMessageRole is not a setting this release reads"
printf '{"type": "both"}\n' > "$GS/airs-config.json"
deploy "$T/env/a.env" --dry-run
check "... and type, each script's own leg" err_has "airs-config.json: type is each script's own leg"
printf '{"_note": "ours", "airsDescriptions": {"dlp": "Secrets"}, "failOpen": false}\n' > "$GS/airs-config.json"
deploy "$T/env/a.env" --dry-run
check "a comment (_note) and airsDescriptions are fine there" out_has '"_note": "ours"'
mv "$T/airs-config.json.aside" "$GS/airs-config.json"
check "nothing called" no_calls
end_scenario

scenario "example.env has every setting deploy.sh reads, each under its own comment line"
comment_above() {   # NAME: example.env has NAME (set, or commented out) right under a comment line that is no setting
  local prev="" line re_assign='^(# )?[A-Z_]+='
  while IFS= read -r line; do
    if [[ "$line" == "$1="* || "$line" == "# $1="* ]]; then
      [[ "$prev" == '# '* && ! "$prev" =~ $re_assign ]]; return
    fi
    prev="$line"
  done < "$PKG_DIR/example.env"
  return 1
}
n_settings=0
for name in $(grep -o '"\${[A-Z][A-Z_]*:-' "$PKG_DIR/deploy.sh" | sed 's/^"\${//; s/:-$//' | sort -u); do
  case "$name" in TMPDIR|U_PORT) continue ;; esac   # deploy.sh's own, not settings
  check "$name: in example.env, under its own comment line" comment_above "$name"
  n_settings=$((n_settings + 1))
done
check "all 23 settings seen" test "$n_settings" == 23
end_scenario

scenario "the size cap: max-message-size on both MPGWs, from MAX_MESSAGE_KB, 25600 when unset"
new_state
make_env "$T/env/s.env" MCP_FRONT_PORT=8001 MCP_BACKEND_URL=http://mcp.test.invalid:8080
dry_cfg "$T/env/s.env"
check "unset: exit 0" rc_is 0
check "unset: airs-llm at 25600 KB" block_line 'mpgw "airs-llm"' '  max-message-size 25600'
check "unset: airs-mcp at 25600 KB" block_line 'mpgw "airs-mcp"' '  max-message-size 25600'
check "unset: the dry run says what it means" out_has "A request or reply over 25600 KB (MAX_MESSAGE_KB) gets the error rule's answer, on either gateway."
for v in 1024 10240 1048576; do
  make_env "$T/env/s.env" MCP_FRONT_PORT=8001 MCP_BACKEND_URL=http://mcp.test.invalid:8080 "MAX_MESSAGE_KB=$v"
  dry_cfg "$T/env/s.env"
  check "$v: exit 0" rc_is 0
  check "$v: airs-llm" block_line 'mpgw "airs-llm"' "  max-message-size $v"
  check "$v: airs-mcp" block_line 'mpgw "airs-mcp"' "  max-message-size $v"
  check "$v: once per gateway" test "$(grep -c '^  max-message-size ' "$T/exec.cfg")" == 2
done
make_env "$T/env/s.env" 'MAX_MESSAGE_KB= 4096 '
dry_cfg "$T/env/s.env"
check "spaces around it are trimmed" block_line 'mpgw "airs-llm"' '  max-message-size 4096'
check "a dry run: no call" no_calls
end_scenario

scenario "the MCP gateway: GET and DELETE reach it; its error rule is airs-error.js with apiFormat mcp"
new_state
make_env "$T/env/m2.env" MCP_FRONT_PORT=8001 MCP_BACKEND_URL=http://mcp.test.invalid:8080
dry_cfg "$T/env/m2.env"
check "exit 0" rc_is 0
for m in GET DELETE POST; do
  check "the MCP handler takes $m" feature_on 'source-https "airs-mcp-https"' "$m"
done
check "the LLM handler takes GET" feature_on 'source-https "airs-llm-https"' GET
check "the LLM handler takes POST" feature_on 'source-https "airs-llm-https"' POST
check "the LLM handler takes no DELETE" not feature_on 'source-https "airs-llm-https"' DELETE
check "MCP error action: airs-error.js" block_line 'action "airs-mcp-error"' '  gatewayscript-location local:///airs/airs-error.js'
check "MCP error action: apiFormat mcp, so it answers in JSON-RPC" block_line 'action "airs-mcp-error"' '  parameter "apiFormat" "mcp"'
check "MCP error rule: an error rule" block_line 'rule "airs-mcp-error-rule"' '  type error-rule'
check "MCP error rule: runs that action" block_line 'rule "airs-mcp-error-rule"' '  action "airs-mcp-error"'
check "MCP policy: matches its error rule" block_line 'stylepolicy "airs-mcp-policy"' '  match "airs-mcp-match" "airs-mcp-error-rule"'
check "MCP gateway: runs that policy" block_line 'mpgw "airs-mcp"' '  stylepolicy "airs-mcp-policy"'
check "LLM error action: the same airs-error.js" block_line 'action "airs-llm-error"' '  gatewayscript-location local:///airs/airs-error.js'
check "LLM error action: no apiFormat (as it was)" block_lacks 'action "airs-llm-error"' 'apiFormat'
check "LLM error rule: an error rule" block_line 'rule "airs-llm-error-rule"' '  type error-rule'
check "LLM policy: matches its error rule" block_line 'stylepolicy "airs-llm-policy"' '  match "airs-llm-match" "airs-llm-error-rule"'
make_env "$T/env/m3.env" FRONT_TLS=false -FRONT_TLS_CERT_PEM -FRONT_TLS_KEY_PEM MCP_FRONT_PORT=8001 MCP_BACKEND_URL=http://mcp.test.invalid:8080
dry_cfg "$T/env/m3.env"
check "plain HTTP: the MCP handler takes GET" feature_on 'source-http "airs-mcp-http"' GET
check "plain HTTP: the MCP handler takes DELETE" feature_on 'source-http "airs-mcp-http"' DELETE
check "plain HTTP: the LLM handler takes no DELETE" not feature_on 'source-http "airs-llm-http"' DELETE
check "no call" no_calls
end_scenario

scenario "the key's URL pattern: read before the key goes in, and anything but https://<host>/* refused"
new_state '.fault = "uaPattern"'; make_env "$T/env/a.env"
deploy "$T/env/a.env"
check "exit 1" rc_is 1
check "names the pattern DataPower shows, and the one deploy.sh writes" \
  err_has "holds a header policy for \"https://$HOST*\", where deploy.sh writes https://$HOST/* only"
check "the key never written" calls_lack "PUT config/airs/HTTPUserAgent"
check "nothing saved" calls_lack SaveConfig
check "no secret anywhere" no_secrets
end_scenario

scenario "--key-only: a new key in airs-ua and nothing else: GET, PUT, read back, status, one save"
reuse_state "$T/after-fresh.json"
make_env "$T/env/k.env" "AIRS_API_KEY=$KEY2"
deploy "$T/env/k.env" --key-only
check "exit 0" rc_is 0
check "the calls, in order" calls_are "$KEYONLY_CALLS"
check "no violation" no_violations
check "no secret anywhere, the old key's included" no_secrets
check "airs-ua adds the new key, for the Prisma AIRS host only" ua_holds_key "$HOST" "$KEY2"
check "no ExecConfig" n_execs_is 0
check "every object and file as the full run left them" same_objects "$T/after-fresh.json"
check "saved in the domain, which holds the key" saves_are "airs"
check "the new key's length only" out_has "(${#KEY2} characters)"
check "says only airs-ua changes" out_has "only user agent airs-ua changes"
check "says it is saved" out_has "The new key is in user agent airs-ua, saved in airs. No other object was changed."
end_scenario
cp "$STATE" "$T/after-key.json"

scenario "--key-only reads only DP_*, AIRS_API_KEY and AIRS_ENDPOINT; with --dry-run it calls nothing"
reuse_state "$T/after-key.json"
{ echo "DP_MGMT_URL=https://dp.test.invalid:5554"; echo "DP_USER=$DPUSER"; printf "DP_PASSWORD='%s'\n" "$PW"
  printf "AIRS_API_KEY='%s'\n" "$KEY"
  echo "LLM_BACKEND_URL=https://your-llm-backend.example.com"; echo "CA_AIRS_PEM=/path/to/DigiCert_Global_Root_G2.pem"
  echo "MAX_MESSAGE_KB=1"; echo "FRONT_TLS=maybe"; } > "$T/env/min.env"
deploy "$T/env/min.env" --key-only --dry-run
check "dry run: exit 0" rc_is 0
check "dry run: no call" no_calls
check "dry run: says what would change" out_has "its one header policy must add x-pan-token for https://$HOST/*"
check "dry run: and what would not" out_has "SaveConfig in airs. No upload, no ExecConfig: no gateway is made again."
check "dry run: no secret" no_secrets
deploy "$T/env/min.env" --key-only
check "exit 0: placeholders and bad values in settings it doesn't read are not its business" rc_is 0
check "back to the first key" ua_holds_key "$HOST" "$KEY"
check "no violation" no_violations
check "no secret anywhere" no_secrets
deploy "$T/env/min.env"
check "the same file, without --key-only: refused, since a full run reads every setting" rc_is 1
check "... by name" err_has "Missing AIRS_PROFILE"
end_scenario

scenario "--key-only refuses what only a full run can do, and keeps the key hidden"
new_state; make_env "$T/env/k.env" "AIRS_API_KEY=$KEY2"
deploy "$T/env/k.env" --key-only
check "no domain or user agent yet: exit 1" rc_is 1
check "no domain or user agent yet: a full deploy first" err_has "domain airs has no user agent airs-ua (HTTP 404): run a full deploy first, without --key-only"
check "no domain or user agent yet: one call" n_calls_is 1
reuse_state "$T/after-fresh.json"
make_env "$T/env/kde.env" "AIRS_API_KEY=$KEY2" AIRS_ENDPOINT=service-de.api.aisecurity.paloaltonetworks.com
deploy "$T/env/kde.env" --key-only
check "a new AIRS_ENDPOINT: exit 1" rc_is 1
check "a new AIRS_ENDPOINT: both patterns named" err_has "a header policy for \"https://$HOST/*\", where deploy.sh writes https://service-de.api.aisecurity.paloaltonetworks.com/* only"
check "a new AIRS_ENDPOINT: needs a full deploy" err_has "a new AIRS_ENDPOINT needs a full deploy"
check "a new AIRS_ENDPOINT: the key not written" calls_lack PUT
check "a new AIRS_ENDPOINT: the old key stays" ua_holds_key "$HOST" "$KEY"
reuse_state "$T/after-fresh.json" '(.domains.airs.objects[] | select(.Name == "airs-ua") | .policies) += [{RegExp: "https://other.test.invalid/*", AddHeader: "x-airsibm-marker", AddValue: "AIRSIBM-MARKER-other"}]'
deploy "$T/env/k.env" --key-only
check "a second header policy: refused" err_has "user agent airs-ua holds 2 header policies, where deploy.sh writes one: a full deploy makes it afresh"
check "a second header policy: the key not written" calls_lack PUT
new_state '.fault = "uaPut400"'; make_env "$T/env/a.env"; deploy "$T/env/a.env"
cp "$STATE" "$T/after-stopped.json"
reuse_state "$T/after-stopped.json"
deploy "$T/env/k.env" --key-only
check "after a full run that stopped before the key: refused" err_has "user agent airs-ua still holds airs.cfg's placeholder"
check "... so the stopped run's objects are not saved by --key-only" calls_lack SaveConfig
check "... nor a key written" calls_lack PUT
reuse_state "$T/after-fresh.json" '.fault = "uaPut400"'
deploy "$T/env/k.env" --key-only
check "DataPower refuses the PUT: exit 1" rc_is 1
check "DataPower refuses the PUT: said so" err_has "writing the key into airs-ua: HTTP 400"
check "DataPower refuses the PUT: its line shown, the key replaced" err_has "Invalid value '[the key]' for property AddValue."
check "DataPower refuses the PUT: nothing saved" calls_lack SaveConfig
check "DataPower refuses the PUT: no secret anywhere" no_secrets
reuse_state "$T/after-fresh.json" '.password = "AIRSIBM-MARKER-another-password"'
deploy "$T/env/k.env" --key-only
check "wrong credentials: the plain message" err_has "DataPower refused DP_USER and DP_PASSWORD (HTTP 401)"
check "wrong credentials: one call" n_calls_is 1
deploy "$T/env/k.env" --key-only "--airs-api-key=$KEY2"
check "the key on the command line: refused there too" err_has "The key is not accepted on the command line"
check "... and not echoed" no_secrets
end_scenario

scenario "--key-only: the user agent not up with the new key: nothing saved; in DP_DOMAIN=default, one save in default"
reuse_state "$T/after-fresh.json" '.fault = "uaDown"'
make_env "$T/env/k.env" "AIRS_API_KEY=$KEY2"
deploy "$T/env/k.env" --key-only
check "exit 1" rc_is 1
check "names the object and its state" err_has "HTTPUserAgent airs-ua: down, enabled (stub: the user agent did not come up)"
check "says nothing was saved" err_has "nothing was saved, so a restart brings back the old one"
check "nothing saved" calls_lack SaveConfig
check "the status read three times" test "$(calls | grep -c 'GET status/airs/ObjectStatus')" == 3
check "no secret anywhere" no_secrets
new_state; make_env "$T/env/d.env" DP_DOMAIN=default
deploy "$T/env/d.env"
check "a full run in default first" rc_is 0
cp "$STATE" "$T/after-default.json"; reuse_state "$T/after-default.json"
make_env "$T/env/kd.env" DP_DOMAIN=default "AIRS_API_KEY=$KEY2"
deploy "$T/env/kd.env" --key-only
check "then --key-only: exit 0" rc_is 0
check "then --key-only: the new key" ua_holds_key "$HOST" "$KEY2" default
check "then --key-only: one save, in default" saves_are "default"
end_scenario

scenario "deploy.sh's shell: no bash-4-or-later syntax, and bash 5.2's patsub_replacement off before any \${x//p/v}"
src="$T/pkg/package/deploy.sh"
first_sub="$(awk '!/^[[:space:]]*#/ && /\$\{[A-Za-z_][A-Za-z_0-9]*\/\// { print NR; exit }' "$src")"
shopt_at="$(awk 'index($0, "shopt -u patsub_replacement 2>/dev/null || true") == 1 { print NR; exit }' "$src")"
check "patsub_replacement turned off, where shopt doesn't know it too (bash 3.2)" test -n "$shopt_at"
check "... before the first pattern substitution" test "${shopt_at:-99999}" -lt "${first_sub:-0}"
for pat in mapfile readarray 'declare -A' 'local -A' 'declare -n' 'local -n' '[[ -v ' '&>>' '|&' ';;&' coproc \
           'inherit_errexit' 'globstar' 'EPOCHSECONDS' 'SRANDOM' 'BASH_ARGV0' 'wait -n' '@Q}' '@E}' '@P}' '@A}' '@a}'; do
  check "no '$pat'" not grep -F -q -- "$pat" "$src"
done
check "no \${x,,}, \${x^^} or other case changes" not grep -E -q '\$\{[A-Za-z_][A-Za-z_0-9]*(\[[^]]*\])?(,,?|\^\^?)[^}]*\}' "$src"
check "no negative array index" not grep -E -q '\$\{[A-Za-z_][A-Za-z_0-9]*\[-[0-9]+\]\}' "$src"
check "no {fd}> redirection" not grep -E -q '\{[A-Za-z_][A-Za-z_0-9]*\}[<>]' "$src"
check "no printf %(...)T" not grep -F -q '%(' "$src"
check "bash itself reads it" "$BASH_BIN" -n "$src"
end_scenario

echo
echo "$((SCEN - SCEN_FAILED)) of $SCEN scenarios pass; $PASS checks pass, $FAIL fail."
if (( SCEN_FAILED )); then echo "Failed:$FAILED_NAMES"; exit 1; fi
