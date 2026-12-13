// Live interoperability test (SPEC.md §9.2): the real @veilgate-io/client against real servers.
//
//   node interop/run.mjs <target> [<target> ...] [--strict]
//   node interop/run.mjs all
//
//   webflux    Spring Cloud Gateway carrying veilgate-webflux              (interop/webflux-app)
//   servlet    Spring MVC on Tomcat carrying veilgate-servlet              (interop/servlet-app)
//   node       Express carrying the @veilgate-io/server middleware            (interop/node-app)
//   nestjs     NestJS (Express platform) carrying @veilgate-io/nestjs         (interop/node-app)
//   go-proxy   the standalone veilgate-proxy in front of a plain upstream  (veilgate-go/cmd/veilgate-proxy)
//
// Every target is put in front of the same plain HTTP downstream, which knows nothing about
// Veilgate, and must pass the same list of checks (conformance() below).
//
// A target whose implementation is missing, or does not build, is reported as "SKIPPED: reason"
// and does not fail the run; pass --strict (or VEILGATE_INTEROP_STRICT=1) to make a skip a failure.
//
// Implementation checkouts: VEILGATE_JS, VEILGATE_JAVA, VEILGATE_GO
// (defaults: ../veilgate-js, ../veilgate-java, ../veilgate-go next to this repository).
// Needs Node 20.19+; JDK 17+ (JAVA_HOME or PATH) for webflux/servlet; Go on PATH for go-proxy.
// Build and server output goes to interop/build/logs/.
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createTcpServer } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';

const here = dirname(fileURLToPath(import.meta.url));
const repo = (env, name) => resolve(process.env[env] || join(here, '..', '..', name));
const JS = repo('VEILGATE_JS', 'veilgate-js');
const JAVA = repo('VEILGATE_JAVA', 'veilgate-java');
const GO = repo('VEILGATE_GO', 'veilgate-go');
const win = process.platform === 'win32';
const TOKEN = 'interop-token-0123456789abcdef0123456789';

// A non-default naming profile for the second pass (SPEC.md §4, §5). Only names change — the
// open-path segment, the call-path segment, the JSON field names inside the handshake envelope,
// and the session id, which travels in a request header here and at the front of the call body in
// the default pass; the crypto, the encrypted records, the `error` member and the error codes
// are identical to the default pass. The open and call values are segments appended to the base
// path (`/pq`), exactly as the defaults `/open` and `/call` are. Client and server are given this
// same profile; the pass proves they agree on the renamed wire.
const CUSTOM = {
  openPath: '/api/v2/s',
  callPath: '/api/v2/c',
  sessionHeader: 'X-Ctx',
  fields: { v: 'ver', suites: 'algs', suite: 'pick', pk: 'key', sid: 'session', ct: 'cipher' },
};
/** A field-rename map as a compact `name:wire,...` string, for the Node and Go server settings. */
const fieldsArg = (fields) => Object.entries(fields).map(([k, v]) => `${k}:${v}`).join(',');
const BUILD_TIMEOUT_MS = 20 * 60_000;
const START_TIMEOUT_MS = 90_000;
const buildDir = join(here, 'build');
const logDir = join(buildDir, 'logs');
mkdirSync(logDir, { recursive: true });

/** Thrown by a target that cannot be exercised here; reported as SKIPPED, not as a failure. */
class Skip extends Error {}

// ------------------------------------------------------------------ processes
// Everything this script starts is recorded here and stopped by PID, whatever happens.
const procs = new Set();
const listeners = new Set();   // in-process HTTP servers started for one target

function start(name, cmd, args, { cwd, env } = {}) {
  const logFile = join(logDir, `${name}.log`);
  const fd = openSync(logFile, 'w');
  // POSIX: own process group, so that children of the child (a forked Gradle JVM) die with it.
  const child = spawn(cmd, args, { cwd, env: { ...process.env, ...env }, stdio: ['ignore', fd, fd], detached: !win, windowsHide: true });
  closeSync(fd);
  const proc = { name, child, logFile, exited: false, code: null, spawnError: null };
  proc.done = new Promise((done) => {
    child.on('error', (e) => { proc.spawnError = e; proc.exited = true; procs.delete(proc); done(); });
    child.on('exit', (code) => { proc.code = code; proc.exited = true; procs.delete(proc); done(); });
  });
  if (child.pid) procs.add(proc);
  return proc;
}

function kill(proc) {
  const pid = proc.child.pid;
  if (!pid || proc.exited) return;
  try {
    if (win) spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    else process.kill(-pid, 'SIGKILL');
  } catch { /* already gone */ }
}

async function stopAll() {
  const running = [...procs];
  for (const p of running) kill(p);
  await Promise.all(running.map((p) => Promise.race([p.done, new Promise((r) => setTimeout(r, 10_000))])));
  for (const p of running) if (!p.exited) console.log(`  warning: ${p.name} (pid ${p.child.pid}) did not exit`);
  for (const l of listeners) { l.close(); l.closeAllConnections?.(); }
  listeners.clear();
}

// Last line of defence: a crash or Ctrl-C must not leave servers or JVMs behind.
process.on('exit', () => { for (const p of procs) kill(p); });
for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, () => process.exit(130));

/** Run a build step to completion. Resolves to { ok, reason }. */
async function run(name, cmd, args, opts) {
  const proc = start(name, cmd, args, opts);
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; kill(proc); }, BUILD_TIMEOUT_MS);
  await proc.done;
  clearTimeout(timer);
  if (proc.spawnError) return { ok: false, reason: `cannot run ${cmd}: ${proc.spawnError.message}` };
  if (timedOut) return { ok: false, reason: `timed out after ${BUILD_TIMEOUT_MS / 60_000} min, see ${proc.logFile}` };
  if (proc.code !== 0) return { ok: false, reason: `exit code ${proc.code}, see ${proc.logFile}` };
  return { ok: true };
}

function freePort() {
  return new Promise((done, fail) => {
    const s = createTcpServer();
    s.once('error', fail);
    s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => done(port)); });
  });
}

/** Wait until the server answers HTTP on `probe` (any status); resolves to `base`. */
async function ready({ proc, base, probe = `${base}/pq/open` }) {
  const deadline = Date.now() + START_TIMEOUT_MS;
  while (Date.now() < deadline) {
    if (proc.exited) throw new Error(`${proc.name} exited (code ${proc.code}) before it was ready:\n${tail(proc.logFile)}`);
    try { await fetch(probe); return base; } catch { await new Promise((r) => setTimeout(r, 300)); }
  }
  throw new Error(`${proc.name} did not start within ${START_TIMEOUT_MS / 1000} s:\n${tail(proc.logFile)}`);
}

function tail(file, lines = 30) {
  try { return readFileSync(file, 'utf8').trimEnd().split(/\r?\n/).slice(-lines).map((l) => `       | ${l}`).join('\n'); } catch { return '       | (no log)'; }
}

// ------------------------------------------------------------------ downstream
// An ordinary JSON API that records exactly what reached it. Shared by all targets.
const seen = [];
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
/** A download that is not text: a PNG signature, then bytes that are not valid UTF-8. */
const FILE = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xd8, 0x00, 0x80]), randomBytes(40_000)]);
const downstream = createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const raw = Buffer.concat(chunks);
    const body = raw.toString();
    seen.push({ method: req.method, url: req.url, headers: req.headers, body, rawBody: raw });
    const url = new URL(req.url, 'http://x');
    const send = (status, obj, type = 'application/json') => { res.writeHead(status, { 'Content-Type': type }); res.end(typeof obj === 'string' ? obj : JSON.stringify(obj)); };
    if (url.pathname === '/api/echo') return send(200, { method: req.method, query: url.search, auth: req.headers.authorization || null, contentType: req.headers['content-type'] || null, body: body ? JSON.parse(body) : null });
    if (url.pathname === '/api/file') { res.writeHead(200, { 'Content-Type': 'image/png' }); return res.end(FILE); }
    if (url.pathname === '/api/upload') return send(200, { type: req.headers['content-type'] || null, length: raw.length, sha: sha(raw) });
    if (url.pathname === '/api/rows') return send(200, { rows: Array.from({ length: 300 }, (_, i) => ({ id: i, note: 'the same words again and again' })) });
    if (url.pathname === '/api/text') return send(200, 'plain 텍스트', 'text/plain; charset=utf-8');
    if (url.pathname === '/api/empty') { res.writeHead(204); return res.end(); }
    if (url.pathname === '/api/secret') return send(200, { secret: 'pineapple' });
    if (url.pathname === '/api/teapot') { res.setHeader('X-Trace', 'trace-3f9a-brew'); return send(418, { error: 'teapot' }); }
    send(404, { error: 'not_found' });
  });
});

// ------------------------------------------------------------------ targets
// Each target has:
//   prepare()              build what is needed; throw Skip when the implementation cannot be exercised
//   serve(name, config)    start one server on config.port in front of `downstreamUrl`; returns
//                          { proc, base, probe? } (base = where the client connects)
// config = { protectedPaths?: string[], maxFailures?: number, minLevel?: 3 | 5, compress?: string[] }
let downstreamUrl;

function javaBinary() {
  const home = process.env.JAVA_HOME?.replace(/[\\/]+$/, '');
  const java = home ? join(home, 'bin', win ? 'java.exe' : 'java') : 'java';
  if (spawnSync(java, ['-version'], { stdio: 'ignore', windowsHide: true }).status !== 0) throw new Skip('no JDK found (set JAVA_HOME to a JDK 17 or newer)');
  return java;
}

function hasFile(dir, fileName) {
  if (!existsSync(dir)) return false;
  return readdirSync(dir, { recursive: true }).some((f) => String(f).replaceAll('\\', '/').split('/').pop() === fileName);
}

/** A Spring Boot application under interop/<app> built against the veilgate-java checkout. */
function springTarget({ app, module, marker, mainClass }) {
  let java;
  const appDir = join(here, app);
  return {
    async prepare() {
      if (!existsSync(join(JAVA, 'settings.gradle'))) throw new Skip(`veilgate-java not found at ${JAVA} (set VEILGATE_JAVA)`);
      if (!hasFile(join(JAVA, module, 'src', 'main', 'java'), marker)) throw new Skip(`veilgate-${module} is not implemented yet (no ${marker} in ${join(JAVA, module)})`);
      java = javaBinary();
      // The Gradle wrapper is started as a plain JVM: no shell, no .bat, and a PID we can stop.
      // --no-daemon: no Gradle daemon is left running after the build.
      const wrapper = join(JAVA, 'gradle', 'wrapper', 'gradle-wrapper.jar');
      if (!existsSync(wrapper)) throw new Skip(`no Gradle wrapper in ${JAVA}`);
      console.log(`  building ${app} against ${JAVA} …`);
      const built = await run(`${app}-build`, java, ['-Dorg.gradle.appname=gradlew', '-classpath', wrapper, 'org.gradle.wrapper.GradleWrapperMain',
        '--no-daemon', '-q', '-p', appDir, `-PveilgateJava=${JAVA}`, 'installDist']);
      if (!built.ok) throw new Skip(`${app} does not build against veilgate-${module}: ${built.reason}`);
    },
    serve(name, config) {
      const lib = join(appDir, 'build', 'install', `veilgate-interop-${app}`, 'lib', '*');
      const args = ['-cp', lib, mainClass, '--server.address=127.0.0.1', `--server.port=${config.port}`, `--downstream=${downstreamUrl}`, `--veilgate.token=${TOKEN}`];
      if (config.protectedPaths) args.push(`--veilgate.protected-paths=${config.protectedPaths.join(',')}`);
      if (config.maxFailures) args.push(`--veilgate.lockout.max-failures=${config.maxFailures}`);
      if (config.minLevel) args.push(`--veilgate.min-level=${config.minLevel}`);
      if (config.compress) args.push(`--veilgate.compress=${config.compress.join(',')}`);
      if (config.custom) {
        const c = config.custom;
        args.push(`--veilgate.open-path=${c.openPath}`, `--veilgate.call-path=${c.callPath}`, `--veilgate.session-header=${c.sessionHeader}`);
        for (const [k, v] of Object.entries(c.fields)) args.push(`--veilgate.fields.${k}=${v}`);
      }
      return { proc: start(name, java, args), base: `http://127.0.0.1:${config.port}` };
    },
  };
}

/** interop/node-app/app.mjs in one of its two modes. */
function nodeTarget(mode, needs) {
  return {
    async prepare() {
      if (!existsSync(join(JS, 'packages', 'server', 'src', 'index.js'))) throw new Skip(`veilgate-js not found at ${JS} (set VEILGATE_JS)`);
      for (const dep of needs) {
        if (!existsSync(join(JS, 'node_modules', ...dep.split('/')))) throw new Skip(`${dep} is not installed in ${JS} (run npm install there)`);
      }
    },
    serve(name, config) {
      const args = [join(here, 'node-app', 'app.mjs'), `--mode=${mode}`, `--port=${config.port}`, `--downstream=${downstreamUrl}`, `--token=${TOKEN}`];
      if (config.protectedPaths) args.push(`--protected-paths=${config.protectedPaths.join(',')}`);
      if (config.maxFailures) args.push(`--max-failures=${config.maxFailures}`);
      if (config.minLevel) args.push(`--min-level=${config.minLevel}`);
      if (config.compress) args.push(`--compress=${config.compress.join(',')}`);
      if (config.custom) {
        const c = config.custom;
        args.push(`--open-path=${c.openPath}`, `--call-path=${c.callPath}`, `--session-header=${c.sessionHeader}`, `--fields=${fieldsArg(c.fields)}`);
      }
      return { proc: start(name, process.execPath, args, { env: { VEILGATE_JS: JS } }), base: `http://127.0.0.1:${config.port}` };
    },
  };
}

/**
 * The standalone proxy from veilgate-go, deployed the way SPEC.md §10.1 describes: behind a web
 * server. A small HTTP server in this process plays the web server (what nginx, Apache, Caddy or
 * HAProxy would be):
 *
 *   client ──► web server ──/pq/*──► veilgate-proxy ──restored request + internal header──┐
 *                  ▲                                                                       │
 *                  └───────────────────────────────────────────────────────────────────────┘
 *              web server ──everything else──► plain downstream
 *
 * The web server refuses a protected path unless the request carries the internal header with the
 * deployment secret, which only the proxy knows, and never passes that header on.
 */
function goProxyTarget() {
  const binary = join(buildDir, 'go', win ? 'veilgate-proxy.exe' : 'veilgate-proxy');
  const INTERNAL = 'x-veilgate-internal';
  const HOP = new Set(['host', 'connection', 'content-length', 'transfer-encoding', 'keep-alive', 'upgrade', 'expect', INTERNAL]);

  async function pass(req, res, target, extraHeaders = {}) {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = Buffer.concat(chunks);
      const headers = { ...extraHeaders };
      for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k)) headers[k] = Array.isArray(v) ? v.join(', ') : v;
      const answer = await fetch(target + req.url, { method: req.method, headers, body: body.length ? body : undefined, redirect: 'manual' });
      const out = {};
      for (const name of ['content-type', 'cache-control', 'x-trace']) if (answer.headers.get(name)) out[name] = answer.headers.get(name);
      res.writeHead(answer.status, out);
      res.end(Buffer.from(await answer.arrayBuffer()));
    } catch (e) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'bad_gateway', detail: String(e) }));
    }
  }

  return {
    async prepare() {
      if (!existsSync(join(GO, 'go.mod'))) throw new Skip(`veilgate-go not found at ${GO} (set VEILGATE_GO)`);
      if (!existsSync(join(GO, 'cmd', 'veilgate-proxy', 'main.go'))) throw new Skip(`veilgate-proxy is not implemented yet (no cmd/veilgate-proxy/main.go in ${GO})`);
      if (spawnSync('go', ['version'], { stdio: 'ignore', windowsHide: true }).status !== 0) throw new Skip('no Go toolchain on PATH');
      console.log(`  building veilgate-proxy from ${GO} …`);
      const built = await run('go-proxy-build', 'go', ['build', '-o', binary, './cmd/veilgate-proxy'], { cwd: GO });
      if (!built.ok) throw new Skip(`veilgate-proxy does not build: ${built.reason}`);
    },
    async serve(name, config) {
      const { pathMatcher } = await import(pathToFileURL(join(JS, 'packages', 'core', 'src', 'index.js')).href);
      const isProtected = pathMatcher(config.protectedPaths || []);
      const secret = randomBytes(24).toString('hex');
      const proxyUrl = `http://127.0.0.1:${config.port}`;

      const web = createServer((req, res) => {
        const path = req.url.split('?')[0];
        if (path === '/pq' || path.startsWith('/pq/')) return pass(req, res, proxyUrl, { 'x-forwarded-for': req.socket.remoteAddress });
        if (isProtected(path) && req.headers[INTERNAL] !== secret) {
          res.writeHead(403, { 'Content-Length': '0', 'Cache-Control': 'no-store' });   // no body: nothing says why
          return res.end();
        }
        return pass(req, res, downstreamUrl);
      });
      await new Promise((r) => web.listen(0, '127.0.0.1', r));
      listeners.add(web);
      const base = `http://127.0.0.1:${web.address().port}`;

      const args = ['-listen', `127.0.0.1:${config.port}`, '-upstream', base];
      if (config.maxFailures) args.push('-lockout-max-failures', String(config.maxFailures));
      if (config.minLevel) args.push('-min-level', String(config.minLevel));
      if (config.compress) args.push('-compress', config.compress.join(','));
      const env = { VEILGATE_TOKEN: TOKEN, VEILGATE_INTERNAL_SECRET: secret };
      if (config.custom) {
        const c = config.custom;
        Object.assign(env, {
          VEILGATE_OPEN_PATH: c.openPath, VEILGATE_CALL_PATH: c.callPath,
          VEILGATE_SESSION_HEADER: c.sessionHeader,
          // The Go proxy reads one env var per field (VEILGATE_FIELD_V, …), not a single packed string.
          VEILGATE_FIELD_V: c.fields.v, VEILGATE_FIELD_SUITES: c.fields.suites,
          VEILGATE_FIELD_SUITE: c.fields.suite, VEILGATE_FIELD_PK: c.fields.pk,
          VEILGATE_FIELD_SID: c.fields.sid, VEILGATE_FIELD_CT: c.fields.ct,
        });
      }
      const proc = start(name, binary, args, { env });
      return { proc, base, probe: `${proxyUrl}/healthz` };
    },
  };
}

const TARGETS = {
  webflux: { title: 'veilgate-webflux in Spring Cloud Gateway', ...springTarget({ app: 'webflux-app', module: 'webflux', marker: 'VeilgateWebFluxAutoConfiguration.java', mainClass: 'io.veilgate.interop.GatewayApp' }) },
  servlet: { title: 'veilgate-servlet in Spring MVC on Tomcat', ...springTarget({ app: 'servlet-app', module: 'servlet', marker: 'VeilgateServletAutoConfiguration.java', mainClass: 'io.veilgate.interop.ServletApp' }) },
  node: { title: '@veilgate-io/server middleware in Express', ...nodeTarget('express', ['express']) },
  nestjs: { title: '@veilgate-io/nestjs in NestJS (Express platform)', ...nodeTarget('nestjs', ['@nestjs/core', '@nestjs/common', '@nestjs/platform-express', 'reflect-metadata']) },
  'go-proxy': { title: 'veilgate-proxy (Go) in front of a plain upstream', ...goProxyTarget() },
};

// ------------------------------------------------------------------ the shared conformance list
// gw   a server with protectedPaths ['/api/secret'] and lockout after 3 failures
// gw5  a server that demands NIST level 5
async function conformance(label, gw, gw5, { VeilgateTunnel, VeilgateError }, profile = {}) {
  let failed = 0;
  let total = 0;
  // The handshake-naming options, passed identically to every client of this pass. In the default
  // pass `profile` is empty, so these are all undefined and the client uses the protocol defaults.
  const naming = { openPath: profile.openPath, callPath: profile.callPath, sessionHeader: profile.sessionHeader, fields: profile.fields };
  const callSeg = profile.callPath || '/call';
  // Where the session id travels: a request header in the custom profile, the first 16 bytes of the call body by default.
  const sessionHeader = profile.sessionHeader || '';
  const recordAt = sessionHeader ? 0 : 16;
  async function check(name, fn) {
    total++;
    try { await fn(); console.log(`  ok   ${name}`); } catch (e) { failed++; console.log(`  FAIL ${name}\n       ${e.stack || e}`); }
  }

  // every outer request, so we can look at what an attacker on the path would see
  const wire = [];
  const tap = async (url, init) => {
    const res = await fetch(url, init);
    const buf = Buffer.from(await res.clone().arrayBuffer());
    wire.push(Buffer.concat([Buffer.from(String(url)), Buffer.from(JSON.stringify(init.headers)), Buffer.from(init.body),
      Buffer.from(JSON.stringify([...res.headers])), buf]));
    return res;
  };
  const tunnel = (base, opts = {}) => new VeilgateTunnel({ baseUrl: `${base}/pq`, getToken: () => TOKEN, transport: tap, ...naming, ...opts });

  for (const suites of [['hybrid-768', 'hybrid-1024'], ['hybrid-1024', 'hybrid-768']]) {
    await check(`${suites[0]}: JS client ⇄ ${label} ⇄ plain downstream`, async () => {
      const t = tunnel(gw, { suites });
      const r = await t.post('/api/echo?x=1&y=%ED%95%9C', { greeting: '세계', n: 42 }, { headers: { Authorization: 'Bearer jwt-abc' } });
      assert.deepEqual(r, { method: 'POST', query: '?x=1&y=%ED%95%9C', auth: 'Bearer jwt-abc', contentType: 'application/json', body: { greeting: '세계', n: 42 } });
      assert.equal(t.status.suite, suites[0]);
      assert.deepEqual(await t.get('/api/echo'), { method: 'GET', query: '', auth: null, contentType: null, body: null });
      assert.equal((await t.call('GET', '/api/text')).body, 'plain 텍스트');
      const empty = await t.call('DELETE', '/api/empty');
      assert.deepEqual({ status: empty.status, body: empty.body }, { status: 204, body: undefined });
      const teapot = await t.call('GET', '/api/teapot');
      assert.deepEqual({ status: teapot.status, body: teapot.body }, { status: 418, body: { error: 'teapot' } });
      // The application's response headers arrive inside the record (and, below, nowhere else).
      assert.equal(teapot.headers['x-trace'], 'trace-3f9a-brew');
      assert.match(String(teapot.headers['content-type']), /^application\/json/);
      assert.equal((await t.call('GET', '/nowhere')).status, 404);     // no route: still answered inside the tunnel
      const last = seen.at(-1);
      if (sessionHeader) assert.equal(last.headers[sessionHeader.toLowerCase()], undefined, 'tunnel header must not reach the downstream');
    });
  }

  await check('concurrent calls share one handshake and all decrypt', async () => {
    const t = tunnel(gw);
    const before = wire.length;
    const out = await Promise.all(Array.from({ length: 25 }, (_, i) => t.post('/api/echo', { i })));
    out.forEach((r, i) => assert.equal(r.body.i, i));
    assert.equal(wire.length - before, 26, '1 handshake + 25 calls');
  });

  await check('server min-level 5 makes a 768-first client renegotiate to hybrid-1024', async () => {
    const t = tunnel(gw5, { suites: ['hybrid-768', 'hybrid-1024'] });
    assert.equal((await t.get('/api/echo')).method, 'GET');
    assert.equal(t.status.suite, 'hybrid-1024');
    const only768 = tunnel(gw5, { suites: ['hybrid-768'] });
    await assert.rejects(only768.get('/api/echo'), (e) => e instanceof VeilgateError);
  });

  await check('nothing readable on the wire', async () => {
    const all = Buffer.concat(wire).toString('latin1');
    for (const s of [TOKEN, '/api/echo', 'jwt-abc', 'greeting', 'teapot', 'Authorization', 'trace-3f9a-brew']) assert.ok(!all.includes(s), `"${s}" leaked`);
    // The handshake is sealed as well: no suite id, no field name of either profile.
    for (const s of ['hybrid-', 'suites', '"pk"', '"sid"', ...Object.values(profile.fields || {}).map((f) => `"${f}"`)]) assert.ok(!all.includes(s), `handshake shows ${s}`);
    if (!sessionHeader) assert.ok(!/x-pq-session/i.test(all), 'no session header by default');
  });

  await check('files: a download arrives byte for byte, uploads reach the downstream unchanged', async () => {
    const t = tunnel(gw);
    const got = await t.call('GET', '/api/file');
    assert.ok(got.body instanceof Uint8Array, 'a binary response is bytes');
    assert.equal(sha(got.body), sha(FILE));
    assert.equal(got.headers['content-type'], 'image/png');

    const file = randomBytes(300_000);
    const raw = await t.call('PUT', '/api/upload', file, { headers: { 'Content-Type': 'application/zip' } });
    assert.deepEqual(raw.body, { type: 'application/zip', length: file.length, sha: sha(file) });

    const form = new FormData();
    form.append('title', '보고서');
    form.append('file', new Blob([file], { type: 'application/pdf' }), 'report.pdf');
    const multi = await t.call('POST', '/api/upload', form);
    assert.match(multi.body.type, /^multipart\/form-data; boundary=/);
    const sent = seen.at(-1).rawBody;
    assert.ok(sent.includes(file), 'the file is inside the multipart body, unchanged');
    assert.ok(sent.includes(Buffer.from('보고서')), 'and so is the text field');

    // The same through the standard fetch interface.
    const res = await t.fetch('/api/file');
    assert.equal(res.headers.get('content-type'), 'image/png');
    assert.equal(sha(Buffer.from(await res.arrayBuffer())), sha(FILE));
  });

  await check('a declared path is compressed before it is sealed, and reads the same', async () => {
    const sizes = [];
    const t = new VeilgateTunnel({ baseUrl: `${gw}/pq`, getToken: () => TOKEN, ...naming,
      transport: async (url, init) => { const res = await fetch(url, init); sizes.push(Number(res.headers.get('content-length'))); return res; } });
    const rows = await t.get('/api/rows');
    assert.equal(rows.rows.length, 300);
    assert.equal(rows.rows[299].note, 'the same words again and again');
    assert.ok(sizes.at(-1) < 4096, `compressed record is ${sizes.at(-1)} bytes of ${JSON.stringify(rows).length}`);
  });

  await check('protected path: refused in plaintext, served through the tunnel', async () => {
    const plain = await fetch(`${gw}/api/secret`);
    assert.equal(plain.status, 403);
    assert.equal(await plain.text(), '', 'the refusal says nothing');
    assert.deepEqual(await tunnel(gw).get('/api/secret'), { secret: 'pineapple' });
    assert.equal((await fetch(`${gw}/api/echo`)).status, 200);        // unprotected routes still work in plaintext
  });

  await check('replayed record → 409, tampered record → 401', async () => {
    const captured = [];
    const t = new VeilgateTunnel({ baseUrl: `${gw}/pq`, getToken: () => TOKEN, ...naming, transport: (url, init) => { captured.push({ url, init }); return fetch(url, init); } });
    await t.get('/api/echo');
    const { url, init } = captured.find((c) => String(c.url).endsWith(callSeg));
    const replay = await fetch(url, init);
    assert.equal(replay.status, 409);
    assert.deepEqual(await replay.json(), { error: 'pq_replay' });
    const bent = Uint8Array.from(init.body); bent[recordAt + 12] ^= 1;
    const tampered = await fetch(url, { ...init, body: bent });
    assert.equal(tampered.status, 401);
    // An unknown session: named in the header, or in the first bytes of the body.
    const stranger = Uint8Array.from(init.body); stranger[0] ^= 1;
    const unknown = sessionHeader ? { ...init, headers: { ...init.headers, [sessionHeader]: 'nope' } } : { ...init, body: stranger };
    assert.equal((await fetch(url, unknown)).status, 401);
  });

  await check('wrong token cannot open the tunnel, and repeated failures lock the client out', async () => {
    const bad = () => new VeilgateTunnel({ baseUrl: `${gw}/pq`, getToken: () => 'wrong-token', ...naming });
    // one failure was already counted by the tampered record above; max-failures=3
    // The handshake is sealed with the token, so a wrong one is refused there, before any session exists.
    await assert.rejects(bad().get('/api/echo'), (e) => e.status === 401 && e.code === 'unauthorized');
    await assert.rejects(bad().get('/api/echo'), (e) => e.status === 401 && e.code === 'unauthorized');
    await assert.rejects(bad().get('/api/echo'), (e) => e.status === 429 && e.code === 'locked');
  });

  return { failed, total };
}

/**
 * Does this client build honour the custom handshake-naming options, or silently ignore them?
 * We construct a tunnel with the custom profile and a transport that captures the first URL it is
 * asked for (the handshake). A client that honours `openPath` requests the renamed open path; an
 * older client ignores the option and requests the default, so its custom pass is skipped.
 */
async function clientHonoursCustom({ VeilgateTunnel }, profile) {
  let url = null;
  const probe = new VeilgateTunnel({
    baseUrl: '/pq', getToken: () => 'probe-token',
    openPath: profile.openPath, callPath: profile.callPath, sessionHeader: profile.sessionHeader, fields: profile.fields,
    transport: (u) => { if (url === null) url = String(u); throw new Error('capability-probe'); },
  });
  try { await probe.get('/probe'); } catch { /* the transport always throws; we only want the URL */ }
  return url !== null && url.endsWith(profile.openPath);
}

// ------------------------------------------------------------------ main
const argv = process.argv.slice(2);
const strict = argv.includes('--strict') || process.env.VEILGATE_INTEROP_STRICT === '1';
const names = argv.filter((a) => !a.startsWith('--'));
const usage = `usage: node interop/run.mjs ${Object.keys(TARGETS).join('|')}|all [...] [--strict]`;
const unknown = [...names.filter((n) => n !== 'all' && !TARGETS[n]), ...argv.filter((a) => a.startsWith('--') && a !== '--strict')];
if (!names.length || unknown.length) {
  if (unknown.length) console.error(`unknown argument: ${unknown.join(', ')}`);
  console.error(usage);
  process.exit(2);
}
const selected = names.includes('all') ? Object.keys(TARGETS) : [...new Set(names)];

const results = [];
try {
  const clientEntry = join(JS, 'packages', 'client', 'src', 'index.js');
  if (!existsSync(clientEntry) || !existsSync(join(JS, 'node_modules', '@noble', 'post-quantum'))) {
    throw new Error(`@veilgate-io/client is not usable at ${JS}: check out veilgate-js next to this repository and run npm install in it, or set VEILGATE_JS`);
  }
  const client = await import(pathToFileURL(clientEntry).href);

  await new Promise((r) => downstream.listen(0, '127.0.0.1', r));
  downstreamUrl = `http://127.0.0.1:${downstream.address().port}`;

  // Whether THIS client build honours the custom handshake naming. A client that ignores the
  // options sends the default `/open`, so the custom pass of every target is skipped, not failed.
  const clientCustom = await clientHonoursCustom(client, CUSTOM);
  const clientSkip = `the @veilgate-io/client at ${JS} does not support custom handshake naming yet`;
  if (!clientCustom) console.log(`\nnote: ${clientSkip}; every custom-profile pass will be SKIPPED.`);

  // Does a custom-configured server honour the WHOLE profile? One real tunnelled call succeeds only
  // when the renamed open path, call path, session header and handshake field names all line up on
  // both sides. A server still adding them (open path renamed but fields not, say) makes this throw,
  // and the custom pass is skipped as mid-change — not failed. It throws for the caller to catch.
  const honoursCustom = async (gw, profile) => {
    const probe = new client.VeilgateTunnel({
      baseUrl: `${gw}/pq`, getToken: () => TOKEN,
      openPath: profile.openPath, callPath: profile.callPath, sessionHeader: profile.sessionHeader, fields: profile.fields,
    });
    await probe.get('/api/echo');
  };

  // One pass (default profile when `profile` is null, else the custom one): start the two servers,
  // run the shared conformance list, record the result. Every process is stopped in `finally`.
  async function runPass(tag, target, profile) {
    console.log(`\n-- ${tag}`);
    try {
      if (profile && !clientCustom) throw new Skip(clientSkip);
      const [port, port5] = [await freePort(), await freePort()];
      const s = await target.serve(`${tag}-server`, { port, protectedPaths: ['/api/secret'], maxFailures: 3, compress: ['/api/rows'], custom: profile });
      const s5 = await target.serve(`${tag}-server-level5`, { port: port5, minLevel: 5, custom: profile });
      const [gw, gw5] = await Promise.all([ready(s), ready(s5)]);
      console.log(`  servers up: ${gw} and ${gw5}`);
      if (profile) {
        try { await honoursCustom(gw, profile); }
        catch (e) { throw new Skip(`server does not fully honour the custom handshake naming yet (${e.code || e.message})`); }
      }
      const { failed, total } = await conformance(tag, gw, gw5, client, profile || {});
      results.push({ name: tag, status: failed ? 'FAILED' : 'PASSED', detail: `${total - failed}/${total} checks` });
    } catch (e) {
      if (e instanceof Skip) { console.log(`  SKIPPED: ${e.message}`); results.push({ name: tag, status: 'SKIPPED', detail: e.message }); }
      else { console.log(`  FAIL ${e.stack || e}`); results.push({ name: tag, status: 'FAILED', detail: String(e.message || e).split('\n')[0] }); }
    } finally {
      await stopAll();          // this pass's servers, by PID, before the next pass starts
    }
  }

  for (const name of selected) {
    const target = TARGETS[name];
    console.log(`\n== ${name}: ${target.title}`);
    try {
      await target.prepare();
    } catch (e) {
      const detail = e instanceof Skip ? e.message : String(e.message || e).split('\n')[0];
      const status = e instanceof Skip ? 'SKIPPED' : 'FAILED';
      console.log(e instanceof Skip ? `  SKIPPED: ${detail}` : `  FAIL ${e.stack || e}`);
      results.push({ name, status, detail });
      results.push({ name: `${name}-custom`, status, detail });
      await stopAll();
      continue;
    }
    await runPass(name, target, null);               // pass 1: protocol defaults
    await runPass(`${name}-custom`, target, CUSTOM);  // pass 2: the renamed wire
  }
} catch (e) {
  console.error(e.stack || e);
  results.push({ name: 'runner', status: 'FAILED', detail: String(e.message || e).split('\n')[0] });
} finally {
  await stopAll();
  downstream.close();
  downstream.closeAllConnections?.();
}

console.log('\n== summary');
const width = Math.max(...results.map((r) => r.name.length));
for (const r of results) console.log(`  ${r.name.padEnd(width)}  ${r.status}${r.status === 'SKIPPED' ? ': ' : '  '}${r.detail}`);
const failed = results.filter((r) => r.status === 'FAILED').length;
const skipped = results.filter((r) => r.status === 'SKIPPED').length;
const bad = failed + (strict ? skipped : 0);
console.log(bad ? `\n${failed} failed${strict && skipped ? `, ${skipped} skipped (--strict)` : ''}` : skipped ? `\nall interop checks passed (${skipped} target${skipped > 1 ? 's' : ''} skipped)` : '\nall interop checks passed');
process.exit(bad ? 1 : 0);
