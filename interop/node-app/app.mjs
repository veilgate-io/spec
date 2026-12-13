// A tiny application server carrying Veilgate in-process, used only by interop/run.mjs.
//
//   node interop/node-app/app.mjs --mode=express|nestjs --port=N --downstream=http://127.0.0.1:M
//        --token=... [--protected-paths=/a,/b/**] [--max-failures=N] [--min-level=3|5] [--compress=/a,/b/**]
//        [--open-path=/s] [--call-path=/c] [--session-header=X-Ctx] [--fields=v:ver,suites:algs,...]
//
// --mode=express  Express with the @veilgate-io/server middleware          (target "node")
// --mode=nestjs   NestJS on the Express platform with @veilgate-io/nestjs   (target "nestjs")
//
// The application has one handler: /api/** is relayed verbatim to the downstream service. The
// handler is ordinary application code; it sees the same request whether or not it arrived through
// the tunnel. Every header it receives is passed on, which lets the runner check at the downstream
// that nothing of the outer tunnel hop survived.
//
// Express, NestJS and the Veilgate packages are loaded from the veilgate-js checkout
// (VEILGATE_JS, default ../../../veilgate-js), so this repository needs no node_modules of its own.
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const JS = resolve(process.env.VEILGATE_JS || join(here, '..', '..', '..', 'veilgate-js'));
const arg = Object.fromEntries(process.argv.slice(2).map((a) => { const [k, ...v] = a.replace(/^--/, '').split('='); return [k, v.join('=')]; }));
const downstream = String(arg.downstream || '').replace(/\/+$/, '');
if (!arg.port || !downstream || !arg.token) { console.error('--port, --downstream and --token are required'); process.exit(2); }

const options = { token: arg.token };
if (arg['protected-paths']) options.protectedPaths = arg['protected-paths'].split(',');
if (arg['max-failures']) options.lockout = { maxFailures: Number(arg['max-failures']) };
if (arg['min-level']) options.minLevel = Number(arg['min-level']);
if (arg['compress']) options.compress = arg['compress'].split(',');
// Transport-cosmetic handshake naming (SPEC.md §4, §5); crypto and records are unchanged.
if (arg['open-path']) options.openPath = arg['open-path'];
if (arg['call-path']) options.callPath = arg['call-path'];
if (arg['session-header']) options.sessionHeader = arg['session-header'];
if (arg['fields']) options.fields = Object.fromEntries(arg['fields'].split(',').map((p) => p.split(':')));

const load = (pkg, file = 'index.js') => import(pathToFileURL(join(JS, 'packages', pkg, 'src', file)).href);

/** Headers that describe one hop; fetch sets its own. */
const HOP = new Set(['host', 'connection', 'content-length', 'transfer-encoding', 'keep-alive', 'upgrade', 'expect']);

/** The whole application: pass the request to the downstream service and the answer back. */
async function relay(req, res) {
  try {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const headers = {};
    for (const [name, value] of Object.entries(req.headers)) if (!HOP.has(name)) headers[name] = Array.isArray(value) ? value.join(', ') : value;
    const answer = await fetch(downstream + (req.originalUrl ?? req.url), { method: req.method, headers, body: body.length ? body : undefined });
    const bytes = Buffer.from(await answer.arrayBuffer());
    const out = {};
    for (const name of ['content-type', 'x-trace']) if (answer.headers.get(name)) out[name] = answer.headers.get(name);
    res.writeHead(answer.status, out);
    res.end(bytes);
  } catch (e) {
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'relay_failed', detail: String(e) }));
  }
}

if (arg.mode === 'nestjs') {
  const require = createRequire(join(JS, 'packages', 'nestjs', 'package.json'));
  require('reflect-metadata');
  const { All, Controller, Module, Req, Res } = require('@nestjs/common');
  const { NestFactory } = require('@nestjs/core');
  const { VeilgateModule } = await load('nestjs');

  // Plain-JavaScript equivalents of the usual TypeScript decorators.
  class ApiController { relay(req, res) { return relay(req, res); } }
  Req()(ApiController.prototype, 'relay', 0);
  Res()(ApiController.prototype, 'relay', 1);
  All('*path')(ApiController.prototype, 'relay', Object.getOwnPropertyDescriptor(ApiController.prototype, 'relay'));
  Controller('api')(ApiController);
  class AppModule {}
  Module({ imports: [VeilgateModule.forRoot(options)], controllers: [ApiController] })(AppModule);

  // bodyParser off: the relay reads the raw request itself.
  const app = await NestFactory.create(AppModule, { logger: ['error'], bodyParser: false });
  await app.listen(Number(arg.port), '127.0.0.1');
} else {
  const require = createRequire(join(JS, 'packages', 'server', 'package.json'));
  const express = require('express');
  const { veilgate } = await load('server');
  const app = express();
  app.use(veilgate(options));       // before the routes
  app.use('/api', relay);
  await new Promise((done, fail) => app.listen(Number(arg.port), '127.0.0.1', (e) => (e ? fail(e) : done())));
}
console.log(`${arg.mode || 'express'} app listening on ${arg.port}`);
