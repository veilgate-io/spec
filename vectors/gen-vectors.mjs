// Generates the known-answer vectors every implementation must reproduce (SPEC.md §9.1).
// Everything here is produced by the JavaScript reference code (@veilgate-io/core) with fixed seeds
// and fixed counters, so the output is deterministic: running it twice gives identical bytes.
//
//   node vectors/gen-vectors.mjs            write vectors/vectors.json
//   node vectors/gen-vectors.mjs --check    regenerate in memory and fail if vectors.json differs
//   node vectors/gen-vectors.mjs --sync     also copy vectors.json into each implementation checkout
//                                           that exists next to this repository
//
// Sibling checkouts are found through VEILGATE_JS, VEILGATE_JAVA and VEILGATE_GO
// (defaults: ../veilgate-js, ../veilgate-java, ../veilgate-go relative to this repository).
import { copyFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repo = (env, name) => resolve(process.env[env] || join(here, '..', '..', name));
const JS = repo('VEILGATE_JS', 'veilgate-js');
const JAVA = repo('VEILGATE_JAVA', 'veilgate-java');
const GO = repo('VEILGATE_GO', 'veilgate-go');

const args = new Set(process.argv.slice(2));
for (const a of args) {
  if (!['--check', '--sync'].includes(a)) { console.error(`unknown option ${a} (use --check or --sync)`); process.exit(2); }
}

const coreEntry = join(JS, 'packages', 'core', 'src', 'index.js');
if (!existsSync(coreEntry)) {
  console.error(`@veilgate-io/core not found at ${coreEntry}\nCheck out veilgate-js next to this repository (and run npm install in it), or set VEILGATE_JS.`);
  process.exit(2);
}
const { SUITES, deriveKeys, sealRequest, ctrBytes, concat, utf8, seal, AAD_RES, hkdf, sha256 } = await import(pathToFileURL(coreEntry).href);

const hex = (u8) => Buffer.from(u8).toString('hex');
const TOKEN = 'interop-token-0123456789abcdef0123456789';
const out = { token: TOKEN, suites: [] };

for (const suite of Object.values(SUITES)) {
  const seed = new Uint8Array(32).fill(suite.level);           // fixed seed → fixed key pair
  const kp = suite.kem.keygen(seed);
  const rand = new Uint8Array(suite.kem.lengths.msgRand).map((_, i) => (i * 7 + suite.level) & 0xff);
  const { cipherText, sharedSecret } = suite.kem.encapsulate(kp.publicKey, rand);
  const pk = new Uint8Array(kp.publicKey), ct = new Uint8Array(cipherText), ss = new Uint8Array(sharedSecret);

  // raw okm, recomputed the long way so the vector does not depend on deriveKeys() itself
  const okm = await hkdf(ss, await sha256(utf8(TOKEN)), concat(utf8(suite.label), await sha256(concat(pk, ct))), 96);
  const keys = await deriveKeys(suite, ss, TOKEN, pk, ct);

  const request = { m: 'POST', p: '/api/echo?x=1', b: { hello: '세계', n: 42 }, h: { Authorization: 'Bearer abc' } };
  const requestRecord = await sealRequest(keys, 7, request);
  const responsePlain = JSON.stringify({ s: 200, b: { ok: true } });
  const responseRecord = concat(ctrBytes(3), await seal(keys.s2c, 3, concat(AAD_RES, ctrBytes(7)), utf8(responsePlain)));

  out.suites.push({
    id: suite.id, pk: hex(pk), ct: hex(ct), ss: hex(ss), okm: hex(okm),
    requestCounter: 7, requestPlain: JSON.stringify(request), requestRecord: hex(requestRecord),
    responseCounter: 3, responsePlain, responseRecord: hex(responseRecord),
  });
}

const target = join(here, 'vectors.json');
const text = JSON.stringify(out, null, 1) + '\n';

if (args.has('--check')) {
  const committed = existsSync(target) ? readFileSync(target, 'utf8').replace(/\r\n/g, '\n') : null;
  if (committed !== text) {
    console.error(`${target} differs from what @veilgate-io/core generates.\nEither the reference code changed the protocol bytes (a bug) or the vectors need regenerating.`);
    process.exit(1);
  }
  console.log(`ok: ${target} matches @veilgate-io/core`);
} else {
  writeFileSync(target, text);
  console.log('wrote', target);
}

if (args.has('--sync')) {
  // Each implementation keeps its own copy so that its unit tests run without this repository.
  const copies = [
    { repo: JAVA, file: join(JAVA, 'core', 'src', 'test', 'resources', 'vectors.json') },
    { repo: GO, file: join(GO, 'testdata', 'vectors.json') },
  ];
  for (const { repo: dir, file } of copies) {
    if (!existsSync(dir)) { console.log(`skipped ${file} (no checkout at ${dir})`); continue; }
    if (!existsSync(dirname(file))) { console.log(`skipped ${file} (directory ${dirname(file)} does not exist)`); continue; }
    copyFileSync(target, file);
    console.log('synced', file);
  }
}
