# Veilgate specification

Veilgate is a post-quantum encrypted tunnel at the application layer: a hybrid ML-KEM key exchange
followed by AES-256-GCM records, carried inside ordinary HTTPS between a client and your server.

This repository is the definition of the protocol and the means to check an implementation
against it:

| | |
|---|---|
| [`SPEC.md`](./SPEC.md) | The protocol, version 1: cipher suites, key schedule, record format, handshake, encrypted calls, error codes, deployment models. |
| [`vectors/`](./vectors) | Known-answer vectors (`vectors.json`) and the script that generates them from the reference implementation. |
| [`interop/`](./interop) | A live test: the reference client against a real server of every implementation, all held to the same checks. |

## Implementations

| repository | what it provides |
|---|---|
| [veilgate-js](https://github.com/veilgate-io/veilgate-js) | `@veilgate-io/core` (protocol core), `@veilgate-io/client` (browsers and Node), `@veilgate-io/server` (Node `http`, Express, Fastify), `@veilgate-io/nestjs` |
| [veilgate-java](https://github.com/veilgate-io/veilgate-java) | `io.github.veilgate-io:veilgate-core`, `veilgate-webflux` (Spring Cloud Gateway, WebFlux), `veilgate-servlet` (Spring MVC, Servlet containers) |
| [veilgate-go](https://github.com/veilgate-io/veilgate-go) | Go module with `net/http` middleware, and `veilgate-proxy`, a standalone proxy for use behind nginx, Apache, Caddy or HAProxy |

The website and documentation live in
[veilgate-io.github.io](https://github.com/veilgate-io/veilgate-io.github.io), served at
<https://veilgate-io.github.io/>.

## Running the checks locally

The scripts work on the implementation repositories checked out next to this one:

```
some-folder/
  spec/            this repository
  veilgate-js/
  veilgate-java/
  veilgate-go/
```

A checkout that lives elsewhere is named with `VEILGATE_JS`, `VEILGATE_JAVA` or `VEILGATE_GO`.
This repository has no dependencies of its own; everything is loaded from the checkouts.

Requirements: Node 20.19 or newer; a JDK 17 or newer (`JAVA_HOME` or `PATH`) for the JVM targets;
Go 1.24 or newer on `PATH` for the Go target.

```sh
git clone https://github.com/veilgate-io/spec
git clone https://github.com/veilgate-io/veilgate-js
git clone https://github.com/veilgate-io/veilgate-java
git clone https://github.com/veilgate-io/veilgate-go
(cd veilgate-js && npm ci)
cd spec
```

### Vectors

```sh
node vectors/gen-vectors.mjs --check    # vectors.json is what the reference code generates
node vectors/gen-vectors.mjs            # regenerate vectors.json
node vectors/gen-vectors.mjs --sync     # regenerate, then copy it into the checkouts that exist:
                                        #   veilgate-java/core/src/test/resources/vectors.json
                                        #   veilgate-go/testdata/vectors.json
```

Generation uses fixed seeds and counters, so the output is deterministic. A change in
`vectors.json` means the bytes of the protocol changed; that is never a routine update.

### Interop

```sh
node interop/run.mjs all                # every target
node interop/run.mjs webflux            # one target
node interop/run.mjs node go-proxy      # several
node interop/run.mjs all --strict       # a skipped target counts as a failure (what CI runs)
```

| target | server under test |
|---|---|
| `webflux` | `veilgate-webflux` in a Spring Cloud Gateway application ([`interop/webflux-app`](./interop/webflux-app)) |
| `servlet` | `veilgate-servlet` in a Spring MVC application on Tomcat ([`interop/servlet-app`](./interop/servlet-app)) |
| `node` | the `@veilgate-io/server` middleware in Express ([`interop/node-app`](./interop/node-app)) |
| `nestjs` | `@veilgate-io/nestjs` in a NestJS application ([`interop/node-app`](./interop/node-app)) |
| `go-proxy` | `veilgate-proxy` behind a web server, as it is deployed |

Each target is held to the eight checks listed in
[SPEC.md §9.2](./SPEC.md#92-live-interoperability-interop), run as two passes:

- `<target>` — the protocol defaults; two servers on free ports (default policy, and minimum
  level 5), in front of one plain HTTP service that knows nothing about Veilgate.
- `<target>-custom` — the same checks with a non-default naming profile ([SPEC.md §4.5](./SPEC.md):
  a renamed open path, call path, session header and handshake fields) configured identically on
  the client and the server, proving the two sides agree on the renamed wire.

The runner prints one line per check and a summary:

```
== summary
  webflux         PASSED  8/8 checks
  webflux-custom  PASSED  8/8 checks
  servlet         SKIPPED: no JDK found (set JAVA_HOME to a JDK 17 or newer)
  servlet-custom  SKIPPED: no JDK found (set JAVA_HOME to a JDK 17 or newer)
  node            PASSED  8/8 checks
  node-custom     PASSED  8/8 checks
```

A target whose implementation is missing or does not build is reported as `SKIPPED` with the
reason and does not fail the run unless `--strict` is given. The custom pass is also skipped (not
failed) when the client or that server does not yet honour the configurable names, so the defaults
keep passing while an implementation is still adding them. Every process the runner starts is
stopped again, also when a check fails or the run is interrupted. Build and server output is
written to `interop/build/logs/`.

Building the JVM targets compiles the `veilgate-java` checkout as a Gradle included build, which
writes build output into that checkout's `build/` directories.

## Adding an implementation

An implementation is listed in SPEC.md §12 once it passes both checks.

1. **Vectors.** Copy `vectors/vectors.json` into your repository and add unit tests that, for both
   suites, derive `okm`, open both records, and seal the same records byte for byte
   (SPEC.md §9.1). Add your copy's path to the `--sync` list in `vectors/gen-vectors.mjs`.
2. **Interop.** Add a target to `interop/run.mjs`:
   - `prepare()` builds what is needed and throws `Skip` with a reason when the implementation or
     its toolchain is not there;
   - `serve(name, config)` starts one server on `config.port` with the token and the settings in
     `config` (`protectedPaths`, `maxFailures`, `minLevel`), in front of the shared downstream,
     using `start()` so that the process is tracked and stopped.

   If the server is a library, add a minimal application under `interop/` whose only handler
   relays `/api/**` to the downstream URL it is given, as the existing applications do. Do not
   change the list of checks to make a target pass: every implementation is held to the same list.
3. Add the toolchain to `.github/workflows/interop.yml` and the implementation to SPEC.md §12 and
   to the table above.

A new client implementation is tested the other way round: run it against one of the servers above
with the same eight checks.

## Changing the protocol

Version 1 is fixed. A change that alters any byte on the wire needs a new protocol version, new
suite labels where the key schedule is concerned, and new vectors. Clarifications of SPEC.md that
do not change what conforming implementations send or accept are welcome as pull requests.

## License

[Apache License 2.0](./LICENSE)
