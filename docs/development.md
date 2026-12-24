# Development

Rust 1.89 or later (`rust-version` in the workspace's Cargo.toml; CI checks it). Everything below
also runs in Docker, so the host needs nothing but Docker and a POSIX shell.

## Layout

A Cargo workspace: `crates/webfast-core` is the server as a library (`webfast_core`), `crates/webfast`
the binary (`src/main.rs`, `src/compose.rs`: which modules it is built with). The modules are
crates written against the core's API (docs/modules.md) in
[webfast-modules](https://github.com/ops-pro/webfast-modules) (`crates/webfast-ngfw`,
`crates/webfast-challenge`), compiled in through `compose.rs`. `cargo build --release`
at the root builds the binary (the workspace's default member); `cargo test --workspace` runs every
test. Paths below are relative to the crate (`src/` of the core unless said otherwise).

| Path                                             | What                                                                                                |
| ------------------------------------------------ | --------------------------------------------------------------------------------------------------- |
| `src/run.rs`                                     | the `webfast` command: `run`, `validate`, `reload`, `healthcheck`; the environment; the reload loop |
| `src/module.rs`                                  | the module API: `Module`, directives, `RouteHandler`, `Check`, `Inspect`, the composition, the registry |
| `src/extensions.rs`                              | the hook traits and the compile-time composition of the core's extensions and the modules' slots |
| `src/harness.rs`                                 | the test harness (feature `test-harness`): a server from a Caddyfile text, raw HTTP/1.1 to it      |
| `webfast/src/main.rs`, `webfast/src/compose.rs`  | the binary: the allocator, the vDSO shim, `run::main` with the composition of the modules            |
| `src/caddyfile.rs`                               | Caddyfile syntax: tokens, `{$ENV}`, snippets, imports, the block tree                               |
| `src/config.rs`                                  | from the tree to servers, sites and handler chains; the subset and its errors                       |
| `src/handler.rs`                                 | the handler chain, as Caddy runs it                                                                 |
| `src/matcher.rs`                                 | request matchers                                                                                    |
| `src/placeholder.rs`                             | placeholders, parsed once, filled in per request                                                    |
| `src/static_files.rs`                            | `file_server`: index files, canonical slashes, precompressed siblings, conditional requests, ranges |
| `src/files.rs`                                   | the site files in memory: ETags, LZ4, snapshots replaced on change                                  |
| `src/deltas.rs`                                  | `dcz` deltas of the files to a client's dictionary: made in the background, once a pair, kept      |
| `src/memo.rs`                                    | ready answers for the files                                                                         |
| `src/ratelimit.rs`                               | `rate_limit` (cargo feature `rate-limit`): GCRA zones                                               |
| `src/cache.rs`                                   | `cache` (cargo feature `proxy-cache`): proxied answers in memory, the worker that stores them       |
| `src/watch.rs`                                   | changed files picked up: inotify or polling                                                         |
| `src/encode.rs`                                  | Accept-Encoding and on-the-fly zstd / Brotli / gzip                                                 |
| `src/proxy.rs`                                   | `reverse_proxy`: the request to an upstream and its answer; the WebSocket handshake                 |
| `src/upstream_link.rs`                           | the proxy's own connections to an upstream: over TLS (HTTP/1.1, HTTP/2), h2c, HTTP/3; `versions`    |
| `src/upstream_tls.rs`                            | TLS to the upstreams: the client configuration, what a handshake offers                             |
| `src/botauth.rs`                                 | Web Bot Auth: the HTTP message signatures of bots verified (RFC 9421), with the JWT check's keys    |
| `src/tunnel.rs`                                  | a tunnel's life: both ways copied and counted, WebSocket frames followed, the Close frame          |
| `src/server.rs`                                  | listeners, connections, runtimes; one request on any protocol                                       |
| `src/h3.rs`, `src/h3limit.rs`                    | HTTP/3 over QUIC, and its frame size limit                                                          |
| `src/tls.rs`                                     | rustls: certificates from PEM files, re-read on change; tickets, 0-RTT                              |
| `src/guard.rs`                                   | connection limits (an address's share of a port, its new connections a second) and timeouts (idle, stall, grace; a body's and a response's least rate and whole time); HTTP/2: a stream's stall, requests taken back |
| `src/sockets.rs`                                 | socket options                                                                                      |
| `src/accesslog.rs`, `src/date.rs`, `src/body.rs` | access logs, the shared `Date`, the body type                                                       |
| `tests/serve.rs`                                 | end to end, against real HTTP/1.1, HTTP/2 and HTTP/3 clients                                        |
| `tests/recipes.rs`                               | every recipe loads; the static site and the SPA answer as they say                                  |
| `tests/websocket.rs`                             | WebSocket through `reverse_proxy`, against an upstream written by hand                              |
| `tests/upstream_tls.rs`                          | `reverse_proxy` to an upstream over TLS, HTTP/2, h2c and HTTP/3, with a CA made by the test         |
| `tests/agents.rs`                                | a protected resource (RFC 9728, MCP) guarded by the JWT check; signed bots told from the rest       |
| `tests/errors.rs`                                | `handle_errors` and `error`, as Caddy answers them                                                  |
| `tests/dictionaries.rs`                          | compression dictionaries: `dcz` deltas to a file or a replaced version, made behind the requests   |
| `tests/disk.rs`                                  | files over `WEB_MAX_FILE_IN_MEMORY`, streamed from disk                                             |
| `tests/early_hints.rs`                           | `respond 103`: Early Hints over HTTP/3, the headers with the final response elsewhere               |
| `webfast/tests/reload.rs`                        | reloading the configuration, in process and with SIGHUP to the binary                               |
| `tests/ratelimit.rs`                             | `rate_limit`: zones, 429 and `handle_errors`, ready answers, reloads                                |
| `tests/upstream_limit.rs`                        | `WEB_MAX_UPSTREAM_REQUESTS_PER_IP`, against an upstream that holds its answers                      |
| `tests/cache.rs`                                 | `cache`: hits in every encoding, what is not stored, stale answers, the upstream's own encodings    |
| `recipes/`                                       | configurations for common setups (static site, SPA, app behind, behind a proxy, TLS, systemd)       |
| `webfast/examples/train.rs`                      | the PGO workload, and the sample site (`train site <dir>`)                                          |
| `webfast/examples/bench.rs`                      | the handler chain in process: time, TSC ticks, allocations per request                              |
| `webfast/examples/rtt.rs`                        | the client of `bench/rtt.sh`                                                                        |
| `sample/`                                        | the sample configuration: the image's, the PGO training's, compat's and the benchmarks'             |
| `pgo/`                                           | the release build with profile-guided optimisation                                                  |
| `compat/`                                        | the differential check against Caddy                                                                |
| `bench/`                                         | load and latency benchmarks                                                                         |
| `scripts/`                                       | `check.sh` (the CI checks), `volumes.sh` (a site and configuration in Docker volumes)               |

## Checks

```bash
scripts/check.sh            # all of them
scripts/check.sh fmt clippy # some
```

| Check    | What                                                                                    |
| -------- | --------------------------------------------------------------------------------------- |
| `fmt`    | `cargo fmt --check` (rustfmt.toml: edition 2024, 120 columns)                           |
| `clippy` | `cargo clippy --all-targets -- -D warnings`, also with `--no-default-features`          |
| `test`   | `cargo test` on the current stable Rust                                                 |
| `msrv`   | `cargo test` on the `rust-version` of Cargo.toml                                        |
| `deny`   | `cargo deny check`: advisories (RustSec), licenses, banned or duplicate crates, sources |

`check.sh` runs each in a `rust:*-slim-bookworm` container, with the crate cache, the build
directory and the tools in Docker volumes (`webfast-cargo`, `webfast-target`, `webfast-tools`).
CI ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) runs the same jobs on every push and pull
request, the tests on x86-64 and arm64; [`release.yml`](../.github/workflows/release.yml)
builds the image (both architectures, one manifest on ghcr.io) and the static binaries on `main`
and on tags, each on a runner of its architecture.

Cargo features, all on by default (docs/extensions.md): `mimalloc` (the allocator of the binary and of
`examples/bench.rs`), `proxy-cache` (`cache` and `WEB_PROXY_CACHE_MEMORY`, src/cache.rs),
`rate-limit` (`rate_limit` and `WEB_MAX_UPSTREAM_REQUESTS_PER_IP`, src/ratelimit.rs), `jwt`
(`WEB_JWT_CONFIG`, src/jwt), `bot-auth` (`WEB_BOT_AUTH_CONFIG`, src/botauth.rs; it needs `jwt`),
`api-firewall` (`WEB_API_FIREWALL_CONFIG`, src/apifw), `client-auth` (`client_auth` in a site's
`tls` block, src/client_auth.rs),
`compress-files` (`WEB_COMPRESSED_FILES_MEMORY`, src/variants.rs) and `acme` (certificates
obtained for the sites without `tls` files, `WEB_ACME_DIR`, src/acme;
without a feature its directive and variables stop the startup with an error that
says so). `--no-default-features` builds the server without
them; clippy checks that build too.

## Tests

`cargo test` — unit tests in the modules, and `tests/serve.rs` end to end: a site shaped like
`sample/Caddyfile` with a stub upstream; HTTP/1.1, HTTP/2 over TLS and HTTP/3 clients; SSE
timing; ready answers against the chain for every case; slow readers and senders; idle HTTP/2;
connection limits; oversized HTTP/3 header frames; both runtimes and their shutdown; changed files
picked up by inotify and by polling. `tests/recipes.rs` loads every `recipes/*/Caddyfile` (a new
recipe has to be added to its list) and serves the static site and the SPA. `tests/websocket.rs`
sends handshakes through to an upstream written by hand: the tunnel both ways, what the upstream
is sent, answers other than 101, another upstream when the connection fails, the connection
limits, the Close frame at the shutdown, at `stream_timeout` and after a reload, the access log's
line at a tunnel's close, the origin check of recipes/websocket, the tunnels an upstream takes,
and WebSocket over HTTP/2 with the place a tunnel takes there, and over HTTP/3 with a tunnel
quiet for longer than a QUIC connection may be. `tests/errors.rs` fails
requests in each way a handler can and checks the `handle_errors` answers against what Caddy 2.11
answers to the same Caddyfile. `tests/reload.rs` reloads a running server: the next request on an
open connection gets the new sites, kept roots are not read again, the files watched and the
certificates are the new configuration's, a connection's trust follows `trusted_proxies`, and
what needs a restart is refused; with `WEB_RELOAD=lazy` an open connection keeps its
configuration while a new one gets the new, and both serve changed files; with `drain` the old
connections (HTTP/1.1 and HTTP/3) are closed spread over the window; on Linux it also sends
SIGHUP and SIGTERM to the binary. `tests/ratelimit.rs` (with the feature) sends requests through
zones of every kind of key: the tightest zone exceeded answers, through `handle_errors`, with its
name and `Retry-After`; the paths no zone takes keep their ready answers; a reload keeps the
counts; what the plugin has and webfast does not is refused. `tests/upstream_limit.rs` holds
requests at an upstream until a client has its limit of them: the next is refused, a page is not, a
trusted proxy's own requests pass and the clients it names are each limited, and the slots come
back when the responses end. `tests/cache.rs` (with the feature) proxies to an upstream written
with hyper whose paths answer each in their own way: a stored answer comes back in zstd, Brotli,
gzip and identity with its ETags and 304s, HEAD included; what may not be stored (private,
Set-Cookie, Vary, 404, event streams, too large, excluded, ranges, no-store) reaches the upstream
every time; `ttl` and `default_cache_control`; a stale answer while its revalidation brings a
304, and in place of a 503; an upstream that sends gzip is asked for br and zstd and its br kept.
`tests/balance.rs` balances over two upstreams written by hand: the policies, a dead upstream
retried past and marked down, `least_conn`, the sticky cookie, a name resolved through
`resolvers` before the start; and a server that is gone, with no health setting written: its
requests refused at once (503) after three failed connections, one request at a time trying it
while the others are refused, a request waiting for it while `lb_try_duration` allows, an answer
that comes late marking it only with `fail_duration` written (the listening socket is bound
without `listen` to stand for a server that is gone, and listens to bring it back). `tests/acme.rs` (with the feature) obtains a certificate from Pebble,
Let's Encrypt's test CA, and serves it, then starts again from the files on disk; it runs only
with `WEBFAST_PEBBLE_ROOT` set (CI does; locally: `docker run -d --name pebble -e
PEBBLE_VA_ALWAYS_VALID=1 ghcr.io/letsencrypt/pebble`, `docker cp pebble:/test/certs/pebble.minica.pem .`,
then the test with `WEBFAST_PEBBLE_ROOT=$PWD/pebble.minica.pem` and Pebble reachable at
`https://localhost:14000/dir`, or `WEBFAST_PEBBLE_DIRECTORY` naming where it is).

## The PGO build

```bash
rustup component add llvm-tools
sh pgo/build.sh /tmp/webfast          # → /tmp/webfast/webfast
WEBFAST_PGO=0 sh pgo/build.sh /tmp/webfast   # a plain release build
```

`pgo/build.sh` builds the server instrumented (`-Cprofile-generate`), runs `pgo/train.sh` — the
instrumented server on `sample/Caddyfile` with the sample site, plain and over TLS, under 15 s of
`examples/train.rs run` — merges the profiles and builds again with `-Cprofile-use`. Only the
loopback is used. A new kind of work the server does (a handler, a protocol feature, an upstream
answer of a new shape) belongs in `examples/train.rs`, or it is optimised as cold code.

## The sample site

`examples/train.rs site <dir>` writes the same site on every run: pages in four languages (one with
a section of its own), hashed build assets, fonts, images, a service worker and its manifest, every
text file with `.br`, `.zst` and `.gz` siblings; it prints the paths to request. It is what the PGO
training, `compat/` and `bench/` serve, with `sample/Caddyfile` and `sample/headers.caddy`.

```bash
cargo build --release --example train --example bench --example rtt
```

## The compatibility check

```bash
WEBFAST_BIN=target/release/webfast TRAIN_BIN=target/release/examples/train compat/run.sh
SCENARIO=errors WEBFAST_BIN=… TRAIN_BIN=… compat/run.sh   # handle_errors and error
SCENARIO=ratelimit WEBFAST_BIN=… TRAIN_BIN=… compat/run.sh   # rate_limit, against caddy-ratelimit
SCENARIO=cache WEBFAST_BIN=… TRAIN_BIN=… compat/run.sh       # cache, against cache-handler
```

Caddy (`caddy:2-alpine`) and webfast serve the same Caddyfile and site from Docker volumes, stub
upstreams (`compat/upstream.mjs`) play `app` and `stream`, and `compat/compare.mjs` sends ~80 requests to
both — pages, precompressed files, ranges, conditional requests, redirects, path tricks, methods,
proxying, SSE — comparing status, headers and decoded bodies. Expected differences
(docs/configuration.md) are counted, not failed. `SITE_DIR`, `CADDYFILE` and `HEADERS` serve
something else; the request list is written for the sample site. `SCENARIO=errors` serves
`compat/errors.Caddyfile` instead, a configuration that fails requests in every way it can
(file_server's 404 and 405, `error`, an upstream that cannot be reached) and answers them with
`handle_errors` blocks. `SCENARIO=ratelimit` serves `compat/ratelimit.Caddyfile` to a Caddy
built with the caddy-ratelimit plugin (`compat/caddy-plugins.Dockerfile`, built by run.sh unless
`CADDY_IMAGE` names one) and sends both the same requests in the same order, until each zone
refuses; the `Retry-After` values are expected to differ. `SCENARIO=cache` serves
`compat/cache.Caddyfile` to the same Caddy (it has the cache-handler plugin too) and sends each
request twice, the second from the cache; the values of `Cache-Status` and `Age` differ. Stock Caddy has no Brotli encoder, so
both get the Caddyfile without `br` in `encode`.

## Benchmarks

```bash
# oha at a fixed rate (RATE=1000/s, RUNS=10 × REQUESTS=5000) per scenario — a page, a build asset, a
# redirect — the server's CPU time per request from its cgroup; then examples/bench.rs in process
WEBFAST_BIN=… TRAIN_BIN=… BENCH_BIN=…/examples/bench bench/run.sh <label>
# as fast as it goes over 128 connections, with variables for the server
RATE=0 CONNECTIONS=128 REQUESTS=1000000 SERVER_ENV="WEB_RELOAD=lazy" WEBFAST_BIN=… TRAIN_BIN=… bench/run.sh <label>

# time from a new connection to the first response over a slow link (tc netem, DELAY_MS=25 on each
# side): HTTP/2 over TCP + TLS, HTTP/3, HTTP/3 with 0-RTT
WEBFAST_BIN=… RTT_BIN=…/examples/rtt bench/rtt.sh
```

`examples/bench.rs` (`bench <Caddyfile> <iterations> <rounds> <path>…`; `304:<path>` revalidates,
`identity:<path>` asks without Accept-Encoding; `BENCH_CHAIN=1` takes the chain instead of the
ready answers) loads the configuration's files where the Caddyfile says, so `bench/run.sh` runs it
in a container with the site and configuration volumes. For a profile, run one path with many
iterations under `perf record -e cpu-clock`.

## Releasing

1. Update `version` in Cargo.toml and the [changelog](../CHANGELOG.md).
2. `scripts/check.sh`, and `compat/run.sh` (both scenarios) with a release build.
3. Commit, tag `vX.Y.Z`, push the tag: CI builds and pushes the image (`:X.Y.Z` and `:latest`).
