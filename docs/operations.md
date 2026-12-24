# Operations

## Commands

```bash
webfast run --config /etc/webfast/Caddyfile   # serve (also accepted: --adapter caddyfile)
webfast validate --config Caddyfile           # parse, compile and load the files, then exit
webfast reload --config Caddyfile --pid 1234  # check the file, then SIGHUP the server (PID 1 in a container)
webfast run --config Caddyfile --envfile .env # KEY=VALUE lines for the {$…} placeholders
webfast healthcheck http://127.0.0.1:8080/healthz   # exit 0 for a 2xx answer (the image's HEALTHCHECK)
webfast --version
```

SIGTERM or SIGINT stop it gracefully: no new connections, open ones are asked to finish (HTTP/2
and HTTP/3: GOAWAY), WebSocket tunnels are closed with a Close frame (1001, going away: their
clients come back at once, to the next instance), and whatever is still open after
`grace_period` (30 s) is closed. The `shutting down` line of the server's log says how many
tunnels were open (`tunnels`), as the `configuration reloaded` line does.

## Reloading

SIGHUP reads the Caddyfile again and puts it in place without dropping a connection:

```bash
kill -HUP "$(pidof webfast)"
docker kill --signal HUP web
systemctl reload webfast          # recipes/systemd: validates first, then sends SIGHUP
```

What is replaced: each port's sites, `trusted_proxies`, `client_ip_headers` and `grace_period`,
whole. The certificates are read again, and the ready answers are worked out for the new sites,
before anything changes. A request under way always finishes with the configuration it started
with, and no connection is cut by a reload. What the connections already open get next is
`WEB_RELOAD`:

| `WEB_RELOAD`          | A connection open before the reload                                                           | New connections       | Per request                                         |
| --------------------- | --------------------------------------------------------------------------------------------- | --------------------- | --------------------------------------------------- |
| `immediate` (default) | its next request is answered by the new configuration                                         | the new configuration | one atomic read of the port's current configuration |
| `lazy`                | keeps the configuration it was accepted with for as long as it stays open, however long       | the new configuration | nothing: the connection holds its configuration     |
| `drain`               | as `lazy`, and is asked to close at a moment drawn at random within `WEB_RELOAD_DRAIN` (60 s) | the new configuration | nothing                                             |

- `immediate`: the new configuration is in force for every request from the moment the reload is
  done; a connection's trust (`trusted_proxies`) is worked out again on its next request.
- `lazy`: a reload never changes what a connection already open sees — its sites, headers,
  proxies, trusted proxies — until it closes: when the client closes it, when it has been idle for
  `timeouts { idle }` (5 min), or when the server stops. Only new connections get the new
  configuration. The old one stays in memory (its sites, ready answers, upstream connection pools)
  until the last connection that holds it closes; behind a proxy that keeps its connections open
  (nginx `keepalive`, a CDN) that can be hours, and requests through those connections keep the
  old configuration as long. The site files are the exception: they are served as they are now on
  every connection, as long as the new configuration still uses their root (the old
  configuration's ready answers are dropped when its files change, and those connections take the
  handler chain for them).
- `drain`: as `lazy`, but the old configuration lasts at most `WEB_RELOAD_DRAIN` (60 s) after the
  reload, plus 10 s for a request still under way (as when an idle connection is closed). Each
  connection the reload left on it draws its own moment in that window and is then closed
  gracefully: HTTP/1.1 after the response in progress (at once when idle), HTTP/2 and HTTP/3 with
  GOAWAY, after which the streams under way finish and a request the client had not sent yet goes
  on a new connection. So the clients reconnect spread over the window — 10 000 connections over
  60 s are about 170 new connections (and TLS handshakes) a second — rather than all at once, as
  when a server closes every connection on a reload. `WEB_RELOAD_DRAIN=0` closes them all at once.
- In every mode a TLS connection keeps the certificate it was opened with, and a WebSocket
  tunnel stays as it is (`drain` does not close tunnels: their clients would all reconnect; one
  that is a stream of an HTTP/2 connection keeps that connection open past its close). It stays
  on the upstream it was opened to for as long as it lives, unless the port's new configuration
  no longer names that upstream at all: the instance was taken out, and its tunnels are closed
  at once, with a Close frame, so that it can be stopped after the reload. `stream_close_delay` in its `reverse_proxy` closes the tunnels a reload left behind,
  each at its own moment within that delay and with a Close frame, so that their clients come
  back spread over it; `stream_timeout` bounds a tunnel's life whatever happens
  (docs/configuration.md, Upstreams).
- Site roots that stay are taken over as they are, not read again (with `WEB_FILES_WATCH` on they
  are looked at again at once, as at startup); new roots are loaded, and what all of them take
  must fit `WEB_MAX_MEMORY`.
- What only a restart can change is refused: other ports, TLS on or off on a port, `protocols`,
  `timeouts`, `strict_sni_host`, and the `WEB_*` variables, `WEB_RELOAD` among them (read at
  startup: the files they name are read again, the names are not). The `debug` option takes
  effect on a restart.
- The request checks' files — the JWT check's (`WEB_JWT_CONFIG`), the API firewall's
  (`WEB_API_FIREWALL_CONFIG`) and the signed bots' (`WEB_BOT_AUTH_CONFIG`) — are read again with the Caddyfile and taken with it, or not at
  all: one that does not load refuses the reload, the new Caddyfile is checked against the new
  files' bindings (a check bound to an upstream no `reverse_proxy` sends to is refused, as at
  startup), and the next request is checked by the new files once the reload went through. A
  request under way finishes with the check it began with; the new file's keys (`jwks_uri`) and
  specs (a `uri` or a path) are read as at startup. The query parameters a token may come in
  (`from_params`) are hidden from the request filter's log as read at startup until a restart
  (the reload says so when they changed).
- A module's own file (the request filter's, say) is read again by a reload; one that does not
  load keeps its running state and says so.
- A reload that fails — a syntax error, a root that is missing, a certificate that cannot be read,
  one of the above — changes nothing: the log says `configuration not reloaded; the running one
  stays` with the reason. A reload that succeeds says `configuration reloaded`.
- With `WEB_FILES_WATCH=off` a root is held in one buffer for the life of the process: a root that
  a reload drops keeps its memory until a restart.

## The Docker image

[`Dockerfile`](../Dockerfile) builds webfast with profile-guided optimisation (`--build-arg
WEBFAST_PGO=0` builds without it, in about half the time) as one static binary (musl) on an empty
image (`scratch`): no shell, no libc, no packages, about 25 MB. There is nothing to `docker exec`
into; to look inside a running container use `docker debug` or an ephemeral container
(`docker run --pid container:web …`). The roots for HTTPS fetches are built in.

| What          | Where                                                                                 |
| ------------- | ------------------------------------------------------------------------------------- |
| binary        | `/usr/local/bin/webfast`, the entry point; `CMD run --config /etc/webfast/Caddyfile`  |
| configuration | `/etc/webfast/Caddyfile` and `/etc/webfast/headers.caddy`: the sample, until replaced |
| site          | `/srv`, empty until a site is mounted or copied in                                    |
| data          | `/data`, a volume: the certificates obtained and the ACME account (`WEB_ACME_DIR`, `/data/acme`) |
| user          | 10002:10002, no capabilities needed (ports above 1024)                                |
| port          | 8080; add 80, 443/tcp and 443/udp when it terminates TLS itself (80 for the ACME challenge and the redirect) |
| health        | `webfast healthcheck http://127.0.0.1:8080/healthz` every 30 s                        |

The sample configuration sends every path that is not a file to `app:8787` and the event stream to
`stream:8800`; for a static site alone, mount a Caddyfile of your own:

```bash
docker run -d --name web -p 8080:8080 --read-only --cap-drop ALL \
  -v "$PWD/public:/srv:ro" -v "$PWD/Caddyfile:/etc/webfast/Caddyfile:ro" webfast
```

A site baked into an image of its own:

```dockerfile
FROM webfast
COPY --chown=10002:10002 public/ /srv/
COPY Caddyfile /etc/webfast/Caddyfile
```

## Behind a reverse proxy

The sample listens on plain HTTP and expects a proxy in front that terminates TLS and forwards the
original `Host` and `X-Forwarded-For` / `X-Forwarded-Proto`. List the proxies in `servers {
trusted_proxies static … }` (the sample trusts private ranges): only their `X-Forwarded-*` headers
are believed, and with `trusted_proxies_strict` the client is the right-most address that is not a
proxy (a client can write anything into the left-most). Requests from trusted proxies are not
limited per address. Publish the port only to the proxy: anyone who can reach it from a private
address may set `X-Forwarded-For`.

### The Caddy-compatible image

The same binary in the layout of the official `caddy` image (`Dockerfile`, target `caddy`; the
tags with `-caddy`: `ghcr.io/ops-pro/webfast:latest-caddy`, `0.1.14-caddy`, `sha-…-caddy`), so
that a Compose file or a `docker run` written for Caddy needs only its image changed:

| What          | Where                                                                                                   |
| ------------- | ------------------------------------------------------------------------------------------------------- |
| binary        | `/usr/bin/caddy`, the entry point; `CMD run --config /etc/caddy/Caddyfile --adapter caddyfile`        |
| configuration | `/etc/caddy/Caddyfile`: a static site from `/usr/share/caddy` on port 80, until replaced               |
| site          | `/usr/share/caddy`, with a welcome page until replaced                                                 |
| data, config  | `/data` (the certificates and the ACME account, `WEB_ACME_DIR=/data/acme`) and `/config`, volumes      |
| user          | 10002:10002; Docker 20.10 and later let it bind 80 and 443 (`net.ipv4.ip_unprivileged_port_start=0` in every container) — elsewhere add `--sysctl net.ipv4.ip_unprivileged_port_start=0` or `cap_add: [NET_BIND_SERVICE]` |
| ports         | 80, 443/tcp, 443/udp                                                                                    |
| commands      | `caddy run`, `validate`, `reload` (SIGHUP to the server; `--pid` outside a container), `version`; `--config`, `--adapter caddyfile`, `--envfile`, `--watch` (a note: files are watched anyway) |

```bash
docker run -d --name web -p 80:80 -p 443:443 -p 443:443/udp \
  -v "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$PWD/public:/usr/share/caddy:ro" \
  -v caddy_data:/data -v caddy_config:/config ghcr.io/ops-pro/webfast:latest-caddy
docker exec web caddy reload --config /etc/caddy/Caddyfile
```

What differs from the image it replaces: no admin API (port 2019 is not there; `caddy reload`
works, `caddy adapt` and the API do not), no shell (`docker exec … sh` fails; `docker debug` or an
ephemeral container instead), a Caddyfile outside the subset stops the start with the file and
line (`docker run --rm -v "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro" …:latest-caddy caddy validate
--config /etc/caddy/Caddyfile` says so before anything is replaced), `LOG_LEVEL` and the `WEB_*`
variables as for the other image. The access log is JSON on stdout as Caddy's is.

### The full images

The images and binaries above are built with the default cargo features. The `-full` builds add
every module that is not a default — today the OWASP CRS in the request filter (`ngfw-crs`,
[docs/ngfw-crs.md](https://github.com/ops-pro/webfast-modules/blob/main/docs/ngfw-crs.md)):

| Build                  | Tags                                                 | Binary in the release            |
| ---------------------- | ---------------------------------------------------- | -------------------------------- |
| webfast                | `latest`, `<version>`, `sha-…`                       | `webfast-<version>-<target>`     |
| Caddy-compatible       | `latest-caddy`, `<version>-caddy`, `sha-…-caddy`     |                                  |
| full                   | `latest-full`, `<version>-full`, `sha-…-full`        | `webfast-full-<version>-<target>` |
| full, Caddy-compatible | `latest-full-caddy`, `<version>-full-caddy`, `sha-…-full-caddy` |                       |

The layouts are the same as without `-full`. One difference in behaviour: with the CRS built in,
the request filter (on when `WEB_NGFW_CONFIG` names its file) runs the CRS, and its own built-in
rule sets are off but `cve` unless `rules.builtin` in its file names them — the same file filters
differently on the two images; `engines: { crs: false }` in the file turns the CRS off. Locally: `docker build --build-arg WEBFAST_FEATURES=ngfw-crs .`
(`--target caddy` for the Caddy layout, `--target binary --output type=local,dest=out` for the
binary alone).

## TLS and HTTP/3

Give a site host names and `tls <cert.pem> <key.pem>`, and publish 443/tcp and 443/udp:

```caddyfile
example.com, www.example.com {
	tls /certs/fullchain.pem /certs/privkey.pem
	root * /srv
	file_server
}
```

- rustls on aws-lc-rs: TLS 1.3 and 1.2, the post-quantum key exchange X25519MLKEM768 preferred,
  ML-DSA certificates accepted; the certificate is chosen by SNI. A site may list several (`tls`
  repeated, an ECDSA and an RSA certificate, say): a handshake gets the first, in Caddyfile order,
  that the client can verify, as Caddy chooses.
- Certificate compression (RFC 8879, brotli and zlib) for the clients that offer it: each chain is
  compressed once and kept.
- `WEB_TLS_STRICT_SNI=on`: a handshake without SNI, or for a name no site names exactly or by a
  wildcard, gets no certificate and ends with an alert, as Cloudflare does; a scan of the address
  learns nothing of the sites.
- A request whose Host is served with another certificate than the one the connection was opened
  for (by its SNI) gets `421 Misdirected Request` (RFC 9110 §15.5.20), and the client asks again
  on a connection of its own; a browser that coalesced HTTP/2 connections for names of one
  certificate is answered as before. `servers { strict_sni_host insecure_off }` turns it off.
- The PEM files are looked at every minute and re-read when they change (renewals); there is no
  ACME client — certbot, lego or acme.sh write the files.
- HTTP/2 over TLS; HTTP/3 (QUIC) on the same port number over UDP, advertised with `Alt-Svc`.
- Versions, suites and curves: TLS 1.3 and 1.2; in TLS 1.2 only ECDHE with AES-GCM or
  ChaCha20-Poly1305 (rustls has no CBC suite, no RSA key exchange, no renegotiation and no
  TLS 1.1 or older); the groups X25519MLKEM768, secp384r1, X25519 and secp256r1. A site that
  must take less says so in its `tls` block — `protocols tls1.3`, `ciphers …`, `curves …`, as
  in Caddy (docs/configuration.md, TLS versions, cipher suites and curves).
- Client certificates (`client_auth`, docs/configuration.md): asked for per site, over TCP only;
  such a site resumes no session and has no HTTP/3.
- Resumption: TLS 1.3 session tickets and a cache of 16 384 sessions. The ticket keys live in the
  process: after a restart, or on another replica, a full handshake. With
  `WEB_TLS_TICKET_SEED` (or `WEB_TLS_TICKET_SEED_FILE`, a file that holds it, such as a mounted
  Kubernetes secret), a secret of at least 32 bytes, the keys are made from it instead: every
  replica given the same seed opens the tickets of the others, with nothing shared between them
  at run time, and so does the process after a restart. The keys roll every 6 hours by the wall
  clock (a ticket opens for 6 to 12 hours; clocks a little apart are allowed for). Make the seed
  with `openssl rand -base64 48` and keep it as a private key: whoever holds it can open the
  tickets, and so resume a session as its client (TLS 1.3 resumption still makes a fresh key
  exchange, so recorded traffic stays protected; TLS 1.2 resumption has none). Changing the seed
  ends resumption with the old tickets. HTTP/3 keeps tickets of the process (single-use, for
  0-RTT replay protection).
- HTTP/3 0-RTT: a resumed client sends its first request with the handshake. Early requests are
  answered only for GET, HEAD and OPTIONS, which change nothing if replayed, and reach the
  handlers with `Early-Data: 1`; anything else gets `425 Too Early` and the browser sends it again
  after the handshake (RFC 8470). TCP takes no early data.

## The host

The listening sockets are tuned (Linux; an option the system refuses stays at its default, with a
warning at startup): BBR congestion control (`WEB_TCP_CONGESTION`), `TCP_NOTSENT_LOWAT` 16 KiB (so
HTTP/2 can send an urgent stream before a long one), `TCP_DEFER_ACCEPT`, `TCP_USER_TIMEOUT` =
`WEB_STALL_TIMEOUT` and keepalive probes (dead peers are dropped by the kernel), a listen backlog
of 4096, and 4 MiB UDP buffers for HTTP/3. With `timeouts { write_idle }` the kernel's timeout is
that. For all of them to take effect:

```bash
# BBR: the module, and allowed for unprivileged containers (or made the host's default)
modprobe tcp_bbr
sysctl -w net.ipv4.tcp_allowed_congestion_control="reno cubic bbr"
# or: sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr
# UDP buffers for HTTP/3
sysctl -w net.core.rmem_max=4194304 net.core.wmem_max=4194304
```

Per container (Docker `--sysctl` or compose `sysctls:`): `net.ipv4.tcp_slow_start_after_idle=0` (a
keep-alive connection keeps its congestion window across pauses, so the next page does not start
slowly) and `net.core.somaxconn=4096`.

Open files. Every connection is a file to the kernel, and so is its request at an upstream; a
process that has reached its limit of them (`RLIMIT_NOFILE`) fails every `accept`, for all clients
alike, long before `WEB_MAX_CONNECTIONS` refuses the one too many. The limit has two values: the
soft one, 1024 under systemd and in most shells, and the hard one the process may raise it to
(524 288 under systemd, about a million in Docker). At startup the server raises the soft value
to the hard one (Linux; Go's runtime does the same for Caddy), and warns when that is still less
than two files for each connection of `WEB_MAX_CONNECTIONS` on each port and 256 besides — 65 792
with the defaults and two ports. Then raise the hard limit (`LimitNOFILE=` in the unit, `--ulimit
nofile=` or compose `ulimits:` for a container) or lower `WEB_MAX_CONNECTIONS`.

Restarts without a gap: the listening sockets use SO_REUSEPORT, so a new process can bind the port
while the old one drains its connections.

## Workers

`WEB_WORKERS` (default: one per CPU the process may use; a container's `cpus` limit or CPU set
counts) sets the listening sockets per port, so the threads that serve the connections. Each has
its own runtime and epoll, and a connection stays on the thread that accepted it. Flat out, one
worker is at most one core. Under light load fewer cost less: connections are spread over all
workers, and a thread that gets a request only every few milliseconds finds its CPU caches cold —
at 1000 requests/s on 8 CPUs a request cost 69 µs of CPU with 8 workers, 57–58 with 2 and 49 with
1. A small site with little traffic does well with 1–2. One HTTP/2 connection carrying many
clients (a CDN in front) is served by one core.

Next to the connection threads runs one shared multi-threaded runtime: the signals and reloads,
the certificate and key refreshes, and HTTP/3, whose connections quinn drives there. With a runtime
per core (`WEB_RUNTIME=per-core`, the default on Unix) and HTTP/3 off on every port, it gets at
most 4 threads rather than one per CPU, which would only sleep; with HTTP/3 on, or
`WEB_RUNTIME=shared`, it has `WEB_WORKERS` threads (one per CPU by default).

## Files and memory

The site roots are read at startup on every CPU and held in memory, at most `WEB_MAX_MEMORY` over
all of them. Text files of up to 1 MiB are kept as LZ4 blocks when that saves at least
`WEB_LZ4_MIN_SAVING` percent; only a response that sends their bytes as they are (a client without
Accept-Encoding, a range) decompresses them — about 10 µs for a 30–80 KB page. Browsers get the
precompressed siblings, which stay as they are.

Changed files are picked up while the server runs (`WEB_FILES_WATCH=auto`):

- on a local filesystem (ext4, xfs, btrfs, zfs, overlay, tmpfs, …) a watch per directory, nothing
  done until an event comes; after a burst (200 ms without events, at most 2 s) the root is looked
  at again;
- on NFS, SMB, FUSE or 9p (WSL's `/mnt/*`, Docker Desktop's bind mounts), where changes made by
  another system raise no event, the root is looked at every `WEB_FILES_POLL` (30 s);
- a look compares each file's size, modification time, inode and status-change time with what was
  read and reads only what differs; the snapshot of the site is replaced whole, a request keeps the
  one it found;
- files that changed while being read are looked at again half a second later; new directories are
  watched at once; a root that is a symlink is followed when it is switched;
- a change that would not fit `WEB_MAX_MEMORY` is not taken (the log says so).

A changed page is served about 0.6 s after it was written. Each new version of a file keeps about
30 bytes (its ETag and length) for the life of the process. `WEB_FILES_WATCH=off` keeps the files as
loaded and holds them in one buffer, with a little less memory (2–3 MiB).

A file larger than `WEB_MAX_FILE_IN_MEMORY` (16 MiB) — a video, an archive, a disk image — is not
read at startup and takes nothing of `WEB_MAX_MEMORY`: only that it exists is recorded. Each
response opens it and streams it, 64 KiB at a time read on the blocking pool while the previous
piece is sent; its ETag and length come from the file as it is at that moment (size and
modification time), so a file replaced on disk is answered right even before a rescan, and one
that is gone gets a 404. Conditional requests and one range are answered as for files in memory
(resuming a download, seeking in a video); a request for several ranges gets the whole file.
Precompressed siblings work alike, each from memory or disk by its own size. These files have no
ready answers. Measured (docs/performance.md): about 0.5 GB/s per download from the page cache,
and 1–2 MB of memory per download under way.

### The proxy cache

`cache` (docs/configuration.md, Proxy cache) holds proxied answers in memory besides the site
files: at most `WEB_PROXY_CACHE_MEMORY` (64 MiB), every encoding of an answer counted, and the
request it is asked again by. Its background thread (`web-cache`) compresses at the highest
levels, so a stored answer costs CPU once, there and not on the connections' threads — once
also when the same content comes again, which keeps the bodies it has; a full queue of answers
to store (64) drops the newest, logged once a minute.

### Compressed variants

A compressible file (text, scripts, styles, SVG, JSON, fonts: `encode`'s list) of 512 bytes to
8 MiB that `file_server { precompressed … }` finds no `.br`, `.zst` or `.gz` sibling for gets one
made when it is asked for (cargo feature `compress-files`). The first requests are answered as
before — by `encode` on the fly, or as the file is — and queue the file for a background thread
(`webfast-compress`, at a lower priority), which compresses it at the encoding's highest level.
From then on the variant is answered like a sibling: an ETag of its own, 304s and ranges, ready
answers (worked out again for the sites reading the file, at most every 2 s). Nothing is
compressed at startup or after a rescan: only what clients ask for.

- `WEB_COMPRESSED_FILES_MEMORY` (64 MiB; `off`: no variants) bounds what they take, apart from
  `WEB_MAX_MEMORY`: the files are needed, the variants are not. Past it, the variants not asked for
  since the eviction last passed go first (CLOCK), and are made again when asked for.
- A variant goes with its file (changed, removed, a root a reload dropped), within a minute. Its
  memory is free once the ready answers holding it are worked out again and the responses sending
  it have ended.
- A variant is kept only when it saves at least a tenth; one that does not is not tried again.
  A full queue (256 files) takes nothing more: a later request asks again.
- Once a minute, when anything happened: `compressed variants of the site files` (variants,
  memory, made, evicted, not queued).
- A file named by its hash and served `immutable` keeps, in a browser that got it first, the
  `encode` version until it expires there; the next browsers get the variant.

## Logs

The server's own log is JSON lines on stderr (`LOG_LEVEL`). At startup it says what was loaded and
what it cost — per root `site files loaded` (files, bytes, bytes in memory, files in LZ4, ms) and
`watching the site files` (`inotify` with the directories watched, or `poll` with the interval and
why), per site `ready answers for the site's files` (paths, distinct answers, their memory, ms; or
why there are none) — and then one summary:

```json
{
  "message": "started",
  "ports": 1,
  "files": 1000,
  "files_mib": 30.0,
  "files_in_memory_mib": 19.0,
  "lz4_files": 250,
  "ready_paths": 300,
  "ready_answers": 1050,
  "ready_mib": 3.8,
  "ready_ms": 51,
  "resident_mib": 48.5,
  "startup_ms": 141
}
```

A line that a failing upstream would repeat for every request (`upstream request failed`, `no
upstream is available`) is written at most once a second, with `not_logged`: how many it stands
for.

Later, per change: `site files changed` (added, changed, removed, ms) and `ready answers worked out
again`. `webfast validate` prints the same for the files: `valid configuration: 1 port(s), 1
site(s), 1000 files (30 MiB; 19 MiB in memory, 250 in LZ4), loaded in 92 ms`.

Access logs go where a site's `log` block says (`stdout`, `stderr`, `discard`), one line per request
when its response has been sent: JSON in Caddy's shape (`logger: http.log.access`, `msg: handled
request`) or a console line. Request headers are not logged (they carry cookies). Lines are written
in batches (`WEB_LOG_FLUSH_MS`); a full queue drops lines instead of slowing requests, and says how
many.

The request checks (docs/configuration.md, Request checks) and the modules that check requests
write what they refuse, and what `log_only` lets through, to event logs of their own: JSON lines in
a file, which logrotate may move, or the server's log.

## Limits

What keeps one client from holding the server. The kinds of attack these belong to, with what
the server does not do about each, are in docs/security.md.

| Threat                                                | Limit                                                                                                                                                             |
| ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Many requests from one client (a login form, an API)  | `rate_limit` zones (docs/configuration.md, Rate limits): 429 with `Retry-After`, the zone's count logged once per `sweep_interval`                                |
| Scanners, probes, injection payloads, bad uploads     | the request filter of [webfast-modules](https://github.com/ops-pro/webfast-modules), when the binary is built with it: refused before the routes (403, 404 or the connection closed), a client that keeps at it banned for a while |
| One client holding the application with slow requests | `WEB_MAX_UPSTREAM_REQUESTS_PER_IP` (256; behind a trusted proxy, per client it names): more requests at the upstreams at once are refused with 429                |
| Many connections (one address, or many)               | `WEB_MAX_CONNECTIONS_PER_IP` (256; an IPv6 /64 is one address; trusted proxies exempt) and `WEB_MAX_CONNECTIONS` (16 384), TCP and QUIC together: refused at once |
| A port filled by a few addresses                      | past half of `WEB_MAX_CONNECTIONS` an address may hold less than its 256: that, scaled by what is left of the other half, and 4 at least while a place is free. Those that hold the most are refused first: 64 addresses at their limit stop at two thirds of the port, nine places of ten take 288 addresses, the last one 4096. Nothing to set; a per-address limit of 0, or of half the port and more, is left as it is |
| Connections made and dropped in a loop                | `WEB_MAX_NEW_CONNECTIONS_PER_IP` (off; `20`, say): so many new connections of an address in one second, TCP and QUIC, the rest refused before the TLS handshake. Off by default, as everywhere: many clients behind one address (an office, a carrier's NAT) and a load test from one machine make connections fast too |
| More connections than the process may have files      | the soft limit of open files (`RLIMIT_NOFILE`) is raised to the hard one at startup (Linux), and a warning says when that is under two files for each connection of `WEB_MAX_CONNECTIONS` on each port (The host) |
| Slowloris: headers sent byte by byte                  | `timeouts { read_header }` (30 s) for the whole header block, counted from the connection's start and, on HTTP/1.1, from the end of each response for the next request's; the TLS handshake gets 10 s, over TCP and over QUIC |
| Connections opened and left silent                    | every protocol must send its first request within `read_header` of the connection's start                                                                         |
| Idle keep-alive connections                           | `timeouts { idle }` (5 min, Caddy's default) with no request in progress: graceful close (GOAWAY); one that has not finished 10 s later is cut. On HTTP/1.1 the shorter of `idle` and `read_header` applies between requests (the next head is due within `read_header`) |
| Slow reader: a response the client stops taking       | `WEB_STALL_TIMEOUT` (30 s; `timeouts { write_idle }`) with the socket accepting nothing (HTTP/3: the stream) cuts the connection; a slow but moving download is fine |
| Slow reader: a response taken a little at a time      | off by default, as in Caddy: `timeouts { write_idle <duration> <min_rate> }` is the least rate a client must keep (the waits for it together: the duration and the time its bytes take at that rate), `timeouts { write }` the time a response has whole. Past either the connection is cut (HTTP/1.1) or the stream reset (docs/configuration.md, Timeouts) |
| HTTP/2 slow read: a stream the client gives no window | flow control stops the response while the socket stays free, so the stream's own bytes are the measure: none of them gone out for `WEB_STALL_TIMEOUT` with a frame waiting, and the stream is reset (CANCEL), its request to the upstream let go; the connection and its other streams go on |
| Slow sender: a request body the client stops sending  | `WEB_STALL_TIMEOUT` (`timeouts { read_body_idle }`) with no body data arriving ends the body; the proxy answers 408 and the upstream connection is freed          |
| Slow sender: a request body that trickles             | off by default, as in Caddy: `timeouts { read_body_idle <duration> <min_rate> }` and `timeouts { read_body }`, the same two measures for a body; 408                |
| Large request bodies                                  | `request_body { max_size }` (as Caddy's): a Content-Length over it gets 413 before the upstream is called; a body that grows past it ends there, 413              |
| A Host that names no host (`..`, `a/b`, `user@x`)     | 400 before the routes, the connection closed (HTTP/1.1); also two Hosts, or a Host and an `:authority` (or absolute target) for different hosts — the authority is the one used |
| A connection opened for one site, asking another      | TLS: a Host served with another certificate than the connection's gets 421 (`strict_sni_host`)                                                                    |
| Hung upstream (headers never come)                    | `reverse_proxy` `response_header_timeout`, 60 s by default (Caddy: none; `0` restores that): 504                                                                  |
| Upstream that takes the connection and says nothing  | a TLS handshake with an upstream has 10 s (`tls_timeout`; Caddy: no limit): the requests that waited for that connection get 502 then, not after `response_header_timeout` |
| Upstream that stops in the middle of a response      | `reverse_proxy` `transport http { read_timeout }` ends the response and closes the connection; unset by default, as in Caddy (a stream of events may be silent). An upstream that vanished is found by TCP keepalive probes after about 90 s |
| Connections to upstreams nobody uses                  | closed when they have waited `keepalive` (2 minutes), with or without a next request |
| Upstream down (connection refused or timed out, 5xx)  | without any setting, three connections in a row that cannot be made mark the server down: the others take its requests, with none left the answer is 503 at once, and one request at a time tries it until one is answered; `fail_duration` / `max_fails` count statuses and late answers too; `lb_retries` tries a request without a body at another, `lb_try_duration` waits for a server that restarts (docs/configuration.md, A server that is down) |
| Range header asking for thousands of parts            | more than 64 ranges, or overlapping ones, are ignored and the whole file is sent (200), as Go does for ranges adding up to more than the file                     |
| Redirect targets built from the path                  | `redir` and the canonical trailing-slash redirect turn a leading `//host` or `/\host` into `/host`, so no path can send a browser off the site                    |
| Headers an upstream trusts for the client's identity  | `X-Real-IP`, `CF-Connecting-IP`, `CF-IPCountry`, `Forwarded`, … are dropped unless the peer is a trusted proxy                                                    |
| The same, spelled with `_` or `.` (`X_Real_IP`)       | dropped from every peer, with the look-alikes of `X-Forwarded-*` and of the JWT claim headers: PHP, CGI, WSGI and Rack read them as the real ones (`HTTP_X_REAL_IP`) |
| Large request headers (giant cookies, tokens)         | over `max_header_size` (16 KiB by default, as Caddy; each field counted as its name, value and 32 bytes): 431 on HTTP/1.1, HTTP/2 and HTTP/3 alike |
| HTTP/3 headers of any size (h3 buffers a frame whole) | frames other than DATA over 64 KiB (or `max_header_size`, if larger) end the stream (`H3_EXCESSIVE_LOAD`), also on the control and QPACK streams; `SETTINGS_MAX_FIELD_SECTION_SIZE` is `max_header_size` |
| QUIC handshake floods from spoofed addresses          | with 64 handshakes under way, unproven addresses get a Retry first; at most 4096 handshakes queued, 32 MB of their packets                                        |
| An HTTP/3 request framed two ways                     | a Content-Length that is not one number, or not the body's, and `Connection`, `Transfer-Encoding`, `Upgrade`, `Keep-Alive` or a `TE` other than `trailers`: 400, or the body fails where it differs, so no upstream is given a length the body does not have |
| `Upgrade: h2c` through the proxy                      | never tunnelled (a tunnel to an upstream's HTTP/2 would pass every route and check), and `HTTP2-Settings` is not forwarded                                         |
| A `Connection` header naming a header the server sets | the headers it names are removed as the request comes in, before a check or `request_header` sets one of that name; `header_up` to a value no header can hold removes the header |
| HTTP/2 Rapid Reset, CONTINUATION flood, MadeYouReset  | h2 0.4.20 or later; 250 streams per connection, headers up to `max_header_size`. Resets that come after the request went on (h2 counts only those before): a connection that takes back half of its requests, 250 at the least, each within a second of asking and before any response, is closed (GOAWAY), and cut after 250 more — Envoy's rule for premature resets |
| A file that one request would make the server unpack  | LZ4 only for files of up to 1 MiB, so `Range: bytes=0-0` decompresses at most that                                                                                |
| Several ranges of a large file, asked for and not read | a multipart answer is sent from the file's own bytes in memory: a request holds the lines between the parts, no copy of the file                                  |
| A large body for `encode` to compress                 | 64 KiB at a turn, the thread serving its other connections between two parts; up to 1 MiB of known length is compressed whole, on the blocking pool               |
| `Available-Dictionary` naming any file of the site    | deltas only on a site that sets `Use-As-Dictionary`, made by one thread at a lower priority, once per file and dictionary; no request waits for one               |
| Responses over a shared HTTP/2 upstream connection that their clients do not read | each holds 2 MiB at the proxy, and the connection takes 1 GiB of them. It carries 250 requests at the most (the next go on another connection), so its other requests do not wait |
| A `Connection` header naming thousands of fields      | one lookup for each name (40 ns): the largest head `max_header_size` lets in by default costs about 0.2 ms                                                         |
| Requests made to empty `cache`, or to fill or busy it | a POST or DELETE drops a stored answer only when the upstream took it (2xx, 3xx); a GET with a body is not kept; an entry counts the request it was asked with; an answer fetched again unchanged (`no-cache`) is not compressed again, and `mode bypass_request` keeps such requests from the upstream too |
| WebSocket tunnels held open                           | a tunnel keeps its connection's place, so the connection limits count it (on an HTTP/2 stream it takes a place of its own: 429 or 503 when there is none); the idle timeout ends with the handshake (a quiet socket is a live one); keepalive probes find a client or an upstream that vanished after about 90 s; `stream_timeout` bounds its life |
