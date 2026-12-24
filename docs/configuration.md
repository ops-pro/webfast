# Configuration

webfast reads a Caddyfile — a strict subset of Caddy's: what it accepts, Caddy reads the same way,
so a site can move between the two, and [`compat/`](../compat) checks that both answer ~80 kinds of
request alike. Anything outside the subset — an unknown directive, option, matcher or placeholder —
stops the server at startup with the file and line, instead of being ignored.

[`sample/Caddyfile`](../sample/Caddyfile) is a complete example: a static site with precompressed
siblings, an application behind it for the dynamic paths, and an event-streaming service. The
Docker image starts with it.

## The subset

| Kind           | Supported                                                                                                                                                                                                                                                                                                                                      |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Syntax         | blocks, quotes and backticks, comments, `\` line continuation, `{$ENV}` / `{$ENV:default}`, snippets `(name)`, `import <snippet>` / `import <file or glob>`                                                                                                                                                                                    |
| Global options | `auto_https off|disable_redirects|disable_certs`, `email`, `acme_ca`, `acme_ca_root` (Automatic certificates), `admin off`, `http_port`, `https_port`, `grace_period`, `debug`, `order`, `servers [:port] { trusted_proxies static …, trusted_proxies_strict, client_ip_headers, protocols, strict_sni_host [on|insecure_off], timeouts { read_header, read_body, read_body_idle, write, write_idle, idle }` (Timeouts), `max_header_size <size> }`, `cache { … }` (Proxy cache), `log_policy { … }` (Log privacy)                                                                           |
| Site           | addresses `:port`, `host`, `host:port`, `http://…`, `https://…` (several per block); `tls <cert> <key>` (repeatable: several certificates, each client gets one it can verify), `tls <email>`, or no `tls` at all: the certificate is obtained (Automatic certificates); each with or without a block of `protocols`, `ciphers`, `curves` (TLS versions, cipher suites and curves) and `client_auth { … }` (Client certificates); `log { output stdout\|stderr\|discard; format json\|console; privacy { … } }` (Log privacy); `handle_errors [<status codes>] { … }`                                                                                                                                |
| Directives     | `root`, `header` (set, `+`add, `-`delete incl. `-Prefix*`, `?`default, `defer`), `request_header`, `request_body { max_size }`, `redir` (3xx, `permanent`, `temporary`, `html`), `rewrite`, `try_files`, `encode`, `route`, `handle`, `handle_path`, `error`, `respond`, `reverse_proxy`, `file_server`, `rate_limit` (Rate limits), `cache` (Proxy cache)                  |
| Matchers       | `path`, `path_regexp`, `file` (`root`, `try_files`, `try_policy first_exist`), `not`, `host`, `method`, `header`, `client_ip`, `remote_ip`, `protocol`, `vars`, `vars_regexp` (on a placeholder); inline `*`, `/path`, `@name`                                                                                                                                                           |
| reverse_proxy  | upstreams by address or name (resolved at start, refreshed at their TTL), `to`, every `lb_policy` (`random`, `random_choose`, `first`, `round_robin`, `weighted_round_robin`, `least_conn`, `ip_hash`, `client_ip_hash`, `uri_hash`, `query`, `header`, `cookie`), `lb_retries`, `lb_try_duration`, `lb_try_interval`, passive health (`fail_duration`, `max_fails`, `unhealthy_status`, `unhealthy_latency`, `unhealthy_request_count`), active health checks (`health_uri`, `health_port`, `health_interval`, `health_timeout`, `health_passes`, `health_fails`, `health_method`, `health_request_body`, `health_headers`, `health_status`, `health_body`), `flush_interval`, `header_up`, `header_down`, `transport http { dial_timeout, response_header_timeout, keepalive, resolvers, versions, tls, tls_server_name, tls_trusted_ca_certs, tls_trust_pool file, tls_client_auth, tls_insecure_skip_verify, tls_except_ports, tls_timeout }`, `https://` and `h2c://` upstreams, HTTP/2 and HTTP/3 to them (Upstreams) |
| file_server    | `root`, `index`, `hide`, `precompressed`, `pass_thru`, `disable_canonical_uris`                                                                                                                                                                                                                                                                |
| Placeholders   | `{path}`, `{dir}`, `{file}`, `{query}`, `{uri}`, `{host}`, `{hostport}`, `{method}`, `{scheme}`, `{remote_host}`, `{remote_port}`, `{client_ip}`, `{header.*}`, `{re.<name>.<group>}`, `{file_match.*}`, `{env.*}`, `{err.status_code}`, `{err.status_text}`, `{err.message}` and their `http.*` long forms; `{http.rate_limit.exceeded.name}`; `{http.request.id}` (Log privacy); `{tls_client_*}` and `{http.request.tls.client.*}` (Client certificates) |

Semantics follow Caddy: the directive order and path-specificity sorting outside `route`, mutually
exclusive `handle` blocks, deferred `header` operations, `try_files` matching directories only for
patterns ending in `/`, canonical trailing slashes, the empty 200 at the end of a chain. Sites are
chosen by host: exact names first, then wildcards, then the catch-all; a host no site serves gets
an empty 200, as in Caddy.

Files are served from memory, so a site that uses `file_server` or the `file` matcher needs an
explicit `root * <dir>` (the files are loaded from it at startup).

`reverse_proxy` passes WebSocket (any `Connection: upgrade` request over HTTP/1.1) with nothing to
configure: the handshake goes to the upstream with the same `header_up` and forwarded headers as
any request — and, as a request without a body, to another upstream when the connection fails
(`lb_retries`, `lb_try_duration`) — and when the upstream answers 101 the two connections are
joined and copied both ways until either side closes. Any other answer reaches the client as it
is; a 101 that switches to another protocol than the one asked for, or names none, is refused
with 502. An upgrade to `h2c` is never passed on: the upstream gets the request without it (a
tunnel to its HTTP/2 would carry requests past every route and check).

Over HTTP/2 a browser opens a WebSocket as a stream of the connection it already has (RFC 8441;
Chrome and Firefox do), so a page's sockets cost no connection and no TLS handshake of their
own. The server turns that request — a CONNECT with `:protocol: websocket` — into the HTTP/1.1
handshake it stands for (a GET with `Connection: Upgrade`, `Upgrade: websocket` and a key of the
server's own), so the matchers (`header Upgrade websocket`), the request checks, the modules and
the upstream see one handshake whichever way it came. The switch is answered 200, as HTTP/2 says
it; a path that answers 2xx without switching (a file, a `respond`, an upstream that took the
handshake for a plain GET) is answered 501, as is a CONNECT for another protocol.
`WEB_H2_WEBSOCKET=off` stops offering it, and every WebSocket comes over HTTP/1.1 again (keep
`h1` in `protocols` either way: other clients need it).

Over HTTP/3 it is the same (RFC 9220): the offer in the connection's settings, the same CONNECT
on a request stream, the same handshake made of it, 200 for the switch and 501 for what did not
switch — and the stream is the tunnel, its end the tunnel's close (the client's side ended
when the upstream closed; five seconds for the client to end its own, then it is told to stop).
No browser opens WebSocket over HTTP/3 so far; a client that does is served. A QUIC connection
on which nothing is received for 30 s is closed, and a WebSocket may be quiet for longer: while
a tunnel is quiet the server keeps its connection alive itself, every 10 s, with a stream of a
type HTTP/3 reserves to be ignored (nothing is put in the tunnel's own bytes; QUIC's PING the
library sends for every connection or for none). `WEB_H2_WEBSOCKET=off` takes this offer away
too.

A tunnel is one connection of the limits whichever way it was opened. Over HTTP/1.1 it keeps the
place of the connection it took; on an HTTP/2 or HTTP/3 stream it takes a place of its own next to its
connection's, counted for the same client address, and gives it back when it closes. So
`WEB_MAX_CONNECTIONS` and `WEB_MAX_CONNECTIONS_PER_IP` bound a client's tunnels the same either
way: a handshake on a stream that finds no place is answered 429 (the address's limit) or 503
(the server's) before any upstream is asked. Per upstream address, `unhealthy_request_count`
counts a tunnel until it closes, with the requests under way (Upstreams). There is no directive
for tunnels alone: as with nginx's `limit_conn`, a tunnel is counted by the limit on connections.

A browser opens a WebSocket to a site from any page, and sends the site's cookies with the
handshake: a page of another site can talk to the application as the visitor (cross-site
WebSocket hijacking) unless the handshake's `Origin`, which no page can set, is checked — by the
application, or here, before it:

```caddyfile
@foreign {
	header Upgrade *
	header Origin *
	not header Origin https://app.example.com https://www.example.com
}
respond @foreign 403
reverse_proxy app:8080
```

The same matcher holds for a WebSocket opened over HTTP/2 or HTTP/3. A client that sends no `Origin` is no
browser on someone else's page and passes; without the `header Origin *` line it is refused too.
recipes/websocket is this site whole, with `stream_timeout` and `stream_close_delay`.

The server ends a tunnel itself when it stops, when `stream_timeout` runs out, and after a reload
— every tunnel when `stream_close_delay` is set, otherwise those whose upstream the new
configuration no longer names (Upstreams). It then says so in WebSocket's own words: a Close
frame with the status 1001 (going away) to the client and to the upstream, after which a client
library reconnects at once instead of treating the end as a failure. The frame is written only
between two frames — the server follows the frame headers for this, and reads nothing of what
they carry; a side that is in the middle of a frame is just closed. Another protocol than
WebSocket is only closed.

With `log`, a tunnel leaves two lines in the access log: the handshake's, as any request's, when
it is answered (101; 200 over HTTP/2 and HTTP/3, where the method is `CONNECT`), and a second one when the
tunnel closes — `"msg":"closed tunnel"`, the same `request`, with `duration` the tunnel's whole
life, `bytes_read` what the client sent, `size` what was sent to it, and `closed_by`: `client` or
`upstream` (whose Close frame came first, or whose connection ended first), `stop`, `reload`,
`upstream_removed` or `stream_timeout`. A `console` line ends with ` tunnel closed_by=… bytes_read=…`.

`respond 103` sends Early Hints, as in Caddy: the headers set so far (`header Link …`) go out as
an interim response and the chain goes on, so a browser starts loading the page's styles and
scripts while the application behind `reverse_proxy` is still working on the page:

```caddyfile
@pages not path /api/* /assets/*
header @pages Link "</assets/app.css>; rel=preload; as=style"
respond @pages 103
reverse_proxy app:8080
```

Early Hints go out over HTTP/3. Over HTTP/1.1 and HTTP/2 hyper sends no interim responses, so
there the same headers come only with the final response (where browsers use them too).

### Compression dictionaries

A browser that has an earlier version of a script or stylesheet can get the new one as a delta to
it (RFC 9842, Compression Dictionary Transport; Chrome and Edge 130 and later): after a deploy a
returning visitor downloads kilobytes instead of the whole bundle. Mark what may serve as a
dictionary with a header — the pattern names the URLs it is a dictionary for:

```caddyfile
header /assets/*.js Use-As-Dictionary "match=\"/assets/app-*.js\""
header /assets/*.css Use-As-Dictionary "match=\"/assets/app-*.css\""
```

A browser that stored `/assets/app-1a2b.js` with that header asks for `/assets/app-3c4d.js` with
`Available-Dictionary` (the old file's SHA-256) and `dcz` in `Accept-Encoding`; webfast answers
with the new file compressed by Zstandard against the old one (`Content-Encoding: dcz`, `Vary:
Accept-Encoding, Available-Dictionary`), when it is smaller than the best other answer.

- The dictionary must be a file webfast has: one of the site's files now, or a version it
  replaced since it started (a deploy that rewrote or removed it: the last 16 MiB per root of
  scripts, styles, pages and data are kept). Hidden files are not used.
- Only on a site whose configuration sets `Use-As-Dictionary` with `header`, anywhere in its
  block: a browser holds a file as a dictionary only when it came with that header, so on any
  other site `Available-Dictionary` is not looked at.
- A delta is made in the background, by one thread at a lower priority (`webfast-delta`), one
  at a time (Zstandard level 19, 15 for a file over 1 MiB: about a second of a processor for a
  megabyte), once per file and dictionary. The requests that come before it is ready get the
  usual answer — after a deploy, the first for a file, and those of the next second or so. At
  most 32 MiB of deltas are kept, those not asked for going first; a pair that gains nothing (a
  delta no smaller than the file, or over 4 MiB) is remembered and not worked out again. Files
  and dictionaries of up to 32 MiB.
- Only for requests that read their answer themselves: same-origin, or a navigation (RFC 9842
  §9.3.3); a cross-origin request gets the usual answer. Not for ranges, nor in `handle_errors`.
- Only `dcz`: `dcb` (Brotli with a dictionary) is not offered, the Rust Brotli encoder has no
  shared dictionaries. Browsers asking for `dcb` and `dcz` get `dcz`.
- Without the header nothing changes; Caddy reads the same lines and sends the header, but no
  deltas.

### Error pages

A handler that fails — `file_server` with no file (404) or asked with a method other than GET and
HEAD (405), `reverse_proxy` with no answer (502, 504), `error` — answers with the bare status. The
site's `handle_errors` blocks can answer instead, as in Caddy:

```caddyfile
error /drafts/* 403
file_server

handle_errors 404 410 {
	rewrite * /404.html
	file_server
}
handle_errors 5xx {
	respond "{err.status_code} {err.status_text}"
}
```

- The blocks run on the request as the client sent it (its method and URI before any rewrite,
  without its body), with the site root it had, and with `{err.status_code}`, `{err.status_text}`
  and `{err.message}` (what `error` was given, otherwise the status text).
- A block with status codes (`404`, a class such as `5xx`) is for those; blocks with codes are
  tried before a block without, and one that does not answer (say, only `header`) lets the next
  that matches run.
- `respond` without a status, and `file_server`, answer with the failure's status.
- With no block for the status, or when the block fails too (the page is missing), the answer is
  the bare status.
- The headers set before the failure (`header`, a 405's `Allow`) stay on the page unless it sets
  its own.
- `respond` with an error status is an answer, not a failure: `handle_errors` does not see it.

### Timeouts

`servers { timeouts { … } }` is Caddy's, for every site of the port:

```caddyfile
{
	servers {
		timeouts {
			read_header    10s
			read_body      5m
			read_body_idle 30s 500
			write          30m
			write_idle     30s 1KiB
			idle           5m
		}
	}
}
```

| Option                                   | Default        | What it bounds                                                                                                                                                                                                 |
| ---------------------------------------- | -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `read_header <duration>`                 | 30 s           | a request's head, from the connection's start and, on HTTP/1.1, from the end of the response before it                                                                                                         |
| `read_body <duration>`                   | none           | a request's body whole, from its head: one that has more to come then is ended, and the proxy answers 408                                                                                                      |
| `read_body_idle <duration> [<min_rate>]` | 30 s, no rate  | how long a request body may stand still. With `<min_rate>` (bytes a second: `500`, `1KiB`) the waits for the body together may come to this duration and the time its bytes so far take at that rate          |
| `write <duration>`                       | none           | a response whole, from its request's head and whatever it waits for, an upstream too: past it the connection is cut (HTTP/1.1) or the stream reset (HTTP/2, HTTP/3), and the request to the upstream is let go |
| `write_idle <duration> [<min_rate>]`     | 30 s, no rate  | how long a response may wait for its client to take more of it. With `<min_rate>`, the same reckoning as for a body: the waits for the client together                                                         |
| `idle <duration>`                        | 5 min          | a connection with no request in progress                                                                                                                                                                       |

- The two idle times are `WEB_STALL_TIMEOUT` unless written (Caddy: one minute each).
- `read_body`, `write` and the least rates have no default, as in Caddy: an upload, a download, a
  stream of events or a long poll may each take as long as it likes while it moves. They are for
  a port whose requests are known to be short, or whose clients are not trusted to be honest: a
  body sent a byte every 29 s, or a response taken as slowly, holds a connection and a request
  at the upstream for as long as its client likes (docs/security.md).
- A least rate is reckoned as Caddy reckons it — the idle time, and the time the bytes take at
  the rate — against the time the server waited for the client alone. A response that waits for
  its upstream (an event stream that says nothing) is not slow by it, nor a body whose handler
  reads it slowly; Caddy counts from the start, pauses and all.
- WebSocket tunnels are under none of these. HTTP/3 asks a little of every client already: 256 KiB
  of a response each idle time.
- `write_max_chunk` is read and does nothing (Caddy cuts its writes by it, to count between
  them; here what the socket takes is counted). An idle time is not turned off (Caddy: a
  negative value).

### Rate limits

`rate_limit` is read as Caddy's [caddy-ratelimit](https://github.com/mholt/caddy-ratelimit) plugin
reads it (built in: the cargo feature `rate-limit`, on by default). Each zone has a matcher, a key,
and how many requests (`events`) a key may make in a `window`:

```caddyfile
rate_limit {
	zone login {
		match {
			method POST
			path /login /api/auth/*
		}
		key {client_ip}
		events 5
		window 1m
	}
	zone api {
		match {
			path /api/*
		}
		key {client_ip}
		events 600
		window 1m
		ipv6_prefix 64
	}
}
handle_errors 429 {
	respond "Too many requests: try again in a minute."
}
```

- A request is counted in each zone that matches it, from the tightest zone (the fewest events per
  unit of time) to the most permissive. The first zone it exceeds refuses it with 429 and
  `Retry-After` (seconds); the zones after that one do not count it. `handle_errors 429` can
  answer, with the zone's name in `{http.rate_limit.exceeded.name}`.
- `key` is any placeholder or text: `{client_ip}` (behind a trusted proxy, the client it names),
  `{remote_host}` (the peer), `{header.X-Api-Key}`, `static` (one limit for the whole zone).
  `ipv4_prefix` and `ipv6_prefix` make one key of the addresses in a network (`ipv6_prefix 64`:
  a client often has a whole /64).
- A rested key may make `events` requests at once, and then one more every `window / events`:
  a client that keeps asking gets its requests back steadily, not when a window ends (GCRA; the
  plugin counts a sliding window, Differences from Caddy).
- `jitter <fraction>` adds up to that fraction of the wait to `Retry-After`, at random, so that
  refused clients do not all come back at the same moment.
- Refused requests are not logged one by one: once per `sweep_interval` (1 min) a zone that
  refused any logs a warning with how many (`requests limited`, with `zone`, `limited` and
  `keys`); `log_key` adds up to ten of the keys it refused. Keys at rest again are dropped at
  the same time.
- `WEB_RATE_LIMIT_KEYS` (a million) is how many keys a zone holds, some 34 MiB when full. A full
  zone drops the keys at rest; if none is, a new key is refused (as nginx's `limit_req` does)
  rather than let through uncounted.
- `WEB_RATE_LIMIT_DRY_RUN=on` refuses nothing: the zones count and log what they would refuse
  (`requests would be limited`), to try limits on real traffic first.
- A reload keeps a zone's counts when its name, `events`, `window`, `key` and prefixes stay.
- The answers ready in advance for files (docs/performance.md) stay on the paths no zone takes. A
  zone that takes GET or HEAD by more than the path (a header, the client's address) costs the
  whole site its ready answers; a zone for `method POST` only costs nothing.
- `distributed` and `storage` (limits shared by several instances) and `disable_metrics` are
  not supported: the limits are each instance's own.

A rate does not stop one client from taking all of an application's workers with a few slow
requests, so with the same feature a client may have at most `WEB_MAX_UPSTREAM_REQUESTS_PER_IP`
(256) requests at the upstreams at once — whatever `reverse_proxy` sends on, a response counting
until its body ends (a server-sent event stream for as long as it is open; a WebSocket tunnel
counts as its connection instead). The next is refused with 429 (`handle_errors 429` answers it
too, with an empty `{http.rate_limit.exceeded.name}`) until one of them ends; files and other
answers webfast makes itself are not counted. The client is `{client_ip}`: an IPv6 /64 is one,
behind a trusted proxy it is the client the proxy names, and a trusted proxy's own requests are not
limited. `WEB_RATE_LIMIT_DRY_RUN` applies here too; the refusals are logged once a minute.

### Proxy cache

`cache` keeps what `reverse_proxy` answers in memory and answers from there, read as Caddy's
[cache-handler](https://github.com/caddyserver/cache-handler) plugin reads it (built in: the cargo
feature `proxy-cache`, on by default). The global option sets the defaults; the directive in a
site (with a matcher, or for all its requests) turns the cache on there and may change them:

```caddyfile
{
	cache {
		ttl 120s
		stale 1h
	}
}
example.com {
	encode zstd br gzip
	cache /api/catalog/*
	reverse_proxy app:8080
}
```

- What is kept: the answer to a GET with status 200, whole, of at most `max_cacheable_body_bytes`
  (a sixteenth of `WEB_PROXY_CACHE_MEMORY` unless set), without Set-Cookie, not `private`,
  `no-store` or `no-cache`, varying on nothing but Accept-Encoding, not an event stream nor `Incremental: ?1`; the answer
  to a request with Authorization only when it is `public` (or has `s-maxage` or
  `must-revalidate`). It is fresh for its `s-maxage`, `max-age` or `Expires`, otherwise for
  `ttl` (120 s); `default_cache_control` is the Cache-Control of an answer that has none (the
  client gets it too).
- Cookies. An answer that names no lifetime of its own (no `s-maxage`, `max-age` or `Expires`;
  a `default_cache_control` with a `max-age` names one) is not kept when its request carried a `Cookie`:
  an application that says nothing of caching and was sent a session most likely answered that
  session. The same answer to a request without a cookie is kept, and then answers everybody,
  with a cookie or without; an answer that names its lifetime is kept whoever asked — that is
  the application's word that it may be shared. An answer with `Set-Cookie` is not kept, and
  what is stored never carries one.
- The key is the scheme, the host and port, and the path and query: as the request has them at
  the directive, and as the client sent them when a `handle_path` or `rewrite` before the
  directive changed them — two `handle_path` blocks with a `cache` each keep their answers
  apart. A `rewrite` before the directive that makes many addresses one (a query string
  dropped, say) therefore does not make them one entry: each address asked for is kept by
  itself. `key { headers <field>... }` (the plugin's) adds the values of request fields:

  ```caddyfile
  cache /api/account/* {
  	key {
  		headers Cookie
  	}
  }
  ```

  keeps an answer for each cookie, and gives it to that cookie alone; `headers Authorization`
  does the same for a token, `headers Accept-Language` for a language the application chooses
  without saying `Vary`. A field in the key is no longer a reason not to keep (the cookie rule
  above, the `public` asked of an answer to Authorization), and the background requests for
  such an answer carry it. Every value is an answer of its own in memory: for fields with few
  values, or paths with few users.
- `ignore_headers <field>...` (nginx's `proxy_ignore_headers`) is the configuration's word
  against the application's, for the paths the directive matches: of a response `Set-Cookie`
  (kept all the same, and stored without it: the client whose request brought the answer gets
  its cookie, nobody after it does), `Cache-Control`, `Expires` (what they say of keeping and of
  freshness is not read: `ttl` is the lifetime) and `Vary`; of a request `Cookie` (the cookie
  rule above is off: for a site whose every visitor carries an analytics cookie and whose
  pages are the same for all). An answer whose `Cache-Control` is set aside names no lifetime,
  so the cookie rule holds for it unless `Cookie` is named too.

  ```caddyfile
  cache /catalog/* {
  	ttl 5m
  	ignore_headers Set-Cookie Cookie
  }
  ```

- What is not to be kept, and where the cache is not to be asked, is the directive's matcher —
  the place of nginx's `proxy_no_cache` and `proxy_cache_bypass` — since a request the directive
  does not match neither reads the cache nor writes it:

  ```caddyfile
  @shared {
  	path /catalog/* /static/*
  	not path /catalog/preview/*
  	not header Cookie *session=*
  }
  cache @shared
  ```
- The first client gets the answer as it comes, and the cache keeps its frames on the side; once
  it has ended whole, a background thread stores it: each encoding the site's `encode` lists is
  made once, at the highest level (zstd 19, Brotli 11, gzip 9), and an upstream that sent its
  answer encoded is asked first for its own other encodings. An answer that comes again with the
  content that is stored already (a client's `no-cache` fetched it, a revalidation was answered
  in full) keeps the bodies it has: nothing is compressed or asked for again. Every client then
  gets the best encoding it takes, from memory, with `Age`,
  `Cache-Status: webfast; hit; ttl=<seconds>` and 304 for its ETag or Last-Modified; HEAD is
  answered from what GET stored.
- Past its freshness, within `stale` (or the answer's own `stale-while-revalidate`), an answer is
  still given as it is (`Cache-Status: …; fwd=stale`) while one conditional request brings it up
  to date in the background; within `stale` (or `stale-if-error`) it also answers in place of an
  upstream that fails or answers 5xx (`fwd-status=<status>`). `must-revalidate` turns both off.
- The client's own Cache-Control counts (`mode strict`, the plugin's default): `no-cache`, or a
  `max-age` the stored answer is older than, goes to the upstream and keeps what it brings;
  `no-store` keeps nothing; `only-if-cached` gets 504 when nothing is stored. A browser's reload
  sends `max-age=0`, so it reaches the upstream — as does the request of anybody who writes the
  header. With `mode bypass_request` the requests' Cache-Control is not read: what is stored
  answers while it is fresh, whatever a client asks.
- A POST, PUT, PATCH or DELETE drops what is stored for its URI once the upstream has answered it
  2xx or 3xx (RFC 9111 §4.4); one that is refused there, or answered before it, drops nothing.
- A GET that carries a body (a `Content-Length` over 0 or a `Transfer-Encoding` says so) goes to
  the upstream each time, and its answer is not kept: the body is no part of the key. One that
  has not ended and says nothing of a body (HTTP/2, HTTP/3: most often only its end has yet to
  come) is answered from what is stored, and what the upstream answers it is not kept.
- Ranges, WebSocket and requests for an event stream pass through; so do request URIs (path and
  query) that `regex { exclude <regexp> }` matches.
- As with any shared cache, an answer that differs from one user to another must say so: `private`
  or `no-store`, a Set-Cookie, or `Vary: Cookie` — above all one that names a `max-age`, which
  is kept for everybody otherwise. The cache comes before `rate_limit` in the
  directive order (as in Caddy), so answers from it are not counted.
- Misses are not collapsed: until an answer is stored, every request for it goes to the upstream.
- `WEB_PROXY_CACHE_MEMORY` (64 MiB; `off`: nothing is kept) is what the stored answers take,
  every encoding counted, and with each the request it is asked again by; past it, those not
  asked for since eviction last passed go first.
- The cache outlives a reload. What is stored goes on with the new configuration: it is asked
  about again by its `reverse_proxy` to the same upstreams (as the Caddyfile names them), and
  what came from upstreams that no `reverse_proxy` names any more is dropped.
- Background requests (revalidations, the upstream's own encodings) carry the headers of the
  request that brought the answer, without its client's address, credentials and cookies (but
  those `key { headers }` names).
- `cache_name` is the name in `Cache-Status`. Not supported: the plugin's storages (`redis`,
  `badger`, `nuts`, `otter`, `olric`, `etcd`: the cache is in memory), `cdn`, `api`, of `key`
  all but `headers` (`hide` is read: the key is never shown), `cache_keys`, and the modes that
  set aside all an answer says (`bypass`, `bypass_response`: `ignore_headers` names what is set
  aside).

### Automatic certificates

A site with a host name and no `tls` files gets its certificate from an ACME certificate
authority, Let's Encrypt unless `acme_ca` says otherwise, and has it renewed at two thirds of its
life (cargo feature `acme`, on by default; docs/acme.md). As in Caddy: `email` is the account's
contact, `tls <email>` one for the site, `auto_https off` or `disable_certs` turns it off, and a
server on `http_port` answers the host with 308 to `https://` unless `auto_https
disable_redirects` or a site of the Caddyfile listens there for it.

```caddyfile
{
	email admin@example.com
}
example.com {
	root * /srv
	file_server
}
```

The challenge is HTTP-01 when the server listens on `http_port` for the host, else TLS-ALPN-01;
both are answered before any route, so nothing in the site stands in the way. The certificates
and the account live under `WEB_ACME_DIR` (`/data/acme`; in the image, a volume on `/data`),
0600 for the keys. Until a host's certificate is there a handshake for it ends with no
certificate, as for a name no site serves; a failure keeps what is on disk and is tried again with
a back-off, never within two minutes. Not done: wildcards (DNS-01), `tls internal`, in a
`tls { … }` block anything but `protocols`, `ciphers`, `curves` and `client_auth`, on-demand TLS,
several replicas sharing one directory.

### TLS versions, cipher suites and curves

`protocols`, `ciphers` and `curves` in a site's `tls` block narrow what its handshakes may use,
as Caddy reads them. Without them a site takes TLS 1.2 and 1.3 with every suite and group the
server has (docs/operations.md, TLS and HTTP/3), and nothing needs setting; they are for a site
that must refuse more.

```caddyfile
api.example.com {
	tls /etc/tls/api.pem /etc/tls/api.key {
		protocols tls1.3
	}
	reverse_proxy app:8080
}
old.example.com {
	tls {
		protocols tls1.2 tls1.3
		ciphers TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
		curves x25519mlkem768 x25519 secp384r1
	}
	respond "hello"
}
```

| Option | What it sets |
| ------ | ------------ |
| `protocols <min> [<max>]` | the versions taken, of `tls1.2` and `tls1.3`; without `<max>`, up to TLS 1.3. Given again, it replaces |
| `ciphers <suites…>` | the TLS 1.2 suites left: `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`, `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`. Given again, it adds |
| `curves <groups…>` | the key exchange groups left, for both versions: `x25519mlkem768`, `secp256r1mlkem768`, `secp384r1mlkem1024`, `x25519`, `secp256r1`, `secp384r1`. Given again, it adds |

- **Names Caddy has and this server does not.** The CBC suites, `TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA`
  and `secp521r1` are not in rustls: such a name is left out with a warning in the log, so that
  a Caddyfile that lists it loads, and the clients that could do nothing else are refused. A
  `curves` with nothing left is an error; a `ciphers` with no TLS 1.2 suite left turns TLS 1.2
  off for the site (an error when TLS 1.3 is off too). A name neither has is an error.
- **TLS 1.3 suites** (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
  `TLS_CHACHA20_POLY1305_SHA256`) are taken in `ciphers` and change nothing, as in Caddy: all
  three stay on.
- **Order.** The options say what is left, not what is preferred: among the suites left the
  client's order decides, as it does without `ciphers`, and among the groups left rustls
  chooses as it does without `curves`.
- **Per site.** The configuration is chosen by the name the handshake asks for; a handshake
  with no name, or with a name no site has, takes that of the site for any host, else the
  defaults. A request reaches a site only over a connection whose handshake was under the
  same three options as the site's: over one opened for a site with others (a browser reusing
  an HTTP/2 connection, a Host that differs from the SNI) it gets 421 and the client asks
  again on a connection of its own — so `protocols tls1.3` cannot be gone around through the
  name of a neighbour. Caddy makes no such check.
- **HTTP/3** is TLS 1.3 whatever `protocols` says, and `ciphers` does not touch it. A port has
  one QUIC configuration for all its sites: its curves are those every site of the port
  allows (a site without `curves` allows all), so over HTTP/3 a site may offer fewer than its
  own list, never one it left out. Sites whose `curves` have none in common are an error while
  the port offers `h3`. No 421 there.
- **Reload.** The options are read again by a reload, for the handshakes after it; a
  connection opened under the old ones is answered 421 by the site that changed them.
- They need an HTTPS site, and go with `client_auth` in the same block: the site's policy is
  then made with them.

### Client certificates

`client_auth` in a site's `tls` block asks the clients of that site for a certificate (mutual
TLS; cargo feature `client-auth`, on by default), as Caddy reads it, with a pool and revocation
lists that are read again while the server runs, and the authority's OCSP responder asked:

```caddyfile
api.example.com {
	tls /etc/tls/api.pem /etc/tls/api.key {
		client_auth {
			mode require_and_verify
			trust_pool http https://pki.example.com/ca.pem {
				refresh 10m
				max_stale 24h
			}
			revocation {
				crl https://pki.example.com/ca.crl {
					refresh 30m
				}
				ocsp
			}
		}
	}
	reverse_proxy app:8080 {
		header_up X-Client-Subject {tls_client_subject}
		header_up X-Client-Cert {tls_client_certificate_der_base64}
	}
}
```

| Line | Meaning |
| ---- | ------- |
| `mode request` | a certificate is asked for; none is needed, and one shown is not verified |
| `mode require` | one is needed, and not verified (it still proves its key in the handshake) |
| `mode verify_if_given` | none is needed; one shown must lead to the pool |
| `mode require_and_verify` | one is needed and must lead to the pool. The default with a `trust_pool`; without one the default is `require`, as in Caddy |
| `trust_pool file <PEM files…>` | the certificate authorities, from files (also `file { pem_file <files…> }`); a file written again is read again within a minute |
| `trust_pool inline { trust_der <base64 DER> }` | written in the Caddyfile |
| `trust_pool http <URLs…>` | fetched (also `http { endpoints <URLs…> }`), PEM, at most 4 MiB each. Caddy fetches once; so does this, unless `refresh` |
| `refresh <duration>` in `trust_pool http` | webfast's own: the URLs are fetched again this often (at least `10s`) |
| `max_stale <duration>` in `trust_pool http` | webfast's own: what a URL gave is trusted this long after its last good answer; unset: until it answers again |
| `tls { ca file <PEM files…> }` in `trust_pool http`, `crl`, `ocsp` | the certificate authorities the `https://` URLs of that group are verified with, in place of the Mozilla roots built in: for a PKI server under an authority of the organisation's own. Caddy's `tls { ca … }` of an HTTP pool, with the pool that is files. Read at start and at every reload: a file written anew takes hold with `webfast reload`, and one that cannot be read refuses the reload |
| `trusted_ca_cert_file <files…>`, `trusted_ca_cert <base64 DER>` | the pool as Caddy wrote it before `trust_pool` |
| `revocation { crl … ocsp … }` | webfast's own: certificates the authority took back, by its lists, its responder, or both. Each is written as `trust_pool http` is, the sources after the word or as `endpoints` of its block |
| `crl` | the list each certificate names itself (its CRL Distribution Points) is fetched and looked through |
| `crl <files or URLs…>` | these lists, whatever the certificates name (PEM or DER, a URL's at most 64 MiB); a file written again is read again within a minute. A list rustls does not read (one of version 1) is left out, with an error in the log |
| `ocsp` | the responder each certificate names (its Authority Information Access) is asked about it |
| `ocsp <URLs…>` | these responders, asked in turn until one answers |
| `refresh <duration>` in `crl`, `ocsp` | a list's URL is fetched again this often, and a responder's answer asked for again after this long at the latest (`1h`, at least `10s`) |
| `required` in `crl`, `ocsp` | a certificate this way says nothing of is refused. Without it — the default — only a certificate called revoked is |
| `max_stale <duration>` in `crl`, `ocsp` | with `required`: what a URL or responder said last is gone by this long while it says nothing; unset: until its own `nextUpdate` |
| `check leaf\|chain` in `revocation` | the client's certificate alone is looked up (`leaf`, the default), or the intermediate ones too: those of the path from it to the pool, as the handshake's verification builds it, whatever else the client shows |

```caddyfile
revocation {
	crl                                   # the list the certificate names
	crl /etc/pki/ca.crl https://pki.example.com/ca.crl
	crl {
		endpoints https://pki.example.com/ca.crl
		refresh 30m
		max_stale 12h
		required                          # no usable list: refused
	}
	ocsp                                  # the responder the certificate names
	ocsp http://ocsp.example.com http://ocsp2.example.com
	ocsp {
		endpoints http://ocsp.example.com
		refresh 15m
		required                          # no answer: refused
	}
	check chain
}
```
(One `crl` and one `ocsp` at most; the lines above are the forms each may take.)

- **What fails closed, and what does not.** A pool is what trust rests on: a pool file that
  cannot be read stops the start, and a reload; a pool URL is asked once before the site takes
  connections and then every 15 seconds until it answers, and until a pool has a certificate
  every client certificate is refused. A pool that fails later keeps what it gave last, at
  most `max_stale` long. Revocation is the other way round by default: a certificate a list or
  a responder calls revoked is refused, and when a list cannot be had or a responder does not
  answer the certificate is taken — an outage of the authority's servers does not lock the
  clients out, at the price that a revoked certificate gets in while it lasts (a warning in
  the log each time). `required` in `crl` or `ocsp` turns that way of asking strict: no list
  loaded, a list or an answer past its `nextUpdate`, a certificate that names no list or
  responder, a responder that says `unknown` or nothing — each refuses the certificate. With
  both `crl` and `ocsp`, each is asked and judged on its own. A list file named in the
  configuration that cannot be read still stops the start.
- **After the handshake.** rustls verifies a certificate inside the handshake and waits for
  nobody there. The lists the configuration names are loaded beforehand and looked through
  in the handshake. A responder, and a list a certificate names itself, can only be asked once
  the certificate is seen: right after the handshake, before the connection's first request.
  They are asked about the certificates of the path to the pool, which is built again the way
  the handshake built it. A client may show any certificates beside its own; one that is no
  part of that path is not looked at, and the list and the responder it names are not asked.
  A certificate refused then gets the connection closed, which a client sees as a connection
  that ends before its answer, not as a failed handshake. The first connection of a
  certificate waits for the answer (a responder 5 seconds at most, a list 10); the following
  ones go by what is kept.
- **OCSP.** The request is a POST of `application/ocsp-request` without a nonce; the answer
  must be signed by the certificate's issuer or by a certificate the issuer gave for it
  (`OCSPSigning`, sent along), and be within its `thisUpdate` and `nextUpdate` (five minutes
  of clock difference are let pass). It is kept by certificate until its `nextUpdate`, and
  asked for again after `refresh` at the latest, so a revocation shows within `refresh`.
  While a responder does not answer, a good answer stands until its `nextUpdate` (`max_stale`
  at most), a revoked one for good, and a certificate without either is asked about again
  every 15 seconds.
- **Lists the certificates name.** A list is fetched when the first certificate that names it
  comes, kept by its URL (64 URLs at most) and fetched again every `refresh`. It must be of
  the certificate's issuer and signed by it; indirect lists, delta lists and lists of some
  reasons only are not read, and say nothing.
- **Addresses from certificates.** With `crl` or `ocsp` without a URL the server calls an
  address taken from the client's certificate (`http://` or `https://` only) — one the pool
  verified, so the authority's word. Name the lists or the responders where the server may
  not call wherever a certificate says.
- **When a change takes hold.** A pool or list read again applies to the handshakes after it;
  connections already open are left as they are. That is why a site with `client_auth` resumes
  no TLS session: every connection is a full handshake that meets the verifier as it is then.
- **Per site.** The policy is chosen by the name the handshake asks for: the other sites of the
  port ask nobody for a certificate. A request for a site with `client_auth` is answered only
  on a connection whose handshake was under the same `client_auth`; over one opened for another
  site (a browser reusing an HTTP/2 connection, a Host that differs from the SNI) it gets 421
  and the client asks again on a connection of its own. Sites with the same `client_auth`
  share a policy and each other's connections.
- **The certificate in the routes.** `{tls_client_subject}`, `{tls_client_issuer}` (as Caddy
  prints them: `CN=alice,OU=dev,O=Example`), `{tls_client_serial}` (decimal),
  `{tls_client_fingerprint}` (SHA-256, hex), `{tls_client_certificate_pem}`,
  `{tls_client_certificate_der_base64}`, and under their long names also
  `{http.request.tls.client.public_key}`, `…public_key_sha256` and
  `…san.dns_names`, `…san.emails`, `…san.ips`, `…san.uris` (all of a kind, comma-separated, or
  one by its index: `…san.dns_names.0`). Empty when the client showed none. With `mode request`
  and `require` they describe a certificate nobody verified. The PEM form has line breaks, which
  no header can hold: `header_up X-Client-Cert {tls_client_certificate_pem}` sends no such
  header (and removes the client's own); `…der_base64` is the one for a header.
- **Routes by certificate.** Caddy's matchers `vars` and `vars_regexp` choose a route by what
  a placeholder holds — the certificate's or any other:

  ```caddyfile
  @dev vars_regexp {tls_client_subject} (^|,)OU=dev(,|$)
  @deploy vars {tls_client_fingerprint} 3f6c…e1 9b0a…77
  respond @deploy "ok"
  reverse_proxy @dev app:8080
  respond 403
  ```

  `vars <placeholder> <values…>` fits when the placeholder holds one of the values (which may
  hold placeholders themselves); `vars_regexp [<name>] <placeholder> <regexp>` when it fits the
  regexp, whose groups are then in `{re.<name>.<group>}` as a `path_regexp`'s are. Several
  `vars` lines in one matcher are alternatives, as in Caddy; so are several `vars_regexp`. The
  first argument is a placeholder in braces: this server has no `vars` directive, so there are
  no request variables to name.
- **Known limitation: no HTTP/3.** Over QUIC, rustls and quinn take the TLS configuration before
  the name of the site is known, so a certificate cannot be asked for one site and not for the
  others. Until the libraries can (rustls 0.24 has the means, quinn's part is not released yet)
  a site with `client_auth` is served over HTTP/1.1 and HTTP/2 only: it sends no `Alt-Svc`, and
  a request for it that comes over HTTP/3 gets 421. The other sites of the port keep HTTP/3.
- Not read: `verifier` (Caddy's `leaf` verifier), `trusted_leaf_cert…`, the pools `pki_root`,
  `pki_intermediate` and `storage`; in the `tls` block of a group anything but `ca file`
  (`insecure_skip_verify`, `server_name`, the other pools). Each is an error at
  start, not a setting passed by. Of OCSP: no nonce, no responder trusted by a certificate of
  the configuration's own (only the issuer's signature or its delegate's), and no stapled
  answer from the client.

### Upstreams

`reverse_proxy` sends to one upstream or balances over several, with Caddy's words. The unit of
balancing and of health is an address: a name that resolves to several (docs/dns.md) is as many
servers, each with its own health and count of requests under way, as HAProxy and nginx have it
(Caddy balances over the names). Names are resolved at start, and from then on in the background
at their TTL; a request never waits for DNS.

```caddyfile
reverse_proxy app-1:8080 app-2:8080 app-3:8080 {
	lb_policy least_conn
	lb_retries 2
	lb_try_interval 100ms
	fail_duration 30s
	max_fails 2
	unhealthy_status 5xx
	unhealthy_latency 5s
}
```

| Setting                                                | What it does                                                                                                                                                                                                                                                                                                  |
| ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `lb_policy random`                                     | one at random (the default)                                                                                                                                                                                                                                                                                   |
| `lb_policy random_choose <n>`                          | `n` at random, the one with the fewest requests under way                                                                                                                                                                                                                                                     |
| `lb_policy first`                                      | the first that is up, in the order written: a primary with backups                                                                                                                                                                                                                                            |
| `lb_policy round_robin`                                | in turn                                                                                                                                                                                                                                                                                                       |
| `lb_policy weighted_round_robin <w…>`                  | in turn, each as many times as its weight (one weight per upstream; a name's addresses share its weight)                                                                                                                                                                                                      |
| `lb_policy least_conn`                                 | the fewest requests under way (until the response ends; a WebSocket tunnel until it closes); among equals, at random                                                                                                                                                                                          |
| `lb_policy ip_hash` / `client_ip_hash`                 | by the peer's address / by the client's (the one a trusted proxy names)                                                                                                                                                                                                                                       |
| `lb_policy uri_hash`                                   | by the request's path and query                                                                                                                                                                                                                                                                               |
| `lb_policy query <key>` / `header <name>`              | by that query parameter / header; a request that has none is chosen for by the `fallback`                                                                                                                                                                                                                     |
| `lb_policy cookie [<name> [<secret>]]`                 | sticky: the response that chose a server sets a cookie (`lb` unless named; `Path=/; HttpOnly`, `Secure` over TLS) naming it, an HMAC of its address with `secret` (one per process unless given); a request without the cookie is chosen for by the `fallback`                                                |
| `lb_policy query\|header\|cookie … { fallback <policy> }` | what chooses for a request without the key (`random` unless set): any policy that needs none, as `least_conn` to spread new clients — and their WebSocket tunnels — evenly, or `first`. Caddy also takes a keyed policy here, nested; webfast does not |
| `lb_retries <n>`, `lb_try_duration`, `lb_try_interval` | a request the upstream was not reached by (the connection refused or timed out) that has no body to send again is tried at another, `lb_try_interval` (250ms) apart, while `lb_retries` and `lb_try_duration` allow (one that is 0 does not bound; both 0: no retry); every server tried, from the start again. A request that finds no server to go to, all of them marked down, waits and looks again the same way, whether it has a body or not |
| `fail_duration <d>` | passive health by the settings below: a failure is remembered for this long, and a server marked down is passed by for this long, then tried by one request at a time (A server that is down). Unset: only connections that cannot be made count, and mark a server for 250 ms at a time. `0`: no passive health at all, as Caddy without the setting |
| `max_fails <n>` | failures, each within `fail_duration` of the one before, that mark a server down (1; with `fail_duration` set) |
| `unhealthy_status <codes…>` | responses that count as failures, codes (`502`) or classes (`5xx`), besides a request that got no answer (with `fail_duration` set) |
| `unhealthy_latency <d>` | a response whose headers took longer counts as a failure (with `fail_duration` set) |
| `unhealthy_request_count <n>`                          | a server with this many requests under way — a WebSocket tunnel is one until it closes — is not chosen (0: no limit; with `fail_duration` set)                                                                                                                                                                |
| `health_uri <path>`, `health_port <port>` | active health checks on, with either: every server is asked `GET <path>` (`/` with `health_port` alone), at its own port or at `health_port` of the same address, and is passed by while the checks call it down |
| `health_interval <d>`, `health_timeout <d>` | a check every `health_interval` (30s), the first at start and after a reload; one that has no answer, body read, within `health_timeout` (5s) has failed |
| `health_fails <n>`, `health_passes <n>` | failed checks in a row that take a server out (1), and passed checks in a row that bring it back (1) |
| `health_status <codes…>` | the statuses that pass, codes (`200`) or classes (`2xx`); unset: any under 400, a redirect too (it is not followed) |
| `health_body <regexp>` | the body must match (at most 1 MiB of it is read) |
| `health_method <method>`, `health_request_body <text>`, `health_headers { <name> <value…> }` | the check's request, in place of a `GET` with no body. Its Host is the upstream as written (`app-1:8080`) unless `health_headers` has one; its User-Agent is `webfast-healthcheck` unless named there |
| `stream_timeout <d>` | a WebSocket tunnel is closed this long after it opened, with a Close frame (0, the default: never) |
| `stream_close_delay <d>` | after a reload the tunnels opened under the configuration it replaced are closed with a Close frame, each at a moment of its own within this long, so that their clients come back spread over it (`0`: at once); unset: a reload closes, at once, only the tunnels to an upstream that the port's new configuration no longer names (the instance was taken out), and leaves the others open |
| `https://host[:port]` upstreams, `transport http { tls }` | TLS to the upstreams (port 443 for `https://` without one). The scheme sets the transport of the whole proxy: `https://`, `http://` and `h2c://` upstreams cannot be mixed, and a port, 443 too, says nothing without a scheme. Any `tls_*` option turns TLS on as well |
| `transport http { versions <1.1\|2\|h2c\|3 …> }`, `h2c://host:port` upstreams | the versions of HTTP the upstreams are spoken to in (`1.1 2` unless set; `h2c 2` for `h2c://` upstreams): see HTTP/2 and HTTP/3 to the upstream |
| `transport http { tls_server_name <name> }` | the name asked for in the handshake and verified in the certificate, in place of the upstream's own host. With a placeholder (`{host}`) it is each request's own |
| `transport http { tls_trusted_ca_certs <pem…> }`, `tls_trust_pool file <pem…>` | the authorities an upstream's certificate must come from, in place of the built-in roots |
| `transport http { tls_client_auth <cert> <key> }` | the certificate shown to the upstream (mutual TLS) |
| `transport http { tls_insecure_skip_verify }` | the upstream's certificate is not verified at all: for a test, not for production |
| `transport http { tls_except_ports <port…> }` | upstreams on these ports are spoken to in plain HTTP though the proxy has TLS |
| `transport http { tls_timeout <d> }` | a handshake at most this long: 10 s unless set (Caddy: no limit; `0` restores that, and `response_header_timeout` then bounds the whole request). An upstream that takes the connection and says nothing fails the requests that waited for that connection after this long |
| `transport http { read_timeout <d> }` | a response's body ends, and its connection is closed, when the upstream sends nothing of it for this long. Unset or `0`, as in Caddy: no limit, since a stream of events may be silent for as long as it likes (`response_header_timeout` bounds the wait for the head) |
| `transport http { resolvers <ip…> }`                   | the nameservers for this proxy's names (unset: `/etc/resolv.conf`)                                                                                                                                                                                                                                            |

The hashes are rendezvous hashes: a key stays on its server while that server is up, and only the
keys of a server that went down change hands. A down server is passed by; with every server down
the request is refused with 503 (`handle_errors` applies). A `reverse_proxy` with one literal
address and no health settings pays two reads of memory that nothing writes to for any of this
(docs/performance.md, Upstreams).

#### A server that is down

A server the requests cannot reach is marked down and passed by: the others take its requests,
and with none left a request is answered 503 at once, with no connection tried and nothing
waited for.

- **Without any setting** a proxy has the part of this that is safe for every site. Three
  connections in a row that cannot be made — refused, timed out, a TLS handshake that fails —
  none more than 250 ms after the one before and no answer between them, mark the server. An
  upstream that is gone then costs a busy site four connection attempts a second, not one per
  request, and its clients an answer at once where each would wait out `dial_timeout`. Nothing
  else counts: not an answer that comes late or not at all, nor its status. A client can bring
  those about — a request body sent slowly runs into `response_header_timeout` — and would take
  the server from everybody; for the same reason a handshake for a name the request chose
  (`tls_server_name` with a placeholder) does not count. This is webfast's own: Caddy has no
  passive health until `fail_duration` is written. `fail_duration 0` turns it off.
- **With `fail_duration`** every failure counts, as in Caddy: a connection that cannot be made,
  a request that got no answer (within `response_header_timeout`, or at all), a status of
  `unhealthy_status`, an answer slower than `unhealthy_latency`. `max_fails` of them, each
  within `fail_duration` of the one before, mark the server. With one upstream and `max_fails
  1` that is one slow upload for a 503 to everybody: give `max_fails` room, or count statuses
  only where there is another server to go to.
- **A marked server comes back by a trial**, with or without settings. Once `fail_duration`
  (250 ms without it) has passed since its last failure, one request — one the policy would send
  there — goes to it while the others still pass it by. When it fails, the server is passed by
  for `fail_duration` again; when it is answered, the mark is gone and every request goes
  there. While a trial has no answer yet — its client left, or the application is slow with
  that one — another follows a second later (`fail_duration` later when that is shorter: 250 ms
  without it), so a server that is up again is not kept out by one request. Caddy takes a
  server back for every request at once, the moment its failures are forgotten; nginx tries it
  with one request, as here.
- **`lb_try_duration` and `lb_retries` wait for it.** A request that finds no server to go to
  looks again every `lb_try_interval` while they allow, as in Caddy — one with a body too, which
  is not read meanwhile — so an application that restarts is waited for as long as the
  configuration says, and the requests that waited go to it when the trial has its answer. With
  neither set nothing waits: 503 at once.
- **The log** says `upstream marked down` (warn) and `upstream up again` (info) once each, and
  the lines in between — `upstream request failed`, `no upstream is available` — at most once
  a second per server and per proxy, each with `not_logged`, the count of those it stands for.
  The access log has every request, the refused ones with their 503.
- The active checks (below) are apart from all this: a server is chosen when neither they nor
  the marks call it down, and a check that brings a server back takes its mark off.

#### Active health checks

```caddyfile
reverse_proxy app-1:8080 app-2:8080 {
	health_uri /healthz
	health_interval 5s
	health_timeout 2s
	health_fails 2
	health_passes 2
	health_status 2xx
}
```

As Caddy has them: on with `health_uri` or `health_port`, the proxy itself asks every server —
every address of a name on its own — each `health_interval`, whether requests come or not, so a
server that went down is found before a client meets it, and one that came back is used again
without a request risked on it. A check goes the way the requests go: over TLS, HTTP/2 or
HTTP/3 as the transport says, with the transport's certificates and timeouts for the
connection; `health_timeout` bounds the check as a whole.

- The checks and the passive settings are kept apart, and a server is chosen when neither calls
  it down: `fail_duration` still takes a server out for what the requests met between two
  checks. A check that brings a server back forgets those failures.
- Until the first round of checks ends — at start, and after a reload, which starts the
  servers' health anew — every server is taken for up, as in Caddy. With one literal address
  the proxy still has a server that can be down: 503 while its checks fail.
- A server going out and coming back is logged (`upstream unhealthy: its health check failed`
  at warn, with the reason; `upstream healthy again` at info); each failed check at debug.
- A WebSocket tunnel open to a server that then fails its checks stays open: the checks
  decide where new requests go.
- Not read: `health_follow_redirects` (a redirect is answered by `health_status`, and passes
  when none is set) and `health_upstream` (a check asks the upstream's own address, at
  `health_port` if set); both are errors at start. With `tls_server_name` holding a
  placeholder a check has no request to fill it from and asks for the upstream's own name.

#### TLS to the upstream

```caddyfile
reverse_proxy https://app.internal:8443 {
	transport http {
		tls_trusted_ca_certs /etc/webfast/internal-ca.pem
	}
}
```

As in Caddy, an `https://` upstream (or `tls` in the transport) is spoken to over TLS, in
HTTP/2 when it takes it in the handshake and in HTTP/1.1 otherwise (the next section):

- **Whose certificate.** It must come from an authority of the Mozilla root program, built into
  the binary (the image has no CA store; Caddy takes the system's), or from one of
  `tls_trusted_ca_certs` when given — then only from those. It is verified for the upstream's
  host as written, a name or an address, which is also the name the handshake asks for (SNI; an
  address asks for none); `tls_server_name` gives another. The files are read when the
  configuration is loaded, and again at a reload; one that cannot be read stops the start.
- **A name from the request.** `tls_server_name {host}` (any placeholder a request fills in)
  asks for, and verifies, a name of the request's own: for an upstream that serves many names
  at one address and chooses its certificate by the name asked for.

  ```caddyfile
  *.shop.example {
  	reverse_proxy https://10.0.0.5 {
  		header_up Host {hostport}
  		transport http {
  			tls_server_name {host}
  		}
  	}
  }
  ```

  (`header_up Host {hostport}`: such an upstream nearly always chooses the site by Host as
  well, and over TLS the Host it gets is otherwise the upstream as written — below.)

  A connection is made for one name, so each name has its connections at the upstream apart
  (one made for `a.shop.example` never carries a request of `b.shop.example`): 1024 names per
  upstream address are remembered, those that keep no connection any more making room, and a
  request with a name past them makes a connection for itself. The names are the requests', so
  let only the names of your own through — a site address as the one above does, a site for
  any host does not. A request that fills the name in with nothing asks for the upstream's own.
  Caddy makes a transport for every request there instead.
- **The Host the upstream gets** is the upstream as written, `host:port`, as Caddy sets it
  since 2.11: a server behind TLS nearly always answers under the name its certificate is for.
  The client's own Host is in `X-Forwarded-Host`; `header_up Host {hostport}` sends it as Host
  again, and any other `header_up Host …` wins too.
- **WebSocket** goes through the same TLS (`wss` to the upstream): the handshake's own
  connection makes the same handshake, with the same settings, offering HTTP/1.1 alone.
- **A handshake that fails** — a certificate from nobody trusted, for another name, expired — is
  a connection that failed: 502, the upstream counted by the passive health settings, and
  another upstream tried when `lb_retries` allows.

#### HTTP/2 and HTTP/3 to the upstream

`transport http { versions … }`, as Caddy reads it: `1.1`, `2`, `h2c`, `3`; unset, `1.1 2`.

| The upstream is reached     | `versions`                    | What is spoken                                                                                                                                             |
| --------------------------- | ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| without TLS                 | `1.1`, `2` (the default)      | HTTP/1.1: without TLS there is no handshake to agree on HTTP/2 in                                                                                          |
| without TLS                 | `h2c`, or an `h2c://` upstream | HTTP/2 from the first byte ("prior knowledge"; no upgrade from HTTP/1.1, and no HTTP/1.1)                                                                  |
| over TLS                    | with `2` (the default) or `h2c` | every handshake offers HTTP/2 and HTTP/1.1 (ALPN), and the upstream chooses. As in Caddy, `2` alone still offers HTTP/1.1 to an upstream that has no HTTP/2 |
| over TLS                    | `1.1`                         | HTTP/1.1 alone is offered                                                                                                                                  |
| over TLS (QUIC)             | `3`                           | HTTP/3, and nothing else: `3` goes alone, needs TLS (`https://` upstreams or `tls`), and does not fall back to a version over TCP                           |

```caddyfile
reverse_proxy h2c://grpc.internal:50051

reverse_proxy https://app.internal {
	transport http {
		versions 3
	}
}
```

- **One connection per upstream address** for HTTP/2 and for HTTP/3, shared by the requests to
  it. Over HTTP/2, when it carries as many requests as the upstream lets run side by side on one
  connection (its `SETTINGS_MAX_CONCURRENT_STREAMS`; 250 at the most), the next ones go on
  another, as Go's transport has it for Caddy; the first connection takes them again when it has
  room, and the others close when they have carried nothing for `keepalive`. Over HTTP/3 the
  requests past the upstream's limit wait for one to end. Over HTTP/1.1 a connection carries one
  request at a time and is kept for the next. `keepalive` (2 minutes) is how long a connection
  with no request is kept, and it is closed when that has passed, whether or not another request
  comes; `keepalive off` makes a connection for every request. Every connection to an upstream
  has TCP keepalive probes: an upstream that vanished is found after about 90 s of silence,
  during a response too.
- **The host of a request** is its `:authority` over HTTP/2 and HTTP/3: what Host would be over
  HTTP/1.1 — the upstream as written over TLS, the client's without it, or what `header_up Host`
  sets.
- **An upstream that closes a connection** (it restarts, or ends connections after so many
  requests, as nginx does) is not an error: the request goes on a new one. One the closing
  connection had already taken and refused unprocessed is sent again when it has no body.
- **WebSocket** is HTTP/1.1 on a connection of its own whatever the versions (over TCP, with the
  proxy's TLS), as Go's transport does it for Caddy: an upstream of `versions 3` or `h2c` gets
  its handshakes there, and must listen for them.
- The response's version is not passed on: a client gets the answer in the version of its own
  connection.

#### What `reverse_proxy` reads

Caddy's directive has more. What is read, what is meant to come, and what is not:

| Read                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `to` and inline upstreams (`host:port`, `http://host:port`, `https://host[:port]`, `h2c://host:port`, `:port`, `host`); every `lb_policy`; `fallback` of `query`, `header` and `cookie`; `lb_retries`, `lb_try_duration`, `lb_try_interval`; `fail_duration`, `max_fails`, `unhealthy_status`, `unhealthy_latency`, `unhealthy_request_count`; `header_up`, `header_down`; `flush_interval` (always streaming); `transport http { dial_timeout, response_header_timeout, keepalive, resolvers, versions 1.1 2 h2c 3, tls, tls_server_name, tls_trusted_ca_certs, tls_trust_pool file, tls_client_auth <cert> <key>, tls_insecure_skip_verify, tls_except_ports, tls_timeout, read_timeout }`; WebSocket (over HTTP/1.1 and HTTP/2), `stream_timeout`, `stream_close_delay`; `request_body` |

| Meant to come                                                                                                                                                                                                                                                                       |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `handle_response [<matcher>] { … }` with `status` and `header` response matchers, `replace_status`, `copy_response`, `copy_response_headers`                                                                                                                                       |
| `unix//path` upstreams; `transport fastcgi` and `php_fastcgi`                                                                                                                                                                                                                       |
| `dynamic a` / `dynamic srv` (upstreams that come and go by a name's answer); `transport http { proxy_protocol, max_conns_per_host }`; `method`, `rewrite`; `health_follow_redirects`, `health_upstream`; `lb_retry_match`; a `trusted_proxies` of the proxy's own |

| Not meant to                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `request_buffers`, `response_buffers` (responses are always streamed as they arrive); `transport http { read_buffer, write_buffer, max_response_header, dial_fallback_delay, expect_continue_timeout, compression, local_address, network_proxy, forward_proxy_url, keepalive_interval, keepalive_idle_conns, keepalive_idle_conns_per_host, tls_curves, tls_renegotiation, a tls_trust_pool other than file, tls_client_auth with a name for Caddy to obtain a certificate for }`; port ranges in `to`; the `{upstream_*}` placeholders; `verbose_logs` |

A setting that is not read is an error at start, never ignored.

### Log privacy

What every log shows of a request — the access logs, the request checks' event logs — is set by
one policy, the global option `log_policy`, read again by a reload (docs/logging.md has the
model). Each value has a class: `secret` (credentials), `personal` (the client's address),
`payload` (what the request carried, the URI's query values), `public` (what the server decided).
Where a value came from may raise its class: a query parameter named in `secret_params`, or one
a JWT may come in (`from_params`, as the JWT file is loaded now), is a secret; so are the
`Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` headers and the ones
`secret_headers` adds, and body fields named `password`, `secret`, `token`, `api_key`… and the
ones `secret_fields` adds. `path_classes` gives a class to the path segments a `*` covers.

```caddyfile
{
	log_policy {
		secret_params sid sessionid
		secret_headers x-api-key
		secret_fields pincode
		path_classes {
			/reset/* secret
			/users/*/orders personal
		}
		personal show      # show, truncate (/24, /48), hash, redact, drop
		payload show 200   # show (cut to bytes), redact, drop
		secret redact      # redact, hash
	}
}
```

The defaults are those above without the lists: the lines as before, with `REDACTED` for each
secret. A site's `log` and a check's `log:` may set their own action for a class, in either
direction, within the bounds of the class (a secret is never shown, and a body's password is never
hashed even under `secret hash`):

```caddyfile
example.com {
	log {
		output stdout
		privacy {
			personal hash
		}
	}
}
```

```yaml
log: { output: /var/log/web/jwt.log, privacy: { personal: truncate } }
```

`hash` is an HMAC-SHA256, 16 hexadecimal characters after `h:`: the same value hashes alike in
every line and every replica given the same key, `WEB_LOG_HASH_KEY` (at least 16 bytes), or, without
it, one derived from `WEB_TLS_TICKET_SEED`; with neither, a key of the process alone. A reload
keeps the key. A dropped address leaves its key out of a JSON line and is `-` in a console one.
**The request's id.** Every line about a request — the access log's JSON line and every event
log's — has `request.id`, the same in all of them whatever each hides: 32 hexadecimal
characters, unique within the process by construction and across processes by 64 random bits
drawn at start (not unguessable, nor need it be: it ties lines together, it grants nothing).
`{http.request.id}` gives it to an upstream or an error page:

```caddyfile
example.com {
	log
	reverse_proxy app:8080 {
		header_up X-Request-Id {http.request.id}
	}
}
```

From a peer in `trusted_proxies` an `X-Request-Id` (visible ASCII, at most 128 bytes) is taken as
the id, and a W3C `traceparent` gives `request.trace_id` (a trace covers many requests, so it is
never the id); from any other client both are ignored. A site that neither logs nor runs a request
check carries no id, and `{http.request.id}` makes one at each use there. The console format
of the access log is as it was.

The modules' event lines (the request filter's) take the policy in their address and URI, with
the policy's own privacy (their `log:` gets a `privacy` with step 3 of docs/logging.md); the
values in their hits (`matched`) keep the module's own hiding until then.

### Request checks: JWT and OpenAPI


Two modules check requests: their JWT ([`src/jwt`](../src/jwt)), then the OpenAPI spec of the API
they are for ([`src/apifw`](../src/apifw)); a third, before them, refuses nothing and tells the
signed requests of bots from the rest ([`src/botauth.rs`](../src/botauth.rs)). Each is a Cargo
feature (`jwt`, `api-firewall`, `bot-auth`, all in the default build; without one, none of its code or dependencies is built) and is used only when
its YAML file is named — the Caddyfile stays Caddy's. A file that does not load stops the server
at startup with the reason; `webfast validate` loads them too and says what it found. A
refused request is answered, and logged in the site's access log, like any other. Each module
also writes what it refused, and what `log_only` let through, to its own event log (below). The
modules a binary is built with (the request filter, the browser challenge: crates of
[webfast-modules](https://github.com/ops-pro/webfast-modules), docs/modules.md) add checks of
their own before these two; their directives, files and variables are documented there.

**What a check covers** is set in the module's own file, never in the Caddyfile, so an edit there
cannot switch a check off. A JWT rule or an API covers requests in one of two ways:

- **By host, path and method**, checked before the site's routes and ready answers, so no file or
  proxied path is served past it.
- **By upstream**, with `upstreams: [app:8787]`: what the routes send to that upstream, checked
  by the `reverse_proxy` just before the request goes, as it goes there (after any `rewrite` or
  `handle_path`). Host, path and method narrow it further. This follows the routes: the app's
  spec bound to `app:8787` with `base_path: /api` covers the app's API, but neither an
  event-streaming service under `/api/stream/*` nor the pages the app renders outside `/api`.

Upstreams are written as `reverse_proxy` takes them. One that no `reverse_proxy` sends to stops
the server at startup, and `validate` says so, so a typo or a changed route cannot leave requests
unchecked. Among the rules, or the APIs, of one kind the first that matches decides; a request
can meet one of each kind.

With `cache` (Proxy cache), a stored answer goes only to a request that passes the checks bound
to the upstream it came from, and the answer to a request whose token was verified is kept only
when it says it may be shared (`public`, `s-maxage`, `must-revalidate`), as for a request with
`Authorization`: the token may not reach the upstream. A reload (SIGHUP) reads both files again
with the Caddyfile and takes the three together or none (docs/operations.md "Reloading"): a file
that does not load, or a check bound to an upstream the new Caddyfile's routes no longer send to,
refuses the reload, and the checks running stay.

**JWT** (`WEB_JWT_CONFIG`), after Istio's RequestAuthentication and Envoy's jwt_authn:

```yaml
mode: block # block | log_only; a rule may set its own
log: { output: /var/log/web/jwt.log } # see "Event logs" below; none: the server's log; privacy: Log privacy
providers:
  keycloak:
    issuer: https://id.example.com/realms/main
    audiences: [api] # the token's aud must name one (403 otherwise)
    jwks_uri: https://id.example.com/realms/main/protocol/openid-connect/certs # or jwks / jwks_file
    # from_headers: [{name: Authorization, prefix: "Bearer "}]   the default
    # from_params: [access_token]   from_cookies: [session]
    output_claim_to_headers:
      [{ header: X-User, claim: sub }, { header: X-Roles, claim: realm_access.roles }]
    # output_payload_to_header: X-Jwt-Payload   forward_original_token: false   clock_skew: 60s
    # require_expiration: true   max_lifetime: 24h   jwks_cache_duration: 10m   jwks_fetch_timeout: 5s
rules: # the first that matches decides; none: the request is not looked at
  - match: { paths: ['/api/public/*'] } # no providers: not checked
  - match: { paths: ['/api/v2/*'] }
    providers: [keycloak]
    mode: log_only # tried on live traffic first: failures are written down, requests go on
  - match: { paths: ['/api/*'], methods: [POST, PUT, DELETE] }
    providers: [keycloak]
  - match: { paths: ['/api/*'] }
    providers: [keycloak]
    allow_missing: true # as Istio: no token passes, a bad one does not
  - match: { upstreams: [stream:8800] } # what the routes send to the streaming service
    providers: [keycloak]
cache: { tokens: 10000 }
```

A rule may guard a **protected resource** of OAuth 2.0 (RFC 9728) — which is what an MCP server
is to its clients: the Model Context Protocol's authorization asks exactly this of it. The
server then does the resource server's part at the edge, and the MCP server behind it gets
requests that are already authorized:

```yaml
providers:
  keycloak:
    issuer: https://id.example.com/realms/main
    jwks_uri: https://id.example.com/realms/main/protocol/openid-connect/certs
    output_claim_to_headers: [{ header: X-User, claim: sub }]
resources:
  tools:
    resource: https://mcp.example.com/mcp # the URL its clients reach it at: what a token's aud names
    scopes_supported: ['mcp:tools'] # optional, as resource_name and resource_documentation
    # authorization_servers: [...]         unset: the issuers of the providers of its rules
rules:
  - match: { hosts: [mcp.example.com], paths: ['/mcp', '/mcp/*'] }
    providers: [keycloak]
    resource: tools
    scopes: ['mcp:tools'] # every one must be in the token's scope (or scp)
```

- **The metadata** is served at the resource's well-known address, on its host, to anyone and
  before the routes: `https://mcp.example.com/.well-known/oauth-protected-resource/mcp` for the
  resource above (the resource's path after the well-known one; a resource at the root of its
  host has it at `/.well-known/oauth-protected-resource`). It names the resource, its
  authorization servers, `scopes_supported` and `bearer_methods_supported: ["header"]`.
- **A request without a token** is answered 401 with
  `WWW-Authenticate: Bearer scope="mcp:tools", resource_metadata="https://…/oauth-protected-resource/mcp"`:
  where a client that knows nothing yet finds the metadata, and what to ask the authorization
  server for.
- **A token must have been issued for this resource** (RFC 8707): its `aud` names the resource's
  URL. A provider with `audiences` says what its tokens for this server carry instead (an issuer
  that names an API its own way), and that is what is asked. A token for another audience is
  not valid here: 401 with `error="invalid_token"` — for a rule with a resource, not the 403 the
  other rules answer, which OAuth keeps for scopes.
- **A token without one of the rule's `scopes`** is answered 403 with
  `error="insufficient_scope"`, the scopes and the metadata's address, so a client can come back
  with a token that has them.
- The token is taken off before the upstream, as ever (`forward_original_token: false`): an MCP
  server must not be handed a token to pass on. Give it who asks in claim headers.
- Not done here: the authorization server's own part (its metadata, client registration, the
  flow itself) — that is the issuer's.

- Paths match as the `path` matcher does (decoded, cleaned, case-insensitive). Missing token: 401
  `Jwt is missing`; bad signature, wrong issuer, expired, not yet valid: 401; audience: 403
  (Envoy's answers, with `WWW-Authenticate: Bearer`).
- In `log_only` a failed check is written to the event log and the request goes on as it came:
  the token left in place, no claim headers. That way a rule can run on live traffic before it
  refuses anything.
- Accepted: RS256/384/512, PS256/384/512, ES256, ES384, EdDSA. Not: `none`, HMAC (a shared secret
  has no place at the edge, and refusing it rules out algorithm confusion), RSA under 2048 bits,
  tokens with `crit`, tokens over 16 KiB.
- Keys are parsed into aws-lc-rs keys once; a `jwks_uri` (HTTPS with the Mozilla roots built in) or
  `jwks_file` is read again every `jwks_cache_duration` in the background, sooner after a failure.
  A token signed with a key id not known yet asks for an early read and waits for it — at most one
  every 30 s, so made-up key ids cannot make the server hammer the issuer.
- The headers claims are written to are taken off every request first: a client cannot send
  `X-User` itself, also on paths no rule covers. Nor `X_User` or `X.User`, which PHP, CGI, WSGI
  and Rack read as the same `HTTP_X_USER`.
- Verified tokens are kept (by their BLAKE3 hash; 16 shards, two generations): a token seen again
  costs 0.6–0.85 µs, a new one 20 µs (RS256), 43 µs (EdDSA) or 68 µs (ES256) — release build.

**Signed bots** (`WEB_BOT_AUTH_CONFIG`, the `bot-auth` feature), Web Bot Auth: crawlers and
agents that sign their requests (HTTP Message Signatures, RFC 9421, tag `web-bot-auth`; the
IETF webbotauth group's drafts) are told from those that only say who they are in `User-Agent`.

```yaml
header: X-Verified-Bot # the request header a verified agent's name goes in (this is the default)
log: { output: /var/log/web/bot-auth.log } # signatures not taken; none: the server's log
# clock_skew: 60s   max_validity: 24h
agents: # the agents trusted, and where their keys are
  chatgpt:
    directory: https://chatgpt.com # its key directory, at the well-known path of this host;
    # a URL with a path is taken as the directory's own. cache_duration: 1h   fetch_timeout: 5s
  our-monitor:
    jwks_file: monitor-keys.json # or jwks: the keys themselves (a JWKS)
```

- This check **refuses nothing**. It runs before every other check, takes the header off every
  request (a client cannot send it, nor `X_Verified_Bot`), and sets it to the agent's name on a
  request whose signature holds. What comes after acts on it: a matcher, the request filter,
  the upstream.

  ```caddyfile
  @bots header X-Verified-Bot *
  rate_limit @bots { … }          # a zone of their own
  challenge {
  	except {
  		header X-Verified-Bot *   # a signed agent is not asked to prove it is a browser
  	}
  }
  ```

- **Who is trusted is in the file.** A signature by a key that is in no named agent's keys is
  not looked at further, and nothing is fetched because a request says so (`Signature-Agent`
  only tells whose directory to read again when a named agent has a new key, at most every
  30 s).
- **What a signature must say**: `created`, `expires`, `keyid` (the key's JWK thumbprint) and
  `tag="web-bot-auth"`; it must cover `@authority` or `@target-uri`, so it is for this host and
  no other, and `Signature-Agent` when the request has one. It must not be expired, nor valid
  for longer than `max_validity`. Algorithms: `ed25519`, `rsa-pss-sha512`, `rsa-v1_5-sha256`,
  `ecdsa-p256-sha256`, `ecdsa-p384-sha384`. Covered components that are filled in: `@authority`,
  `@target-uri`, `@method`, `@scheme`, `@path`, `@query`, `@request-target`, and request fields
  as they are (`"signature-agent";key="…"` too); a signature that covers anything else is not
  taken.
- **Only over TLS**, or from a trusted proxy that ended it (`trusted_proxies`; its
  `X-Forwarded-Proto` is the scheme): elsewhere a signature could be read on the way and used.
- A signature that is not taken is a line in the event log (`"logger": "bot-auth"`,
  `"msg": "signature not taken"`, `reason`: `malformed`, `incomplete`, `uncovered`,
  `unsupported-component`, `expired`, `not-yet-valid`, `validity-too-long`, `unknown-key`,
  `bad-signature`, `insecure`), and the request goes on as any other.
- Not done: a store of the nonces seen. Within its validity a signed request can be sent again
  to the host it was made for — by whoever could read it, which TLS leaves to the two ends.
- The drafts are not final (the working group took them up in 2026): the field names and the
  tag are as its draft and the agents in the field have them now.

**OpenAPI** (`WEB_API_FIREWALL_CONFIG`), after Wallarm API Firewall:

```yaml
log: { output: /var/log/web/api-firewall.log } # see "Event logs" below; none: the server's log; privacy: Log privacy
apis:
  - spec: openapi.yaml # relative to this file; YAML or JSON, OpenAPI 3.0 or 3.1; or a source, below
    upstreams: [app:8787] # what the routes send to the app; none: checked before the routes
    base_path: /api # the spec's paths are under it; hosts: [api.example.com] to narrow it
    mode: block # block | log_only | off
    unknown_query_params: block # block | allow
    strict_bodies: false # true: objects may not carry properties their schema does not name
    max_body_size: 1MB
    # block_status: 403   reason_header: false   pass_options: false
    endpoints: # per operation: the spec's path template, the method optional
      - { method: POST, path: /orders, mode: log_only }
```

- Every request under the base must be an operation of the spec, with its path, query, header
  and cookie parameters and its body as the spec says, and the credentials its `security` asks
  for present (presence only: the JWT module verifies tokens). In `block` a violation answers 403
  with an empty body (`reason_header: true` adds `apifw-validation-status`); in `log_only` it is
  written to the event log and the request goes on. A body over `max_body_size` gets 413, a
  compressed one 415, and one that is read to be checked and has not come whole in a minute 408,
  in any mode. A query string or form body of more than 1000 pairs is a
  violation (`request-query:too-many`, or the body's reason): it is not read further.
- The spec is compiled once: a trie of path segments to operations, typed readers for the
  parameters, JSON Schema 2020-12 validators (OpenAPI 3.0 schemas converted: `nullable`, boolean
  exclusive bounds, `int32` ranges, `readOnly` properties refused in requests; patterns with the
  linear-time `regex` engine; formats checked). A request costs 32 ns outside any API, 1.1 µs for a
  GET with three parameters, 1.5 µs for a POST with a small JSON body.
- Where Wallarm's source showed gaps, this does otherwise: the body is read once and exactly those
  bytes go upstream; paths and query strings are decoded once and strictly (a broken escape, an
  encoded `/`, dot segments, `//`, a parameter that is not an array given twice are violations);
  whether a request is under an API is decided on the path as the matchers see it, so `/API/x` or
  `/x/../api/y` do not slip past; compressed bodies are refused, not inflated; nothing fails open
  (an undeclared body type is a violation).
- Not done yet: request bodies declared as multipart, binary or XML are checked for their type and
  size only; responses are not validated; references to other files are not followed.

`spec` is a file name, read once at startup, or a source kept current while the server runs:

```yaml
spec:
  uri: /api/openapi.json # a path, asked of this server's own routes in process; or an http(s) URL
  # file: openapi.yaml   instead of uri: a file, read again when it changes
  refresh: 1m # how often to look again; 1m for a uri by default, a file only when set
  ttl: 24h # how long the last good spec holds while its source fails; by default for ever
  timeout: 5s
  headers: { Authorization: 'Bearer ${SPEC_TOKEN}' } # a uri only; ${VAR} from the environment
```

- A path goes through the site's routes as a request would: a file the server serves, or the app
  it proxies to. It is marked so that the request checks skip it, so the spec can sit under the
  API's own base path without being in the spec. The same path asked from outside is checked
  like any other.
- Each look is a conditional request (`If-None-Match`, `If-Modified-Since`; for a file its size,
  time and inode). An unchanged spec costs a 304 and nothing is compiled. A changed one is
  compiled off the request threads and replaces the old one whole; requests in flight keep the
  one they found.
- A source that cannot be read, or a spec that does not compile, leaves the last good one in place
  and is tried again sooner: after 1 s, then doubling, at most `refresh` or 60 s. Until there is a
  spec, or once `ttl` passes without a good look, the API's requests get 503 `spec:unavailable`
  in `block` and go on in `log_only`. The rest of the site is not held up.

**Event logs.** With `log: { output: … }` in a module's file, what it refused, and what `log_only`
let through, goes there as one JSON line per request: to a file (relative to the module's file,
appended to and opened again when logrotate moves it), `stdout`, `stderr` or `discard`. The access
log's writer threads write the lines in batches, so no request waits for the disk. Without `log`
the events go to stderr, next to the server's own log, in the same shape and the same batches
(and only at a `LOG_LEVEL` that shows `info`, or `warn` for the requests let through). In a
read-only container a file needs a writable mount for its directory.

```json
{
  "level": "info",
  "ts": 1760788800.123,
  "logger": "jwt",
  "msg": "request refused",
  "request": {
    "id": "6f0c2a9e41d3b7580000000000000001",
    "client_ip": "203.0.113.7",
    "method": "GET",
    "host": "api.example.com",
    "uri": "/api/orders?limit=10&access_token=REDACTED"
  },
  "reason": "expired",
  "detail": "",
  "status": 401
}
```

- A request let through has `"level": "warn"` and `"msg": "request let through (log_only)"`, with
  the status it would have got.
- `reason` is short and fixed. The JWT module gives `missing`, `malformed`, `unknown-issuer`,
  `unsupported-algorithm`, `unknown-key`, `bad-signature`, `no-expiration`, `expired`,
  `not-yet-valid`, `lifetime-too-long` or `audience`. The API firewall gives what
  `apifw-validation-status` carries, such as `request:unknown-operation`,
  `request-parameter:query:limit`, `request-body:application/json` or `spec:unavailable`, with
  the particulars in `detail`.
- Tokens are not written: the values of the query parameters a JWT may come in show as
  `REDACTED` — in the event logs and in the access log, by the names as the JWT file is loaded
  now (a reload that changes `from_params` changes them), on every request whether the JWT check
  ran on it or not. A schema error says where and which keyword failed, such as
  `/password: minLength`, never the value. The rest of the URI is as sent.

## Differences from Caddy

Those an answer shows are checked by `compat/`:

- `log_policy` (a global option) and `privacy` in a site's `log` are webfast's own (Log privacy):
  what the logs show of a request, by the class of each value.

- ETags are hashes of the content (48 bits of BLAKE3 as 8 characters of base64url; a ninth
  character, `b`, `g` or `z`, for a representation `encode` made on the fly, `d` and 8 characters
  of the dictionary's hash for a `dcz` delta; an upstream's ETag gets `.` and the letter instead),
  not modification time and size; there is no
  `Last-Modified`.
- Automatic HTTPS obtains certificates by HTTP-01 or TLS-ALPN-01 only (no DNS-01, so no
  wildcards), has no `tls internal`, in a `tls { … }` block only `protocols`, `ciphers`, `curves` and `client_auth`, no on-demand TLS, and orders one
  certificate at a time; a host whose certificate is not there yet gets no certificate at all in a
  handshake (Caddy serves none either, but answers plain HTTP meanwhile).
- A header a request's `Connection` names (`Connection: close, X-User`) is removed as the request
  comes in, so no matcher, check or `request_header` meets it; Caddy removes it when the proxy
  sends the request, by name, with whatever was set under that name meanwhile. `request_header`
  and `header_up` to a value no header can hold (a placeholder filled in with a line break)
  remove the header; Caddy fails such a request at the proxy.
- `client_auth` (Client certificates): the pool sources are `file`, `inline` and `http`, with
  `refresh`, `max_stale` and `revocation` as webfast's own; a site with it has no HTTP/3 and
  resumes no TLS session; and a request for it over a connection opened for another site gets
  421 where Caddy, with `strict_sni_host` on, answers 403.
- `reverse_proxy` balances over addresses, not names: an upstream name with several addresses is
  as many servers for `lb_policy` and the health settings (Caddy: one upstream, the dialler
  trying its addresses in turn). With every server down the request gets 503, as in Caddy; a name
  that does not resolve yet gets 502 for its requests until it does, as in Caddy (the start goes
  on; the name is tried again with a back-off up to a minute).
- A `reverse_proxy` without `fail_duration` still marks a server no connection can be made to
  (three in a row, for 250 ms at a time), so the requests for an upstream that is gone are
  answered 503 at once, where Caddy tries a connection for each and answers 502. `fail_duration
  0` is Caddy's behaviour. And a marked server, with or without settings, comes back by one
  request sent to try it, where Caddy sends it every request again the moment `fail_duration`
  ends (Upstreams, A server that is down).
- Proxied responses get no `Via`; the upstream gets the client's `Accept-Encoding` as it is (Caddy's
  transport asks for gzip when the client sent none).
- A failed request keeps the site's deferred headers, on the bare status and on the page
  `handle_errors` answers with (Caddy drops them).
- Error pages: `file_server` in `handle_errors` sends the page whole, never a 304 or a range (Caddy
  answers a bare status for a matching ETag, and cuts the page to a range); `{err.message}` of a
  proxy failure is the status text (Caddy's is the network error, with the upstream's address);
  the blocks see the request's headers as the client sent them (Caddy: as `request_header` left
  them); `{err.id}` and `{err.trace}` are not supported.
- `text/event-stream` is never compressed, nor a response with `Incremental: ?1` (RFC 10036; Caddy
  compresses it frame by frame). Responses are always streamed as they come.
- Limits Caddy does not have (docs/operations.md, Limits): `response_header_timeout` 60 s by
  default (`0` restores Caddy's none), 10 s for a TLS handshake with an upstream (`tls_timeout`),
  408 for a request body the client stops sending, at most 64
  non-overlapping ranges, redirect targets kept on the site, client identity headers
  (`X-Real-IP`, `CF-Connecting-IP`, `Forwarded`, …) dropped from untrusted peers.
- A WebSocket tunnel keeps the place of the connection it came from, so it counts against the
  connection limits; it has no idle limit, and closes when the server stops, with a Close frame
  to both sides as Caddy's. A reload leaves tunnels open unless `stream_close_delay` is set
  (Caddy closes them at once without it), but for those to an upstream it took out; and with
  `stream_close_delay` they close spread over the delay, each at its own moment (Caddy: all
  together when it ends). A 101 for another protocol than asked for is refused, as in Caddy. `stream_timeout` as in Caddy, with the Close
  frame too. A handshake whose connection to the upstream fails is tried at another
  (`lb_retries`), and a tunnel's close has its own line in the access log.
- A file larger than `WEB_MAX_FILE_IN_MEMORY` is streamed from disk with an ETag from its size and
  modification time (as Caddy's), and answers at most one range: several get the whole file (Caddy:
  multipart/byteranges).
- Brotli on the fly is built in; Caddy needs the `caddy-brotli` plugin to read `encode … br`.
- TLS to an upstream verifies against the Mozilla roots built into the binary, where Caddy
  takes the system's store (the image has none). With a placeholder in `tls_server_name` the
  connections are kept, apart by name; Caddy makes a transport for every such request.
- HTTP/2 to an upstream: a connection carries 250 requests at the most, and fewer when the
  upstream takes fewer; Caddy has the upstream's limit alone. The upstream may send 2 MiB of a
  response before the client has read it (Caddy: 4 MiB), and 1 GiB over all the responses of
  the connection, as Caddy. `h2c://` upstreams with TLS in the transport are an error (Caddy
  speaks HTTP/2 over that TLS).
- As in Caddy 2.11.9, a response that `encode` could have compressed says `Vary:
  Accept-Encoding` also when it goes out as it is (the client asked for no encoding, or a HEAD),
  and so does a 304: a shared cache in front must not give one client's answer to the next
  without looking. A 206 is never compressed on the fly, nor says it.
- No automatic certificates (ACME): `tls` takes PEM files, which are re-read when they change.
- `strict_sni_host` is on by default and answers 421 to a request whose Host is served with
  another certificate than the connection's (RFC 9110 §15.5.20); Caddy's `on` wants the Host to
  equal the SNI name and answers 403, which coalesced HTTP/2 connections do not survive.
  `insecure_off` turns it off. `WEB_TLS_STRICT_SNI=on` gives no certificate to a handshake without
  SNI or for a name no site names (Caddy: the default certificate).
- JWT validation and OpenAPI request validation are built in (Request checks) and configured
  outside the Caddyfile; Caddy needs plugins for each.
- Compression dictionaries (`dcz`): Caddy has none; the `Use-As-Dictionary` header is just a
  header to it.
- Early Hints (`respond 103`) go out over HTTP/3 only (Caddy: over every protocol); a file's ready
  answer is not preceded by them (it is as quick as they would be). Of the 1xx statuses `respond`
  takes only 103.
- The configuration is reloaded with SIGHUP (docs/operations.md, Reloading); Caddy reloads
  through its admin API (`caddy reload`), which `admin off` turns off.
- `rate_limit` is built in; Caddy needs the caddy-ratelimit plugin. A zone is a GCRA, not a
  sliding window: after `events` at once a key gets one request back every `window / events`,
  so a key that rested may pass up to twice `events` within one window (the plugin: never more
  than `events` in any window, but it keeps a timestamp per request of the window, where a key
  here takes 16 bytes), and the `Retry-After` values differ. Refused requests are logged as a
  summary per zone and `sweep_interval` (the plugin: each one); a zone holds at most
  `WEB_RATE_LIMIT_KEYS` keys (the plugin: no bound); no metrics, no `distributed` limits.
- A client's requests at the upstreams at once are limited (`WEB_MAX_UPSTREAM_REQUESTS_PER_IP`,
  256): Caddy has no such limit.
- `servers { timeouts }`: the idle times of a request body and of a response are 30 s
  (`WEB_STALL_TIMEOUT`; Caddy: a minute) and cannot be turned off; a least rate counts the time
  spent waiting for the client, not all the time since the start; `write_max_chunk` does nothing;
  there is no `timeouts` directive for a route (Timeouts).
- `cache` is built in; Caddy needs the cache-handler plugin (Souin). Kept are GET answers with
  status 200 only (Souin: also 203, 204, 301, 404, 410 and others, and in its older releases
  answers with Set-Cookie); an answer that names no lifetime is not kept for a request with
  a Cookie (Souin does not look at a request's cookies); `ignore_headers` is nginx's, not the
  plugin's; of the plugin's `key` only `headers`, and the key always holds the scheme, host,
  path and query;
  one entry per URI, every encoding made from it (Souin stores what `encode` made, a variant per
  Accept-Encoding, each from the upstream); stored after the first client has its answer, so a
  miss's `Cache-Status` says `stored` before it is (Souin answers once stored); `stale` lets every
  answer be served stale (Souin: those whose Cache-Control allows it); HEAD is answered from what
  GET stored (Souin passes it on). `Cache-Status` names `webfast` and shows no key, and its values and `Age`
  differ; only memory as storage.

## Environment

The core's variables; the optional pieces of the core are the cargo features `rate-limit`,
`proxy-cache`, `jwt`, `api-firewall`, `compress-files`, `acme` and `mimalloc`, on by default. A
module compiled into the binary (the request filter, the browser challenge: crates of
[webfast-modules](https://github.com/ops-pro/webfast-modules)) brings variables and directives of
its own, documented there; a variable of a module the binary was built without stops the start.

| Variable                           | Default     | What it sets                                                                                                                                                                                                                                                       |
| ---------------------------------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `LOG_LEVEL`                        | `info`      | the server's own log (JSON on stderr); `debug` also via the `debug` global option                                                                                                                                                                                  |
| `WEB_MAX_MEMORY`                   | `512MiB`    | what the site files may take in memory, over all roots; a site that does not fit stops the startup, a change that does not fit is not taken                                                                                                                        |
| `WEB_MAX_FILE_IN_MEMORY`           | `16MiB`     | a larger file (a video, an archive) is not held in memory but streamed from disk for each response; `off`: every file in memory (docs/operations.md, Files and memory)                                                                                             |
| `WEB_LZ4_MIN_SAVING`               | `25`        | a file of up to 1 MiB is kept as an LZ4 block when that saves at least this many percent; `off`: never                                                                                                                                                             |
| `WEB_FILES_WATCH`                  | `auto`      | changed files picked up: `auto` (inotify on a local filesystem, polling elsewhere), `inotify`, `poll`, `off` (the files as loaded at startup)                                                                                                                      |
| `WEB_FILES_POLL`                   | `30s`       | how often a polled root is looked at again                                                                                                                                                                                                                         |
| `WEB_WORKERS`                      | `auto`      | threads serving connections, 1–1024 (`auto`: one per CPU the process may use, at most 64 — a container's CPU limit counts)                                                                                                                                         |
| `WEB_RUNTIME`                      | `per-core`  | `per-core`: a thread with its own runtime per listening socket (Unix); `shared`: one multi-threaded runtime for all connections                                                                                                                                    |
| `WEB_RELOAD`                       | `immediate` | what a reload (SIGHUP) does to open connections: `immediate`, their next request gets the new configuration; `lazy`, they keep theirs until they close; `drain`, as lazy, each closed at a random moment within `WEB_RELOAD_DRAIN` (docs/operations.md, Reloading) |
| `WEB_RELOAD_DRAIN`                 | `60s`       | with `WEB_RELOAD=drain`, the window over which the connections a reload leaves on the old configuration are closed; `0`: all at once                                                                                                                               |
| `WEB_H2_WEBSOCKET`                 | `on`        | `off`: WebSocket over HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220) is not offered, and browsers open every WebSocket over HTTP/1.1, on a connection of its own |
| `WEB_RATE_LIMIT_KEYS`              | `1000000`   | the keys a `rate_limit` zone holds at most (some 34 MiB when full); a full zone refuses a new key unless keys at rest can be dropped                                                                                                                               |
| `WEB_RATE_LIMIT_DRY_RUN`           | `off`       | `on`: `rate_limit` refuses nothing, its zones only count and log what they would refuse                                                                                                                                                                            |
| `WEB_MAX_UPSTREAM_REQUESTS_PER_IP` | `256`       | a client's requests at the upstreams at once (`reverse_proxy`, until the response ends; behind a trusted proxy, the client it names); more are refused with 429; `0`: no limit (docs/configuration.md, Rate limits)                                                |
| `WEB_PROXY_CACHE_MEMORY`           | `64MiB`     | what the answers kept by `cache` may take, every encoding counted; past it the least asked for go first; `off`: nothing is kept (docs/configuration.md, Proxy cache)                                                                                               |
| `WEB_COMPRESSED_FILES_MEMORY`      | `64MiB`     | what the compressed variants of files without a precompressed sibling may take; past it the least asked for go first; `off`: none are made (docs/operations.md, Compressed variants) |
| `WEB_TLS_STRICT_SNI`               | `off`       | `on`: a TLS handshake without SNI, or for a name no site names exactly or by a wildcard, gets no certificate and ends with an alert (docs/operations.md, TLS and HTTP/3) |
| `WEB_TLS_TICKET_SEED`              | unset       | A secret of at least 32 bytes from which the TLS session ticket keys are made: replicas given the same seed resume each other's sessions, also after a restart (docs/operations.md, TLS and HTTP/3). Unset: keys of the process alone |
| `WEB_TLS_TICKET_SEED_FILE`         | unset       | A file holding that secret (a mounted secret), in place of `WEB_TLS_TICKET_SEED`; not both |
| `WEB_LOG_HASH_KEY`                 | unset       | The key of `hash` in the logs (Log privacy), at least 16 bytes. Unset: derived from `WEB_TLS_TICKET_SEED`, else a key of the process alone |
| `WEB_JWT_CONFIG`                   |             | the JWT module's YAML file; unset: no JWT checks (Request checks) |
| `WEB_BOT_AUTH_CONFIG`              |             | the signed bots' YAML file; unset: signatures are not looked at (Request checks) |
| `WEB_API_FIREWALL_CONFIG`          |             | the API firewall's YAML file; unset: no OpenAPI checks (Request checks) |
| `WEB_ACME_DIR`                     | `/data/acme` | where the obtained certificates, their keys and the ACME account are kept (Automatic certificates) |
| `WEB_DNS_TTL_MIN`, `WEB_DNS_TTL_MAX` | `5s`, `1h`  | the TTL of an upstream name's answer is kept within these; the name is resolved again at 90% of it (docs/dns.md) |
| `WEB_DNS_TIMEOUT`                  | `5s`        | one DNS query at most; a name that does not resolve answers 502 until it does |
| `WEB_DNS_IPV6`                     | `on`        | `off`: upstream names are resolved to IPv4 addresses only |
| `WEB_MAX_CONNECTIONS`              | `16384`     | open connections, TCP and QUIC together, a WebSocket tunnel on an HTTP/2 stream being one more; `0`: no limit                                                                                                                                                      |
| `WEB_MAX_CONNECTIONS_PER_IP`       | `256`       | open connections per client address (an IPv6 /64 is one; trusted proxies are exempt), a WebSocket tunnel on an HTTP/2 stream being one more; `0`: no limit. Past half of `WEB_MAX_CONNECTIONS` an address may hold less: this, scaled by what is left of the other half, 4 at least (docs/operations.md, Limits) |
| `WEB_MAX_NEW_CONNECTIONS_PER_IP`   | `0`         | new connections a client address may make in one second, TCP and QUIC together, refused before the handshake (an IPv6 /64 is one; trusted proxies are exempt); `0`: no limit                                                                                       |
| `WEB_STALL_TIMEOUT`                | `30s`       | a response the client stops taking, or a request body it stops sending, for this long ends it (on HTTP/2 the stream alone, when only it is not taken); `timeouts { write_idle, read_body_idle }` say otherwise for a port (Timeouts)                               |
| `WEB_TCP_CONGESTION`               | `bbr`       | TCP congestion control for the clients' connections; `system`: the kernel's default                                                                                                                                                                                |
| `WEB_LOG_FLUSH_MS`                 | `10`        | access log lines are written in batches this often by a background thread; a full queue drops lines (counted) instead of slowing requests                                                                                                                          |

Durations are written as in the Caddyfile (`500ms`, `30s`, `5m`); sizes as `512MiB`, `1G` or bytes.
A value that does not parse stops the server at startup.
