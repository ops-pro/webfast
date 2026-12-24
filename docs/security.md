# Security: the attacks on a web server, and where webfast stands

What a server at the edge is attacked with — its connections, TLS, each version of HTTP, the
proxy, the cache, the files, the checks in front of an application — and for each kind what
webfast does about it by default, what it does when told to, and what it does not do. The limits
and their numbers are in docs/operations.md (Limits); this is the map they belong to.

It was written from a reading of the code against these kinds in December 2026 (0.1.15), with
the advisories of nginx, Angie, Caddy, lighttpd and Apache httpd and of the libraries webfast is
built on since January 2025 beside it. "What is watched", at the end, is how it stays true: a
new advisory there is weighed against this page, and the page says what came of it.

How a row stands:

| Word          | Means                                                                                         |
| ------------- | --------------------------------------------------------------------------------------------- |
| **covered**   | handled by default, nothing to set; *tested* where a test of this repository shows it         |
| **switch**    | handled once the setting named is on; the default is Caddy's, or the one that breaks nothing  |
| **partly**    | bounded, not closed: the row says what is left                                                |
| **open**      | nothing in the server stands in the way; the row says what does, outside it                   |
| **by design** | not a defect: how the server is meant to work, and what follows from it                       |
| **absent**    | the feature the attack needs is not there                                                     |

"The library's" means the behaviour is hyper's, h2's, h3's, quinn's or rustls's, read in their
source and not exercised by a test here.

## Connections: floods and slow clients

| Attack                                                  | Stands      | What the server does, and what is left                                                                                                                                                                                                   |
| ------------------------------------------------------- | ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Slowloris: a head sent byte by byte                     | covered, tested | `timeouts { read_header }` (30 s) for the whole head, from the connection's start and from the end of each response; HTTP/3 the same for each stream                                                                                |
| Connections opened and left silent                      | covered, tested | the same deadline; on Linux the kernel keeps a connection until its first bytes (`TCP_DEFER_ACCEPT`)                                                                                                                                 |
| A TLS handshake never finished                          | covered     | 10 s over TCP, in the connection's own task; over QUIC 10 s as well since 0.1.15 (it had the idle time, 30 s)                                                                                                                             |
| Idle connections kept                                   | covered, tested | `timeouts { idle }` (5 min): GOAWAY, cut 10 s later; HTTP/2 PING every 60 s; TCP keepalive                                                                                                                                           |
| Slow POST: a body that trickles                         | switch, tested | 30 s with no byte ends the body (408, the upstream let go). Since 0.1.15 Caddy's `timeouts { read_body }` is the time a body has whole, and `read_body_idle <duration> <min_rate>` the least rate it must keep. Neither has a default, here as in Caddy: unset, a byte every 29 s holds its connection and its upstream request |
| Slow read: a response not taken                         | switch, tested | a socket that takes nothing for 30 s is cut; an HTTP/2 stream given no window for 30 s is reset; HTTP/3 the same for each 256 KiB. Since 0.1.15 `timeouts { write }` is the time a response has whole and `write_idle <duration> <min_rate>` the least rate, counted for the response's own bytes on every protocol. Neither has a default: unset, a reader that takes a little every 29 s is not cut |
| Many connections from one address                       | covered, tested | 256 at once (an IPv6 /64 is one address), refused at once past it; trusted proxies exempt                                                                                                                                             |
| Many connections from many addresses                    | partly, tested | 16 384 a port, TCP and QUIC together. Since 0.1.15 an address may hold less once half of them are taken: its 256 scaled by what is left of the other half, 4 at least. The 64 addresses that filled the port stop at two thirds of it, nine places of ten take 288, the last one 4096. A botnet of thousands still fills it; in front of it: the network's (SYN cookies, a firewall's limit) |
| Connections or handshakes made and dropped in a loop    | switch, tested | `WEB_MAX_NEW_CONNECTIONS_PER_IP` (since 0.1.15): so many new connections of an address in one second, TCP and QUIC, the rest refused before the handshake. Off unless set, as in every server looked at: an office or a carrier's NAT makes connections fast too. Unset, only the connections open at once are counted, and each handshake is a signature on the thread that serves the listener's others |
| More connections than the process may have files        | covered, tested | since 0.1.15 the soft `RLIMIT_NOFILE` is raised to the hard one at the start (Linux; Go does it for Caddy), and a warning says when that is under two files for each connection the limits allow. A hard limit that low is the host's to raise (`LimitNOFILE`, `--ulimit nofile`) |
| Memory held by connections that stop reading            | partly      | each connection is bounded (HTTP/2: some 400 KB of response queued a stream, 250 streams; QUIC: 8 MiB of unread bodies, 10 MB to send), and cut after 30 s without progress; the sum over all connections is not budgeted                   |

## HTTP/1.1: parsing and request smuggling

The parser is hyper's, at its strict defaults, and a request goes to an upstream written anew,
never as the bytes that came: `Transfer-Encoding` and `Connection` are not forwarded.

| Attack                                                         | Stands          | What the server does, and what is left                                                                                                                                   |
| -------------------------------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Content-Length with Transfer-Encoding (CL.TE, TE.CL)           | covered (library) | chunked wins, the Content-Length is dropped, the connection closes after the response; a Transfer-Encoding that does not end in `chunked`, or on HTTP/1.0, is 400      |
| Two Content-Lengths                                            | covered (library) | 400 when they differ, one when they agree                                                                                                                              |
| Chunk framing: bare LF, extensions, sizes ("funky chunks", 2025) | covered (library) | a bare LF in a size, an extension or a trailer is refused; extensions and trailers are held to 16 KiB                                                                |
| A head ended by LF alone, folded lines, a space before the colon | covered (library) | folding and the space are refused; LF alone is read as a line's end, and the request leaves rewritten, so no upstream reads the same bytes another way               |
| A head too large, too many fields, a target too long           | covered, tested | 431 over `max_header_size` (16 KiB), 100 fields, 414 over 64 KiB of target                                                                                               |
| A Host that names no host, two Hosts, a target for another host | covered, tested | 400 before anything reads it, the connection closed                                                                                                                      |
| HTTP/1.1 with no Host at all                                   | open            | taken, and routed as a request for no name (RFC 9112 asks for 400, which nginx, Go and Caddy give). Nothing is smuggled by it; it is on the list below                    |
| `Upgrade: h2c` through the proxy ("h2c smuggling")             | covered, tested | since 0.1.15 never tunnelled, and `HTTP2-Settings` goes to no upstream. Before, an upstream that took the upgrade left the client speaking HTTP/2 to it past every route |
| A `Connection` field naming a field the server sets            | covered, tested | since 0.1.15 the fields it names are taken as the request comes in, before any check sets one of that name (see The proxy)                                               |
| Early-response and `Expect` tricks ("HTTP/1.1 must die", 2025) | partly          | hyper frames every request by its own reading and closes a connection whose body was not read. No test here sends such requests: a smuggling corpus is on the list below |

## HTTP/2

| Attack                                                    | Stands            | What the server does, and what is left                                                                                                                                                     |
| --------------------------------------------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Rapid Reset (CVE-2023-44487)                              | covered, tested   | h2's own count of streams reset before they were taken, and the server's of those reset within a second of asking: 250 that are half of a connection's requests close it                  |
| MadeYouReset (CVE-2025-8671)                              | covered (library) | h2 counts the resets it is made to send (GOAWAY past 1024); a request dropped that way counts with the above                                                                               |
| CONTINUATION flood, HPACK bomb, "HTTP/2 Bomb" (2026)      | covered (library) | the decoded field section is held to `max_header_size` (each field its name, value and 32 bytes), whatever the frames; a stream that stalls is reset after 30 s                           |
| A response the client gives no window for (VU#885548, 2026) | partly          | what is queued is bounded a stream (some 400 KB) and the stream reset after 30 s; see Memory, above                                                                                        |
| SETTINGS, PING, empty DATA, WINDOW_UPDATE floods          | partly (library)  | h2 answers one SETTINGS and one PING at a time and counts empty DATA frames; there is no limit of frames a second                                                                          |
| Too many streams                                          | covered           | 250 a connection                                                                                                                                                                           |
| Connection fields, a `TE` other than `trailers`, a bad `:authority` | covered | h2 refuses the first two as malformed; an `:authority` and a Host for different hosts are 400                                                                                         |
| CONNECT for anything but a WebSocket                      | covered, tested   | 501; `WEB_H2_WEBSOCKET=off` offers none                                                                                                                                                    |
| HTTP/2 without TLS                                        | switch            | off unless `protocols h2c`, and then by prior knowledge only: there is no upgrade from HTTP/1.1                                                                                            |

## HTTP/3 and QUIC

| Attack                                                         | Stands          | What the server does, and what is left                                                                                                                                                                                      |
| -------------------------------------------------------------- | --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Amplification from a forged address                            | covered (library) | quinn sends no more than three times what it was sent before the address is proven                                                                                                                                        |
| Handshakes from forged addresses                               | covered, tested | with 64 handshakes under way an unproven address gets a Retry, which a forged one never answers. Since 0.1.15: before, a handshake stopped being counted the moment it began, and the Retry never came                      |
| A Content-Length that is not the body's                        | covered, tested | since 0.1.15: 400, or the body fails where it differs. h3 does not look, and the length went to an HTTP/1.1 upstream as the request's framing: the upstream waited for bytes that the next request on the connection supplied (request smuggling) |
| `Connection`, `Transfer-Encoding`, `Upgrade`, `Keep-Alive`, a `TE` other than `trailers` | covered, tested | since 0.1.15: 400, as h2 does for HTTP/2 (RFC 9114, 4.2)                                                                                                                          |
| 0-RTT replay                                                   | by design       | early data is answered for GET, HEAD and OPTIONS alone, marked `Early-Data: 1` for the upstream; anything else is 425. An application for which a replayed GET matters reads the mark                                       |
| Fields that unpack large (QPACK; "Header Accordions", 2026)    | partly          | the field section is held to `max_header_size` decoded, and a frame over 64 KiB ends its stream; the QPACK table itself is h3's and was not read                                                                            |
| Streams opened and reset                                       | partly          | 250 a connection, a place given back only when the request's task ends; a reset neither stops the request nor is counted as on HTTP/2                                                                                       |
| A body that trickles (Caddy GHSA-vcm3-56cf-hwwg)               | covered         | the same 30 s as the other protocols                                                                                                                                                                                        |
| Migration, datagrams, unknown frames                           | not examined    | quinn's and h3's defaults: migration on, datagrams unused and not turned off (1.25 MB a connection). nginx's CVE-2026-40460 (an address taken before the path is proven) and CVE-2026-95101 (an unknown frame read as body) are the questions to put to them |
| A site with `client_auth`                                      | absent          | not served over HTTP/3: 421 there                                                                                                                                                                                           |

## TLS

rustls, with aws-lc-rs: TLS 1.3 and TLS 1.2 with ECDHE and AEAD suites alone, no renegotiation,
no compression, a post-quantum group (X25519MLKEM768) first.

| Attack                                                             | Stands            | What the server does, and what is left                                                                                                                                                |
| ------------------------------------------------------------------ | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Old versions and suites (SSL 3, TLS 1.0/1.1, CBC, RC4, 3DES, RSA key exchange) | absent | rustls has none of them. `tls { protocols tls1.3 }` narrows a site further (docs/configuration.md)                                                                                 |
| Downgrade, renegotiation, compression (CRIME)                      | covered (library) | none is there to attack                                                                                                                                                               |
| A session of one site resumed at another (nginx CVE-2025-23419, Apache CVE-2025-23048) | covered | rustls resumes under the same name only; a connection made under a site's `client_auth` is never resumed; a request for a site with other TLS settings than its connection's is 421 |
| SNI for one site, Host for another                                 | covered, tested   | 421 when the Host's certificate is another (`strict_sni_host`, on). Names that share a certificate may be asked for over one connection: that is HTTP/2's own                         |
| A name the server has no site for                                  | switch            | it is given the first certificate; `WEB_TLS_STRICT_SNI=on` refuses the handshake                                                                                                      |
| Client certificates passed by (Caddy CVE-2026-27586; nginx CVE-2026-28755, -120967; Apache CVE-2026-106165) | covered, tested | a trust pool that cannot be read stops the start, and one with no authority refuses everyone; revoked certificates are refused by CRL in the handshake and by OCSP after it; a request reaches the site only over a connection made under its policy |
| Tickets and forward secrecy                                        | partly            | keys of 6 hours with `WEB_TLS_TICKET_SEED`, the process's own without; a resumed TLS 1.2 session has no new key exchange (TLS 1.3 has)                                                |
| Early data over TCP                                                | absent            | not offered                                                                                                                                                                           |
| Handshakes as a load                                               | open              | see Connections: nothing counts them                                                                                                                                                  |
| OCSP stapling                                                      | absent            | none is sent: a certificate marked must-staple would be refused by its clients                                                                                                        |
| The key files                                                      | partly            | read at the start, on a reload and when they change; whose they are and who may read them is not looked at. What ACME writes is 0600                                                  |
| A handshake for `acme-tls/1`, or with no ALPN, sending a request   | open, small       | served as HTTP/1.1                                                                                                                                                                    |
| ACME                                                               | covered           | HTTP-01 answers only the tokens the server put up, the TLS-ALPN-01 certificate goes to a name with a challenge up, and only names written in the Caddyfile get a certificate          |

## Hosts, routes and paths

The kind most of Caddy's advisories of 2026 are: the path a matcher saw is not the path that was
used.

| Attack                                                              | Stands          | What the server does, and what is left                                                                                                                                                                                  |
| ------------------------------------------------------------------- | --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A matcher passed by a spelling: `//admin`, `/./admin`, `/ADMIN`, `/admin%2f` | covered, tested | `path` matches the path decoded once, cleaned, lower-cased, its slashes merged                                                                                                                                  |
| The route's path against the upstream's                             | partly          | routes read the cleaned path and the proxy sends the path as it came. Spellings only the application folds — `/public/..;/admin` (Tomcat), `..%5c`, a second decoding — are its own to refuse, or the request filter's |
| Traversal out of the root, in any spelling; Windows names and streams | covered       | by construction: the files are read into a map at the start, and a request is a lookup by key. Nothing of a request reaches the file system                                                                             |
| `{host}` or the path in a file's place (Caddy GHSA-r766-rf9f-588h)  | covered         | a Host with `/`, `\`, `..` or user information is 400 before any use                                                                                                                                                    |
| A `rewrite` whose target, filled in, is no URI                      | open            | not applied, and the request goes on as it came: `rewrite * /index.php?p={path}` leaves `/a%20b` alone and lets `/a%26admin=1` add a parameter. On the list below                                                       |
| What `handle_path` leaves of a path (Caddy GHSA-78xx-29qj-496p)     | not examined    | the question to put to it: can a stripped path come out as `../x`, or empty                                                                                                                                             |
| Method overrides (`X-HTTP-Method-Override`)                         | by design       | passed as any field: a route by method says nothing of what the application does with them                                                                                                                              |

## The proxy

| Attack                                                              | Stands          | What the server does, and what is left                                                                                                                                                                        |
| ------------------------------------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The client's own `X-Forwarded-*`, `X-Real-IP`, `Forwarded`, `CF-*`  | covered, tested | rewritten or dropped unless the peer is a trusted proxy; the same names spelled with `_` or `.`, which PHP, CGI, WSGI and Rack read as the real ones, from every peer                                         |
| A forged left-most `X-Forwarded-For` behind a trusted proxy         | switch          | `trusted_proxies_strict` takes the right-most address that is not a proxy's; without it the left-most is the client, as in Caddy: right only behind a proxy that replaces the field                           |
| A `Connection` field naming a field a check sets ("hop-by-hop abuse") | covered, tested | since 0.1.15. The fields it names are the client's connection's own, and went at the proxy, by name: a client that named `X-User` had the one a token's claim or `request_header` had set dropped on its way |
| `header_up` to a value no field can hold                            | covered, tested | since 0.1.15 the field goes. It stayed as the client sent it: `header_up X-Tenant {re.t.1}` and a path with `%0a` left the client's own `X-Tenant` in place                                                   |
| A tunnel for a protocol other than the one asked                    | covered, tested | a 101 must name the protocol asked for; `h2c` is never asked for (above)                                                                                                                                      |
| WebSocket from another site's page (no Origin check)                | by design       | a matcher does it (docs/configuration.md): the server does not know which origins are a site's                                                                                                                |
| The proxy made to call an address of the attacker's choosing (SSRF) | covered         | upstreams are the configuration's, by address; no dynamic upstream, no forward proxy, no CONNECT to a host                                                                                                    |
| What an upstream answers                                            | covered (library) | read by hyper, its hop-by-hop fields taken; a line break cannot be in a field. A redirect is passed as it is                                                                                                |
| An upstream's certificate                                           | covered         | checked against the roots or the authority given; `tls_insecure_skip_verify` is asked for by name                                                                                                             |
| A request sent twice by a retry                                     | covered         | only one without a body whose connection could not be made, and only with `lb_retries` or `lb_try_duration`                                                                                                   |
| A body without end                                                  | switch          | no limit unless `request_body { max_size }` (as Caddy)                                                                                                                                                        |
| The client's address behind a TCP balancer                          | absent          | no PROXY protocol: every client there has the balancer's address, for limits and logs alike                                                                                                                   |

## The cache

Off unless `cache` is written.

| Attack                                                          | Stands    | What the server does, and what is left                                                                                                                                                                                             |
| --------------------------------------------------------------- | --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| One user's page kept for all ("cache deception")                | partly, tested | not kept: an answer with `Set-Cookie`, `private`, `no-store`; one to a request with Authorization or a checked token, unless `public`; and since 0.1.15 one that names no lifetime of its own to a request that carried a Cookie (the 200 with no Cache-Control behind a session). Kept for everybody: one user's page that says `max-age` and not `private`, as in every shared cache, and whatever `ignore_headers` was told to set aside. `key { headers Cookie }` keeps such pages apart |
| An answer made wrong for all through what the key leaves out ("poisoning") | partly | the key is the scheme, the host and port, the path and query; `X-Forwarded-*` are the proxy's own, not the client's; an answer that varies on anything but Accept-Encoding is not kept. A field the application reads and does not name in `Vary` is not in the key unless `key { headers }` names it |
| Two `cache` directives under two `handle_path` of one host      | covered, tested | since 0.1.15 the key holds the path and query the client asked for beside those the directive sees, so `/a/x` and `/b/x` are two answers. Left: one `cache` and, after it, routes that part by something the key does not hold (a header matcher sending to another upstream): `key { headers }` names it |
| `no-cache` from any client, to have every answer fetched again  | switch    | `mode bypass_request`                                                                                                                                                                                                              |
| An error kept                                                   | covered   | only a 200 is                                                                                                                                                                                                                      |
| Limits and challenges passed by on a hit                        | by design | `cache` stands before `rate_limit` and `challenge`: what it answers costs nothing and asks nobody                                                                                                                                  |

## Static files

| Attack                                        | Stands        | What the server does, and what is left                                                                                                           |
| --------------------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| Traversal                                     | covered, tested | by construction (Hosts, routes and paths)                                                                                                      |
| `.git`, `.env`, the Caddyfile, a backup in the root | by design | everything under `root` is served, dot files too, and links that lead out of it are followed when it is read: `hide` names what is not to be |
| A listing of a directory                      | absent        | `browse` is refused                                                                                                                              |
| Thousands of ranges                           | covered, tested | more than 64, or overlapping, and the whole file is sent                                                                                       |
| A file read as another type by the browser    | open          | a type the server does not know goes out with no Content-Type, and `nosniff` is not set: `header X-Content-Type-Options nosniff`                 |

## The checks in front of an application

| Attack                                                 | Stands          | What the server does, and what is left                                                                                                                                 |
| ------------------------------------------------------ | --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| JWT: `none`, HMAC with the public key, another key's algorithm | covered, tested | RS, PS, ES and EdDSA alone, the algorithm bound to the key                                                                                                     |
| JWT: a key named by the token (`jku`, `x5u`, `jwk`)    | covered         | not read: keys come from the configuration's address                                                                                                                   |
| JWT: a token made for another service                  | switch          | `audiences`; unset, any audience passes                                                                                                                                |
| JWT: the keys' source                                  | partly          | `http://` is taken for a key set, and keys stay for as long as their source does not answer                                                                            |
| The claim fields forged by the client                  | covered         | taken off, with their `_` and `.` spellings, before they are set                                                                                                       |
| Web Bot Auth: a signature sent again                   | partly          | it must say when it was made and when it ends (24 h at most); there is no memory of those seen, and the method and path need not be signed                             |
| The challenge: a cookie carried to another client      | partly          | bound to the client's /24 or /48 and its User-Agent; valid 7 days, not taken back                                                                                      |
| The challenge: its redirect to another site            | covered, tested | since webfast-modules 0.1.8: `//evil.example/` came back as the Location                                                                                               |
| Passwords (Basic)                                      | absent          | no `basic_auth`                                                                                                                                                        |

## Rate limits and the client's address

| Attack                                           | Stands    | What the server does, and what is left                                                                                                    |
| ------------------------------------------------ | --------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Another address claimed in a field               | covered   | the peer's address unless it is a trusted proxy (The proxy)                                                                               |
| An IPv6 client walking through its own /64       | switch    | `ipv6_prefix 64` in the zone; connections are counted by /64 always, a zone's key is the whole address unless told                        |
| A zone filled with keys                          | by design | 1 000 000 keys a zone; a full part of it answers new keys 429 until the old ones age: it fails closed, and a flood of keys is a refusal for new clients |
| Several processes or machines                    | by design | the counts are a process's own                                                                                                            |

## The request filter (webfast-modules)

| Attack                                             | Stands          | What the filter does, and what is left                                                                                                                                                                              |
| -------------------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Injection, traversal, scanners, known CVEs         | covered, tested | the built-in sets, and the OWASP CRS (4.32.0) when built with its engine: 5308 of its 5516 regression tests pass against a running server, the rest being rules not loaded (120) and httpd's own answers or ModSecurity's log text (88)                      |
| A rule passed by a line feed                       | covered, tested | since webfast-modules 0.1.8 `.` in the CRS's regexes is any byte, as ModSecurity builds them; before, a line feed between two words of an attack hid it from every rule written with `.*`                           |
| A regex made slow (ReDoS; the CRS's advisories of 4.32) | absent     | the regex crate's time grows with the value's length and no faster, and there is no match limit to run into; arguments are held to 1000 a request                                                                   |
| The payload after the part that is read            | by design       | `body.max_inspect` (64 KiB) of a body is read, of the types listed; what follows, a body of another type or of none, and one sent compressed are not seen. An application behind it should refuse what it did not ask for |
| The filter's own failure                           | partly          | a configuration that does not load stops the start; a reload that fails keeps the old one; a body it cannot parse is passed as text                                                                                 |

## Responses

| Attack                                        | Stands    | What the server does, and what is left                                                                                               |
| --------------------------------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| A line break put into a field (splitting)     | covered   | a value with CR, LF or NUL is not written; `redir` escapes controls                                                                  |
| A redirect to another site                    | covered, tested | `redir`, the trailing-slash redirect and http to https turn a leading `//` or `/\` into `/`                                    |
| Input given back in a page                    | partly    | `respond` is text or JSON, never HTML; a placeholder in a JSON body is not escaped                                                   |
| HSTS, `nosniff`, framing, CSP                 | by design | none is set, as in Caddy: they are a site's own `header`                                                                             |
| A secret guessed through compression (BREACH) | open      | as in every server that compresses: `encode` is asked for, and a page that gives input back beside a secret should not be under it  |
| What the server says of itself                | covered   | no `Server` field, and a refusal is a bare status                                                                                    |

## Logs

| Attack                              | Stands  | What the server does, and what is left                                                                                         |
| ----------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------ |
| Lines forged in the log             | covered | JSON, escaped; a request id is taken from trusted proxies alone                                                                |
| Secrets in a query string           | partly  | token parameters and those named in `secret_params` are hidden; `?api_key=…` under a name the server was not told is written   |
| The log as the load                 | partly  | the queue drops lines rather than slow requests (how many, at the end); each refused token or signature writes an event line   |

## The configuration, the host and what the server is built from

| Attack                                                        | Stands    | What stands, and what is left                                                                                                                                                                  |
| ------------------------------------------------------------- | --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| An admin endpoint (Caddy CVE-2026-27589, -45692)              | absent    | there is none: a reload is a signal                                                                                                                                                            |
| A placeholder filled in twice (Caddy CVE-2026-30852)          | covered   | `{$VAR}` when the file is read, `{env.X}` by a name the file wrote; nothing a request brings is read as a placeholder                                                                          |
| Root kept                                                     | by design | the binary drops no privilege: the image runs as its own user, a unit sets `User=`; every port listens on all addresses unless `bind`                                                          |
| A library with a hole                                         | covered   | cargo-deny (RustSec) on every push and once a week; the versions are the lock file's, and builds are `--locked`. What it cannot know — the C code inside aws-lc, zstd and mimalloc, a fix without an advisory — is in What is watched |
| A release that is not what was built                          | partly    | releases carry a provenance attestation and an SBOM; the workflows' actions are pinned by tag, not by digest                                                                                   |
| Rules for the filter that are not the CRS's                   | covered   | bundled from a release by its checksum, byte for byte                                                                                                                                          |

## What is open, by weight

Found by the review of December 2026 and closed in 0.1.15 (webfast-modules 0.1.8): the QUIC
Retry that never came, HTTP/3 requests whose Content-Length was not their body's or that carried
a Connection field, `Upgrade: h2c` through the proxy, a field dropped by naming it in
Connection, `header_up` leaving the client's field, the challenge's redirect, and `.` in the
CRS's regexes.

The five that were the heaviest of what that left, in the same release: the keys of two `cache`
directives under `handle_path` are apart; an answer that names no lifetime is not kept for a
request with a cookie; an address holds less of a port that is filling; `RLIMIT_NOFILE` is
raised and looked at. Two of them are a switch and not a default, because the default would
break honest clients, and no server looked at has it on: the rate of new connections of an
address (`WEB_MAX_NEW_CONNECTIONS_PER_IP`), and the least rate and whole time of a request
body and of a response (`timeouts`).

Left, the heavier first:

1. **Slow clients, by default.** Without `timeouts { read_body, write }` or a least rate, a body
   or a response that moves a little every 29 s is held for as long as its client likes; what
   bounds the harm is the 256 connections of an address and its 256 requests at the upstreams.
   A site that takes no long uploads or downloads should set them.
2. **A flood of new connections, by default**, and a port filled by thousands of addresses:
   the network's to stop (SYN cookies, a firewall, a CDN).
3. **A `rewrite` that cannot be applied is passed by.** An error for the request (or at load,
   where the target can be known).
4. **HTTP/3**: a reset neither stops its request nor is counted; migration, datagrams and
   unknown frames were not examined.
5. **HTTP/1.1 without Host** is taken; no test sends the known smuggling requests.
6. **The cache and what its key does not hold**: a page for one user that names a `max-age`
   and not `private`; routes after one `cache` that part by a header.
7. Smaller: dot files served unless hidden, no `nosniff` for a type not known, a JWT's audience
   not asked for, key sets over `http://`, the key files' permissions, actions pinned by tag,
   memory as a sum over connections, no PROXY protocol, no OCSP stapling.

## What 2025 and 2026 brought elsewhere

Read on 24 December 2026 from the projects' own pages. The kinds that came back, and what each
means here:

| Kind, and where it was found                                                                                                                                             | Here                                                                                              |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------- |
| **TLS settings of one virtual host applied to another**: nginx CVE-2025-23419, CVE-2026-120967; Apache CVE-2025-23048, CVE-2026-106165, -121991; Caddy CVE-2026-27586      | a connection is bound to the site whose settings it was made under: 421 otherwise (TLS)           |
| **The path matched is not the path used**: most of Caddy's thirty advisories of 2026; Apache CVE-2026-79768 (`/./`); nginx `alias` with `rewrite` and `try_files`          | files are a lookup, matchers read one cleaned path; the proxy's path and `rewrite` are on the list |
| **Host and `:authority` as data**: Caddy GHSA-r766-rf9f-588h; Apache CVE-2026-63292                                                                                        | refused before use                                                                                |
| **Field names folded for CGI** (`_`, `.`, `-`): Caddy CVE-2026-52845, GHSA-mwj6-mfrc-8vvq; nginx CVE-2026-141132; lighttpd 1.4.83; Apache CVE-2025-65082                   | look-alikes of identity fields are dropped from every peer; there is no FastCGI here              |
| **HTTP/2 and HTTP/3 as a load**: MadeYouReset (2025), "HTTP/2 Bomb" and VU#885548 (2026), QPACK expansion (2026); Apache CVE-2026-49975; nginx `max_headers`               | HTTP/2, HTTP/3 and QUIC above; what is left is memory as a sum                                    |
| **HTTP/3 behind the others**: Caddy GHSA-vcm3-56cf-hwwg (a timeout not applied); nginx CVE-2026-95101, -40460; nginx 1.31.0 refusing connection fields on HTTP/2 and 3      | the same limits on every protocol; framing and connection fields closed in 0.1.15                 |
| **HTTP/1.1 framing read two ways**: "Funky chunks" (2025), "HTTP/1.1 must die" (2025), "HTTP Terminator" (2026); nginx 1.29.4 (bare LF), 1.31.9; lighttpd 1.4.80           | hyper's strict parser, requests rewritten; no corpus of our own yet                               |
| **An upstream's answer trusted**: nginx CVE-2026-1642; Apache CVE-2026-33523, -63718; Caddy CVE-2026-55458 (hop-by-hop fields on a 101)                                    | read by hyper, hop-by-hop fields taken, a 101 only for what was asked                             |
| **A request on another's upstream connection**: Caddy GHSA-6365-7ppr-5r92                                                                                                  | a connection is kept only when its response was read to the end                                   |
| **Placeholders filled in twice; comparisons that take a secret's time**: Caddy CVE-2026-30852, -77281; nginx `secure_link`; Apache CVE-2026-33006                          | placeholders are filled in once; the challenge's cookie is compared in constant time, a token's signature is verified, not compared                 |
| **In the libraries**: rustls 0.23.45–0.23.47 (handshake messages across encryption levels); quinn-proto 0.11.14–0.11.19 (eleven advisories: panics and limits passed by zero-length frames); rustls-webpki (CRL and name constraints); h2 0.4.16–0.4.21; zstd 1.6.0; tokio 1.54.0 withdrawn | every version in the lock file is at or past the fix (cargo-deny); QUIC is where the most was found, and where the least of this server is tested |

What the year says for a server like this one: the new work is in HTTP/3 (what HTTP/2 learned
is being learned again there, here too), in what a proxy and the application behind it each
make of one request, and in which site's rules a connection is held to. Memory safety, most of
nginx's and Apache's lists, is Rust's here but for the C inside three libraries.

## What is watched

Two things, by two means.

**The crates in the lock file**: cargo-deny against the RustSec database, in CI on every push
and once a week on a schedule (.github/workflows/watch.yml), so that an advisory published
between two pushes is seen.

**The servers and the projects**, whether or not the version in use had the fault:
`scripts/security-watch.sh` reads the pages below and prints what is not yet in its ledger,
`scripts/security-watch.seen`. The same job runs it once a week and fails when there is news.

| Source                                                           | What is taken from it                     |
| ---------------------------------------------------------------- | ----------------------------------------- |
| nginx: security advisories, releases                             | CVE ids; release titles                   |
| Angie: changes                                                   | CVE ids; tags                             |
| Caddy: security advisories, releases                             | GHSA ids; release titles                  |
| lighttpd: tags (its news has the "security:" lines)              | tags                                      |
| Apache httpd: vulnerabilities of 2.4                             | CVE ids; tags                             |
| rustls, rustls-webpki, aws-lc-rs, aws-lc, hyper, h2, h3, quinn, tokio | GHSA ids of their advisories         |
| zstd, mimalloc, libinjection (C code, or the origin of a port)   | GHSA ids                                  |
| OWASP CRS: advisories, releases                                  | GHSA ids; release titles                  |
| PortSwigger Research                                             | article titles: where most new attacks on HTTP are first named |

Read by hand now and then, having no list a script can follow: CERT/CC's vulnerability notes
(kb.cert.org/vuls), the oss-security list, and the PortSwigger top ten of each year.

**When the job has news:**

1. Read each item at the page the script names.
2. Put the question to this page: which row is it, and does the row still hold? A fault of a
   kind that is not here is a new row.
3. Something to do: an issue, or the fix. Nothing to do: a line in "What 2025 and 2026 brought
   elsewhere" when it is a kind worth remembering, nothing otherwise.
4. `scripts/security-watch.sh --seen`, and the ledger committed with whatever changed here.

The ledger began on 24 December 2026 with everything those pages then showed; of that, what was
published since January 2025 was read for this page, and what is older was not.
