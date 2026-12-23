# caddy-ip-guard

**English** | [简体中文](README.zh.md)

A Caddy plugin that enforces IP allow and deny lists backed by CIDR files. It runs before the TLS handshake and before HTTP parsing: when a TCP connection is rejected, the plugin writes no bytes and closes it immediately; for HTTP/3 (QUIC/UDP), it silently drops packets.

Caddy modules:

- `caddy.listeners.ip_guard`: TCP listener wrapper (HTTP/1, HTTP/2, TLS)
- `caddy.packetconns.ip_guard`: UDP packet connection wrapper (HTTP/3)

## Features

- `allow` / `deny` modes with multiple CIDR list files
- IPv4, IPv6, single IPs (treated as `/32` or `/128`), comments, and blank lines
- Scopes by local destination port, destination domain, or both
- All ports and domains when neither is configured
- Optional `allow_loopback` exemption for local health checks and probes
- Rejected connections receive no HTTP response, TLS alert, or any other bytes
- Optional periodic list reloads without reloading Caddy
- Optional timeout for SNI / HTTP header inspection
- HTTP/3 wrapper so QUIC cannot be used to bypass TCP filtering

Requires Caddy v2.11.9+ and Go 1.26+ (tested with Caddy v2.11.9 and Go 1.27).

## Installation

Build with [xcaddy](https://github.com/caddyserver/xcaddy):

```bash
# after the module is published at this path
xcaddy build --with github.com/Berylsoft/caddy-ip-guard

# from this checkout
xcaddy build --with github.com/Berylsoft/caddy-ip-guard=.
```

If you publish the repository under a different module path, update the `module` line in [go.mod](go.mod) accordingly.

## Quick start

Configure the wrapper in Caddyfile global options. **`ip_guard` must appear before `tls`**; without the `tls` placeholder, Caddy implicitly places TLS first, leaving `ip_guard` after TLS and defeating zero-byte rejection of TLS connections.

```caddyfile
{
	servers {
		listener_wrappers {
			ip_guard {
				mode deny
				files /etc/caddy/blocklist.cidrs
			}
			tls
		}

		# HTTP/3 uses UDP and bypasses listener_wrappers.
		# Without this block, sites with HTTP/3 enabled can be reached over UDP/QUIC.
		packet_conn_wrappers {
			ip_guard {
				mode deny
				files /etc/caddy/blocklist.cidrs
			}
		}
	}
}

example.com {
	respond "hello"
}
```

> Note: Caddy's internally generated standalone HTTP→HTTPS redirect server does not inherit these wrappers. If HTTP ports must also reject silently, see "Auto-generated HTTP→HTTPS redirect server" below.

`/etc/caddy/blocklist.cidrs`:

```text
# one IP or CIDR per line
198.51.100.0/24
203.0.113.7
2001:db8::/32
```

When the same rule must be configured in both places, use a Caddyfile snippet to avoid duplication:

```caddyfile
(ip_guard_rule) {
	ip_guard {
		mode deny
		files /etc/caddy/blocklist.cidrs
	}
}

{
	servers {
		listener_wrappers {
			import ip_guard_rule
			tls
		}
		packet_conn_wrappers {
			import ip_guard_rule
		}
	}
}
```

## Configuration

### Caddyfile syntax

```caddyfile
ip_guard {
	mode <allow|deny>
	file <path...>
	port <port|start-end...>
	domain <hostname...>
	allow_loopback [true|false]
	refresh_interval <duration>
	inspect_timeout <duration>
}
```

| Directive | Required | Description |
| --- | --- | --- |
| `mode` | Yes | `allow` (allow list; entries are permitted) or `deny` (deny list; entries are rejected). The aliases `whitelist` and `blacklist` are also accepted. |
| `file` | Yes | CIDR list files. May be repeated or given multiple paths at once. The plural form `files` is equivalent. |
| `port` | No | Local destination port or inclusive range, such as `443` or `8443-8450`. May be repeated. The plural form `ports` is equivalent. Omit for all ports. |
| `domain` | No | Destination domain, such as `example.com` or `*.example.com`. May be repeated. The plural form `domains` is equivalent. Omit for all domains. |
| `allow_loopback` | No | Allow loopback source addresses (`127.0.0.0/8` and `::1`) through the filter. A bare directive means `true`; `false` explicitly disables it. Default `false`. See "Loopback exemption" below. |
| `refresh_interval` | No | Interval for periodically checking and reloading `file`. Defaults to `0` (disabled). Alias `refresh`. |
| `inspect_timeout` | No | Timeout for waiting for the TLS ClientHello or HTTP request headers when the domain must be determined. Default `5s`. |

When both `port` and `domain` are configured, both must match for a connection to be in scope.

### JSON configuration

Use this inside `apps.http.servers.<name>`:

```json
{
  "listen": [":443"],
  "listener_wrappers": [
    {
      "wrapper": "ip_guard",
      "mode": "allow",
      "files": ["/etc/caddy/allowlist.cidrs"],
      "ports": ["443"],
      "domains": ["admin.example.com", "*.internal.example.com"],
      "allow_loopback": true,
      "refresh_interval": "30s",
      "inspect_timeout": "5s"
    },
    { "wrapper": "tls" }
  ],
  "packet_conn_wrappers": [
    {
      "wrapper": "ip_guard",
      "mode": "allow",
      "files": ["/etc/caddy/allowlist.cidrs"],
      "ports": ["443"],
      "domains": ["admin.example.com"],
      "allow_loopback": true
    }
  ]
}
```

### List file format

- List files must be regular files (a symlink to a regular file is fine).
- One IP or CIDR per line, for example `203.0.113.7`, `198.51.100.0/24`, or `2001:db8::/32`.
- A single IP is treated as `/32` (IPv4) or `/128` (IPv6).
- Blank lines and lines starting with `#` are ignored; everything after a `#` on a line is treated as a comment.
- UTF-8 BOM and CRLF line endings are supported.
- Multiple entries on one line, invalid addresses, or invalid prefixes make Caddy fail to load the configuration. During an automatic refresh, the last successfully loaded list is retained and the error is logged.
- IPv4-mapped IPv6 addresses are normalized to IPv4 before matching; `::ffff:203.0.113.0/120` in a list is also treated as an IPv4 prefix.

An empty allow list rejects every in-scope connection, except loopback peers when `allow_loopback` is enabled; the plugin logs a warning when loading.

## Behavior and semantics

### Scope

- **Port**: matches the local destination port, i.e. the port Caddy is actually listening on, not a port in the request `Host`.
- **Domain**:
  - For TLS: parses SNI from the ClientHello before the TLS handshake starts.
  - For cleartext HTTP/1.x: parses the request line and the `Host` header.
  - `*.example.com` matches exactly one subdomain label: it matches `api.example.com` but neither `example.com` nor `a.b.example.com` (the same behavior as Caddy's host matcher).
  - Domain entries do not contain ports; before matching, the port in `Host`, a trailing dot, and case differences are normalized. IDNA/IDN is supported.
  - Only DNS hostnames are matched; IPv6 literal `Host` values are not.
- **All**: when both `ports` and `domains` are empty, the rule applies to all ports and domains.
- **IP source**: uses the connection's peer address and does not read `X-Forwarded-For`. If a reverse proxy is in front, use PROXY protocol and make sure the `proxy_protocol` wrapper precedes `ip_guard`.

### Loopback exemption

When `allow_loopback` is enabled, peers with loopback source addresses (`127.0.0.0/8` or `::1`) are allowed immediately. The exemption is evaluated before list membership, port scope, and domain inspection, so it applies to both `allow` and `deny` modes and to TCP connections as well as HTTP/3 UDP packets. It is intended for local health checks and probes and is an explicit bypass for local clients. The default is `false`.

This option covers the whole IPv4 loopback range, not only `127.0.0.1`. IPv4-mapped IPv6 loopback addresses are normalized before the check.

### Rejection without writing any bytes

- **TCP**: when IP and port alone are enough to reject, the connection is closed during `Accept` and never reaches Caddy's TLS or HTTP server. When the domain must be determined, the first `Read` reads the ClientHello or request headers and closes the underlying connection once the decision is made. Caddy's TLS layer never sees the ClientHello, so no ServerHello or TLS alert is sent; the HTTP layer never receives the request.
- **HTTP/3 / UDP**: UDP has no connection to close; the wrapper drops datagrams without producing any response.
- Rejected connections are only recorded in Caddy's debug log; no response is written back.

### Decision inside a scope

Assume the "IP rule result" for a peer is reject (it is absent from an allow list or present in a deny list):

1. A port is configured but the local port does not match: out of scope, allow.
2. No domain is configured: reject immediately.
3. A domain is configured: read SNI or `Host`. Reject when the domain matches, cannot be determined, or inspection times out; allow when the domain is known and does not match.

Therefore, **connections whose domain cannot be determined are treated as in scope**, so omitting SNI, sending malformed requests, or using a non-HTTP protocol cannot bypass a domain scope. This affects `h2c` (cleartext HTTP/2): its `Host` is inside HPACK frames, so the plugin cannot distinguish domains and conservatively applies the IP rule.

`inspect_timeout` applies only to connections that require domain inspection. While waiting, the plugin does not override Caddy's own read timeout: an expired read deadline is set only when the plugin's own timeout actually fires, after which the connection is rejected.

### Combining multiple rules

One `ip_guard` has a single mode and one set of scopes. To use different lists or modes for different ports or domains, chain multiple `ip_guard` wrappers. They run in configuration order, and any rejection closes the connection:

```caddyfile
{
	servers {
		listener_wrappers {
			ip_guard {
				mode deny
				files /etc/caddy/high-risk.cidrs
				ports 8443
			}
			ip_guard {
				mode allow
				files /etc/caddy/admin-allow.cidrs
				domains admin.example.com
			}
			tls
		}

		# If HTTP/3 is enabled, add the matching rules to packet_conn_wrappers too.
		packet_conn_wrappers {
			ip_guard {
				mode deny
				files /etc/caddy/high-risk.cidrs
				ports 8443
			}
			ip_guard {
				mode allow
				files /etc/caddy/admin-allow.cidrs
				domains admin.example.com
			}
		}
	}
}
```

## Important notes

### Must come before `tls`

```caddyfile
listener_wrappers {
	ip_guard { ... }
	tls
}
```

`tls` is Caddy's listener wrapper placeholder, not the site-level `tls` directive. Without it, Caddy implicitly places TLS before all wrappers, so the plugin cannot see the TLS ClientHello and cannot close connections before the TLS handshake.

If using PROXY protocol, the order should be:

```caddyfile
listener_wrappers {
	proxy_protocol { ... }
	ip_guard { ... }
	tls
}
```

This is how `ip_guard` sees the real client IP. In the opposite order, it sees the proxy's IP.

### Domain scope and SNI/Host mismatch

Before the TLS handshake starts, the plugin can only see SNI, not the HTTP `Host` encrypted inside TLS. When one port serves multiple sites, a client can complete the handshake with an SNI outside the scope and then send the `Host` of a protected domain, attempting to bypass the domain scope.

Enable Caddy's strict SNI/Host verification on servers that use domain scopes:

```caddyfile
{
	servers {
		strict_sni_host on
		...
	}
}
```

With this enabled, Caddy rejects the mismatch at the HTTP layer with `421 Misdirected Request` (this response comes from Caddy, not from this plugin). If even such malicious requests must receive absolutely no bytes, use a dedicated listener port or server for protected domains, or rely only on IP/port scopes.

Similarly, ECH (Encrypted Client Hello), TLS without SNI, `default_sni`, and similar cases cannot provide the real domain and are treated as having an undetermined domain, i.e. conservatively rejected.

### HTTP/3 requires extra configuration

Caddy enables HTTP/3 on HTTPS ports by default. HTTP/3 uses UDP and does not pass through `listener_wrappers`. **If only `listener_wrappers` is configured without `packet_conn_wrappers`, HTTP/3 traffic can still bypass the filter.**

With `packet_conn_wrappers` configured:

- QUIC encrypts SNI, so the UDP wrapper cannot match domains.
- Once `domain` is configured, for peers whose "IP rule result" is reject, the rule is conservatively applied to **all domains** on that port, not only matching domains. This does not create a bypass, but in allowlist mode it may make HTTP/3 unavailable for all sites (clients will typically fall back to HTTP/2 over TCP).
- For precise per-domain semantics under HTTP/3, use different ports for different domains or disable HTTP/3:

```caddyfile
{
	servers {
		protocols h1 h2
	}
}
```

With HTTP/3 disabled, `packet_conn_wrappers` can be omitted; leaving it out while HTTP/3 is enabled creates a bypass.

### Auto-generated HTTP→HTTPS redirect server

When Caddy's automatic HTTPS cannot find an existing HTTP server to attach redirect routes to, it creates an internal standalone `remaining_auto_https_redirects` server. This server does not inherit the `listener_wrappers` or `packet_conn_wrappers` from `servers`. Peers that are not allowed may then still receive a 301/308 from the HTTP port (the request is not proxied to a backend, but this is not "zero bytes" either).

To enforce strict filtering on HTTP ports as well, you can:

- define explicit HTTP sites to handle redirects so they become regular servers that inherit the wrappers (see [examples/Caddyfile](examples/Caddyfile)); or
- set `auto_https disable_redirects` in global options and decide yourself whether and how to serve HTTP.

### ACME / Let's Encrypt

An allow list may prevent ACME validation servers from reaching ports 80/443 (both HTTP-01 and TLS-ALPN-01 connect from the CA's IPs). Add the CA IP ranges to the allow list or use DNS-01 validation.

### Other

- Non-IP peers such as Unix domain sockets are not filtered (there is no IP to match).
- The port scope matches the local port; Unix sockets have no port and therefore never match any port scope.
- Multiple `ip_guard` wrappers can be chained to combine rules for different scopes.
- If a wrapper before `ip_guard` writes data (such as `http_redirect`), whether a rejected connection is truly "zero bytes" depends on that wrapper. Place `ip_guard` immediately after any necessary no-output wrappers (such as `proxy_protocol`) and before `tls`.

## Automatic refresh

With `refresh_interval`, the plugin periodically checks the file identity (inode), modification time, and size of list files. When something changes, it reparses the files and atomically replaces the in-memory prefix set.

- Update lists by writing a temporary file and renaming it, to avoid reading a partially written file.
- If a new file cannot be read or parsed, the last successfully loaded list is kept and an error is logged in Caddy's logs.
- Only list contents are refreshed; changes to `mode`, `ports`, `domains`, and other configuration still require a Caddy reload.
- The interval can be small, but every poll performs one `stat` per file.

## Debugging

Rejection logs are at `debug` level and include fields such as `remote_ip`, `local_port`, `domain`, and `reason`. Enable `debug` in global options:

```caddyfile
{
	debug
}
```

## Development and testing

```bash
go test -race ./...
go vet ./...
go build ./...
```

Tests cover:

- list parsing, IPv4/IPv6, IPv4-mapped addresses
- port ranges, domain and wildcard matching
- TLS ClientHello (including SNI and fragmentation) and HTTP Host sniffing
- zero bytes received by rejected TLS connections
- HTTP round trips and raw-byte replay under domain scopes
- UDP dropping/allowing and port scopes
- loopback exemption for TCP and HTTP/3 UDP
- Caddyfile parsing and automatic refresh

## Limitations

- Only Caddy HTTP app TCP listeners and UDP packet connections are supported; other Caddy servers may not be applicable.
- Domain scopes at the TLS layer rely on SNI and cannot prevent SNI/Host mismatch; enable `strict_sni_host on` as described above or isolate listener ports.
- HTTP/3 cannot be filtered by domain; see above.
- `X-Forwarded-For` is not read; use PROXY protocol.
- The standalone redirect server generated internally by Caddy's automatic HTTPS does not inherit server-level wrappers; define explicit HTTP sites or disable automatic redirects as described above.
- HTTP domain sniffing supports only HTTP/1.0 and HTTP/1.1 and cannot distinguish domains in cleartext `h2c`.
- No built-in metrics/counters; rejection statistics rely on Caddy logs or external log processing.

## License

This project is licensed under the [Mozilla Public License 2.0](LICENSE) (MPL-2.0).
