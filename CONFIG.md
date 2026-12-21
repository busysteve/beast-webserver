# Beast Webserver Configuration Reference (`server.conf`)

This document describes every directive supported in a `beast-webserver` configuration file, including syntax, defaults, valid ranges, evaluation order, and working examples.

Start the server with a configuration file as its sole argument:

```sh
beast-webserver /etc/beast-webserver/server.conf
```

---

## Contents

- [File Syntax and General Rules](#file-syntax-and-general-rules)
- [Quick-Reference Directive Summary](#quick-reference-directive-summary)
- [1. Listeners](#1-listeners)
  - [`http`](#http-ip-port)
  - [`https`](#https-ip-port)
- [2. Virtual Hosts and Reverse Proxying](#2-virtual-hosts-and-reverse-proxying)
  - [`site`](#site-host-document_root-cgi_root-certificate-private_key)
  - [`proxy`](#proxy-host-upstream_url-certificate-private_key-upstream_ca)
  - [`route`](#route-host-uri_prefix-upstream_url-upstream_ca)
  - [`upload`](#upload-host-uri_prefix-directory-max_size)
  - [`max_body_size`](#max_body_size-size)
  - [`cgi_max_output`](#cgi_max_output-size)
  - [`cgi_max_header`](#cgi_max_header-size)
  - [`cgi_timeout`](#cgi_timeout-seconds)
  - [`cgi_max_concurrent`](#cgi_max_concurrent-count)
  - [`proxy_timeout`](#proxy_timeout-seconds)
- [3. Concurrency, Timeouts, and DoS Protection](#3-concurrency-timeouts-and-dos-protection)
  - [`threads`](#threads-count)
  - [`max_connections`](#max_connections-count)
  - [`max_connections_per_ip`](#max_connections_per_ip-count)
  - [`read_timeout`](#read_timeout-seconds)
  - [`rate_limit`](#rate_limit-max_requests-window_seconds)
- [4. IP Access Control and Offense Blocking](#4-ip-access-control-and-offense-blocking)
  - [`ip_whitelist`](#ip_whitelist-file)
  - [`ip_blacklist`](#ip_blacklist-file)
  - [`ip_list_interval`](#ip_list_interval-seconds)
  - [`auto_blacklist`](#auto_blacklist-max_count-age_seconds-block_seconds-perm_count)
  - [`subnet_blacklist`](#subnet_blacklist-ipv4_prefix-ipv6_prefix-max_count-age_seconds-block_seconds-perm_count)
  - [`subnet_auto_detect`](#subnet_auto_detect-min_distinct_ips-age_seconds-block_seconds-perm_count)
  - [`subnet_auto_bounds`](#subnet_auto_bounds-ipv4_min-ipv4_max-ipv6_min-ipv6_max)
  - [`block_response`](#block_response-close--http_status_code--finger-http_status_code)
  - [`subnet_block_response`](#subnet_block_response-close--http_status_code--finger-http_status_code)
  - [IP Access Evaluation Order](#ip-access-evaluation-order)
  - [IP List File Format](#ip-list-file-format)
- [5. Status UI and Logging](#5-status-ui-and-logging)
  - [`ui_port`](#ui_port-ip-port)
  - [`ui_log`](#ui_log-onoff)
  - [`logfile`](#logfile-path-max_size-max_files)
- [Complete Configuration Examples](#complete-configuration-examples)
- [Common Configuration Errors](#common-configuration-errors)

---

## File Syntax and General Rules

- **Line-oriented format:** One directive per line with whitespace-separated fields.
- **Blank lines and comments:** Empty lines and lines whose first non-whitespace character is `#` are ignored.
  - **No inline comments:** A `#` placed after fields on a directive line is treated as an extra token and fails startup with `Unexpected trailing field`. Put comments on their own lines. (Separate IP list files *do* allow inline `#` comments.)
- **Quoting paths with spaces:** Any file path, directory path, URI prefix, or URL field supports double quotes (`"..."`). Inside quotes, escape literal quotes as `\"` and backslashes as `\\`.
- **Relative path resolution:** Relative paths are resolved relative to the **directory containing the configuration file**, not the process's current working directory. Absolute paths are used as-is.
- **Disabling optional fields:** Use `-` as a placeholder where supported (CGI root, TLS certificate/key pair, upstream CA, IP lists, `subnet_auto_detect`, `ui_port`, `logfile`, and optional `PERM_COUNT`).
- **Additive vs. single-value directives:**
  - `http`, `https`, `site`, `proxy`, and `route` are **additive** (each line adds another listener, host, or route).
  - All other directives are **single-value**; if repeated, the last line wins.
- **Required minimum configuration:**
  - At least one listener (`http` or `https`).
  - At least one virtual host (`site` or `proxy`).
  - If any `https` listener is configured, at least one `site` or `proxy` must configure a TLS certificate and key.
- **Reloading:** The main config file and TLS certificates load once at startup (restart to apply changes). Configured `ip_whitelist` and `ip_blacklist` files reload automatically on the `ip_list_interval` schedule without restarting.
- **Validation errors:** Any invalid directive, out-of-range number, missing directory, or mismatched TLS key prints `<config_path>:<line>: <reason>` to `stderr` and exits with code `1`.

---

## Quick-Reference Directive Summary

| Directive | Required | Default | Allowed Range / Values |
| --- | --- | --- | --- |
| `http IP PORT` | One of `http`/`https` | *(none)* | IPv4/IPv6 literal; `PORT`: `1`–`65535` |
| `https IP PORT` | One of `http`/`https` | *(none)* | IPv4/IPv6 literal; `PORT`: `1`–`65535` |
| `site HOST ROOT CGI CERT KEY` | One of `site`/`proxy` | *(none)* | Existing dirs; `-` disables CGI or TLS |
| `proxy HOST URL CERT KEY [CA]` | One of `site`/`proxy` | *(none)* | `http://` or `https://` authority; optional CA for `https://` |
| `route HOST PREFIX URL [CA]` | No | *(none)* | Prefix starting with `/`; existing `site`/`proxy` host |
| `upload HOST PREFIX DIR [MAX_SIZE]` | No | *(none)* | Prefix starting with `/`; existing `site` host & dir; `MAX_SIZE`: `1K`–`100M` or `-` |
| `max_body_size SIZE` | No | `1M` | `1K`–`100M` (`B`, `K`/`KB`, `M`/`MB`, `G`/`GB`; plain integer = MiB) |
| `cgi_max_output SIZE` | No | `8M` | `1K`–`2G` (`B`, `K`/`KB`, `M`/`MB`, `G`/`GB`; plain integer = MiB) |
| `cgi_max_header SIZE` | No | `16K` | `1K`–`1M` (`B`, `K`/`KB`, `M`/`MB`, `G`/`GB`; plain integer = MiB) |
| `cgi_timeout SECONDS` | No | `10` | `1`–`3600` |
| `cgi_max_concurrent COUNT` | No | Auto (`clamp(threads*2, 4, 32)`) | `1`–`256` |
| `proxy_timeout SECONDS` | No | `15` | `1`–`3600` |
| `threads COUNT` | No | `8` | `1`–`256` |
| `max_connections COUNT` | No | `128` | `1`–`10000` |
| `max_connections_per_ip COUNT` | No | `16` | `1`–`1000` |
| `read_timeout SECONDS` | No | `10` | `1`–`300` |
| `rate_limit MAX_REQ WINDOW_S` | No | Disabled | `MAX_REQ`: `1`–`100000`; `WINDOW_S`: `1`–`3600` |
| `ip_whitelist FILE` | No | Disabled | Path or `-` |
| `ip_blacklist FILE` | No | Disabled | Path or `-` |
| `ip_list_interval SECONDS` | No | `60` | `1`–`86400` |
| `auto_blacklist MAX AGE BLK [PERM]` | No | Disabled | `MAX`: `1`–`100000`; `AGE`: `1`–`86400`; `BLK`: `1`–`604800`; `PERM`: `1`–`1000` or `-` |
| `subnet_blacklist V4 V6 MAX AGE BLK [PERM]` | No | Disabled | `V4`: `8`–`31`; `V6`: `16`–`127`; `MAX`/`AGE`/`BLK`/`PERM` same as above |
| `subnet_auto_detect MIN_IPS AGE BLK [PERM]` | No | Disabled | `MIN_IPS`: `2`–`10000` (or `-`); `AGE`: `1`–`86400`; `BLK`: `1`–`604800`; `PERM`: `1`–`1000` or `-` |
| `subnet_auto_bounds V4MIN V4MAX V6MIN V6MAX` | No | `16 28 48 120` | `8 <= V4MIN <= V4MAX <= 31`; `16 <= V6MIN <= V6MAX <= 127` |
| `block_response ACTION` | No | `403` | `close`, `400`–`599`, `finger [400-599]` (alias `ascii`) |
| `subnet_block_response ACTION` | No | Inherits `block_response` | `close`, `400`–`599`, `finger [400-599]` (alias `ascii`) |
| `ui_port [IP] PORT` | No | Disabled (`IP` defaults `127.0.0.1`) | IPv4/IPv6 literal, `PORT`: `1`–`65535`, or `-` |
| `ui_log on\|off` | No | `on` | `on`/`true`/`1` or `off`/`false`/`0` |
| `logfile PATH [MAX_SIZE [MAX_FILES]]` | No | `stderr` | Path or `-`; `MAX_SIZE`: `1K`–`10G` (default `10M`); `MAX_FILES`: `0`–`100` (default `5`) |

---

## 1. Listeners

At least one `http` or `https` directive is required. You may declare multiple listeners across IPv4, IPv6, and different ports. All listener sockets enable `SO_REUSEADDR`.

### `http IP PORT`

Opens a plain HTTP/1.1 TCP listener on `IP:PORT`.

- `IP`: IPv4 or IPv6 address literal (`127.0.0.1`, `0.0.0.0`, `::1`, `::`, or a specific interface IP).
- `PORT`: TCP port (`1`–`65535`). Binding ports `< 1024` as an unprivileged user requires `CAP_NET_BIND_SERVICE`.

```text
# Local development listener
http 127.0.0.1 8080

# Production IPv4 + IPv6 listeners on port 80
http 0.0.0.0 80
http :: 80
```

### `https IP PORT`

Opens a TLS-enabled HTTPS/1.1 listener on `IP:PORT`.

- Enforces minimum **TLS 1.2** (`TLS1_2_VERSION`) and disables TLS tickets, session caching, renegotiation, and compression.
- Uses SNI to select the certificate matching the client's requested hostname. Clients omitting SNI receive the **first** TLS certificate configured in the file.
- Requires at least one `site` or `proxy` directive with a valid `CERTIFICATE` and `PRIVATE_KEY`.

```text
# Local TLS testing
https 127.0.0.1 8443

# Production HTTPS on all IPv4 and IPv6 interfaces
https 0.0.0.0 443
https :: 443
```

---

## 2. Virtual Hosts and Reverse Proxying

Requests are routed by matching the lowercased HTTP `Host` header (with any `:PORT` suffix stripped) against configured `site` and `proxy` hostnames. Hostnames must be unique across all `site` and `proxy` lines.

### `site HOST DOCUMENT_ROOT CGI_ROOT CERTIFICATE PRIVATE_KEY`

Defines a virtual host serving static files and optionally CGI/1.1 executables.

| Field | Description |
| --- | --- |
| `HOST` | Virtual hostname (`1`–`253` chars; allowed characters: `a-z`, `0-9`, `.`, `-`; normalized to lowercase). |
| `DOCUMENT_ROOT` | Path to an existing directory containing static files. Canonicalized at startup (`fs::canonical`). Directory requests serve `index.html` when present. |
| `CGI_ROOT` | Path to an existing directory containing executable scripts for `/cgi-bin/NAME`, or `-` to disable CGI. Canonicalized at startup. |
| `CERTIFICATE` | Path to a PEM certificate chain file, or `-` for an HTTP-only site. |
| `PRIVATE_KEY` | Path to the matching unencrypted PEM private key file, or `-` for an HTTP-only site. |

Notes:
- `CERTIFICATE` and `PRIVATE_KEY` must either **both** be `-` or **both** be valid file paths; OpenSSL verifies that the key matches the certificate at startup.
- Keep `CGI_ROOT` and TLS private keys outside `DOCUMENT_ROOT`.
- A TLS-configured site can still be accessed over any configured `http` listener.

```text
# HTTP-only site with CGI enabled
site alpha.test alpha cgi - -

# HTTP-only static site (no CGI)
site beta.test beta - - -

# HTTPS site with Let's Encrypt certificates and a path containing spaces
site example.com "/var/www/example site" /var/www/example-cgi tls/fullchain.pem tls/privkey.pem
```

### `proxy HOST UPSTREAM_URL CERTIFICATE PRIVATE_KEY [UPSTREAM_CA]`

Defines a full-site reverse proxy forwarding all HTTP/1.1 requests (and WebSocket upgrades) for `HOST` to `UPSTREAM_URL`.

| Field | Description |
| --- | --- |
| `HOST` | Virtual hostname (unique across all `site` and `proxy` entries). |
| `UPSTREAM_URL` | `http://host[:port]` or `https://host[:port]` (supports DNS names, IPv4, and bracketed IPv6 literals such as `http://[::1]:3000`). Default ports are `80` and `443`. Optional trailing `/` is allowed, but paths, `?`, `#`, and `@` are rejected. |
| `CERTIFICATE` | Frontend TLS PEM certificate chain path, or `-` for HTTP-only. |
| `PRIVATE_KEY` | Frontend TLS unencrypted PEM private key path, or `-` for HTTP-only. |
| `UPSTREAM_CA` | Optional. For `https://` upstreams only: PEM CA bundle or self-signed certificate used to verify the upstream TLS peer. Omit or use `-` to verify against the system trust store. Rejected on `http://` upstreams. |

Notes:
- Sets `Host` to the upstream authority, strips hop-by-hop headers, and populates `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-Port`.
- Upstream `https://` connections require TLS 1.2+ and enforce certificate + hostname/IP SAN verification.

```text
# HTTP frontend -> local HTTP backend
proxy app.example.com http://127.0.0.1:3000 - -

# HTTP frontend -> IPv6 backend
proxy v6.example.com http://[::1]:3000 - -

# HTTPS frontend -> HTTPS backend verified by system CA store
proxy secure.example.com https://backend.internal:8443 tls/secure.pem tls/secure.key

# HTTPS frontend -> HTTPS backend verified by a private CA / self-signed cert
proxy internal.example.com https://127.0.0.1:9443 tls/internal.pem tls/internal.key tls/upstream-ca.pem
```

### `route HOST URI_PREFIX UPSTREAM_URL [UPSTREAM_CA]`

Mounts an upstream reverse proxy (including WebSocket support) under a URI prefix on an existing `site` or `proxy` host.

| Field | Description |
| --- | --- |
| `HOST` | Hostname of a configured `site` or `proxy` (case-insensitive; `route` lines may appear before or after the host definition). |
| `URI_PREFIX` | Path prefix starting with `/` (no `//`, `.`, `..`, `\`, `?`, `#`, or `%`). A trailing `/` on non-root prefixes (e.g. `/api/`) is normalized to `/api`. Must be unique per host. |
| `UPSTREAM_URL` | `http://host[:port][/base_path]` or `https://host[:port][/base_path]`. Controls path forwarding (see examples below). |
| `UPSTREAM_CA` | Optional PEM CA file for `https://` upstreams (`-` or omitted uses the system trust store). |

Matching and path-rewriting rules:
- `route` entries are checked **before** `/cgi-bin/`, static files, and any fallback `proxy` on that host.
- Matches on **full path segment boundaries** (`/api` matches `/api`, `/api/`, and `/api/users`, but **not** `/apiv2`).
- When multiple routes match, the **longest prefix** (most path segments) wins.
- **Path rewriting:**
  - **No path in `UPSTREAM_URL`:** forwards the original request target unchanged.
  - **Root path `/` in `UPSTREAM_URL`:** strips the matched `URI_PREFIX`.
  - **Base path `/v2` in `UPSTREAM_URL`:** replaces the matched `URI_PREFIX` with `/v2`.

```text
# Preserve full path: /api/users?page=2 -> http://127.0.0.1:3000/api/users?page=2
route example.com /api http://127.0.0.1:3000

# Strip matched prefix: /app/users -> http://127.0.0.1:4000/users, /app -> /
route example.com /app http://127.0.0.1:4000/

# Rewrite matched prefix: /legacy/items -> http://127.0.0.1:4000/v2/items
route example.com /legacy http://127.0.0.1:4000/v2

# Longest-prefix override for a sub-path over HTTPS with private CA
route example.com /api/v2 https://127.0.0.1:9443/v2 tls/upstream-ca.pem
```

### `upload HOST URI_PREFIX DIRECTORY [MAX_SIZE]`

Adds a built-in `POST` upload/storage endpoint on an existing `site` host that atomically saves incoming `POST` request bodies as files inside `DIRECTORY`.

| Field | Description |
| --- | --- |
| `HOST` | Hostname of a configured `site` (case-insensitive; cannot be a full-site `proxy` host; `upload` lines may appear before or after `site`). |
| `URI_PREFIX` | Path prefix starting with `/` (same validation as `route`; cannot overlap `/cgi-bin` or duplicate a `route`/`upload` prefix on the same host). |
| `DIRECTORY` | Path to an existing writable directory (relative to config directory unless absolute; canonicalized at startup). Keep outside `DOCUMENT_ROOT` and `CGI_ROOT` so uploaded files are never executed or served directly. |
| `MAX_SIZE` | Optional per-endpoint body size limit (`1K`–`100M`, e.g. `5M`, `512K`, or `-` to inherit global `max_body_size`). |

Behavior:
- Accepts `POST` only (other HTTP methods return `405 Method Not Allowed` with `Allow: POST`).
- Supports both **raw `POST` bodies** and **`multipart/form-data` HTML form uploads** (extracting the file part's raw bytes without multipart headers).
- **Named upload (`POST /upload/report.txt`):** Saves the uploaded file to `DIRECTORY/report.txt`. Filenames must be a single segment of `1`–`255` characters from `[A-Za-z0-9._-]` not starting with `.` (invalid names or nested paths return `400 Bad Request`).
- **Header-named, form-named, or auto-named upload (`POST /upload` or `POST /upload/`):** Checks (in order) a validated `X-Filename` HTTP header, a validated `X-Filename` multipart form field, a sanitized `Content-Disposition` `filename` from the uploaded file part, or generates `upload-<UTC>-<seq>.<ext>` (inferring `.txt`, `.json`, `.html`, `.csv`, `.xml`, `.png`, `.jpg`, `.gif`, `.webp`, `.pdf`, `.form`, or `.bin` from `Content-Type`).
- Writes atomically via a temporary file (`O_CREAT | O_EXCL | O_NOFOLLOW`) and `rename()`, refusing to overwrite directories or symlinks (`409 Conflict`).
- Responds with `201 Created`, `Location: <prefix>/<filename>`, and JSON `{"status":"created","filename":"<name>","bytes":<size>}`.

```text
# Accept POST uploads up to global max_body_size
upload example.com /upload /var/lib/beast-webserver/uploads

# Per-endpoint 25 MiB limit for media uploads
upload example.com /media-upload /var/lib/beast-webserver/media 25M
```

### `max_body_size SIZE`

Sets the default maximum HTTP request body size for `POST` (and other body-bearing methods) across CGI scripts (`/cgi-bin/*`), `proxy`/`route` upstreams, and `upload` endpoints without an explicit `MAX_SIZE`.

- **Default:** `1M` (`1 MiB`)
- **Range:** `1K`–`100M` (supports `B`, `K`/`KB`, `M`/`MB`, `G`/`GB`; plain integer defaults to MiB)
- Requests exceeding the applicable limit (by `Content-Length` or while streaming chunked encoding) receive `413 Payload Too Large`.

```text
# Allow up to 10 MiB POST payloads (e.g. CGI form uploads or API JSON)
max_body_size 10M

# Tight 256 KiB limit for small APIs
max_body_size 256K
```

### `cgi_max_output SIZE`

Sets the maximum total bytes a CGI script may write to `stdout` (response headers plus body). Also exported to CGI scripts as `BEAST_CGI_MAX_OUTPUT` (used by `example/cgi/download.py` to size its download cap automatically).

- **Default:** `8M` (`8 MiB`)
- **Range:** `1K`–`2G` (supports `B`, `K`/`KB`, `M`/`MB`, `G`/`GB`; plain integer defaults to MiB)
- Exceeding this limit terminates the CGI process group and returns `502 Bad Gateway`.

```text
# Allow up to 64 MiB CGI responses (e.g. larger downloads via download.py)
cgi_max_output 64M
```

### `cgi_max_header SIZE`

Sets the maximum size of the CGI response header block (before the blank line separating headers and body).

- **Default:** `16K` (`16 KiB`)
- **Range:** `1K`–`1M`
- Exceeding this limit returns `502 Bad Gateway`.

```text
cgi_max_header 64K
```

### `cgi_timeout SECONDS`

Sets the maximum execution time for a CGI script before its process group is terminated with `SIGKILL` and `504 Gateway Timeout` is returned.

- **Default:** `10` seconds
- **Range:** `1`–`3600` seconds

```text
# Allow long-running report generation scripts up to 60 seconds
cgi_timeout 60
```

### `cgi_max_concurrent COUNT`

Sets the maximum number of simultaneous CGI executions allowed across the server. Requests arriving when all CGI slots are busy receive `503 Service Unavailable`.

- **Default:** Automatic (`clamp(threads * 2, 4, 32)`)
- **Range:** `1`–`256`

```text
cgi_max_concurrent 16
```

### `proxy_timeout SECONDS`

Sets the total upstream deadline for `proxy` and `route` HTTP exchanges (DNS resolution, TCP connect, TLS handshake, request write, and response read). Also affects the WebSocket idle timeout (`max(proxy_timeout, 300s)`).

- **Default:** `15`
- **Range:** `1`–`3600` seconds
- Exceeding this deadline returns `504 Gateway Timeout`.

```text
# Allow up to 2 minutes for slow API or LLM inference backends
proxy_timeout 120
```

---

## 3. Concurrency, Timeouts, and DoS Protection

### `threads COUNT`

Sets the number of async worker threads servicing HTTP/HTTPS I/O across per-connection strands. (Blocking CGI scripts run on a separate bounded worker pool so slow scripts cannot starve I/O threads.)

- **Default:** `8`
- **Range:** `1`–`256`

```text
# Match or slightly exceed CPU core count
threads 8

# Low-memory / Raspberry Pi configuration
threads 4
```

### `max_connections COUNT`

Sets the global cap on concurrent HTTP/HTTPS client connections. Connections accepted above this limit are closed immediately before TLS handshakes or buffer allocation.

- **Default:** `128`
- **Range:** `1`–`10000`
- The optional `ui_port` listener has its own dedicated 8-connection pool so public traffic floods cannot lock out the local UI.

```text
max_connections 256
```

### `max_connections_per_ip COUNT`

Sets the maximum number of simultaneous HTTP/HTTPS connections allowed from any single client IP. Excess connections from that IP are closed immediately on accept.

- **Default:** `16`
- **Range:** `1`–`1000`

```text
max_connections_per_ip 20
```

### `read_timeout SECONDS`

Sets a single end-to-end deadline for completing the TLS handshake plus reading the complete HTTP request headers and body. Protects against Slowloris and slow-POST attacks.

- **Default:** `10`
- **Range:** `1`–`300` seconds

```text
read_timeout 10
```

### `rate_limit MAX_REQUESTS WINDOW_SECONDS`

Enables per-IP token-bucket request rate limiting. Clients exceeding the allowance receive `429 Too Many Requests` with a `Retry-After` header.

- **Default:** Disabled
- `MAX_REQUESTS`: `1`–`100000` requests per window (burst capacity).
- `WINDOW_SECONDS`: `1`–`3600` seconds.
- Explicitly whitelisted IPs (`ip_whitelist`) are exempt from rate limiting.
- State map is bounded to `65,536` entries with automatic pruning and eviction.

```text
# Allow up to 60 requests per 10 seconds per client IP
rate_limit 60 10

# Stricter public API limit: 30 requests per minute
rate_limit 30 60
```

---

## 4. IP Access Control and Offense Blocking

### `ip_whitelist FILE`

Path to a separate IP whitelist (exemption) file. Client IPs matching an entry in this file are **never blocked** — they bypass `ip_blacklist`, `auto_blacklist`, `subnet_blacklist`, `subnet_auto_detect`, and `rate_limit`. Non-matching IPs are **not** blocked by `ip_whitelist`; they proceed normally through the blacklist, offense-tracking, and rate-limit rules.

- **Default:** Disabled
- Use `-` to explicitly disable.
- Relative paths resolve relative to the config file directory.
- File is validated at startup and reloaded every `ip_list_interval` seconds. An empty file simply exempts no IPs.

```text
# Relative to config directory
ip_whitelist whitelist.txt

# Absolute path
ip_whitelist /etc/beast-webserver/whitelist.txt

# Explicitly disabled
ip_whitelist -
```

### `ip_blacklist FILE`

Path to a separate IP blacklist file. Matching client IPs are rejected using `block_response` (default `403 Forbidden`). Required if you enable permanent promotion (`PERM_COUNT`) on `auto_blacklist`, `subnet_blacklist`, or `subnet_auto_detect` (ensure the server user has write permission to this file).

- **Default:** Disabled
- Use `-` to explicitly disable.
- Static `ip_whitelist` entries take precedence over `ip_blacklist` (whitelisted IPs are exempt even if they fall within a blacklisted CIDR).
- Maximum list file size is `16 MiB`.

```text
ip_blacklist blacklist.txt
```

### `ip_list_interval SECONDS`

Controls how often `ip_whitelist` and `ip_blacklist` files are reloaded from disk at runtime without restarting the server. If a reload encounters an I/O or syntax error, the error is logged and the previously loaded list remains active.

- **Default:** `60`
- **Range:** `1`–`86400` seconds

```text
# Reload IP list files every 30 seconds
ip_list_interval 30
```

### `auto_blacklist MAX_COUNT AGE_SECONDS BLOCK_SECONDS [PERM_COUNT]`

Automatically blocks individual non-whitelisted client IPs that trigger repeated `4xx`/`5xx` error responses (such as vulnerability scanners probing missing URLs), with optional permanent promotion into `ip_blacklist`.

- **Default:** Disabled

| Field | Range | Description |
| --- | --- | --- |
| `MAX_COUNT` | `1`–`100000` | Number of `4xx`/`5xx` error responses needed to trigger a temporary block. |
| `AGE_SECONDS` | `1`–`86400` | Inactivity window: if `AGE_SECONDS` elapses since the IP's last error before reaching `MAX_COUNT`, its counter ages off. |
| `BLOCK_SECONDS` | `1`–`604800` | Duration to block the client IP using `block_response` (retries while blocked do not extend the block). |
| `PERM_COUNT` | `1`–`1000` or `-` *(optional)* | Requires `ip_blacklist`. After an IP is auto-blocked `PERM_COUNT` times, it is immediately inserted into the in-memory blacklist and permanently appended to the `ip_blacklist` file with `# auto-blacklisted <UTC> (N blocks)`. |

```text
# Temporary blocking only: block for 10 min after 10 errors within 5 min
auto_blacklist 10 300 600

# Same, plus permanently append to ip_blacklist after 3 auto-blocks
auto_blacklist 10 300 600 3

# Explicitly disable permanent promotion
auto_blacklist 10 300 600 -
```

### `subnet_blacklist IPV4_PREFIX IPV6_PREFIX MAX_COUNT AGE_SECONDS BLOCK_SECONDS [PERM_COUNT]`

Fixed-prefix subnet offense tracking: aggregates all `4xx`/`5xx` error responses from non-whitelisted IPs sharing the same IPv4 or IPv6 network prefix. Useful when you want to enforce a fixed `/24` or `/64` error budget across distributed scanners.

- **Default:** Disabled
- Blocked subnets respond according to `subnet_block_response` (falling back to `block_response` when omitted).

| Field | Range | Description |
| --- | --- | --- |
| `IPV4_PREFIX` | `8`–`31` | IPv4 CIDR prefix length for grouping offenses (e.g. `24` for `/24`). |
| `IPV6_PREFIX` | `16`–`127` | IPv6 CIDR prefix length for grouping offenses (e.g. `64` for `/64`). |
| `MAX_COUNT` | `1`–`100000` | Total `4xx`/`5xx` errors across the subnet required to trigger a block. |
| `AGE_SECONDS` | `1`–`86400` | Window before an unblocked subnet entry ages off. |
| `BLOCK_SECONDS` | `1`–`604800` | Duration to block all non-whitelisted IPs in the subnet. |
| `PERM_COUNT` | `1`–`1000` or `-` *(optional)* | Requires `ip_blacklist`. Permanently promotes the CIDR (e.g. `203.0.113.0/24`) into `ip_blacklist` with `# subnet-blacklisted <UTC> (N blocks)` after `PERM_COUNT` subnet blocks. |

```text
# Block a /24 (IPv4) or /64 (IPv6) for 30 min after 25 errors in 5 min
subnet_blacklist 24 64 25 300 1800

# Permanently append the offending CIDR to ip_blacklist after 2 subnet blocks
subnet_blacklist 24 64 25 300 1800 2
```

### `subnet_auto_detect MIN_DISTINCT_IPS AGE_SECONDS BLOCK_SECONDS [PERM_COUNT]`

Automatic CIDR-sizing subnet offense detection. Tracks **distinct** non-whitelisted offending IPs (`4xx`/`5xx`) over a sliding `AGE_SECONDS` window. Whenever at least `MIN_DISTINCT_IPS` unique offending IPs cluster within a candidate CIDR inside `subnet_auto_bounds`, the server automatically computes and blocks their **tightest covering CIDR** (for example, `/28` for tightly clustered IPs, `/24` for a single class-C spread, or `/22` for adjacent `/24`s).

- **Default:** Disabled (or use `subnet_auto_detect -` to explicitly disable).
- Because `MIN_DISTINCT_IPS` is at least `2`, a **single noisy IP can never trigger a subnet block** — only coordinated multi-IP activity from the same network block will.
- Blocked subnets respond according to `subnet_block_response` (or `block_response` if omitted).
- Can be used standalone or alongside `auto_blacklist` and/or `subnet_blacklist`.

| Field | Range | Description |
| --- | --- | --- |
| `MIN_DISTINCT_IPS` | `2`–`10000` (or `-`) | Minimum unique offending IPs required to form a subnet cluster. |
| `AGE_SECONDS` | `1`–`86400` | Sliding window during which each offending IP stays active for clustering. |
| `BLOCK_SECONDS` | `1`–`604800` | Duration to block the detected CIDR. |
| `PERM_COUNT` | `1`–`1000` or `-` *(optional)* | Requires `ip_blacklist`. Permanently promotes the auto-detected CIDR into `ip_blacklist` with `# subnet-auto-detected <UTC> (N blocks)` after `PERM_COUNT` blocks. |

```text
# Auto-detect and block tightest covering CIDR when 4 distinct IPs offend within 5 min
subnet_auto_detect 4 300 1800

# Also permanently promote repeat auto-detected CIDRs after 2 blocks
subnet_auto_detect 4 300 1800 2

# Explicitly disabled
subnet_auto_detect -
```

### `subnet_auto_bounds IPV4_MIN IPV4_MAX IPV6_MIN IPV6_MAX`

Configures the minimum (widest) and maximum (tightest) CIDR prefix lengths allowed by `subnet_auto_detect`. May appear before or after `subnet_auto_detect`.

- **Default:** `16 28 48 120`
- `IPV4_MIN`, `IPV4_MAX`: `8`–`31` with `IPV4_MIN <= IPV4_MAX`.
- `IPV6_MIN`, `IPV6_MAX`: `16`–`127` with `IPV6_MIN <= IPV6_MAX`.
- Offending IPs that do not share at least `MIN` prefix bits are never merged; clusters tighter than `MAX` are clamped to `MAX`.

```text
# Default bounds: IPv4 /16 to /28, IPv6 /48 to /120
subnet_auto_bounds 16 28 48 120

# Conservative bounds: never block wider than /20 (IPv4) or /56 (IPv6), clamp to /24 and /64
subnet_auto_bounds 20 24 56 64
```

### `block_response close | HTTP_STATUS_CODE | finger [HTTP_STATUS_CODE]`

Configures how the server responds to clients blocked by `ip_blacklist` or `auto_blacklist` (and serves as the default for subnet blocks unless `subnet_block_response` is set). Case-insensitive for mode keywords.

- **Default:** `403`

| Value | Behavior |
| --- | --- |
| `close` | Immediately closes the TCP socket inside the accept handler before TLS handshakes, HTTP parsing, or connection-slot allocation. Logs `status=close` and increments the bad-hit counter. |
| `400`–`599` | Responds with that plain-text HTTP error status code after reading request headers (e.g. `403`, `404`, `410`, `418`, `429`). |
| `finger [400-599]` | *(Alias: `ascii`)* Responds with a self-contained `text/html; charset=utf-8` ASCII-art middle finger page using the optional HTTP status code (defaults to `403`). |

```text
# Default plain-text 403 Forbidden
block_response 403

# Drop TCP connection immediately upon accept
block_response close

# Custom HTTP status code
block_response 410

# ASCII-art middle finger HTML page (403 by default, or custom 4xx/5xx code)
block_response finger
block_response finger 418
```

### `subnet_block_response close | HTTP_STATUS_CODE | finger [HTTP_STATUS_CODE]`

Optional separate response action specifically for clients blocked by `subnet_blacklist` or `subnet_auto_detect`. Accepts the exact same syntax and values as `block_response`.

- **Default:** Inherits `block_response`.

```text
# Serve ASCII art for individual blacklisted IPs, but silently drop entire offending subnets
block_response finger 403
subnet_block_response close

# Or return 503 for temporarily blocked subnets while returning 403 for static/per-IP blocks
block_response 403
subnet_block_response 503
```

### IP Access Evaluation Order

Every incoming HTTP/HTTPS connection is evaluated in this exact order (IPv4-mapped IPv6 addresses such as `::ffff:203.0.113.5` are normalized to IPv4 first):

1. **Static `ip_whitelist`:** If configured and matched → **allowed immediately** (exempt from `ip_blacklist`, `auto_blacklist`, `subnet_blacklist`, `subnet_auto_detect`, and `rate_limit`). Non-matching IPs are not blocked and continue to step 2.
2. **Static `ip_blacklist`:** If matched → rejected with `block_response`.
3. **`auto_blacklist`:** If the client IP is currently blocked → rejected with `block_response`.
4. **`subnet_blacklist` and `subnet_auto_detect`:** If the client IP falls inside any active blocked subnet → rejected with `subnet_block_response` (or `block_response` if omitted).
5. **Allow:** Connection proceeds to TLS/HTTP handling (and `rate_limit` if configured).

When the selected action for steps 2, 3, or 4 is `close`, the socket is closed immediately on TCP accept.

### IP List File Format

Both `ip_whitelist` and `ip_blacklist` use the same plain-text line format:

- One IPv4 address, IPv4 CIDR, IPv6 address, or IPv6 CIDR per line.
- Blank lines, full-line `#` comments, and **inline `#` comments** are ignored.
- Scoped IPv6 addresses (containing `%`) are rejected.

```text
# Example blacklist.txt
203.0.113.42                  # single IPv4
198.51.100.0/24               # IPv4 CIDR block
2001:db8:dead::1              # single IPv6
2001:db8:bad::/48             # IPv6 CIDR block
```

---

## 5. Status UI and Logging

### `ui_port [IP] PORT`

Starts a lightweight, read-only HTTP status UI listener exposing:
- `/` — Auto-refreshing HTML dashboard showing webserver uptime, host OS uptime, rolling 1-hour and 24-hour good (`1xx`–`3xx`) vs. bad (`4xx`–`5xx`) hit counters, and live `ip_whitelist`, `ip_blacklist`, `auto_blacklist`, `subnet_blacklist`, and `subnet_auto_detect` state.
- `/api/state` — Machine-readable JSON snapshot of the same data.

Behavior:
- **Default:** Disabled (or use `ui_port -` to disable).
- When `IP` is omitted, binds to `127.0.0.1`.
- Bypasses virtual host matching, IP filtering, rate limiting, and hit counters so local monitoring is never blocked and does not skew traffic metrics.
- Uses a dedicated 8-connection pool isolated from `max_connections`.
- **Security:** Keep `ui_port` bound to `127.0.0.1` or `::1` (access remotely via SSH port forwarding) or a trusted internal interface.

```text
# Bind to 127.0.0.1:9090
ui_port 9090

# Bind to IPv6 loopback
ui_port ::1 9090

# Bind to a specific LAN management interface
ui_port 192.168.1.10 9090

# Explicitly disabled
ui_port -
```

### `ui_log on|off`

Controls whether HTTP requests to `ui_port` are written to the access log.

- **Default:** `on`
- **Values:** `on`, `true`, `1` (enabled) or `off`, `false`, `0` (disabled), case-insensitive.

```text
# Suppress noisy auto-refresh polls from the status UI
ui_log off
```

### `logfile PATH [MAX_SIZE [MAX_FILES]]`

Redirects access and operational logs from `stderr` to a size-rotated rolling log file. Parent directories are created automatically at startup.

- **Default:** Disabled (all logs write to `stderr`). Use `logfile -` to explicitly log to `stderr`.
- When writing a log line would exceed `MAX_SIZE`, the file rotates (`PATH` → `PATH.1` → … → `PATH.N`, deleting any older backup beyond `MAX_FILES`).
- Setting `MAX_FILES` to `0` truncates `PATH` in place instead of keeping backups.
- If a runtime write fails, output falls back to `stderr`. Startup config errors (before logging initializes) and CGI script `stderr` always go to `stderr`.

| Field | Default | Allowed Range / Values |
| --- | --- | --- |
| `PATH` | *(required)* | File path (relative to config directory unless absolute; quote if containing spaces) or `-` for `stderr`. |
| `MAX_SIZE` | `10M` | `1K`–`10G`. Supports `B`, `K`/`KB`, `M`/`MB`, `G`/`GB` (case-insensitive, base-1024). A plain integer without a suffix means **MiB** (e.g. `25` = `25 MiB`). |
| `MAX_FILES` | `5` | `0`–`100` rotated backups to retain. |

```text
# Default 10 MiB max size, keep 5 backups (.1 through .5)
logfile /var/log/beast-webserver/server.log

# 50 MiB max size, keep 10 backups
logfile /var/log/beast-webserver/server.log 50M 10

# Relative path with 512 KiB rotation and 3 backups
logfile logs/server.log 512K 3

# Truncate in place at 20 MiB (no .1 backup files)
logfile /var/log/beast-webserver/server.log 20M 0

# Explicit stderr logging
logfile -
```

---

## Complete Configuration Examples

### Minimal Local HTTP Server

```text
http 127.0.0.1 8080
site localhost /var/www/html - - -
```

### Production HTTPS Server with Reverse Proxy, DoS Limits, and Layered IP/Subnet Defense

```text
# Listeners
http 0.0.0.0 80
https 0.0.0.0 443

# Virtual hosts
site example.com /var/www/example.com /var/www/cgi tls/fullchain.pem tls/privkey.pem
upload example.com /upload /var/lib/beast-webserver/uploads 10M
route example.com /api http://127.0.0.1:3000
route example.com /ws http://127.0.0.1:3001/
proxy app.example.com https://127.0.0.1:9443 tls/app.pem tls/app.key tls/upstream-ca.pem
max_body_size 5M
proxy_timeout 60

# Concurrency and DoS limits
threads 8
max_connections 256
max_connections_per_ip 20
read_timeout 10
rate_limit 60 10

# Static IP lists (reloaded every 30s)
ip_whitelist whitelist.txt
ip_blacklist blacklist.txt
ip_list_interval 30

# Per-IP auto-blocking (block 10 min after 10 errors in 5 min; permanent after 3 blocks)
auto_blacklist 10 300 600 3

# Automatic subnet clustering (block tightest /16-/28 or /48-/120 CIDR when 4 distinct IPs offend in 5 min)
subnet_auto_detect 4 300 1800 2
subnet_auto_bounds 16 28 48 120

# Different response rules for single-IP vs. subnet blocks
block_response finger 403
subnet_block_response close

# Local status dashboard and rolling logs
ui_port 127.0.0.1 9090
ui_log off
logfile /var/log/beast-webserver/server.log 25M 10
```

---

## Common Configuration Errors

| Error Message | Cause and Fix |
| --- | --- |
| `Unexpected trailing field` | Either too many arguments on a line or an inline `# comment` on a directive line. Move comments onto their own lines. |
| `cannot make canonical path: Permission denied` | The service user (e.g. `www-data`) lacks execute/traverse (`+x`) permission on `DOCUMENT_ROOT`, `CGI_ROOT`, or one of their parent directories (common under `0700` home directories). Store web roots under `/var/www/` or grant traverse permissions. |
| `HTTPS requires a site with a certificate` | An `https` listener is configured, but every `site` and `proxy` has `- -` for TLS. Provide a valid certificate and private key on at least one host. |
| `... permanent ban requires ip_blacklist to be configured` | `PERM_COUNT` was supplied on `auto_blacklist`, `subnet_blacklist`, or `subnet_auto_detect` without an `ip_blacklist FILE` directive. Add `ip_blacklist` or remove/set `PERM_COUNT` to `-`. |
| `Route references unknown host ...` | A `route` directive's `HOST` does not match any `site` or `proxy` hostname in the config. |
| `Upload cannot be attached to a full-site proxy host ...` | An `upload` directive targeted a `proxy` host instead of a `site` host. Attach `upload` only to a `site`. |
| `TLS certificate and key do not match` | The PEM files given to `site` or `proxy` are not a matching pair, or the key is encrypted (keys must be unencrypted PEM). |
