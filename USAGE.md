# Beast Webserver Usage Guide

`beast-webserver` is a lightweight Linux HTTP/1.1 server written in C++20 using Boost.Asio, Boost.Beast, and OpenSSL. It supports virtual hosting over HTTP and HTTPS (with per-site SNI certificates), static file serving, CGI/1.1 script execution, and full-site or per-URI HTTP/HTTPS reverse proxying.

## Contents

- [Requirements and Building](#requirements-and-building)
- [Running the Server](#running-the-server)
- [Configuration File Reference](#configuration-file-reference)
- [Virtual Hosting and TLS (SNI)](#virtual-hosting-and-tls-sni)
- [IP Access Control](#ip-access-control)
- [Static File Serving](#static-file-serving)
- [POST Requests and File Uploads](#post-requests-and-file-uploads)
- [CGI Scripts](#cgi-scripts)
- [Reverse Proxy](#reverse-proxy)
- [Logging and Diagnostics](#logging-and-diagnostics)
- [HTTP Status Codes](#http-status-codes)
- [Built-in Limits and Timeouts](#built-in-limits-and-timeouts)
- [Production Deployment Tips](#production-deployment-tips)
- [Known Limitations](#known-limitations)

---

## Requirements and Building

### Dependencies

- **Operating System:** Linux with glibc 2.34 or newer (required for CGI process management via `posix_spawn_file_actions_addchdir_np` and `posix_spawn_file_actions_addclosefrom_np`).
- **Compiler:** C++20-capable compiler (GCC or Clang).
- **CMake:** 3.20 or newer.
- **Boost:** 1.78 or newer (headers, Boost.Asio, Boost.Beast; note that `proxy.cpp` uses `boost/asio/cancel_after.hpp`, available in Boost 1.86+).
- **OpenSSL:** Development headers and libraries (`libssl`, `libcrypto`).
- **Threads:** POSIX threads (`pthreads`).

### Build

Use the bundled build script (defaults to a parallel `Release` build in `./build`):

```sh
./build.sh              # Release build
./build.sh debug        # Debug build
./build.sh --clean      # Clean rebuild
./build.sh clean        # Remove ./build
```

Or invoke CMake directly:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

This produces the `./build/beast-webserver` executable.

### Install

Use `./install.sh` to install `beast-webserver`, `beast-webserver-ctl`, and an example config (existing `server.conf` files are preserved):

```sh
# System-wide install (/usr/local/bin and /etc/beast-webserver)
sudo ./install.sh

# System-wide install with systemd service unit
sudo ./install.sh --systemd

# User-local install (~/.local/bin and ~/.local/etc/beast-webserver)
./install.sh --prefix "$HOME/.local"

# Uninstall binaries (preserves config files)
sudo ./install.sh --uninstall
```

---

## Running the Server

### Command-Line Usage

```sh
./build/beast-webserver CONFIG
```

`beast-webserver` takes exactly one argument: the path to its configuration file.

### Process Management (`beast-webserver-ctl`)

Use `./beast-webserver-ctl.sh` (installed as `beast-webserver-ctl`) to run and manage the server in the background:

```sh
./beast-webserver-ctl.sh start example/server.conf
./beast-webserver-ctl.sh status
./beast-webserver-ctl.sh restart example/server.conf
./beast-webserver-ctl.sh stop
```

- Supports `-c/--config`, `-b/--bin`, `-p/--pidfile`, `-l/--logfile`, and `-t/--timeout` (or environment variables `BEAST_CONFIG`, `BEAST_BIN`, `BEAST_PIDFILE`, `BEAST_LOGFILE`, `BEAST_STOP_TIMEOUT`).
- `start` validates immediate startup and prints recent log lines on failure.
- `stop` validates `/proc/<pid>/comm` before signalling, sends `SIGTERM` and waits up to `--timeout` seconds (default `15`) before falling back to `SIGKILL`.
- `status` exits `0` when running and `3` when stopped.

### Quick Start (Included Example)

Start the server using the bundled example configuration:

```sh
./build/beast-webserver example/server.conf
```

On startup, the server prints each active listener to `stderr`:

```text
HTTP 127.0.0.1:8080
```

Test the example virtual hosts and CGI script from another terminal:

```sh
curl -H 'Host: alpha.test' http://127.0.0.1:8080/
curl -H 'Host: beta.test' http://127.0.0.1:8080/
curl -H 'Host: alpha.test' --data 'hello CGI' \
  'http://127.0.0.1:8080/cgi-bin/echo.sh?name=example'
```

### Signals, Reloading, and Exit Codes

- **Shutdown:** Send `SIGINT` (Ctrl+C) or `SIGTERM` for a clean shutdown. The server stops accepting new connections, closes all listeners, and stops and joins its worker pool.
- **Reloading:** Main configuration and TLS certificates are loaded once at startup (restart to apply config or certificate changes). Configured `ip_whitelist` and `ip_blacklist` files are automatically reloaded on the `ip_list_interval` schedule without restarting.
- **Exit codes:**
  - `0` — Clean shutdown after `SIGINT` or `SIGTERM`.
  - `1` — Configuration error or startup failure (diagnostic printed to `stderr`, including `<file>:<line>: <reason>` for config errors).
  - `2` — Invalid CLI invocation (missing or extra arguments).

---

## Configuration File Reference

### General Syntax

- One directive per line, with whitespace-separated fields.
- Blank lines and lines whose first non-whitespace character is `#` are ignored.
  - **Note:** Inline trailing `#` comments on directive lines are **not** supported and will cause a parse error (`Unexpected trailing field`).
- Paths and URLs containing spaces must be enclosed in double quotes (`"..."`). Use `\"` or `\\` to escape quotes or backslashes inside quoted strings.
- Relative file and directory paths are resolved relative to the **directory containing the config file**, not the current working directory. Absolute paths are used as-is.
- Use `-` as a placeholder to disable optional features (CGI, TLS, or custom upstream CA).
- At least one listener (`http` or `https`) and at least one virtual host (`site` or `proxy`) must be configured.
- If any `https` listener is configured, at least one `site` or `proxy` must have TLS certificates configured.

### Directives

#### `http IP PORT`

Adds a plain HTTP TCP listener.

```text
http 127.0.0.1 8080
http 0.0.0.0 80
http ::1 8080
```

- `IP`: IPv4 or IPv6 address literal.
- `PORT`: Integer from `1` to `65535`.
- Multiple `http` and `https` listeners can be configured simultaneously. Sockets are bound with `SO_REUSEADDR`.

#### `https IP PORT`

Adds a TLS-enabled HTTPS TCP listener.

```text
https 127.0.0.1 8443
https 0.0.0.0 443
https :: 443
```

- Requires at least one `site` or `proxy` directive with a valid `CERTIFICATE` and `PRIVATE_KEY`.

#### `site HOST DOCUMENT_ROOT CGI_ROOT CERTIFICATE PRIVATE_KEY`

Defines a virtual host serving static files and (optionally) CGI executables.

```text
# HTTP-only site with CGI enabled
site alpha.test alpha cgi - -

# HTTP-only site with CGI disabled
site beta.test beta - - -

# HTTPS-capable site with quoted paths
site example.com "/var/www/example site" /var/www/cgi tls/fullchain.pem tls/privkey.pem
```

| Field | Description |
| --- | --- |
| `HOST` | Virtual host name (1–253 chars, allowed: `a-z`, `0-9`, `.`, `-`; case-insensitive, normalized to lowercase). Must be unique across all `site` and `proxy` directives. |
| `DOCUMENT_ROOT` | Path to an existing directory containing static files. Canonicalized at startup. |
| `CGI_ROOT` | Path to an existing directory containing CGI executables, or `-` to disable CGI. Canonicalized at startup. |
| `CERTIFICATE` | Path to a PEM certificate chain file, or `-` for HTTP-only. |
| `PRIVATE_KEY` | Path to a matching unencrypted PEM private key file, or `-` for HTTP-only. |

> Both `CERTIFICATE` and `PRIVATE_KEY` must either be `-` or valid paths; supplying only one is a configuration error. OpenSSL verifies that the key matches the certificate at startup.

#### `proxy HOST UPSTREAM_URL CERTIFICATE PRIVATE_KEY [UPSTREAM_CA]`

Defines a full-site reverse proxy that forwards all requests for `HOST` to `UPSTREAM_URL`.

```text
# HTTP-only proxy to local backend
proxy app.test http://127.0.0.1:3000 - -

# IPv6 backend
proxy ipv6.test http://[::1]:3000 - -

# HTTPS frontend to HTTPS backend verified with system CA store
proxy secure.test https://backend.internal:8443 tls/secure.pem tls/secure.key

# HTTPS frontend to HTTPS backend verified with a private CA or self-signed cert
proxy local-tls.test https://127.0.0.1:9443 tls/local.pem tls/local.key tls/upstream-ca.pem
```

| Field | Description |
| --- | --- |
| `HOST` | Virtual host name (same rules and uniqueness constraint as `site`). |
| `UPSTREAM_URL` | `http://host[:port]` or `https://host[:port]` (supports DNS names, IPv4, and bracketed IPv6 like `http://[::1]:3000`). Default ports are `80` (`http`) and `443` (`https`). An optional trailing `/` is allowed, but paths, queries (`?`), fragments (`#`), and userinfo (`@`) are rejected. |
| `CERTIFICATE` | Frontend TLS PEM certificate chain path, or `-` for HTTP-only. |
| `PRIVATE_KEY` | Frontend TLS unencrypted PEM private key path, or `-` for HTTP-only. |
| `UPSTREAM_CA` | Optional. For `https://` upstreams only: path to a PEM CA bundle or self-signed certificate used to verify the upstream server, or `-` (or omitted) to use the system trust store. Specifying a file for an `http://` upstream is a configuration error. |

#### `route HOST URI_PREFIX UPSTREAM_URL [UPSTREAM_CA]`

Routes requests matching `URI_PREFIX` on an existing `site` (or `proxy`) host to another HTTP or HTTPS upstream server. Multiple `route` directives may be attached to the same host, and `route` lines may appear before or after the host's `site`/`proxy` directive.

```text
# Preserve full request path (/api/users -> /api/users)
route alpha.test /api http://127.0.0.1:3000

# Strip matched prefix (/app/users -> /users, /app -> /)
route alpha.test /app http://127.0.0.1:4000/

# Rewrite matched prefix to a new upstream base path (/old/users -> /v2/users)
route alpha.test /old http://127.0.0.1:4000/v2

# HTTPS upstream verified with a private CA or self-signed certificate
route alpha.test /secure https://127.0.0.1:9443/backend tls/upstream-ca.pem
```

| Field | Description |
| --- | --- |
| `HOST` | Must match a configured `site` or `proxy` hostname (case-insensitive). |
| `URI_PREFIX` | URI prefix beginning with `/` (no `//`, `.`, `..`, `\`, `?`, `#`, or `%`). A trailing `/` on a non-root prefix (e.g. `/api/`) is normalized to `/api`. Must be unique per host after normalization. |
| `UPSTREAM_URL` | `http://host[:port][/base_path]` or `https://host[:port][/base_path]` (supports DNS names, IPv4, and bracketed IPv6). When no path is present, the original request path is forwarded unchanged. When a path is present (such as `/` or `/v2`), the matched `URI_PREFIX` is replaced with that path. |
| `UPSTREAM_CA` | Optional. Same as `proxy`: PEM CA bundle or self-signed cert for `https://` upstreams (`-` or omitted uses the system trust store). |

#### `upload HOST URI_PREFIX DIRECTORY [MAX_SIZE]`

Adds a built-in `POST` upload/storage endpoint on an existing `site` host. Incoming `POST` bodies are atomically written into `DIRECTORY` (outside `DOCUMENT_ROOT` and `CGI_ROOT`), returning `201 Created` with a JSON summary and `Location` header.

```text
upload alpha.test /upload /var/lib/beast-webserver/uploads 10M
```

| Field | Description |
| --- | --- |
| `HOST` | Must match a configured `site` hostname (case-insensitive; cannot be a full-site `proxy` host). |
| `URI_PREFIX` | URI prefix beginning with `/` (cannot overlap `/cgi-bin` or duplicate a `route`/`upload` prefix on the same host). |
| `DIRECTORY` | Existing writable directory for uploaded files (canonicalized at startup). |
| `MAX_SIZE` | Optional per-endpoint body limit (`1K`–`100M`, or `-` to inherit global `max_body_size`). |

#### `max_body_size SIZE`

Sets the default maximum HTTP request body size for `POST` (and other body-bearing methods) across CGI scripts, reverse proxy routes, and upload endpoints without an explicit `MAX_SIZE` (default: `1M`, allowed range: `1K`–`100M`). Supports `B`, `K`/`KB`, `M`/`MB`, `G`/`GB` suffixes (plain integer defaults to MiB).

```text
max_body_size 10M
```

#### `cgi_max_output SIZE`

Sets the maximum total bytes a CGI script may write to `stdout` (default: `8M`, allowed range: `1K`–`2G`). Exported to CGI processes as `BEAST_CGI_MAX_OUTPUT`. Exceeding the limit returns `502 Bad Gateway`.

```text
cgi_max_output 64M
```

#### `cgi_max_header SIZE`

Sets the maximum CGI response header block size (default: `16K`, allowed range: `1K`–`1M`).

```text
cgi_max_header 64K
```

#### `cgi_timeout SECONDS`

Sets the CGI execution timeout in seconds (default: `10`, allowed range: `1`–`3600`). Exceeding the timeout kills the CGI process group and returns `504 Gateway Timeout`.

```text
cgi_timeout 30
```

#### `cgi_max_concurrent COUNT`

Sets the maximum number of simultaneous CGI script executions (default: automatic `clamp(threads * 2, 4, 32)`, allowed range: `1`–`256`). Excess concurrent CGI requests return `503 Service Unavailable`.

```text
cgi_max_concurrent 16
```

#### `proxy_timeout SECONDS`

Sets the upstream deadline in seconds for all `proxy` and `route` requests (default: `15`, allowed range: `1`–`3600`). Useful for slow backends such as LLM inference endpoints.

```text
proxy_timeout 300
```

#### `threads COUNT`

Sets the number of async worker threads driving client I/O (default: `8`, allowed range: `1`–`256`). Connections are scheduled cooperatively on per-connection strands across this pool so slow clients or WebSockets cannot starve worker threads, while blocking CGI scripts run on a separate bounded CGI worker pool.

```text
threads 16
```

#### `max_connections COUNT`

Sets the global maximum number of concurrent HTTP/HTTPS client connections (default: `128`, allowed range: `1`–`10000`). Excess connections are closed immediately on accept. (The optional `ui_port` listener has its own dedicated 8-connection pool so public floods cannot lock out the local UI.)

```text
max_connections 512
```

#### `max_connections_per_ip COUNT`

Sets the maximum number of concurrent HTTP/HTTPS connections allowed from any single client IP (default: `16`, allowed range: `1`–`1000`). Excess connections from that IP are closed immediately on accept before TLS handshakes or buffer allocation.

```text
max_connections_per_ip 20
```

#### `read_timeout SECONDS`

Sets the total deadline in seconds for completing the TLS handshake plus reading the full HTTP request headers and body (default: `10`, allowed range: `1`–`300`). Enforced as a single end-to-end deadline to defeat Slowloris and slow-POST attacks.

```text
read_timeout 10
```

#### `rate_limit MAX_REQUESTS WINDOW_SECONDS`

Optional. Enables per-IP token-bucket request rate limiting (`MAX_REQUESTS`: `1`–`100000`, `WINDOW_SECONDS`: `1`–`3600`). Clients exceeding the limit receive `429 Too Many Requests` with a `Retry-After` header. Explicitly whitelisted IPs (`ip_whitelist`) are exempt.

```text
rate_limit 60 10
```

#### `ip_whitelist FILE`

Sets the path to a separate IP whitelist file (relative to the config file directory unless absolute; quote paths containing spaces; use `-` to disable). When configured, only client IPs matching an entry in this file are allowed; all other IPs receive `403 Forbidden`.

```text
ip_whitelist whitelist.txt
```

#### `ip_blacklist FILE`

Sets the path to a separate IP blacklist file (relative to the config file directory unless absolute; quote paths containing spaces; use `-` to disable). Any client IP matching an entry in this file receives `403 Forbidden`.

```text
ip_blacklist blacklist.txt
```

#### `ip_list_interval SECONDS`

Sets the reload interval in seconds for configured `ip_whitelist` and `ip_blacklist` files (default: `60`, allowed range: `1`–`86400`).

```text
ip_list_interval 30
```

#### `auto_blacklist MAX_COUNT AGE_SECONDS BLOCK_SECONDS [PERM_COUNT]`

Enables automatic temporary blacklisting for client IPs that trigger repeated `4xx`/`5xx` error responses, with optional permanent promotion into the configured `ip_blacklist` file.

```text
# Temporary auto-blocking only
auto_blacklist 10 300 600

# Permanently append to ip_blacklist after 3 auto-blocks
auto_blacklist 10 300 600 3
```

| Field | Description |
| --- | --- |
| `MAX_COUNT` | Number of error responses required to trigger an auto-block (`1`–`100000`). |
| `AGE_SECONDS` | Seconds after the client's last error before an unblocked entry ages off (`1`–`86400`). |
| `BLOCK_SECONDS` | Duration in seconds to block the client with `403 Forbidden` once `MAX_COUNT` is reached (`1`–`604800`). |
| `PERM_COUNT` | Optional (`1`–`1000`, or `-` to disable). Requires `ip_blacklist` to be configured. After an IP is auto-blocked `PERM_COUNT` times, it is immediately added to the in-memory blacklist and permanently appended to the `ip_blacklist` file with a UTC timestamp comment. |

#### `subnet_blacklist IPV4_PREFIX IPV6_PREFIX MAX_COUNT AGE_SECONDS BLOCK_SECONDS [PERM_COUNT]`

Optional. Enables automatic subnet-level offense detection and blocking by aggregating `4xx`/`5xx` error responses across all non-whitelisted client IPs sharing the same IPv4 or IPv6 network prefix, with optional permanent CIDR promotion into `ip_blacklist`.

```text
# Temporary subnet blocking only (/24 IPv4, /64 IPv6)
subnet_blacklist 24 64 25 300 1800

# Permanently append the offending CIDR to ip_blacklist after 2 subnet blocks
subnet_blacklist 24 64 25 300 1800 2
```

| Field | Description |
| --- | --- |
| `IPV4_PREFIX` | IPv4 CIDR prefix length for grouping client IPs (`8`–`31`, e.g. `24` for `/24`). |
| `IPV6_PREFIX` | IPv6 CIDR prefix length for grouping client IPs (`16`–`127`, e.g. `64` for `/64`). |
| `MAX_COUNT` | Total error responses across the subnet required to trigger a subnet block (`1`–`100000`). |
| `AGE_SECONDS` | Seconds after the subnet's last error before an unblocked entry ages off (`1`–`86400`). |
| `BLOCK_SECONDS` | Duration in seconds to block all non-whitelisted IPs in the subnet once `MAX_COUNT` is reached (`1`–`604800`). |
| `PERM_COUNT` | Optional (`1`–`1000`, or `-` to disable). Requires `ip_blacklist` to be configured. After a subnet is blocked `PERM_COUNT` times, its CIDR (e.g. `203.0.113.0/24` or `2001:db8::/64`) is immediately added to the in-memory blacklist and permanently appended to the `ip_blacklist` file with a UTC timestamp comment. |

#### `subnet_auto_detect MIN_DISTINCT_IPS AGE_SECONDS BLOCK_SECONDS [PERM_COUNT]`

Optional. Automatically detects offending subnets by clustering distinct non-whitelisted IPs that trigger `4xx`/`5xx` error responses within `AGE_SECONDS` and blocking their **tightest covering CIDR** within safe prefix bounds (defaults: IPv4 `/16`–`/28`, IPv6 `/48`–`/120`). Because clustering counts unique IPs (minimum `2`), a single noisy client IP cannot trigger a subnet block.

```text
# Block the tightest covering subnet whenever 4 distinct IPs offend within 300s
subnet_auto_detect 4 300 1800

# Also permanently promote repeat auto-detected CIDRs into ip_blacklist after 2 blocks
subnet_auto_detect 4 300 1800 2

# Explicitly disable
subnet_auto_detect -
```

| Field | Description |
| --- | --- |
| `MIN_DISTINCT_IPS` | Minimum distinct offending client IPs clustered in a candidate CIDR required to trigger a block (`2`–`10000`). |
| `AGE_SECONDS` | Sliding window in seconds during which an offending IP stays active for clustering (`1`–`86400`). |
| `BLOCK_SECONDS` | Duration in seconds to block the detected CIDR (`1`–`604800`). |
| `PERM_COUNT` | Optional (`1`–`1000`, or `-` to disable). Requires `ip_blacklist` to be configured. After a detected CIDR is blocked `PERM_COUNT` times, it is immediately added to the in-memory blacklist and permanently appended to `ip_blacklist` with a `# subnet-auto-detected <UTC>` comment. |

#### `subnet_auto_bounds IPV4_MIN IPV4_MAX IPV6_MIN IPV6_MAX`

Optional. Customizes the allowed prefix-length range for `subnet_auto_detect` (default: `16 28 48 120`). Offending IPs that do not share at least `IPV4_MIN` / `IPV6_MIN` common prefix bits are never merged; tighter clusters are clamped to `IPV4_MAX` / `IPV6_MAX`.

```text
subnet_auto_bounds 16 28 48 120
```

- `IPV4_MIN`, `IPV4_MAX`: `8`–`31` with `IPV4_MIN <= IPV4_MAX`.
- `IPV6_MIN`, `IPV6_MAX`: `16`–`127` with `IPV6_MIN <= IPV6_MAX`.

#### `block_response close | HTTP_STATUS_CODE | finger [HTTP_STATUS_CODE]`

Configures how `beast-webserver` responds to clients blocked by `ip_blacklist` or `auto_blacklist` (default: `403`). Also serves as the default for `subnet_blacklist` unless `subnet_block_response` is set.

```text
# Default: respond with 403 Forbidden
block_response 403

# Respond with another HTTP error code (400-599)
block_response 404

# Respond with an ASCII-art middle finger HTML page (default 403, or optional 400-599)
block_response finger
block_response finger 418

# Immediately close the TCP socket upon accept (no TLS handshake or HTTP response)
block_response close
```

- `close`: Drops the TCP connection immediately in the accept handler before TLS handshakes, HTTP parsing, or connection-slot allocation, logs `status=close`, and increments the bad-hit counter.
- `400`–`599`: Responds with the configured plain-text HTTP status code after reading request headers.
- `finger [400-599]` (alias `ascii`): Responds with a self-contained `text/html; charset=utf-8` ASCII-art middle finger page using the optional HTTP status code (defaults to `403`).
- Clients rejected solely by `ip_whitelist` (not in `ip_blacklist`, `auto_blacklist`, or `subnet_blacklist`) continue to receive `403 Forbidden`.

#### `subnet_block_response close | HTTP_STATUS_CODE | finger [HTTP_STATUS_CODE]`

Optional. Configures a separate response action for clients blocked by `subnet_blacklist` or `subnet_auto_detect`. Accepts the exact same values as `block_response` (`close`, `400`–`599`, or `finger [400-599]`). When omitted, subnet blocks use the configured `block_response`.

```text
# Example: serve an ASCII page for single-IP blocks, but drop TCP immediately for subnet blocks
block_response finger 403
subnet_block_response close
```

#### `ui_port [IP] PORT`

Optional. Starts a lightweight HTTP status UI listener displaying webserver and system uptime, rolling 1-hour and 24-hour good (`1xx`–`3xx`) vs. bad (`4xx`/`5xx`) hit counts (excluding `ui_port` requests), and the live state of `ip_whitelist`, `ip_blacklist`, `auto_blacklist`, and `subnet_blacklist`.

```text
# Listen on loopback (127.0.0.1:9090)
ui_port 9090

# Listen on a specific interface
ui_port ::1 9090
```

- When `IP` is omitted, binds `127.0.0.1`. Use `-` (or omit the directive) to disable.
- Serves an HTML dashboard at `/` (with configurable auto-refresh) and a JSON snapshot at `/api/state`.
- Bypasses virtual host matching, IP filtering, and hit counting so operators can inspect state locally without being blocked or skewing metrics.

#### `ui_log on|off`

Controls whether requests handled by `ui_port` are written to the access log (default: `on`; accepts `on`/`true`/`1` or `off`/`false`/`0`).

```text
ui_log off
```

#### `logfile PATH [MAX_SIZE [MAX_FILES]]`

Optional. Redirects access and operational logs from `stderr` to a rolling log file at `PATH` (relative to the config file directory unless absolute; quote paths containing spaces; use `-` to log to `stderr`). Parent directories are created automatically at startup.

```text
# Default rolling limits: 10 MiB max size, keep 5 rotated backups (.1 .. .5)
logfile /var/log/beast-webserver/server.log

# Custom size and backup count (plain integer defaults to MiB; supports B, K, M, G suffixes)
logfile /var/log/beast-webserver/server.log 50M 10
logfile logs/server.log 512K 3
```

| Field | Description |
| --- | --- |
| `PATH` | Log file path and filename, or `-` for `stderr`. |
| `MAX_SIZE` | Optional size threshold before rolling (`1K`–`10G`; plain integer = MiB, default `10M`). |
| `MAX_FILES` | Optional number of rotated backups (`PATH.1` .. `PATH.N`) to retain (`0`–`100`, default `5`; `0` truncates in place). |

---

## Virtual Hosting and TLS (SNI)

### Host Selection

- Every HTTP request must contain **exactly one** `Host` header; missing or duplicate `Host` headers return `400 Bad Request`.
- An optional `:PORT` suffix on the `Host` header is stripped before lookup, and the hostname is lowercased.
- Requests for an unconfigured hostname return `404 Not Found`.
- Note: Bracketed IPv6 addresses in the HTTP `Host` header (e.g., `Host: [::1]`) are not accepted as virtual hostnames (`400 Bad Request`). Use a DNS hostname in `Host`.

### TLS and SNI Behavior

- **Minimum TLS version:** TLS 1.2 (`TLS1_2_VERSION`).
- **Session resumption:** TLS session tickets and server-side session caching are disabled.
- **SNI matching:** During the TLS handshake, the server selects the certificate matching the client's SNI hostname (case-insensitive).
  - If the client sends an SNI hostname that does not match any TLS-configured `site` or `proxy`, the server terminates the handshake with a fatal TLS `unrecognized_name` alert.
  - If the client omits SNI, the server presents the **first** TLS certificate configured in the config file and associates the connection with that site's hostname.
- **Host / SNI consistency:** After the TLS handshake, the HTTP `Host` header must match the TLS-selected site name; otherwise the server responds with `421 Misdirected Request`.
- **HTTP and HTTPS listeners together:** A TLS-configured site can still be served over any configured `http` listener (there is no automatic HTTP-to-HTTPS redirect). An HTTP-only site (`- -`) cannot be served over an `https` listener.

### Local Self-Signed TLS Setup Example

Generate test certificates for `alpha.test` and `beta.test`:

```sh
mkdir -p example/tls
for name in alpha beta; do
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 7 \
    -subj "/CN=$name.test" -addext "subjectAltName=DNS:$name.test" \
    -keyout "example/tls/$name.key" -out "example/tls/$name.pem"
done
```

Configure `example/server.conf`:

```text
http 127.0.0.1 8080
https 127.0.0.1 8443
site alpha.test alpha cgi tls/alpha.pem tls/alpha.key
site beta.test beta - tls/beta.pem tls/beta.key
```

Restart the server and test both sites over HTTPS:

```sh
curl --noproxy '*' --resolve alpha.test:8443:127.0.0.1 \
  --cacert example/tls/alpha.pem https://alpha.test:8443/
curl --noproxy '*' --resolve beta.test:8443:127.0.0.1 \
  --cacert example/tls/beta.pem https://beta.test:8443/
```

---

## IP Access Control

`beast-webserver` supports periodic IP whitelisting and blacklisting via separate files configured with `ip_whitelist`, `ip_blacklist`, and `ip_list_interval`.

### List File Format

- One entry per line: an IPv4 address (`192.168.1.10`), IPv4 CIDR (`10.0.0.0/8`), IPv6 address (`::1`), or IPv6 CIDR (`2001:db8::/32`).
- Blank lines and `#` comments (both full-line and inline trailing comments) are ignored.
- IPv4-mapped IPv6 addresses (e.g. `::ffff:127.0.0.1` on dual-stack sockets) are normalized to IPv4 so IPv4 rules match consistently.

Example `blacklist.txt`:

```text
# Blocked scanners
203.0.113.42
198.51.100.0/24   # abusive subnet
2001:db8:bad::/48
```

### Evaluation Order and Reloading

- **Static blacklist first:** If `ip_blacklist` is configured and the client IP matches any entry, the request is rejected using `block_response` (default `403 Forbidden`).
- **Static whitelist second:** If `ip_whitelist` is configured and the client IP does not match any entry, the request is rejected with `403 Forbidden`. If the client IP matches `ip_whitelist`, it is allowed and takes priority over both `auto_blacklist` and `subnet_blacklist` (whitelisted IPs are exempt from offense tracking and temporary blocks).
- **Auto-blacklist third:** If `auto_blacklist` is configured, each non-whitelisted client IP is tracked with its count of routed `4xx`/`5xx` error responses and timestamp of the most recent one:
  - Entries whose last offense is older than `AGE_SECONDS` age off automatically (and are pruned periodically).
  - Once the count reaches `MAX_COUNT`, the client is blocked for `BLOCK_SECONDS` using `block_response` (retries while blocked do not extend the block duration, and a notice is logged).
  - After `BLOCK_SECONDS` elapses, the entry expires and normal access resumes.
- **Subnet blacklist / auto-detection fourth:** If `subnet_blacklist` is configured, each non-whitelisted client IP's offenses increment the counter for its fixed subnet (`IPV4_PREFIX` / `IPV6_PREFIX`). If `subnet_auto_detect` is configured, each non-whitelisted offending IP is also clustered against other recent offending IPs to automatically discover and block their tightest covering CIDR within `subnet_auto_bounds` once `MIN_DISTINCT_IPS` unique IPs offend within `AGE_SECONDS`:
  - All non-whitelisted IPs in a blocked subnet receive `subnet_block_response` (or `block_response` if `subnet_block_response` is omitted) for `BLOCK_SECONDS`.
  - If `PERM_COUNT` is configured, reaching `PERM_COUNT` blocks promotes the CIDR permanently into `ip_blacklist`.
- **Startup vs. periodic reload:** Static list files are loaded and validated at startup (invalid paths or entries prevent startup with exit code `1`). At runtime, configured files are reloaded every `ip_list_interval` seconds (default `60`). If a reload encounters an I/O or parse error, a diagnostic is logged and the previously loaded list remains active.
- **Request handling:** When the matching block action is `close`, connections are closed immediately on TCP accept before TLS handshakes or HTTP parsing. Otherwise IP filtering runs immediately after reading the HTTP request headers (before `100 Continue`, request body reads, static files, CGI, or reverse proxying).

---

## Static File Serving

- **Allowed methods:** `GET` and `HEAD`. Any other HTTP method returns `405 Method Not Allowed` with `Allow: GET, HEAD`.
- **Path validation:**
  - The request target path must begin with `/`.
  - Percent-encoded characters (`%XX`) are decoded; malformed escapes return `400 Bad Request`.
  - Paths containing control characters, backslashes (`\`), `#`, or `.` / `..` segments are rejected with `400 Bad Request`.
- **Directory index:** Requests resolving to a directory automatically look for `index.html` inside that directory. Directory listings are not generated.
- **Symlink containment:** Resolved paths are canonicalized and verified to reside strictly beneath the site's canonical `DOCUMENT_ROOT`. Symlinks pointing outside `DOCUMENT_ROOT`, non-regular files, and unreadable files return `404 Not Found`.

### Built-in Content Types

File extensions are matched case-insensitively:

| Extension(s) | `Content-Type` |
| --- | --- |
| `.html`, `.htm` | `text/html` |
| `.css` | `text/css; charset=utf-8` |
| `.js` | `text/javascript; charset=utf-8` |
| `.json` | `application/json` |
| `.txt` | `text/plain; charset=utf-8` |
| `.svg` | `image/svg+xml` |
| `.png` | `image/png` |
| `.jpg`, `.jpeg` | `image/jpeg` |
| `.gif` | `image/gif` |
| `.webp` | `image/webp` |
| `.ico` | `image/x-icon` |
| `.pdf` | `application/pdf` |
| `.wasm` | `application/wasm` |
| `.mp3` | `audio/mpeg; charset=utf-8` |
| *(all others)* | `application/octet-stream` |

---

## POST Requests and File Uploads

`beast-webserver` supports `POST` (with fixed `Content-Length`, `Transfer-Encoding: chunked`, and `Expect: 100-continue`) across three handlers:

1. **CGI scripts (`/cgi-bin/<name>`):** Passes the exact raw POST body (form data, JSON, `multipart/form-data`, or binary) on `stdin` alongside `REQUEST_METHOD=POST`, `CONTENT_LENGTH`, `CONTENT_TYPE`, and forwarded `HTTP_*` headers.
2. **Built-in upload endpoints (`upload HOST URI_PREFIX DIRECTORY [MAX_SIZE]`):** Atomically saves uploaded files (raw `POST` bodies or `multipart/form-data` HTML form uploads) into `DIRECTORY` and responds with `201 Created` JSON.
3. **Reverse proxy (`proxy` and `route`):** Forwards `POST` requests, headers, and bodies verbatim to upstream HTTP/HTTPS backends.

Plain static file paths (not matched by `route`, `/cgi-bin/`, or `upload`) reject `POST` with `405 Method Not Allowed` (`Allow: GET, HEAD`).

### Upload Endpoint Usage

Given `upload alpha.test /upload /var/lib/beast-webserver/uploads 10M`:

```sh
# 1. Named upload (saved as uploads/report.txt)
curl -H 'Host: alpha.test' --data-binary @report.txt \
  http://127.0.0.1:8080/upload/report.txt

# 2. Auto-named upload (saved as uploads/upload-<UTC>-<seq>.json based on Content-Type)
curl -H 'Host: alpha.test' -H 'Content-Type: application/json' \
  --data '{"hello":"world"}' http://127.0.0.1:8080/upload

# 3. Header-named upload (saved as uploads/photo.png)
curl -H 'Host: alpha.test' -H 'X-Filename: photo.png' \
  --data-binary @photo.png http://127.0.0.1:8080/upload

# 4. Multipart form upload (saved as uploads/photo.png, or X-Filename form field if supplied)
curl -H 'Host: alpha.test' -F file=@photo.png \
  http://127.0.0.1:8080/upload

curl -H 'Host: alpha.test' -F file=@photo.png -F X-Filename=custom.png \
  http://127.0.0.1:8080/upload
```

Response (`201 Created`):

```json
{"status":"created","filename":"report.txt","bytes":1024}
```

- For `multipart/form-data` uploads, the file part's raw bytes are extracted (without multipart boundary headers). Filename precedence is: URL suffix → `X-Filename` HTTP header → `X-Filename` form field → sanitized `Content-Disposition` `filename` → auto-generated name.
- Explicit filenames (URL suffix, `X-Filename` header, or `X-Filename` form field) must be a single segment of `1`–`255` characters from `[A-Za-z0-9._-]` and must not start with `.` (invalid names or nested paths return `400 Bad Request`).
- Files are written atomically via temporary file (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0640`) and `rename()`; symlinks and directories at the destination return `409 Conflict`.
- Non-`POST` methods to an `upload` prefix return `405 Method Not Allowed` with `Allow: POST`.
- Always place `DIRECTORY` outside `DOCUMENT_ROOT` and `CGI_ROOT`.

### CGI POST Examples

```sh
# URL-encoded form data
curl -H 'Host: alpha.test' --data 'user=alice&role=admin' \
  http://127.0.0.1:8080/cgi-bin/echo.sh

# JSON payload with custom header (available to CGI as HTTP_X_CSRF_TOKEN)
curl -H 'Host: alpha.test' -H 'Content-Type: application/json' \
  -H 'X-CSRF-Token: abc123' --data '{"action":"ping"}' \
  http://127.0.0.1:8080/cgi-bin/echo.sh

# Multipart form upload (raw multipart payload + boundary passed on stdin)
curl -H 'Host: alpha.test' -F 'note=hello' -F 'file=@example/alpha/index.html' \
  http://127.0.0.1:8080/cgi-bin/echo.sh

# Chunked POST
curl -H 'Host: alpha.test' -H 'Transfer-Encoding: chunked' \
  --data 'streamed payload' http://127.0.0.1:8080/cgi-bin/echo.sh
```

---

## CGI Scripts

### Routing and Execution Rules

- Requests matching `/cgi-bin/NAME` execute `NAME` inside the site's `CGI_ROOT` directory.
- Only a **single filename** directly under `CGI_ROOT` is allowed (no subdirectories and no `PATH_INFO` suffix). Requests to `/cgi-bin`, `/cgi-bin/`, `/cgi-bin/a/b`, sites with `CGI_ROOT` set to `-`, or symlinks escaping `CGI_ROOT` return `404 Not Found`.
- Any HTTP method (`GET`, `POST`, `PUT`, `DELETE`, etc.) is forwarded to CGI scripts.
- Scripts are executed directly via `posix_spawn` (no shell wrapper):
  - Scripts must have executable permission (`chmod +x`) and a valid `#!` shebang (or be compiled binaries).
  - Working directory is set to `CGI_ROOT`.
  - The request body is written to a temporary file and passed to the executable on `stdin`.
  - `stdout` is captured as the CGI response; `stderr` is inherited from the server process and appears on the server's `stderr`.
  - All file descriptors `>= 3` are closed before exec, and the child runs in its own process group so the entire process tree is terminated (`SIGKILL`) on timeout or error.

### Environment Variables Passed to CGI

The server starts CGI processes with a clean environment (the server's own environment is not inherited):

| Variable | Value |
| --- | --- |
| `PATH` | `/usr/bin:/bin` |
| `GATEWAY_INTERFACE` | `CGI/1.1` |
| `SERVER_SOFTWARE` | `beast-webserver` |
| `SERVER_PROTOCOL` | `HTTP/1.0` or `HTTP/1.1` |
| `REQUEST_METHOD` | Request HTTP method (e.g., `GET`, `POST`) |
| `SCRIPT_NAME` | Raw request path before `?` (e.g., `/cgi-bin/echo.sh`) |
| `SCRIPT_FILENAME` | Canonical filesystem path to the executable |
| `QUERY_STRING` | Raw query string after `?` (empty if none) |
| `REQUEST_URI` | Full raw request target including query string |
| `SERVER_NAME` | Lowercased virtual host name |
| `SERVER_PORT` | Local listener port |
| `REMOTE_ADDR` | Client IP address |
| `CONTENT_LENGTH` | Byte length of the request body (`0` if empty) |
| `CONTENT_TYPE` | Value of the request `Content-Type` header (empty if absent) |
| `HTTP_HOST` | Value of the request `Host` header |
| `BEAST_CGI_MAX_OUTPUT` | Configured `cgi_max_output` byte limit (default `8388608`) |
| `HTTPS` | `on` (set **only** for HTTPS requests) |
| `HTTP_ACCEPT` | Value of `Accept` header (set only if present) |
| `HTTP_ACCEPT_ENCODING` | Value of `Accept-Encoding` header (set only if present) |
| `HTTP_ACCEPT_LANGUAGE` | Value of `Accept-Language` header (set only if present) |
| `HTTP_CONTENT_ENCODING` | Value of `Content-Encoding` header (set only if present) |
| `HTTP_COOKIE` | Value of `Cookie` header (set only if present) |
| `HTTP_ORIGIN` | Value of `Origin` header (set only if present) |
| `HTTP_REFERER` | Value of `Referer` header (set only if present) |
| `HTTP_USER_AGENT` | Value of `User-Agent` header (set only if present) |
| `HTTP_X_*` | Safe custom `X-*` request headers (uppercased with `-` → `_`, e.g. `X-CSRF-Token` → `HTTP_X_CSRF_TOKEN`, `X-Requested-With` → `HTTP_X_REQUESTED_WITH`; up to 32 headers, 4 KiB max value each) |

> Sensitive/unsafe headers such as `Authorization` and `Proxy` (`HTTP_PROXY`, CVE-2016-5385) are never forwarded to CGI processes.

### CGI Output Format

A CGI program must write HTTP response headers to `stdout`, followed by a blank line (`\r\n\r\n` or `\n\n`), followed by the response body:

```sh
#!/bin/sh
printf 'Status: 201 Created\r\n'
printf 'Content-Type: text/plain; charset=utf-8\r\n'
printf 'Set-Cookie: a=1; Path=/\r\n'
printf 'Set-Cookie: b=2; Path=/\r\n'
printf '\r\n'
printf 'Created!\n'
```

- **`Status` header:** Optional. Format is `NNN` or `NNN Reason` (`200`–`599`). Only one `Status` header may be emitted.
- **`Location` header:** If `Location` is emitted without `Status`, the response status defaults to `302 Found`. Otherwise the default status is `200 OK`.
- **Repeated headers:** Multiple headers with the same name (e.g., `Set-Cookie`) are preserved.
- **Ignored headers:** `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `TE`, `Trailer`, `Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`, and `Server` are stripped from CGI output; `Content-Length` is computed automatically (omitted for `204` and `304`, and bodies are omitted for `204`, `205`, and `304`).
- **Exit status & errors:** The CGI program must exit with status `0`. A non-zero exit code, signal termination, invalid/oversized headers (> `cgi_max_header`, default `16 KiB`), or output exceeding `cgi_max_output` (default `8 MiB`) returns `502 Bad Gateway`. Exceeding `cgi_timeout` (default `10s`) returns `504 Gateway Timeout`.

### Bundled Example CGI Scripts (`example/cgi/`)

- `echo.sh` — Echoes request method, site, query string, and `POST` body.
- `files.py` — Directory file browser with HTML UI (`/` breadcrumbs, sorting via `?sort=name|size|mtime`, subdirectory browsing via `?dir=<rel/path>`, and JSON output via `?format=json`). Links files to `download.py` and hides dotfiles and symlinks escaping `BASE_DIR`.
- `download.py` — Binary-safe file downloader (`?file=<rel/path>`, optional `&inline=1` for in-browser viewing) with path-traversal/symlink containment, `Content-Disposition`, `X-Content-Type-Options: nosniff`, `HEAD` support, and a clean `413 Payload Too Large` guard under the 8 MiB CGI stdout cap.

Edit `BASE_DIR` near the top of `files.py` and `download.py` to point both scripts at any directory you want to browse and serve (defaults to `../alpha`).

```sh
# Browse directory (HTML or JSON)
curl -H 'Host: alpha.test' 'http://127.0.0.1:8080/cgi-bin/files.py'
curl -H 'Host: alpha.test' 'http://127.0.0.1:8080/cgi-bin/files.py?format=json&sort=size'

# Download a file
curl -OJ -H 'Host: alpha.test' 'http://127.0.0.1:8080/cgi-bin/download.py?file=index.html'
```

---

## Reverse Proxy

### Per-URI Routes (`route`)

- **Matching and precedence:** `route` entries are checked before `/cgi-bin/`, static files, and any fallback full-site `proxy` on the same host.
  - Matching occurs on **full path segment boundaries**: `/api` matches `/api`, `/api/`, and `/api/users`, but does **not** match `/apiv2`.
  - When multiple routes match, the **longest prefix** (most path segments) wins (e.g., `/api/v2` takes precedence over `/api`).
  - Request paths are validated first (`decode_path`), rejecting malformed percent-encoding, `.`, `..`, `\`, `#`, and control characters with `400 Bad Request`.
- **Path forwarding and rewriting:**
  - **No path in `UPSTREAM_URL`** (e.g. `http://127.0.0.1:3000`): preserves the original request target and query string verbatim.
  - **Root path `/` in `UPSTREAM_URL`** (e.g. `http://127.0.0.1:3000/`): strips the matched `URI_PREFIX` (`/api` → `/`, `/api/` → `/`, `/api/users?a=1` → `/users?a=1`).
  - **Custom base path in `UPSTREAM_URL`** (e.g. `http://127.0.0.1:3000/v2` or `http://127.0.0.1:3000/v2/`): replaces the matched `URI_PREFIX` with the base path without introducing double slashes (`/api` → `/v2` or `/v2/`, `/api/users?a=1` → `/v2/users?a=1`).
  - Percent-encoding in the unmatched suffix and query string is preserved verbatim.
- All forwarded requests share the same header rewriting, TLS verification, limits, and error handling as full-site `proxy` entries.

### Request Forwarding

- Forwards requests for a `proxy` host (or matched `route`) to `UPSTREAM_URL` over HTTP/1.1 with `Connection: close`.
- Preserves the original HTTP method, request target, query string, and request body.
  - `CONNECT` is rejected with `405 Method Not Allowed`.
  - Request targets must start with `/` (or be `*` for `OPTIONS`) and must not contain whitespace, control characters, or `#` (`400 Bad Request`).
- **Header transformations (client → upstream):**
  - `Host` is set to the upstream authority (`host` or `host:port` when non-default; bracketed for IPv6).
  - Hop-by-hop headers (`Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`, plus any headers named in the request's `Connection` header) and `Expect` are stripped.
  - `X-Forwarded-For`: Appends the client's IP address to any incoming `X-Forwarded-For` values.
  - `X-Forwarded-Proto`: Set to `http` or `https` (replaces any incoming value).
  - `X-Forwarded-Host`: Set to the client's original `Host` header value (replaces any incoming value).
  - `X-Forwarded-Port`: Set to the local listener port (replaces any incoming value).
  - `Content-Length`: Set to the buffered body length when a body, `Content-Length`, or `Transfer-Encoding` was sent.

### Response Forwarding

- Buffers normal HTTP upstream responses (headers up to 64 KiB, body up to 8 MiB) before sending them to the client.
- Preserves status code, reason phrase, and repeated response headers.
- Strips hop-by-hop headers (including those listed in the upstream `Connection` header) and replaces `Server` with `beast-webserver`.
- Skips up to 8 interim `1xx` responses (e.g., `100 Continue`, `103 Early Hints`).
- For `HEAD` requests, preserves the upstream `Content-Length` without sending a body. For `204`, `205`, and `304`, no body is sent.

### WebSocket Proxying

- Supported on both `proxy` and `route` entries over HTTP (`ws://`) and HTTPS (`wss://`) frontends and upstreams.
- When an HTTP/1.1 `GET` request includes `Connection: Upgrade`, `Upgrade: websocket`, and `Sec-WebSocket-Key`, `beast-webserver` forwards the upgrade headers to the upstream server.
- If the upstream replies with `101 Switching Protocols` and `Upgrade: websocket`, `beast-webserver` forwards the `101` response headers, logs `status=101`, and relays raw frames bidirectionally until either side closes or remains idle (idle timeout is `max(proxy_timeout, 300s)`).
- If the upstream rejects the upgrade with a non-`101` status (e.g. `403`), that response is returned to the client normally. An unexpected `101` on a non-WebSocket request returns `502 Bad Gateway`.

### Upstream TLS Verification (`https://` Upstreams)

- Requires TLS 1.2 or newer and enforces peer certificate verification (`ssl::verify_peer`).
- **DNS hostnames:** Sends SNI matching the upstream hostname and verifies the certificate's DNS SAN/CN.
- **IP literals (IPv4/IPv6):** Verifies the certificate's IP SAN without sending SNI.
- **Trust store:** Uses `UPSTREAM_CA` when specified; otherwise uses the system default CA store.

### Proxy Errors and Timeouts

- The entire upstream HTTP exchange (DNS lookup, TCP connect, TLS handshake, request write, and response read) shares a single deadline configured by `proxy_timeout` (default **15 seconds**, configurable up to **3600 seconds**).
- Timeout returns `504 Gateway Timeout`.
- DNS failures, refused connections, TLS verification failures, invalid upstream responses, or responses exceeding size limits return `502 Bad Gateway`.

---

## Logging and Diagnostics

By default all log output is written to `stderr`. When `logfile PATH [MAX_SIZE [MAX_FILES]]` is configured, access and operational logs are written to `PATH` and automatically rotated (`PATH` → `PATH.1` → … → `PATH.N`) whenever writing a line would exceed `MAX_SIZE`. If writing to the log file fails at runtime, output falls back to `stderr`. Startup configuration errors (before logging is configured) and CGI script `stderr` continue to write to `stderr`.

### Access Log Format

One line is logged per completed HTTP response:

```text
2026-12-14T18:30:05Z client=127.0.0.1 protocol=http host="alpha.test" method="GET" path="/cgi-bin/echo.sh" status=200
```

- Timestamp is UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
- Query strings are stripped from `path` before logging.
- Control and non-ASCII characters in `host`, `method`, and `path` are replaced with `?`; fields longer than 512 bytes are truncated with `...`; empty values are logged as `-`.

### Error Logs

Operational diagnostics are also written to `stderr`:

- Listener startup: `HTTP <ip>:<port>` / `HTTPS <ip>:<port>` / `UI <ip>:<port>`
- Accept errors (retried after 1 second): `Accept: <message>`
- Proxy errors: `Proxy <host>:<port>: <message>` or `Proxy <host>:<port>: timed out`
- Unexpected session/worker exceptions: `Session: <message>`, `Worker: <message>`
- CGI script `stderr` output passes through directly to the server's `stderr`.

---

## HTTP Status Codes

Status codes generated directly by `beast-webserver` (in addition to codes returned by CGI scripts or proxied upstreams):

| Status | Cause |
| --- | --- |
| `100 Continue` | Interim response sent when an HTTP/1.1 client sends `Expect: 100-continue`. |
| `101 Switching Protocols` | WebSocket upgrade accepted by a proxied upstream (`proxy` or `route`). |
| `200 OK` | Static file served (or default CGI status). |
| `201 Created` | File saved by a configured `upload` endpoint (`POST`). |
| `302 Found` | Default CGI status when `Location` is set without `Status`. |
| `400 Bad Request` | Malformed HTTP request, missing/duplicate/invalid `Host` header, invalid upload filename, invalid path encoding, `.` / `..` segments, `\`, or `#` in target. |
| `403 Forbidden` | Client IP matched `ip_blacklist`, was not present in a configured `ip_whitelist`, or was temporarily blocked by `auto_blacklist`, `subnet_blacklist`, or `subnet_auto_detect`. |
| `404 Not Found` | Unknown `Host`, missing static file/directory `index.html`, symlink escaping root, disabled CGI, or missing CGI executable. |
| `405 Method Not Allowed` | Non-`GET`/`HEAD` request to a static file (`Allow: GET, HEAD`), non-`POST` request to an `upload` endpoint (`Allow: POST`), or `CONNECT` request to a reverse proxy. |
| `409 Conflict` | `upload` destination path exists as a directory or symlink rather than a regular file. |
| `413 Payload Too Large` | Request body exceeds `max_body_size` (default `1 MiB`) or the matched `upload` endpoint's `MAX_SIZE`. |
| `417 Expectation Failed` | Unsupported `Expect` header value or `Expect` sent with HTTP/1.0. |
| `421 Misdirected Request` | HTTP `Host` header on an HTTPS connection does not match the SNI-selected site. |
| `429 Too Many Requests` | Client IP exceeded the configured `rate_limit` (includes `Retry-After` header). |
| `431 Request Header Fields Too Large` | Request headers exceed 16 KiB. |
| `502 Bad Gateway` | CGI failure (non-zero exit, invalid headers, output > 8 MiB) or upstream proxy error (DNS/connect/TLS/protocol/size-limit failure, or unexpected `101` upgrade). |
| `503 Service Unavailable` | Concurrent CGI execution pool is saturated. |
| `504 Gateway Timeout` | CGI execution exceeded 10 seconds, or reverse proxy upstream exceeded `proxy_timeout` (default 15 seconds). |

---

## Built-in Limits and Timeouts

These values are compiled into the server and are not currently configurable at runtime:

| Setting | Value |
| --- | --- |
| Worker threads | `8` default (configurable via `threads`, `1`–`256`) |
| Max concurrent connections | `128` default (configurable via `max_connections`, `1`–`10000`; excess closed immediately) |
| Max concurrent connections per IP | `16` default (configurable via `max_connections_per_ip`, `1`–`1000`; excess closed immediately) |
| Dedicated UI listener connections | `8` (isolated from public `max_connections`) |
| Persistent connections (keep-alive) | Disabled (`Connection: close` after every request) |
| Client request header size limit | `16 KiB` |
| Client request body size limit | `1 MiB` default (configurable via `max_body_size` and per-endpoint `upload ... MAX_SIZE`, `1K`–`100M`) |
| Client TLS handshake + request read timeout | `10 s` total default (configurable via `read_timeout`, `1`–`300 s`) |
| Client response write timeout | `15 s` |
| TLS renegotiation & compression | Disabled (`SSL_OP_NO_RENEGOTIATION`, `SSL_OP_NO_COMPRESSION`) |
| TLS shutdown timeout (client & upstream) | `2 s` |
| Auto-blacklist / rate-limit map memory cap | `65,536` entries each (with expiration pruning & eviction) |
| IP list file size cap | `16 MiB` |
| CGI execution timeout | `10 s` default (configurable via `cgi_timeout`, `1`–`3600 s`) |
| CGI stdout total limit | `8 MiB` default (configurable via `cgi_max_output`, `1K`–`2G`) |
| CGI response header block limit | `16 KiB` default (configurable via `cgi_max_header`, `1K`–`1M`) |
| CGI max concurrent executions | `clamp(threads * 2, 4, 32)` default (configurable via `cgi_max_concurrent`, `1`–`256`) |
| Reverse proxy total upstream timeout | `15 s` default (configurable via `proxy_timeout`, `1`–`3600 s`) |
| WebSocket proxy idle timeout | `max(proxy_timeout, 300 s)` |
| Reverse proxy upstream response header limit | `64 KiB` |
| Reverse proxy upstream response body limit | `8 MiB` |
| Reverse proxy max skipped `1xx` responses | `8` |
| Access log field max length | `512 bytes` |

---

## Production Deployment Tips

- **Least privilege:** Run `beast-webserver` as a dedicated unprivileged user. To bind privileged ports (`80`/`443`) without running as root, grant `CAP_NET_BIND_SERVICE` via systemd (`AmbientCapabilities=CAP_NET_BIND_SERVICE`).
- **Isolate secrets and CGI:** Keep TLS private keys (`chmod 600`) and `CGI_ROOT` directories outside every `DOCUMENT_ROOT`. Keep site directories and their parent directories owned by trusted accounts.
- **Trusted CGI only:** CGI executables inherit the server's user account and permissions.
- **Example systemd unit:**

```ini
[Unit]
Description=Beast Webserver
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=www-data
Group=www-data
ExecStart=/usr/local/bin/beast-webserver /etc/beast-webserver/server.conf
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

---

## Known Limitations

- **HTTP/1.1 only, no HTTP keep-alive:** One HTTP request per TCP/TLS connection (WebSocket upgrades tunnel over the upgraded connection until closed); HTTP/2 and HTTP/3 are not supported.
- **Buffered non-WebSocket proxy & CGI responses:** Normal HTTP proxy and CGI responses larger than 8 MiB or long-lived HTTP streams (e.g., SSE) are not supported. Static files are streamed directly via `file_body` without the 8 MiB cap, and WebSocket connections stream bidirectionally without the 8 MiB cap.
- **No automatic HTTP → HTTPS redirect:** Configure redirection externally or handle it in an upstream/CGI handler if needed.
- **No live config reload:** Updating the main config file or renewing TLS certificates requires restarting the server (IP whitelist and blacklist files reload automatically on `ip_list_interval`).
