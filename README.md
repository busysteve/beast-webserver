# Beast webserver

A small Linux HTTP/1.1 server in C++20. Boost.Asio handles connections and TLS I/O, Boost.Beast parses HTTP and streams static files, and OpenSSL loads a PEM certificate chain and private key for each HTTPS site. The HTTP Host header selects the site or reverse proxy. HTTPS uses SNI to select the certificate and requires the HTTP host to match that selection.

## Build and run

Install a C++20 compiler, CMake 3.20 or newer, Boost 1.78 or newer, and OpenSSL development headers. CGI process management uses Linux with glibc 2.34 or newer.

```sh
./build.sh
./beast-webserver-ctl.sh start example/server.conf
./beast-webserver-ctl.sh status
./beast-webserver-ctl.sh restart example/server.conf
./beast-webserver-ctl.sh stop
```

To install `beast-webserver`, `beast-webserver-ctl`, and a default config (defaults to `/usr/local/bin` and `/etc/beast-webserver`; pass `--prefix`, `--sysconfdir`, or `--systemd` to customize):

```sh
sudo ./install.sh
```

You can also invoke CMake and the binary directly:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
./build/beast-webserver example/server.conf
```

In another terminal, try both sites and a CGI POST.

```sh
curl -H 'Host: alpha.test' http://127.0.0.1:8080/
curl -H 'Host: beta.test' http://127.0.0.1:8080/
curl -H 'Host: alpha.test' --data 'hello CGI' \
  'http://127.0.0.1:8080/cgi-bin/echo.sh?name=example'
curl -H 'Host: alpha.test' 'http://127.0.0.1:8080/cgi-bin/files.py'
curl -H 'Host: alpha.test' 'http://127.0.0.1:8080/cgi-bin/download.py?file=index.html'
```

## Linux setup guide (systemd)

### 1. Install dependencies

- **Debian / Ubuntu / Raspberry Pi OS:**
  ```sh
  sudo apt update
  sudo apt install -y build-essential cmake libboost-dev libssl-dev
  ```
- **Fedora / RHEL:**
  ```sh
  sudo dnf install -y gcc-c++ cmake boost-devel openssl-devel
  ```
- **Arch Linux:**
  ```sh
  sudo pacman -S --needed base-devel cmake boost openssl
  ```

*(Requires a C++20 compiler, CMake 3.20+, OpenSSL dev headers, Boost with `boost/asio/cancel_after.hpp` [1.86+], and glibc 2.34+.)*

### 2. Build and install

From the cloned repository directory:

```sh
sudo ./install.sh --systemd
```

This builds `beast-webserver` and installs:
- `/usr/local/bin/beast-webserver`
- `/usr/local/bin/beast-webserver-ctl`
- `/etc/beast-webserver/server.conf` (and `server.conf.example`; existing `server.conf` files are preserved)
- `/etc/systemd/system/beast-webserver.service`

### 3. Set up directories, permissions, and config

Create directories for your sites, IP lists, and rolling logs, owned by the service user (e.g. `www-data`):

```sh
sudo mkdir -p /var/www/example.com /var/log/beast-webserver /etc/beast-webserver/tls
sudo touch /etc/beast-webserver/whitelist.txt /etc/beast-webserver/blacklist.txt
sudo chown -R www-data:www-data /var/www/example.com /var/log/beast-webserver /etc/beast-webserver/blacklist.txt
```

> **Permissions note:** Avoid pointing `www-data` at files inside a `0700` home directory (such as `/home/<user>/...`), which will fail at startup with `cannot make canonical path: Permission denied`. Keep site files under `/var/www/`, grant traverse ACLs (`setfacl`), or run the service as your user instead.

Edit `/etc/beast-webserver/server.conf` (relative paths resolve relative to `/etc/beast-webserver/`):

```text
http 0.0.0.0 80
https 0.0.0.0 443

site example.com /var/www/example.com - tls/fullchain.pem tls/privkey.pem

threads 8
max_connections 128
max_connections_per_ip 16
read_timeout 10
rate_limit 60 10

ip_whitelist whitelist.txt
ip_blacklist blacklist.txt
ip_list_interval 30
auto_blacklist 10 300 600 3
block_response close

ui_port 127.0.0.1 9090
ui_log off
logfile /var/log/beast-webserver/server.log 10M 5
```

Ensure TLS private keys are readable only by the service user (`chmod 600` and owned by `www-data` or root-owned group-readable `640`).

### 4. Run as an unprivileged user and enable on boot

The installed systemd unit already grants `AmbientCapabilities=CAP_NET_BIND_SERVICE` so an unprivileged account can bind ports `80` and `443`. Set the service user via a drop-in override:

```sh
sudo systemctl edit beast-webserver
```

Add:

```ini
[Service]
User=www-data
Group=www-data
```

Reload systemd, enable autostart on boot, and start the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now beast-webserver
```

### 5. Verify and troubleshoot

```sh
# Service status
sudo systemctl status beast-webserver

# Startup errors and systemd logs
sudo journalctl -u beast-webserver -n 30 --no-pager

# Follow rolling log file (if logfile is configured)
tail -f /var/log/beast-webserver/server.log

# Apply config changes
sudo systemctl restart beast-webserver
```

- **Firewall:** Open ports `80`/`443` if using `ufw` or `firewalld` (keep `ui_port` bound to `127.0.0.1` or accessible only over SSH tunnel / LAN).
- **Raspberry Pi / Wi-Fi:** If binding to a specific LAN IP instead of `0.0.0.0`, enable **Wait for Network at Boot** in `sudo raspi-config` so the interface has an IP before `beast-webserver` starts.

## Configure sites and TLS

See [CONFIG.md](CONFIG.md) for the complete directive reference and examples.

Each `http IP PORT` or `https IP PORT` line adds a listener. Each
`site HOST DOCUMENT_ROOT CGI_ROOT CERTIFICATE PRIVATE_KEY` line defines a
virtual host, each `proxy HOST UPSTREAM_URL CERTIFICATE PRIVATE_KEY [UPSTREAM_CA]` line defines a full-site reverse proxy, and each `route HOST URI_PREFIX UPSTREAM_URL [UPSTREAM_CA]` line routes a URI prefix on an existing host to an upstream server. Paths are relative to the config file unless absolute. Double-quote paths that contain spaces. Use `-` to disable CGI or for both TLS fields on an HTTP-only site or proxy. Lines beginning with `#` are comments.

For a local TLS demo, generate separate self-signed certificates from the project directory.

```sh
mkdir -p example/tls
for name in alpha beta; do
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 7 \
    -subj "/CN=$name.test" -addext "subjectAltName=DNS:$name.test" \
    -keyout "example/tls/$name.key" -out "example/tls/$name.pem"
done
```

Update `example/server.conf` to read as follows.

```text
http 127.0.0.1 8080
https 127.0.0.1 8443
site alpha.test alpha cgi tls/alpha.pem tls/alpha.key
site beta.test beta - tls/beta.pem tls/beta.key
```

Restart the server, then verify both certificates with curl.

```sh
curl --noproxy '*' --resolve alpha.test:8443:127.0.0.1 \
  --cacert example/tls/alpha.pem https://alpha.test:8443/
curl --noproxy '*' --resolve beta.test:8443:127.0.0.1 \
  --cacert example/tls/beta.pem https://beta.test:8443/
```

Use the certificate chain and matching unencrypted PEM private key from your certificate provider for a real domain. Keep private keys outside document and CGI roots. Certificates load at startup. A client that omits SNI receives the first configured certificate and can request that site's hostname.

## Reverse proxy

Each `proxy HOST UPSTREAM_URL CERTIFICATE PRIVATE_KEY [UPSTREAM_CA]` line forwards all requests for `HOST` to `UPSTREAM_URL` (`http://host[:port]` or `https://host[:port]`, including bracketed IPv6 literals such as `http://[::1]:3000`). Hostnames must be unique across `site` and `proxy` entries.

Each `route HOST URI_PREFIX UPSTREAM_URL [UPSTREAM_CA]` line routes requests under `URI_PREFIX` (matched on path segment boundaries, longest prefix wins) on an existing `site` or `proxy` host to `UPSTREAM_URL`. When `UPSTREAM_URL` has no path, the original request path is preserved (e.g. `/api/users` -> `/api/users`). When `UPSTREAM_URL` includes a path (such as `/` or `/v2`), the matched prefix is replaced by that path (e.g. `http://127.0.0.1:3000/` forwards `/api/users` as `/users`, and `http://127.0.0.1:3000/v2` forwards `/api/users` as `/v2/users`).

```text
proxy app.test http://127.0.0.1:3000 - -
proxy secure.test https://backend.internal:8443 tls/secure.pem tls/secure.key
proxy local-tls.test https://127.0.0.1:9443 tls/local.pem tls/local.key tls/upstream-ca.pem

route alpha.test /api http://127.0.0.1:3000
route alpha.test /app http://127.0.0.1:4000/
route alpha.test /v2 https://127.0.0.1:9443/api tls/upstream-ca.pem
```

The proxy forwards HTTP/1.1 requests with the original method, request target, query string, and body, sets `Host` to the upstream authority, strips hop-by-hop headers (including those listed in `Connection`), and sets `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-Port`.

For `https://` upstreams, TLS 1.2 or newer is required and the upstream certificate and hostname or IP address are verified. By default the system trust store is used; specify an optional `UPSTREAM_CA` PEM file path (or `-` for the system store) to verify against a private CA or self-signed upstream certificate.

Upstream responses are capped at 8 MiB and 15 seconds by default (configurable with `proxy_timeout SECONDS`, `1`–`3600`), returning `502 Bad Gateway` on upstream errors and `504 Gateway Timeout` on timeouts. WebSocket upgrades (`Upgrade: websocket` / `101 Switching Protocols`) are proxied bidirectionally for both `proxy` and `route` entries, over HTTP and HTTPS.

## IP access control

Configure separate IP whitelist and/or blacklist files in the server config and control how often they are reloaded:

```text
ip_whitelist whitelist.txt
ip_blacklist blacklist.txt
ip_list_interval 30
```

Each list file contains one IPv4/IPv6 address or CIDR range (e.g. `192.168.1.0/24`, `2001:db8::/32`) per line. Blank lines and `#` comments (full-line or inline) are ignored. Paths are resolved relative to the config file unless absolute; use `-` to disable a list. Lists are loaded at startup and reloaded automatically every `ip_list_interval` seconds (default `60`, range `1`–`86400`). If a reload fails, the error is logged to standard error and the previous list remains active.

When a client IP matches `ip_blacklist` or `auto_blacklist`, the server responds with `403 Forbidden` by default. Use `block_response` to choose a different HTTP status code (`400`–`599`, e.g. `block_response 404`), `block_response finger [HTTP_STATUS_CODE]` to return an ASCII-art middle finger HTML page (default `403`, optional `400`–`599`), or `block_response close` to immediately close the TCP socket upon connection (before TLS handshake or reading HTTP headers). `ip_whitelist` only prevents blocking for matching IPs (taking precedence over `ip_blacklist`, `auto_blacklist`, `subnet_blacklist`, `subnet_auto_detect`, and `rate_limit`) and does not block non-whitelisted traffic.

Optional automatic blacklisting temporarily blocks clients that trigger repeated error (`4xx`/`5xx`) responses, and can optionally promote repeat offenders permanently into the configured `ip_blacklist` file:

```text
auto_blacklist MAX_COUNT AGE_SECONDS BLOCK_SECONDS [PERM_COUNT]
```

Entries track each client IP's error count and last offense timestamp. If `AGE_SECONDS` elapses since the last error before `MAX_COUNT` is reached, the entry ages off. Once `MAX_COUNT` is reached, the client is blocked for `BLOCK_SECONDS` using `block_response`. If optional `PERM_COUNT` is set (requires `ip_blacklist`), any IP auto-blocked `PERM_COUNT` times is permanently appended to the `ip_blacklist` file and blocked immediately in memory. Whitelisted IPs take priority and are exempt from auto-blacklisting.

Optional subnet-level offense detection supports both fixed-prefix hit counting (`subnet_blacklist`) and automatic CIDR clustering across distinct offending IPs (`subnet_auto_detect`), with a separate blocking response rule (`subnet_block_response`):

```text
subnet_blacklist IPV4_PREFIX IPV6_PREFIX MAX_COUNT AGE_SECONDS BLOCK_SECONDS [PERM_COUNT]
subnet_auto_detect MIN_DISTINCT_IPS AGE_SECONDS BLOCK_SECONDS [PERM_COUNT]
subnet_auto_bounds IPV4_MIN IPV4_MAX IPV6_MIN IPV6_MAX
subnet_block_response close | HTTP_STATUS_CODE | finger [HTTP_STATUS_CODE]
```

`subnet_blacklist 24 64 25 300 1800 2` tracks total errors per fixed `/24` (IPv4) or `/64` (IPv6) subnet. `subnet_auto_detect 4 300 1800 2` watches distinct offending IPs over the 300s window (so a single noisy IP cannot trigger it) and automatically blocks the tightest covering CIDR within the configured prefix bounds (defaults `/16`–`/28` for IPv4, `/48`–`/120` for IPv6, customizable with `subnet_auto_bounds`), optionally promoting repeat offending CIDRs permanently into `ip_blacklist`. Use `subnet_block_response` to handle subnet blocks differently from per-IP `block_response` (for example, `block_response finger 403` for single IPs and `subnet_block_response close` for subnets); if omitted, `subnet_block_response` inherits `block_response`. Whitelisted IPs remain exempt from subnet offense counting, clustering, and blocks.

Add an optional `ui_port [IP] PORT` directive (e.g. `ui_port 9090`, defaulting to `127.0.0.1`) to expose a lightweight read-only status UI (`/` for HTML, `/api/state` for JSON) showing webserver and system uptime, rolling 1-hour and 24-hour good vs. bad hit counts (excluding `ui_port` requests), and the live whitelist, blacklist, auto-blacklist, and subnet-blacklist state. Set `ui_log off` to disable access logging for `ui_port` requests.

![Screenshot](./IP-Blocking-Monitor.png)



## Static files, POST uploads, and CGI

Static files support GET and HEAD. A directory request serves its `index.html` when present. To accept `POST` file uploads (both raw bodies and browser `multipart/form-data` forms) directly on a static site without writing a CGI script, add an `upload HOST URI_PREFIX DIRECTORY [MAX_SIZE]` directive (keep `DIRECTORY` outside `DOCUMENT_ROOT` and `CGI_ROOT`):

```text
upload alpha.test /upload uploads 10M
```

`POST /upload/report.txt` saves the uploaded file atomically to `uploads/report.txt` (returning `201 Created` JSON with `Location: /upload/report.txt`); `POST /upload` checks the `X-Filename` HTTP header, then (for `multipart/form-data`) an `X-Filename` form field or the file part's `Content-Disposition` filename, falling back to a unique timestamped filename based on `Content-Type`.

A request for `/cgi-bin/NAME` runs an executable directly from that site's configured CGI directory and supports `GET`, `POST`, and other HTTP methods. Give scripts a shebang and executable permission. Keep CGI programs and other private files outside every document root. CGI programs run with the server account's permissions. Use trusted CGI programs and keep site directories and their parents under trusted ownership.

The server passes the request body (URL-encoded forms, JSON, `multipart/form-data`, chunked or fixed-length binary payloads) on standard input and sets CGI variables including `REQUEST_METHOD`, `QUERY_STRING`, `CONTENT_LENGTH`, `CONTENT_TYPE`, `SERVER_NAME`, `HTTP_ORIGIN`, `HTTP_REFERER`, and safe `HTTP_X_*` custom headers (excluding `Authorization` and `Proxy`). Programs should write CGI headers, a blank line, and their body to standard output. `Status`, `Location`, and repeated response headers such as `Set-Cookie` are supported. The CGI URL addresses a single executable name.

The server closes the connection after one request. Worker threads (`threads`, default `8`), global concurrent connections (`max_connections`, default `128`), per-IP concurrent connections (`max_connections_per_ip`, default `16`), Slowloris/read timeout (`read_timeout`, default `10`s), maximum request body size (`max_body_size`, default `1M`, range `1K`–`100M`), CGI limits (`cgi_max_output` default `8M` [`1K`–`2G`], `cgi_max_header` default `16K` [`1K`–`1M`], `cgi_timeout` default `10`s [`1`–`3600`s], `cgi_max_concurrent` [`1`–`256`]), and optional per-IP request rate limiting (`rate_limit MAX_REQUESTS WINDOW_SECONDS`, returning `429 Too Many Requests`) are all configurable.

Each completed HTTP response logs a line with a UTC timestamp, client IP, protocol, host, method, path, and status (without query strings). Logs go to standard error by default, or to a size-rotated rolling log file configured via `logfile PATH [MAX_SIZE [MAX_FILES]]` (e.g. `logfile /var/log/beast-webserver/server.log 10M 5`).
