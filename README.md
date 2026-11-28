# Beast webserver

A small Linux HTTP/1.1 server in C++20. Boost.Asio handles connections and TLS I/O, Boost.Beast parses HTTP and streams static files, and OpenSSL loads a PEM certificate chain and private key for each HTTPS site. The HTTP Host header selects the site. HTTPS uses SNI to select the certificate and requires the HTTP host to match that selection.

## Build and run

Install a C++20 compiler, CMake 3.20 or newer, Boost 1.78 or newer, and OpenSSL development headers. CGI process management uses Linux with glibc 2.34 or newer.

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
```

## Configure sites and TLS

Each `http IP PORT` or `https IP PORT` line adds a listener. Each
`site HOST DOCUMENT_ROOT CGI_ROOT CERTIFICATE PRIVATE_KEY` line defines a
virtual host. Paths are relative to the config file unless absolute. Double-quote paths that contain spaces. Use `-` to disable CGI or for both TLS fields on an HTTP-only site. Lines beginning with `#` are comments.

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

## Static files and CGI

Static files support GET and HEAD. A directory request serves its `index.html` when present. A request for `/cgi-bin/NAME` runs an executable directly from that site's configured CGI directory. Give scripts a shebang and executable permission. Keep CGI programs and other private files outside every document root. CGI programs run with the server account's permissions. Use trusted CGI programs and keep site directories and their parents under trusted ownership.

The server passes the request body on standard input and sets CGI variables including `REQUEST_METHOD`, `QUERY_STRING`, `CONTENT_LENGTH`, `CONTENT_TYPE`, and `SERVER_NAME`. Programs should write CGI headers, a blank line, and their body to standard output. `Status`, `Location`, and repeated response headers such as `Set-Cookie` are supported. The CGI URL addresses a single executable name.

The server closes the connection after one request. It uses eight workers and admits up to 32 connections at a time. Request bodies are capped at 1 MiB, CGI output at 8 MiB, and CGI execution at 10 seconds.

Each completed HTTP response logs a line to standard error with a UTC timestamp, client IP, protocol, host, method, path, and status. Paths are logged without query strings.
