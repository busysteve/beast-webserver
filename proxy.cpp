#include "proxy.hpp"

#include <boost/asio.hpp>
#include <boost/asio/cancel_after.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/ssl.hpp>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <syncstream>
#include <vector>

namespace {
namespace net = boost::asio;
namespace ssl = net::ssl;
namespace beast = boost::beast;
namespace http = beast::http;
using net::ip::tcp;
using namespace std::chrono_literals;

constexpr auto default_proxy_timeout = 15s;
constexpr auto min_ws_idle_timeout = 300s;
constexpr std::size_t max_response_header = 64 * 1024;
constexpr std::size_t max_response_body = 8 * 1024 * 1024;

std::string lower(std::string_view value) {
    std::string result(value);
    for (char& c : result)
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return result;
}

bool valid_hostname(std::string_view name) {
    return !name.empty() && name.size() <= 253 &&
           name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-") == name.npos &&
           name.front() != '.' && name.front() != '-' &&
           name.back() != '.' && name.back() != '-';
}

unsigned parse_port(std::string_view text) {
    if (text.empty() || text.find_first_not_of("0123456789") != text.npos)
        throw std::runtime_error("Invalid port in upstream URL");
    unsigned port = 0;
    auto parsed = std::from_chars(text.data(), text.data() + text.size(), port);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() ||
        port == 0 || port > 65535)
        throw std::runtime_error("Invalid port in upstream URL");
    return port;
}

int hex_digit(char c) {
    constexpr std::string_view digits = "0123456789abcdefABCDEF";
    auto index = digits.find(c);
    if (index == digits.npos) return -1;
    return static_cast<int>(index >= 16 ? index - 6 : index);
}

bool valid_upstream_path(std::string_view path) {
    if (path.empty() || path.front() != '/') return false;
    if (path.find("//") != path.npos) return false;
    std::string decoded;
    for (std::size_t i = 0; i < path.size(); ++i) {
        unsigned char c = path[i];
        if (c == '%') {
            if (path.size() - i < 3) return false;
            int high = hex_digit(path[i + 1]), low = hex_digit(path[i + 2]);
            if (high < 0 || low < 0) return false;
            c = static_cast<unsigned char>(16 * high + low);
            i += 2;
        }
        if (c < 32 || c == 127 || c == '\\') return false;
        decoded += static_cast<char>(c);
    }
    for (const auto& part : std::filesystem::path(decoded))
        if (part == "." || part == "..") return false;
    return true;
}

std::string_view trim_ows(std::string_view value) {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
        value.remove_prefix(1);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t'))
        value.remove_suffix(1);
    return value;
}

std::vector<std::string> collect_header_tokens(const http::fields& fields, http::field header) {
    std::vector<std::string> tokens;
    auto [first, last] = fields.equal_range(header);
    for (auto it = first; it != last; ++it) {
        std::string_view remaining = it->value();
        while (!remaining.empty()) {
            auto comma = remaining.find(',');
            auto token = trim_ows(remaining.substr(0, comma));
            if (!token.empty()) tokens.emplace_back(token);
            if (comma == remaining.npos) break;
            remaining.remove_prefix(comma + 1);
        }
    }
    return tokens;
}

bool has_token(const std::vector<std::string>& tokens, std::string_view expected) {
    return std::any_of(tokens.begin(), tokens.end(),
                       [&](const std::string& token) { return beast::iequals(token, expected); });
}

bool is_websocket_upgrade(const http::request<http::string_body>& request) {
    if (request.method() != http::verb::get || request.version() != 11) return false;
    auto connection_tokens = collect_header_tokens(request, http::field::connection);
    auto upgrade_tokens = collect_header_tokens(request, http::field::upgrade);
    return has_token(connection_tokens, "upgrade") &&
           has_token(upgrade_tokens, "websocket") &&
           request.count("Sec-WebSocket-Key") > 0;
}

bool is_websocket_switching(const http::response_header<>& header) {
    if (header.result_int() != 101) return false;
    auto connection_tokens = collect_header_tokens(header, http::field::connection);
    auto upgrade_tokens = collect_header_tokens(header, http::field::upgrade);
    return has_token(connection_tokens, "upgrade") &&
           has_token(upgrade_tokens, "websocket");
}

bool is_hop_by_hop(std::string_view name, const std::vector<std::string>& connection_tokens) {
    constexpr std::array<std::string_view, 9> fixed{
        "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
        "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade"
    };
    if (std::any_of(fixed.begin(), fixed.end(),
                    [&](std::string_view field) { return beast::iequals(name, field); }))
        return true;
    return std::any_of(connection_tokens.begin(), connection_tokens.end(),
                       [&](const std::string& token) { return beast::iequals(name, token); });
}

http::request<http::string_body> build_upstream_request(
    const ProxyUpstream& upstream,
    const http::request<http::string_body>& request,
    const ProxyClient& client,
    bool websocket) {
    http::request<http::string_body> out;
    if (request.method() != http::verb::unknown)
        out.method(request.method());
    else
        out.method_string(request.method_string());
    out.target(client.target.empty() ? request.target() : beast::string_view(client.target));
    out.version(11);

    auto connection_tokens = collect_header_tokens(request, http::field::connection);
    std::string forwarded_for;
    for (const auto& field : request) {
        auto name = field.name_string();
        if (beast::iequals(name, "X-Forwarded-For")) {
            auto value = trim_ows(field.value());
            if (!value.empty()) {
                if (!forwarded_for.empty()) forwarded_for += ", ";
                forwarded_for += value;
            }
            continue;
        }
        if (is_hop_by_hop(name, connection_tokens)) continue;
        if (beast::iequals(name, "Host") ||
            beast::iequals(name, "Content-Length") ||
            beast::iequals(name, "Expect") ||
            beast::iequals(name, "X-Forwarded-Proto") ||
            beast::iequals(name, "X-Forwarded-Host") ||
            beast::iequals(name, "X-Forwarded-Port"))
            continue;
        out.insert(name, field.value());
    }

    if (!forwarded_for.empty()) forwarded_for += ", ";
    forwarded_for += client.remote_address;

    out.set(http::field::host, upstream.host_header);
    if (websocket) {
        out.set(http::field::connection, "Upgrade");
        out.set(http::field::upgrade, "websocket");
    } else {
        out.keep_alive(false);
    }
    out.set("X-Forwarded-For", forwarded_for);
    out.set("X-Forwarded-Proto", client.tls ? "https" : "http");
    out.set("X-Forwarded-Host", client.host);
    out.set("X-Forwarded-Port", client.server_port);

    out.body() = request.body();
    if (!out.body().empty() ||
        request.count(http::field::content_length) > 0 ||
        request.count(http::field::transfer_encoding) > 0)
        out.content_length(out.body().size());
    return out;
}

http::response<http::empty_body> build_upgrade_response(
    const http::response_header<>& upstream_header) {
    http::response<http::empty_body> out{http::status::switching_protocols, 11};
    if (!upstream_header.reason().empty())
        out.reason(upstream_header.reason());

    auto connection_tokens = collect_header_tokens(upstream_header, http::field::connection);
    for (const auto& field : upstream_header) {
        auto name = field.name_string();
        if (is_hop_by_hop(name, connection_tokens)) continue;
        if (beast::iequals(name, "Server") || beast::iequals(name, "Content-Length")) continue;
        out.insert(name, field.value());
    }
    out.set(http::field::connection, "Upgrade");
    out.set(http::field::upgrade, "websocket");
    out.set(http::field::server, "beast-webserver");
    return out;
}

http::response<http::string_body> build_client_response(
    http::response<http::string_body>& upstream_response,
    bool is_head, unsigned client_version) {
    http::response<http::string_body> out{upstream_response.result(), client_version};
    out.result(upstream_response.result_int());
    if (!upstream_response.reason().empty())
        out.reason(upstream_response.reason());

    auto connection_tokens = collect_header_tokens(upstream_response, http::field::connection);
    for (const auto& field : upstream_response) {
        auto name = field.name_string();
        if (is_hop_by_hop(name, connection_tokens)) continue;
        if (beast::iequals(name, "Server")) continue;
        if (!is_head && beast::iequals(name, "Content-Length")) continue;
        out.insert(name, field.value());
    }

    if (!is_head) {
        unsigned code = out.result_int();
        if (code != 204 && code != 205 && code != 304)
            out.body() = std::move(upstream_response.body());
        if (code != 204 && code != 304)
            out.prepare_payload();
    }
    return out;
}

http::response<http::string_body> proxy_error(http::status status, unsigned version) {
    http::response<http::string_body> response{status, version};
    response.set(http::field::content_type, "text/plain");
    response.body() = std::string(response.reason()) + "\n";
    response.prepare_payload();
    return response;
}

template<class Src, class Dst>
net::awaitable<void> pump(Src& src, Dst& dst, std::chrono::seconds idle_timeout) {
    std::array<char, 16384> buf;
    beast::error_code ec;
    auto token = net::redirect_error(net::use_awaitable, ec);
    for (;;) {
        beast::get_lowest_layer(src).expires_after(idle_timeout);
        auto n = co_await src.async_read_some(net::buffer(buf), token);
        if (ec || n == 0) break;
        beast::get_lowest_layer(dst).expires_after(idle_timeout);
        co_await net::async_write(dst, net::buffer(buf.data(), n), token);
        if (ec) break;
    }
}

template<class ClientStream, class UpstreamStream>
net::awaitable<void> relay_websocket(
    ClientStream& client, UpstreamStream& upstream,
    beast::flat_buffer& client_buf, beast::flat_buffer& upstream_buf,
    std::chrono::seconds idle_timeout) {
    beast::error_code ec;
    auto token = net::redirect_error(net::use_awaitable, ec);
    if (upstream_buf.size() > 0) {
        beast::get_lowest_layer(client).expires_after(idle_timeout);
        co_await net::async_write(client, upstream_buf.data(), token);
        upstream_buf.consume(upstream_buf.size());
        if (ec) co_return;
    }
    if (client_buf.size() > 0) {
        beast::get_lowest_layer(upstream).expires_after(idle_timeout);
        co_await net::async_write(upstream, client_buf.data(), token);
        client_buf.consume(client_buf.size());
        if (ec) co_return;
    }
    using namespace net::experimental::awaitable_operators;
    co_await (pump(client, upstream, idle_timeout) || pump(upstream, client, idle_timeout));
}

template<class ClientStream, class UpstreamStream>
net::awaitable<ProxyResult> exchange(
    ClientStream& client_stream,
    beast::flat_buffer& client_buffer,
    UpstreamStream& upstream_stream,
    const http::request<http::string_body>& upstream_request,
    bool is_head,
    bool allow_websocket,
    unsigned client_version,
    std::chrono::seconds idle_timeout,
    const std::function<void(unsigned)>& on_upgrade,
    beast::error_code& ec) {
    auto token = net::redirect_error(net::use_awaitable, ec);
    co_await http::async_write(upstream_stream, upstream_request, token);
    if (ec) co_return ProxyResult{};

    beast::flat_buffer upstream_buffer{max_response_header + max_response_body + 64 * 1024};
    for (int interim = 0; interim < 8; ++interim) {
        http::response_parser<http::string_body> parser;
        parser.header_limit(max_response_header);
        parser.body_limit(max_response_body);
        if (is_head) parser.skip(true);
        co_await http::async_read_header(upstream_stream, upstream_buffer, parser, token);
        if (ec) co_return ProxyResult{};

        unsigned status = parser.get().result_int();
        if (status == 101) {
            if (!allow_websocket || !is_websocket_switching(parser.get())) {
                ec = http::error::bad_status;
                co_return ProxyResult{};
            }
            auto upgrade_resp = build_upgrade_response(parser.get());
            beast::get_lowest_layer(client_stream).expires_after(15s);
            http::response_serializer<http::empty_body> serializer{upgrade_resp};
            beast::error_code client_ec;
            co_await http::async_write_header(
                client_stream, serializer, net::redirect_error(net::use_awaitable, client_ec));
            if (client_ec) co_return ProxyResult{true, {}};
            if (on_upgrade) on_upgrade(101);
            co_await relay_websocket(
                client_stream, upstream_stream, client_buffer, upstream_buffer, idle_timeout);
            co_return ProxyResult{true, {}};
        }
        if (status >= 100 && status < 200) {
            continue;
        }
        if (!parser.is_done()) {
            co_await http::async_read(upstream_stream, upstream_buffer, parser, token);
            if (ec) co_return ProxyResult{};
        }
        auto upstream_response = parser.release();
        co_return ProxyResult{false, build_client_response(upstream_response, is_head, client_version)};
    }

    ec = http::error::bad_status;
    co_return ProxyResult{};
}

template<class ClientStream>
net::awaitable<ProxyResult> run_proxy_impl(
    ClientStream& client_stream,
    beast::flat_buffer& client_buffer,
    const ProxyUpstream& upstream,
    const http::request<http::string_body>& request,
    const ProxyClient& client,
    std::function<void(unsigned)> on_upgrade) {
    const unsigned client_version = request.version();
    const bool is_head = request.method() == http::verb::head;
    const bool websocket = is_websocket_upgrade(request);
    const auto timeout = client.timeout.count() > 0 ? client.timeout : default_proxy_timeout;
    const auto idle_timeout = std::max(timeout, min_ws_idle_timeout);
    const auto deadline = std::chrono::steady_clock::now() + timeout;

    beast::error_code ec;
    bool timed_out = false;
    try {
        auto executor = co_await net::this_coro::executor;
        auto upstream_request = build_upstream_request(upstream, request, client, websocket);

        tcp::resolver resolver(executor);
        auto endpoints = co_await resolver.async_resolve(
            upstream.host, upstream.port,
            net::cancel_after(timeout, net::redirect_error(net::use_awaitable, ec)));
        if (ec) {
            timed_out = (ec == net::error::operation_aborted);
        } else {
            beast::tcp_stream tcp_stream(executor);
            tcp_stream.expires_at(deadline);
            auto token = net::redirect_error(net::use_awaitable, ec);
            co_await tcp_stream.async_connect(endpoints, token);

            if (!ec && upstream.tls) {
                beast::ssl_stream<beast::tcp_stream> tls_stream(
                    std::move(tcp_stream), *upstream.tls_context);
                boost::system::error_code ip_ec;
                net::ip::make_address(upstream.host, ip_ec);
                if (!ip_ec) {
                    if (X509_VERIFY_PARAM_set1_ip_asc(
                            SSL_get0_param(tls_stream.native_handle()),
                            upstream.host.c_str()) != 1)
                        throw std::runtime_error("Could not configure upstream TLS IP verification");
                } else {
                    if (!SSL_set_tlsext_host_name(
                            tls_stream.native_handle(), upstream.host.c_str()))
                        throw std::runtime_error("Could not set upstream TLS SNI hostname");
                    if (X509_VERIFY_PARAM_set1_host(
                            SSL_get0_param(tls_stream.native_handle()),
                            upstream.host.data(), upstream.host.size()) != 1)
                        throw std::runtime_error("Could not configure upstream TLS hostname verification");
                }
                co_await tls_stream.async_handshake(ssl::stream_base::client, token);
                if (!ec) {
                    auto result = co_await exchange(
                        client_stream, client_buffer, tls_stream, upstream_request,
                        is_head, websocket, client_version, idle_timeout, on_upgrade, ec);
                    if (!ec) {
                        beast::get_lowest_layer(tls_stream).expires_after(2s);
                        beast::error_code ignored;
                        co_await tls_stream.async_shutdown(
                            net::redirect_error(net::use_awaitable, ignored));
                        co_return result;
                    }
                }
            } else if (!ec) {
                auto result = co_await exchange(
                    client_stream, client_buffer, tcp_stream, upstream_request,
                    is_head, websocket, client_version, idle_timeout, on_upgrade, ec);
                if (!ec) {
                    beast::error_code ignored;
                    tcp_stream.socket().shutdown(tcp::socket::shutdown_both, ignored);
                    co_return result;
                }
            }
            if (ec == beast::error::timeout) timed_out = true;
        }
    } catch (const std::exception& failure) {
        std::osyncstream(std::cerr) << "Proxy " << upstream.host << ':' << upstream.port
                                    << ": " << failure.what() << '\n';
        co_return ProxyResult{false, proxy_error(http::status::bad_gateway, client_version)};
    }

    if (timed_out) {
        std::osyncstream(std::cerr) << "Proxy " << upstream.host << ':' << upstream.port
                                    << ": timed out\n";
        co_return ProxyResult{false, proxy_error(http::status::gateway_timeout, client_version)};
    }

    std::osyncstream(std::cerr) << "Proxy " << upstream.host << ':' << upstream.port
                                << ": " << ec.message() << '\n';
    co_return ProxyResult{false, proxy_error(http::status::bad_gateway, client_version)};
}
} // namespace

ProxyUpstream parse_proxy_upstream(
    std::string_view url, const std::filesystem::path& ca_file, bool allow_path) {
    for (unsigned char c : url) {
        if (c <= 32 || c >= 127 || c == '?' || c == '#' || c == '@')
            throw std::runtime_error("Invalid character in upstream URL");
    }

    ProxyUpstream upstream;
    std::string_view rest;
    if (url.size() >= 7 && beast::iequals(url.substr(0, 7), "http://")) {
        upstream.tls = false;
        rest = url.substr(7);
    } else if (url.size() >= 8 && beast::iequals(url.substr(0, 8), "https://")) {
        upstream.tls = true;
        rest = url.substr(8);
    } else {
        throw std::runtime_error("Upstream URL must start with http:// or https://");
    }

    auto slash = rest.find('/');
    if (slash != rest.npos) {
        auto path_part = rest.substr(slash);
        if (!allow_path) {
            if (path_part.size() != 1)
                throw std::runtime_error("Upstream URL must not include a path");
        } else {
            if (!valid_upstream_path(path_part))
                throw std::runtime_error("Invalid path in upstream URL");
            upstream.base_path = std::string(path_part);
        }
        rest = rest.substr(0, slash);
    }
    if (rest.empty()) throw std::runtime_error("Upstream URL is missing a host");

    const unsigned default_port = upstream.tls ? 443 : 80;
    unsigned port = default_port;
    if (rest.front() == '[') {
        auto close = rest.find(']');
        if (close == rest.npos || close == 1)
            throw std::runtime_error("Invalid IPv6 address in upstream URL");
        auto host_part = rest.substr(1, close - 1);
        boost::system::error_code ip_ec;
        auto address = net::ip::make_address_v6(host_part, ip_ec);
        if (ip_ec) throw std::runtime_error("Invalid IPv6 address in upstream URL");
        auto trailing = rest.substr(close + 1);
        if (!trailing.empty()) {
            if (trailing.front() != ':')
                throw std::runtime_error("Invalid port in upstream URL");
            port = parse_port(trailing.substr(1));
        }
        upstream.host = address.to_string();
        upstream.port = std::to_string(port);
        upstream.host_header = "[" + upstream.host + "]";
        if (port != default_port) upstream.host_header += ":" + upstream.port;
    } else {
        auto colon = rest.find(':');
        std::string_view host_part = rest;
        if (colon != rest.npos) {
            host_part = rest.substr(0, colon);
            port = parse_port(rest.substr(colon + 1));
        }
        upstream.host = lower(host_part);
        if (!valid_hostname(upstream.host))
            throw std::runtime_error("Invalid host in upstream URL");
        upstream.port = std::to_string(port);
        upstream.host_header = port == default_port
            ? upstream.host
            : upstream.host + ":" + upstream.port;
    }

    if (!upstream.tls) {
        if (!ca_file.empty())
            throw std::runtime_error("Upstream CA file is only valid for https:// upstreams");
        return upstream;
    }

    upstream.tls_context = std::make_unique<ssl::context>(ssl::context::tls_client);
    auto* context = upstream.tls_context->native_handle();
    if (!SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION))
        throw std::runtime_error("Could not set minimum upstream TLS version");
    SSL_CTX_set_options(context, SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_OFF);
    if (!ca_file.empty())
        upstream.tls_context->load_verify_file(ca_file.string());
    else
        upstream.tls_context->set_default_verify_paths();
    upstream.tls_context->set_verify_mode(ssl::verify_peer);
    return upstream;
}

net::awaitable<ProxyResult> run_proxy(
    beast::tcp_stream& client_stream,
    beast::flat_buffer& client_buffer,
    const ProxyUpstream& upstream,
    const http::request<http::string_body>& request,
    const ProxyClient& client,
    std::function<void(unsigned)> on_upgrade) {
    co_return co_await run_proxy_impl(
        client_stream, client_buffer, upstream, request, client, std::move(on_upgrade));
}

net::awaitable<ProxyResult> run_proxy(
    beast::ssl_stream<beast::tcp_stream>& client_stream,
    beast::flat_buffer& client_buffer,
    const ProxyUpstream& upstream,
    const http::request<http::string_body>& request,
    const ProxyClient& client,
    std::function<void(unsigned)> on_upgrade) {
    co_return co_await run_proxy_impl(
        client_stream, client_buffer, upstream, request, client, std::move(on_upgrade));
}
