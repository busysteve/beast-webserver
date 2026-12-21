#include "session.hpp"
#include "cgi.hpp"
#include "http_util.hpp"
#include "proxy.hpp"

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/ssl.hpp>
#include <openssl/ssl.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <variant>

namespace net = boost::asio;
namespace ssl = net::ssl;
namespace beast = boost::beast;
namespace fs = std::filesystem;
using net::ip::tcp;
using namespace std::chrono_literals;

using Response = std::variant<std::monostate, TextResponse, FileResponse>;
using TlsStream = beast::ssl_stream<beast::tcp_stream>;

namespace {

template<class Stream>
net::awaitable<Response> route(
    Stream& stream, beast::flat_buffer& buffer,
    const Config& config, CgiRunner& cgi_runner, ServerMetrics& metrics,
    const Request& request, const ConnectionInfo& connection) {
    const auto error = [&](http::status status) { return error_response(status, request.version()); };
    const auto on_upgrade = [&](unsigned status) {
        metrics.record_hit(status);
        log_response(request, connection, status);
    };
    auto host = host_name(request);
    if (host.empty()) co_return error(http::status::bad_request);
    auto site = config.sites.find(host);
    if (!connection.tls_name.empty() && host != connection.tls_name)
        co_return error(http::status::misdirected_request);
    if (site == config.sites.end()) co_return error(http::status::not_found);

    if (request.method() == http::verb::connect && site->second.proxy)
        co_return error(http::status::method_not_allowed);

    if (!site->second.routes.empty() &&
        !(site->second.proxy && request.method() == http::verb::options && request.target() == "*")) {
        std::string_view raw_target = request.target();
        auto query_start = raw_target.find('?');
        auto raw_path = raw_target.substr(0, query_start);
        auto decoded = decode_path(raw_path);
        if (decoded.empty() || raw_target.find('#') != raw_target.npos)
            co_return error(http::status::bad_request);

        for (const auto& entry : site->second.routes) {
            std::string_view suffix;
            if (match_route_prefix(raw_path, entry, suffix)) {
                if (request.method() == http::verb::connect)
                    co_return error(http::status::method_not_allowed);
                if (!valid_proxy_target(raw_target, request.method()))
                    co_return error(http::status::bad_request);
                auto raw_query = query_start == raw_target.npos
                    ? std::string_view{} : raw_target.substr(query_start);
                auto upstream_target = build_route_target(
                    *entry.upstream, raw_target, suffix, raw_query);
                auto result = co_await run_proxy(
                    stream, buffer, *entry.upstream, request,
                    {std::string(request[http::field::host]), connection.server_port,
                     connection.remote_address, !connection.tls_name.empty(),
                     std::move(upstream_target), config.proxy_timeout},
                    on_upgrade);
                if (result.upgraded) co_return std::monostate{};
                co_return std::move(result.response);
            }
        }
    }

    if (site->second.proxy) {
        if (!valid_proxy_target(request.target(), request.method()))
            co_return error(http::status::bad_request);
        auto result = co_await run_proxy(
            stream, buffer, *site->second.proxy, request,
            {std::string(request[http::field::host]), connection.server_port,
             connection.remote_address, !connection.tls_name.empty(), {},
             config.proxy_timeout},
            on_upgrade);
        if (result.upgraded) co_return std::monostate{};
        co_return std::move(result.response);
    }

    std::string_view target = request.target();
    auto query_start = target.find('?');
    auto path = decode_path(target.substr(0, query_start));
    if (path.empty() || target.find('#') != target.npos) co_return error(http::status::bad_request);
    auto query = query_start == target.npos ? std::string{} : std::string(target.substr(query_start + 1));

    const auto& root = site->second.root;
    const auto& cgi = site->second.cgi;
    constexpr std::string_view cgi_prefix = "/cgi-bin/";
    if (path.starts_with(cgi_prefix) || path == "/cgi-bin") {
        auto script = std::string_view(path).substr(std::min(path.size(), cgi_prefix.size()));
        if (cgi.empty() || script.empty() || script.find('/') != script.npos)
            co_return error(http::status::not_found);
        std::error_code ec;
        auto file = fs::canonical(cgi / script, ec);
        if (ec || !beneath(cgi, file) || !fs::is_regular_file(file, ec))
            co_return error(http::status::not_found);
        auto cgi_lease = cgi_runner.try_acquire();
        if (!cgi_lease) co_return error(http::status::service_unavailable);
        auto cgi_req = std::make_shared<CgiRequest>(CgiRequest{
            file, std::string(target.substr(0, query_start)), std::move(query),
            host, connection.server_port, connection.remote_address,
            !connection.tls_name.empty(),
            config.cgi.max_output_bytes, config.cgi.max_header_bytes, config.cgi.timeout});
        auto req_copy = std::make_shared<Request>(request);
        co_return co_await net::co_spawn(
            cgi_runner.pool.get_executor(),
            [cgi_lease = std::move(cgi_lease), cgi_req = std::move(cgi_req),
             req_copy = std::move(req_copy)]() -> net::awaitable<TextResponse> {
                co_return run_cgi(*cgi_req, *req_copy);
            },
            net::use_awaitable);
    }

    if (!site->second.uploads.empty()) {
        auto raw_path = target.substr(0, query_start);
        for (const auto& entry : site->second.uploads) {
            std::string_view suffix;
            if (match_upload_prefix(raw_path, entry, suffix)) {
                co_return handle_upload_request(entry, suffix, request);
            }
        }
    }

    if (request.method() != http::verb::get && request.method() != http::verb::head) {
        auto response = error(http::status::method_not_allowed);
        response.set(http::field::allow, "GET, HEAD");
        co_return response;
    }

    std::error_code ec;
    auto relative = fs::path(path).relative_path();
    auto candidate = root / relative;
    if (fs::is_directory(candidate, ec)) candidate /= "index.html";
    auto file = fs::canonical(candidate, ec);
    if (ec || !beneath(root, file) || !fs::is_regular_file(file, ec))
        co_return error(http::status::not_found);

    FileResponse response{http::status::ok, request.version()};
    beast::error_code open_error;
    response.body().open(file.c_str(), beast::file_mode::scan, open_error);
    if (open_error) co_return error(http::status::not_found);
    response.set(http::field::content_type, mime_type(file));
    response.content_length(response.body().size());
    co_return response;
}

template<class Stream, class Body>
net::awaitable<void> send(Stream& stream, http::response<Body>& response,
                          const Request& request, const ConnectionInfo& info,
                          ServerMetrics* metrics = nullptr, bool log = true) {
    response.set(http::field::server, "beast-webserver");
    response.keep_alive(false);
    auto write_timeout = 15s;
    if constexpr (std::is_same_v<Body, http::string_body>) {
        // Allow proportional write time for large CGI/proxy responses while keeping 15s for normal replies.
        auto extra_s = static_cast<long long>(response.body().size() / (128ULL * 1024ULL));
        write_timeout = std::chrono::seconds(std::clamp(15LL + extra_s, 15LL, 3600LL));
    }
    beast::get_lowest_layer(stream).expires_after(write_timeout);
    if (request.method() == http::verb::head) {
        http::response_serializer<Body> serializer{response};
        co_await http::async_write_header(stream, serializer, net::use_awaitable);
    } else {
        co_await http::async_write(stream, response, net::use_awaitable);
    }
    if (metrics) metrics->record_hit(response.result_int());
    if (log) log_response(request, info, response.result_int());
}

template<class Stream>
net::awaitable<void> serve_http(Stream& stream, const Config& config,
                                IpFilter& ip_filter, DosGuard& dos_guard,
                                CgiRunner& cgi_runner, ServerMetrics& metrics,
                                const ConnectionInfo& info,
                                std::chrono::steady_clock::time_point read_deadline) {
    auto& transport = beast::get_lowest_layer(stream);
    constexpr std::size_t max_header = 16 * 1024;
    const auto max_body = static_cast<std::size_t>(config.max_allowed_body_size);
    beast::flat_buffer buffer{max_header + max_body + 64 * 1024};
    http::request_parser<http::string_body> parser;
    parser.header_limit(max_header);
    parser.body_limit(config.max_allowed_body_size);
    transport.expires_at(read_deadline);
    beast::error_code ec;
    auto token = net::redirect_error(net::use_awaitable, ec);
    co_await http::async_read_header(stream, buffer, parser, token);

    auto version = parser.get().version();
    if (!ec) {
        auto decision = ip_filter.check(info.remote_ip);
        if (decision != IpDecision::allow) {
            auto action = block_action_for(config, decision);
            if (is_blacklist_decision(decision) && action.close) {
                metrics.record_hit(403);
                log_closed(info.remote_address, !info.tls_name.empty());
                co_return;
            }
            unsigned http_ver = version == 10 ? 10 : 11;
            auto response = (is_blacklist_decision(decision) && action.ascii)
                ? blocked_ascii_response(action.status, http_ver)
                : error_response_code(action.status, http_ver);
            co_await send(stream, response, parser.get(), info, &metrics);
            co_return;
        }
    }
    if (!ec && dos_guard.rate_limit_enabled() && !ip_filter.is_whitelisted(info.remote_ip)) {
        long long retry_after = 0;
        if (!dos_guard.allow_request(info.remote_ip, retry_after)) {
            auto response = error_response(http::status::too_many_requests, version == 10 ? 10 : 11);
            response.set(http::field::retry_after, std::to_string(retry_after));
            co_await send(stream, response, parser.get(), info, &metrics);
            co_return;
        }
    }
    if (!ec) {
        const auto endpoint_limit = body_limit_for_request(config, parser.get());
        if (parser.content_length() && *parser.content_length() > endpoint_limit) {
            auto response = error_response(http::status::payload_too_large, version == 10 ? 10 : 11);
            co_await send(stream, response, parser.get(), info, &metrics);
            co_return;
        }
        parser.body_limit(endpoint_limit);
    }
    if (!ec && parser.get().count(http::field::expect)) {
        if (version != 11 || !beast::iequals(parser.get()[http::field::expect], "100-continue")) {
            auto response = error_response(http::status::expectation_failed, version);
            co_await send(stream, response, parser.get(), info, &metrics);
            co_return;
        }
        http::response<http::empty_body> interim{http::status::continue_, version};
        co_await http::async_write(stream, interim, token);
    }
    if (!ec && !parser.is_done())
        co_await http::async_read(stream, buffer, parser, token);

    if (ec) {
        if (ec.category() == make_error_code(http::error::bad_method).category() &&
            ec != http::error::end_of_stream && ec != http::error::partial_message) {
            auto decision = ip_filter.check(info.remote_ip);
            auto action = block_action_for(config, decision);
            bool blacklisted = is_blacklist_decision(decision);
            if (blacklisted && action.close) {
                metrics.record_hit(403);
                log_closed(info.remote_address, !info.tls_name.empty());
                co_return;
            }
            unsigned code = decision != IpDecision::allow
                ? action.status
                : (ec == http::error::body_limit ? 413u
                   : ec == http::error::header_limit ? 431u
                   : 400u);
            if (decision == IpDecision::allow && code == 400u)
                ip_filter.record_offense(info.remote_ip);
            unsigned http_ver = version == 10 ? 10 : 11;
            auto response = (blacklisted && action.ascii)
                ? blocked_ascii_response(code, http_ver)
                : error_response_code(code, http_ver);
            co_await send(stream, response, parser.get(), info, &metrics);
        }
        co_return;
    }

    transport.expires_never();
    auto response = co_await route(stream, buffer, config, cgi_runner, metrics, parser.get(), info);
    if (auto* file = std::get_if<FileResponse>(&response))
        co_await send(stream, *file, parser.get(), info, &metrics);
    else if (auto* text = std::get_if<TextResponse>(&response)) {
        auto status = text->result();
        auto status_class = http::to_status_class(status);
        if (status_class == http::status_class::client_error ||
            status_class == http::status_class::server_error ||
            status_class == http::status_class::unknown)
            ip_filter.record_offense(info.remote_ip);
        co_await send(stream, *text, parser.get(), info, &metrics);
    }
}

} // namespace

net::awaitable<void> serve(tcp::socket socket, const Config& config,
                           IpFilter& ip_filter, DosGuard& dos_guard,
                           CgiRunner& cgi_runner, ServerMetrics& metrics, bool tls) {
    beast::error_code ep_ec;
    auto local_ep = socket.local_endpoint(ep_ec);
    if (ep_ec) co_return;
    auto remote_ep = socket.remote_endpoint(ep_ec);
    if (ep_ec) co_return;
    auto remote_ip = remote_ep.address();
    ConnectionInfo info{"", std::to_string(local_ep.port()),
                        remote_ip.to_string(), remote_ip};
    auto read_deadline = std::chrono::steady_clock::now() + config.dos.read_timeout;
    if (tls) {
        TlsStream stream(std::move(socket), *config.default_tls);
        beast::get_lowest_layer(stream).expires_at(read_deadline);
        co_await stream.async_handshake(ssl::stream_base::server, net::use_awaitable);
        const auto* name = SSL_get_servername(stream.native_handle(), TLSEXT_NAMETYPE_host_name);
        info.tls_name = name ? lower(name) : config.default_tls_name;
        co_await serve_http(stream, config, ip_filter, dos_guard, cgi_runner, metrics, info, read_deadline);
        beast::get_lowest_layer(stream).expires_after(2s);
        beast::error_code ignored;
        co_await stream.async_shutdown(net::redirect_error(net::use_awaitable, ignored));
    } else {
        beast::tcp_stream stream(std::move(socket));
        co_await serve_http(stream, config, ip_filter, dos_guard, cgi_runner, metrics, info, read_deadline);
        beast::error_code ignored;
        stream.socket().shutdown(tcp::socket::shutdown_send, ignored);
    }
}

net::awaitable<void> serve_ui(tcp::socket socket, const Config& config,
                              const IpFilter& ip_filter, const ServerMetrics& metrics) {
    beast::error_code ep_ec;
    auto local_ep = socket.local_endpoint(ep_ec);
    if (ep_ec) co_return;
    auto remote_ep = socket.remote_endpoint(ep_ec);
    if (ep_ec) co_return;
    auto remote_ip = remote_ep.address();
    ConnectionInfo info{"", std::to_string(local_ep.port()),
                        remote_ip.to_string(), remote_ip};
    beast::tcp_stream stream(std::move(socket));
    constexpr std::size_t max_header = 16 * 1024;
    constexpr std::size_t max_body = 64 * 1024;
    beast::flat_buffer buffer{max_header + max_body + 16 * 1024};
    http::request_parser<http::string_body> parser;
    parser.header_limit(max_header);
    parser.body_limit(max_body);
    stream.expires_after(config.dos.read_timeout);
    beast::error_code ec;
    co_await http::async_read(stream, buffer, parser, net::redirect_error(net::use_awaitable, ec));
    if (ec) {
        if (ec.category() == make_error_code(http::error::bad_method).category() &&
            ec != http::error::end_of_stream && ec != http::error::partial_message) {
            auto version = parser.get().version();
            auto status = ec == http::error::body_limit ? http::status::payload_too_large :
                ec == http::error::header_limit ? http::status::request_header_fields_too_large :
                http::status::bad_request;
            auto response = error_response(status, version == 10 ? 10 : 11);
            co_await send(stream, response, parser.get(), info, nullptr, config.ui_log);
        }
    } else {
        auto response = handle_ui_request(parser.get(), ip_filter, metrics, config.ip_list_interval);
        co_await send(stream, response, parser.get(), info, nullptr, config.ui_log);
    }
    beast::error_code ignored;
    stream.socket().shutdown(tcp::socket::shutdown_send, ignored);
}
