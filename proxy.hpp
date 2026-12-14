#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/beast/core/flat_buffer.hpp>
#include <boost/beast/core/tcp_stream.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl/ssl_stream.hpp>
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

struct ProxyUpstream {
    bool tls = false;
    std::string host;
    std::string port;
    std::string host_header;
    std::string base_path;
    std::unique_ptr<boost::asio::ssl::context> tls_context;
};

struct ProxyClient {
    std::string host;
    std::string server_port;
    std::string remote_address;
    bool tls = false;
    std::string target;
    std::chrono::seconds timeout{15};
};

struct ProxyResult {
    bool upgraded = false;
    boost::beast::http::response<boost::beast::http::string_body> response;
};

ProxyUpstream parse_proxy_upstream(
    std::string_view url, const std::filesystem::path& ca_file = {},
    bool allow_path = false);

boost::asio::awaitable<ProxyResult> run_proxy(
    boost::beast::tcp_stream& client_stream,
    boost::beast::flat_buffer& client_buffer,
    const ProxyUpstream& upstream,
    const boost::beast::http::request<boost::beast::http::string_body>& request,
    const ProxyClient& client,
    std::function<void(unsigned)> on_upgrade = {});

boost::asio::awaitable<ProxyResult> run_proxy(
    boost::beast::ssl_stream<boost::beast::tcp_stream>& client_stream,
    boost::beast::flat_buffer& client_buffer,
    const ProxyUpstream& upstream,
    const boost::beast::http::request<boost::beast::http::string_body>& request,
    const ProxyClient& client,
    std::function<void(unsigned)> on_upgrade = {});
