#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/beast/http.hpp>
#include <filesystem>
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
};

ProxyUpstream parse_proxy_upstream(
    std::string_view url, const std::filesystem::path& ca_file = {},
    bool allow_path = false);

boost::asio::awaitable<boost::beast::http::response<boost::beast::http::string_body>> run_proxy(
    const ProxyUpstream& upstream,
    const boost::beast::http::request<boost::beast::http::string_body>& request,
    const ProxyClient& client);
