#pragma once

#include <boost/beast/http.hpp>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>

namespace http = boost::beast::http;

struct CgiRequest {
    std::filesystem::path script;
    std::string script_name;
    std::string query;
    std::string server_name;
    std::string server_port;
    std::string remote_address;
    bool tls = false;
    std::uint64_t max_output_bytes = 8ULL * 1024ULL * 1024ULL;
    std::uint64_t max_header_bytes = 16ULL * 1024ULL;
    std::chrono::seconds timeout{10};
};

http::response<http::string_body> run_cgi(
    const CgiRequest& cgi, const http::request<http::string_body>& request);
