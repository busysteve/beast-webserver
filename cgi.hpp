#pragma once

#include <boost/beast/http.hpp>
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
    bool tls;
};

http::response<http::string_body> run_cgi(
    const CgiRequest& cgi, const http::request<http::string_body>& request);
