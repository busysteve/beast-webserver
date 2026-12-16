#pragma once

#include "ip_filter.hpp"

#include <boost/beast/http.hpp>
#include <chrono>

boost::beast::http::response<boost::beast::http::string_body> handle_ui_request(
    const boost::beast::http::request<boost::beast::http::string_body>& request,
    const IpFilter& ip_filter,
    std::chrono::seconds reload_interval);
