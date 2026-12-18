cmake_minimum_required(VERSION 3.20)
project(beast_webserver LANGUAGES CXX)

find_package(Boost 1.78 REQUIRED CONFIG)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

add_executable(beast-webserver
    server.cpp
    config.cpp
    http_util.cpp
    session.cpp
    cgi.cpp
    proxy.cpp
    ip_filter.cpp
    dos_guard.cpp
    ui.cpp
    logger.cpp
)
target_compile_features(beast-webserver PRIVATE cxx_std_20)
target_compile_options(beast-webserver PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(beast-webserver PRIVATE Boost::headers OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
