#pragma once

#include "config.hpp"
#include "dos_guard.hpp"
#include "ip_filter.hpp"
#include "ui.hpp"

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/thread_pool.hpp>

#include <algorithm>
#include <memory>
#include <mutex>

struct CgiRunner {
    boost::asio::thread_pool pool;
    std::mutex mutex;
    unsigned active = 0;
    unsigned limit;

    CgiRunner(unsigned threads, unsigned max_concurrent = 0)
        : pool(max_concurrent > 0
                   ? std::max(1u, std::min(max_concurrent, 32u))
                   : std::max(1u, std::min(threads, 16u))),
          limit(max_concurrent > 0
                    ? max_concurrent
                    : std::max(4u, std::min(threads * 2, 32u))) {}

    std::shared_ptr<CgiRunner> try_acquire() {
        std::lock_guard lock(mutex);
        if (active >= limit) return {};
        ++active;
        return std::shared_ptr<CgiRunner>(this, [](CgiRunner* runner) {
            std::lock_guard release_lock(runner->mutex);
            if (runner->active > 0) --runner->active;
        });
    }

    void stop_and_join() {
        pool.stop();
        pool.join();
    }
};

boost::asio::awaitable<void> serve(
    boost::asio::ip::tcp::socket socket, const Config& config,
    IpFilter& ip_filter, DosGuard& dos_guard,
    CgiRunner& cgi_runner, ServerMetrics& metrics, bool tls);

boost::asio::awaitable<void> serve_ui(
    boost::asio::ip::tcp::socket socket, const Config& config,
    const IpFilter& ip_filter, const ServerMetrics& metrics);
