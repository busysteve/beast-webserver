#include "config.hpp"
#include "dos_guard.hpp"
#include "http_util.hpp"
#include "ip_filter.hpp"
#include "logger.hpp"
#include "session.hpp"
#include "ui.hpp"

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/signal_set.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>

#include <algorithm>
#include <chrono>
#include <csignal>
#include <iostream>
#include <memory>
#include <semaphore>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace net = boost::asio;
using net::ip::tcp;
using namespace std::chrono_literals;

class Server {
    enum class ListenerKind { http, https, ui };

    const Config& config_;
    IpFilter ip_filter_;
    DosGuard dos_guard_;
    CgiRunner cgi_runner_;
    ServerMetrics metrics_;
    std::counting_semaphore<8> ui_slots_{8};
    net::io_context work_context_;
    net::io_context accept_context_;
    net::signal_set signals_{accept_context_, SIGINT, SIGTERM};
    net::steady_timer ip_list_timer_{accept_context_};
    net::steady_timer auto_blacklist_timer_{accept_context_};
    net::steady_timer dos_prune_timer_{accept_context_};
    std::vector<std::unique_ptr<tcp::acceptor>> listeners_;

    void schedule_ip_reload() {
        if (!ip_filter_.enabled()) return;
        ip_list_timer_.expires_after(config_.ip_list_interval);
        ip_list_timer_.async_wait([this](boost::system::error_code ec) {
            if (ec) return;
            ip_filter_.reload();
            schedule_ip_reload();
        });
    }

    void schedule_auto_blacklist_prune() {
        if (!ip_filter_.auto_blacklist_enabled() &&
            !ip_filter_.subnet_blacklist_enabled() &&
            !ip_filter_.subnet_auto_detect_enabled())
            return;
        std::chrono::seconds interval = 60s;
        if (ip_filter_.auto_blacklist_enabled()) {
            interval = std::min(interval,
                std::min(config_.auto_blacklist.age, config_.auto_blacklist.block_duration));
        }
        if (ip_filter_.subnet_blacklist_enabled()) {
            interval = std::min(interval,
                std::min(config_.subnet_blacklist.age, config_.subnet_blacklist.block_duration));
        }
        if (ip_filter_.subnet_auto_detect_enabled()) {
            interval = std::min(interval,
                std::min(config_.subnet_auto_detect.age, config_.subnet_auto_detect.block_duration));
        }
        interval = std::clamp(interval, 1s, 60s);
        auto_blacklist_timer_.expires_after(interval);
        auto_blacklist_timer_.async_wait([this](boost::system::error_code ec) {
            if (ec) return;
            ip_filter_.prune_auto_blacklist();
            schedule_auto_blacklist_prune();
        });
    }

    void schedule_dos_prune() {
        if (!dos_guard_.rate_limit_enabled()) return;
        auto interval = std::clamp(config_.dos.rate_limit_window, 1s, 60s);
        dos_prune_timer_.expires_after(interval);
        dos_prune_timer_.async_wait([this](boost::system::error_code ec) {
            if (ec) return;
            dos_guard_.prune();
            schedule_dos_prune();
        });
    }

    void accept(tcp::acceptor& listener, ListenerKind kind) {
        auto strand = net::make_strand(work_context_);
        auto socket = std::make_shared<tcp::socket>(strand);
        listener.async_accept(*socket, [this, &listener, kind, strand, socket](boost::system::error_code ec) {
            if (!ec) {
                auto log_error = [](std::exception_ptr error) {
                    if (!error) return;
                    try {
                        std::rethrow_exception(error);
                    } catch (const boost::system::system_error&) {
                        // Peer disconnects, TLS errors and timeouts end this session.
                    } catch (const std::exception& failure) {
                        log_line(std::string("Session: ") + failure.what());
                    }
                };
                if (kind == ListenerKind::ui) {
                    if (ui_slots_.try_acquire()) {
                        auto ui_lease = std::shared_ptr<void>(
                            nullptr, [this](void*) { ui_slots_.release(); });
                        net::co_spawn(
                            strand,
                            serve_ui(std::move(*socket), config_, ip_filter_, metrics_),
                            [log_error, ui_lease = std::move(ui_lease)](std::exception_ptr error) {
                                log_error(error);
                            });
                    } else {
                        boost::system::error_code ignored;
                        socket->close(ignored);
                    }
                } else {
                    boost::system::error_code ep_ec;
                    auto remote_ep = socket->remote_endpoint(ep_ec);
                    if (!ep_ec) {
                        auto decision = ip_filter_.check(remote_ep.address());
                        if (is_blacklist_decision(decision) &&
                            block_action_for(config_, decision).close) {
                            boost::system::error_code ignored;
                            socket->close(ignored);
                            metrics_.record_hit(403);
                            log_closed(remote_ep.address().to_string(), kind == ListenerKind::https);
                        } else {
                            auto lease = std::make_shared<ConnectionLease>(
                                dos_guard_.try_acquire_connection(remote_ep.address()));
                            if (*lease) {
                                net::co_spawn(
                                    strand,
                                    serve(std::move(*socket), config_, ip_filter_, dos_guard_,
                                          cgi_runner_, metrics_, kind == ListenerKind::https),
                                    [log_error, lease = std::move(lease)](std::exception_ptr error) {
                                        log_error(error);
                                    });
                            } else {
                                boost::system::error_code ignored;
                                socket->close(ignored);
                            }
                        }
                    } else {
                        boost::system::error_code ignored;
                        socket->close(ignored);
                    }
                }
            } else {
                if (ec == net::error::operation_aborted) return;
                log_line("Accept: " + ec.message());
                auto timer = std::make_shared<net::steady_timer>(accept_context_, 1s);
                timer->async_wait([this, &listener, kind, timer](boost::system::error_code timer_error) {
                    if (!timer_error) accept(listener, kind);
                });
                return;
            }
            accept(listener, kind);
        });
    }

public:
    explicit Server(const Config& config)
        : config_(config),
          cgi_runner_(config.dos.threads, config.cgi.max_concurrent),
          work_context_(static_cast<int>(config.dos.threads)) {
        Logger::instance().configure(config_.log);
        ip_filter_.configure(config_.ip_whitelist, config_.ip_blacklist);
        ip_filter_.configure_auto_blacklist(config_.auto_blacklist);
        ip_filter_.configure_subnet_blacklist(config_.subnet_blacklist);
        ip_filter_.configure_subnet_auto_detect(config_.subnet_auto_detect);
        dos_guard_.configure(config_.dos);
        for (const auto& [endpoint, tls] : config.listeners) {
            auto listener = std::make_unique<tcp::acceptor>(accept_context_);
            listener->open(endpoint.protocol());
            listener->set_option(tcp::acceptor::reuse_address(true));
            listener->bind(endpoint);
            listener->listen();
            accept(*listener, tls ? ListenerKind::https : ListenerKind::http);
            listeners_.push_back(std::move(listener));
            std::ostringstream out;
            out << (tls ? "HTTPS " : "HTTP ") << endpoint;
            log_line(out.str());
        }
        if (config_.ui_endpoint) {
            const auto& endpoint = *config_.ui_endpoint;
            auto listener = std::make_unique<tcp::acceptor>(accept_context_);
            listener->open(endpoint.protocol());
            listener->set_option(tcp::acceptor::reuse_address(true));
            listener->bind(endpoint);
            listener->listen();
            accept(*listener, ListenerKind::ui);
            listeners_.push_back(std::move(listener));
            std::ostringstream out;
            out << "UI " << endpoint;
            log_line(out.str());
        }
        schedule_ip_reload();
        schedule_auto_blacklist_prune();
        schedule_dos_prune();
    }

    void run() {
        auto work_guard = net::make_work_guard(work_context_);
        std::vector<std::thread> workers;
        workers.reserve(config_.dos.threads);
        struct ShutdownGuard {
            Server& self;
            decltype(work_guard)& guard;
            std::vector<std::thread>& threads;
            ~ShutdownGuard() {
                self.ip_list_timer_.cancel();
                self.auto_blacklist_timer_.cancel();
                self.dos_prune_timer_.cancel();
                for (auto& listener : self.listeners_) listener->close();
                guard.reset();
                self.work_context_.stop();
                for (auto& worker : threads)
                    if (worker.joinable()) worker.join();
                self.cgi_runner_.stop_and_join();
                Logger::instance().close();
            }
        } shutdown{*this, work_guard, workers};

        for (unsigned i = 0; i < config_.dos.threads; ++i) {
            workers.emplace_back([this] {
                for (;;) {
                    try {
                        work_context_.run();
                        break;
                    } catch (const std::exception& failure) {
                        log_line(std::string("Worker: ") + failure.what());
                    }
                }
            });
        }
        signals_.async_wait([this](boost::system::error_code ec, int) {
            if (!ec) accept_context_.stop();
        });
        accept_context_.run();
    }
};

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: beast-webserver CONFIG\n";
        return 2;
    }
    try {
        Config config;
        load_config(config, argv[1]);
        Server(config).run();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
