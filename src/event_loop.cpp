#include "l4lb/event_loop.hpp"

#include "l4lb/logger.hpp"

#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

namespace l4lb {

namespace {

// Ensure our IoEvent constants match Linux epoll definitions at compile time.
static_assert(IoEvent::Read == EPOLLIN);
static_assert(IoEvent::Write == EPOLLOUT);
static_assert(IoEvent::Error == EPOLLERR);
static_assert(IoEvent::HangUp == EPOLLHUP);
static_assert(IoEvent::RdHup == EPOLLRDHUP);
static_assert(IoEvent::Edge == EPOLLET);

}  // namespace

EventLoop::EventLoop() = default;

EventLoop::~EventLoop() {
    if (wakeup_fd_ >= 0) {
        ::close(wakeup_fd_);
        wakeup_fd_ = -1;
    }
    if (epoll_fd_ >= 0) {
        ::close(epoll_fd_);
        epoll_fd_ = -1;
    }
}

Result<void> EventLoop::set_nonblocking(int fd) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return Error("fcntl(F_GETFL) failed: " + std::string(std::strerror(errno)), errno);
    }
    if (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return Error("fcntl(F_SETFL, O_NONBLOCK) failed: " + std::string(std::strerror(errno)), errno);
    }

    int fd_flags = ::fcntl(fd, F_GETFD, 0);
    if (fd_flags >= 0) {
        ::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);
    }
    return {};
}

Result<void> EventLoop::init() {
    if (epoll_fd_ >= 0) {
        return {};
    }

    epoll_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd_ < 0) {
        return Error("epoll_create1 failed: " + std::string(std::strerror(errno)), errno);
    }

    wakeup_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wakeup_fd_ < 0) {
        int err = errno;
        ::close(epoll_fd_);
        epoll_fd_ = -1;
        return Error("eventfd failed: " + std::string(std::strerror(err)), err);
    }

    epoll_event ev{};
    ev.events = EPOLLIN | EPOLLET;
    ev.data.fd = wakeup_fd_;
    if (::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, wakeup_fd_, &ev) < 0) {
        int err = errno;
        ::close(wakeup_fd_);
        wakeup_fd_ = -1;
        ::close(epoll_fd_);
        epoll_fd_ = -1;
        return Error("epoll_ctl(ADD wakeup_fd) failed: " + std::string(std::strerror(err)), err);
    }

    return {};
}

Result<void> EventLoop::add_fd(int fd, uint32_t events, IoCallback cb) {
    if (epoll_fd_ < 0) {
        return Error("EventLoop not initialized");
    }
    if (fd < 0) {
        return Error("Invalid file descriptor");
    }

    epoll_event ev{};
    ev.events = events;
    ev.data.fd = fd;
    if (::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev) < 0) {
        return Error("epoll_ctl(ADD) failed: " + std::string(std::strerror(errno)), errno);
    }

    fds_[fd] = FdEntry{events, std::move(cb)};
    return {};
}

Result<void> EventLoop::mod_fd(int fd, uint32_t events) {
    if (epoll_fd_ < 0) {
        return Error("EventLoop not initialized");
    }
    auto it = fds_.find(fd);
    if (it == fds_.end()) {
        return Error("fd not registered in EventLoop");
    }
    if (it->second.events == events) {
        return {};
    }

    epoll_event ev{};
    ev.events = events;
    ev.data.fd = fd;
    if (::epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, fd, &ev) < 0) {
        return Error("epoll_ctl(MOD) failed: " + std::string(std::strerror(errno)), errno);
    }

    it->second.events = events;
    return {};
}

void EventLoop::remove_fd(int fd) {
    if (epoll_fd_ < 0 || fd < 0) {
        return;
    }
    auto it = fds_.find(fd);
    if (it == fds_.end()) {
        return;
    }
    ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr);
    retired_cbs_.push_back(std::move(it->second.cb));
    fds_.erase(it);
}

uint64_t EventLoop::add_periodic_timer(Milliseconds interval, TimerCallback cb) {
    if (interval.count() < 1) {
        interval = Milliseconds(1);
    }
    uint64_t id = next_timer_id_++;
    TimerEntry entry;
    entry.id = id;
    entry.interval = interval;
    entry.next_fire = SteadyClock::now() + interval;
    entry.cb = std::move(cb);
    timers_.push_back(std::move(entry));
    return id;
}

void EventLoop::cancel_timer(uint64_t timer_id) {
    auto it = std::remove_if(timers_.begin(), timers_.end(),
                             [timer_id](const TimerEntry& t) { return t.id == timer_id; });
    timers_.erase(it, timers_.end());
}

void EventLoop::post(PostCallback cb) {
    {
        std::lock_guard<std::mutex> lock(post_mu_);
        pending_posts_.push_back(std::move(cb));
    }
    wakeup();
}

void EventLoop::wakeup() {
    if (wakeup_fd_ < 0) {
        return;
    }
    uint64_t one = 1;
    ssize_t n = ::write(wakeup_fd_, &one, sizeof(one));
    (void)n;
}

void EventLoop::drain_wakeup() {
    uint64_t val = 0;
    while (true) {
        ssize_t n = ::read(wakeup_fd_, &val, sizeof(val));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
    }
}

void EventLoop::run_pending_posts() {
    std::vector<PostCallback> batch;
    {
        std::lock_guard<std::mutex> lock(post_mu_);
        if (pending_posts_.empty()) {
            return;
        }
        batch.swap(pending_posts_);
    }
    for (auto& cb : batch) {
        if (cb) {
            cb();
        }
    }
}

void EventLoop::fire_due_timers(TimePoint now) {
    if (timers_.empty()) {
        return;
    }
    std::vector<TimerCallback> due;
    for (auto& t : timers_) {
        if (now >= t.next_fire) {
            due.push_back(t.cb);
            t.next_fire = now + t.interval;
        }
    }
    for (auto& cb : due) {
        if (cb) {
            cb();
        }
    }
}

int EventLoop::compute_poll_timeout_ms(TimePoint now) const {
    if (stop_requested_.load(std::memory_order_acquire)) {
        return 0;
    }
    if (timers_.empty()) {
        return 250;
    }
    auto min_delta = Milliseconds(1000);
    for (const auto& t : timers_) {
        if (t.next_fire <= now) {
            return 0;
        }
        auto delta = std::chrono::duration_cast<Milliseconds>(t.next_fire - now);
        if (delta < min_delta) {
            min_delta = delta;
        }
    }
    return static_cast<int>(std::clamp<int64_t>(min_delta.count(), 0, 1000));
}

void EventLoop::run() {
    if (epoll_fd_ < 0) {
        auto res = init();
        if (!res) {
            log_error("event_loop", res.error().message);
            return;
        }
    }

    stop_requested_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);

    std::vector<epoll_event> events(512);

    while (!stop_requested_.load(std::memory_order_acquire)) {
        run_pending_posts();
        fire_due_timers(SteadyClock::now());

        if (stop_requested_.load(std::memory_order_acquire)) {
            break;
        }

        int timeout_ms = compute_poll_timeout_ms(SteadyClock::now());
        int n = ::epoll_wait(epoll_fd_, events.data(), static_cast<int>(events.size()), timeout_ms);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_error("event_loop", "epoll_wait failed: " + std::string(std::strerror(errno)));
            break;
        }

        for (int i = 0; i < n; ++i) {
            int fd = events[static_cast<std::size_t>(i)].data.fd;
            uint32_t ev = events[static_cast<std::size_t>(i)].events;

            if (fd == wakeup_fd_) {
                drain_wakeup();
                continue;
            }

            auto it = fds_.find(fd);
            if (it == fds_.end()) {
                continue;
            }
            IoCallback cb = it->second.cb;
            if (cb) {
                cb(fd, ev);
            }
        }

        if (!retired_cbs_.empty()) {
            std::vector<IoCallback> to_destroy;
            to_destroy.swap(retired_cbs_);
        }

        if (n == static_cast<int>(events.size()) && events.size() < 8192) {
            events.resize(events.size() * 2);
        }
    }

    retired_cbs_.clear();
    running_.store(false, std::memory_order_release);
}

void EventLoop::stop() {
    stop_requested_.store(true, std::memory_order_release);
    wakeup();
}

}  // namespace l4lb
