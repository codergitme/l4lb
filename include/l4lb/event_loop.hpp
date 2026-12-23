#pragma once

#include "l4lb/types.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace l4lb {

// Bitmask constants matching epoll events.
struct IoEvent {
    static constexpr uint32_t Read   = 0x001;  // EPOLLIN
    static constexpr uint32_t Write  = 0x004;  // EPOLLOUT
    static constexpr uint32_t Error  = 0x008;  // EPOLLERR
    static constexpr uint32_t HangUp = 0x010;  // EPOLLHUP
    static constexpr uint32_t RdHup  = 0x2000; // EPOLLRDHUP
    static constexpr uint32_t Edge   = (1U << 31); // EPOLLET
};

using IoCallback = std::function<void(int fd, uint32_t events)>;
using TimerCallback = std::function<void()>;
using PostCallback = std::function<void()>;

// Linux epoll edge-triggered reactor with periodic timer support and
// lock-free/eventfd cross-thread wakeup.
class EventLoop {
public:
    EventLoop();
    ~EventLoop();

    EventLoop(const EventLoop&) = delete;
    EventLoop& operator=(const EventLoop&) = delete;

    // Must be called before run(). Initializes epoll and eventfd descriptors.
    Result<void> init();

    // Register a file descriptor for edge-triggered (default) or level-triggered events.
    Result<void> add_fd(int fd, uint32_t events, IoCallback cb);

    // Modify the event mask for an already-registered fd.
    Result<void> mod_fd(int fd, uint32_t events);

    // Remove a file descriptor from epoll (does not close the fd).
    void remove_fd(int fd);

    // Register a periodic timer callback executed on the event loop thread.
    // Returns a timer id that can be passed to cancel_timer().
    uint64_t add_periodic_timer(Milliseconds interval, TimerCallback cb);

    // Cancel a previously registered timer.
    void cancel_timer(uint64_t timer_id);

    // Schedule a callback to run on the event loop thread and wake it up via eventfd.
    // Safe to call from any thread.
    void post(PostCallback cb);

    // Wake up the loop from another thread without posting work.
    void wakeup();

    // Run the event loop until stop() is called.
    void run();

    // Request the loop to exit after the current iteration (thread-safe).
    void stop();

    [[nodiscard]] bool running() const noexcept {
        return running_.load(std::memory_order_acquire);
    }

    // Utility: set O_NONBLOCK and FD_CLOEXEC on a file descriptor.
    static Result<void> set_nonblocking(int fd);

private:
    struct FdEntry {
        uint32_t events = 0;
        IoCallback cb;
    };

    struct TimerEntry {
        uint64_t id = 0;
        Milliseconds interval{1000};
        TimePoint next_fire{};
        TimerCallback cb;
    };

    void drain_wakeup();
    void run_pending_posts();
    void fire_due_timers(TimePoint now);
    int compute_poll_timeout_ms(TimePoint now) const;

    int epoll_fd_ = -1;
    int wakeup_fd_ = -1;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};

    std::unordered_map<int, FdEntry> fds_;
    // Deferred callback deletions to avoid destroying std::function while executing it.
    std::vector<IoCallback> retired_cbs_;

    uint64_t next_timer_id_ = 1;
    std::vector<TimerEntry> timers_;

    std::mutex post_mu_;
    std::vector<PostCallback> pending_posts_;
};

}  // namespace l4lb
