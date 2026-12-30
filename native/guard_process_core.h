#pragma once
// Pure decision rules of guard_process.cpp; no system calls, so they run on the host.
//
// Kernel semantics relied on (kernel/pid.c, signal.c, sched, posix-cpu-timers.c, 5.3 .. 6.x):
//  - kill, sched_getscheduler and getpriority look up any TASK, so a non-leader TID "exists" for them.
//  - pidfd_open and the process CPU clock accept thread-group LEADERS only. For a non-leader TID the
//    clock gives EINVAL and pidfd_open gives EINVAL (ENOENT on new kernels); ESRCH means "no such pid".
//  - tgkill(p, p, 0) finds p only when p is the leader of group p: a second, independent leader test.
#include "guard_common.h"
#include <algorithm>

namespace guard_process {
using guard::State;

constexpr int kConfirmations = 5;
constexpr size_t kMaxCandidates = 4;
constexpr int64_t kMinGapNs = 1000000000LL, kMaxGapNs = 10000000000LL;
constexpr int kDefaultRange = 262144, kMinRange = 65536;

// 0 = success, otherwise errno. The first and last four queries bracket the others.
struct Sample {
    int sched1 = ENOSYS, prio1 = ENOSYS, kill1 = ENOSYS, clock1 = ENOSYS, pidfd = ENOSYS, tgkill = ENOSYS;
    int clock2 = ENOSYS, kill2 = ENOSYS, prio2 = ENOSYS, sched2 = ENOSYS;
    uint64_t cpuNs = 0;
};
inline bool exists(int code) { return code == 0 || code == EPERM || code == EACCES; }
inline bool absent(int code) { return code == ESRCH; }

enum Kind : unsigned { PidfdKill = 1, SchedKill = 2, ClockKill = 4, Unproven = 8 };

inline bool leaderProven(const Sample& s) { return (s.clock1 == 0 && s.clock2 == 0) || exists(s.tgkill); }

// Any code outside the known set (ENOSYS, EMFILE, ...) takes no part in a contradiction.
inline unsigned conflicts(const Sample& s) {
    const bool killYes = exists(s.kill1) && exists(s.kill2), killNo = absent(s.kill1) && absent(s.kill2);
    const bool clockYes = s.clock1 == 0 && s.clock2 == 0;
    unsigned kinds = 0;
    if (absent(s.pidfd) && killYes) kinds |= leaderProven(s) ? PidfdKill : Unproven;
    if (killNo && ((exists(s.sched1) && exists(s.sched2)) || (exists(s.prio1) && exists(s.prio2)))) kinds |= SchedKill;
    if (clockYes && (killNo || absent(s.pidfd) || s.pidfd == EINVAL || s.pidfd == ENOENT)) kinds |= ClockKill;
    return kinds;
}

struct Track {
    int pid = 0, count = 0;
    int64_t firstNs = 0, lastNs = 0;
    uint64_t firstCpu = 0, lastCpu = 0;
    void restart(int64_t now, uint64_t cpu) { count = 1; firstNs = lastNs = now; firstCpu = lastCpu = cpu; }
    // A falling CPU clock means the PID now belongs to another process.
    void observe(int64_t now, uint64_t cpu) {
        if (!count || now - lastNs > kMaxGapNs || cpu < lastCpu) { restart(now, cpu); return; }
        if (now - lastNs < kMinGapNs) return;
        ++count; lastNs = now; lastCpu = cpu;
    }
    bool confirmed() const { return count >= kConfirmations; }
    bool growing() const { return lastCpu > firstCpu; }
};
struct Tracker {
    std::vector<Track> tracks;
    size_t overflow = 0;
    void round(const std::vector<std::pair<int, uint64_t>>& seen, int64_t now) {
        tracks.erase(std::remove_if(tracks.begin(), tracks.end(), [&](const Track& t) {
            return std::none_of(seen.begin(), seen.end(), [&](const auto& s) { return s.first == t.pid; });
        }), tracks.end());
        overflow = 0;
        for (const auto& s : seen) {
            auto it = std::find_if(tracks.begin(), tracks.end(), [&](const Track& t) { return t.pid == s.first; });
            if (it == tracks.end()) {
                if (tracks.size() >= kMaxCandidates) { ++overflow; continue; }
                tracks.push_back(Track{}); it = tracks.end() - 1; it->pid = s.first;
            }
            it->observe(now, s.second);
        }
    }
    size_t confirmed(bool needGrowth = false) const {
        return size_t(std::count_if(tracks.begin(), tracks.end(), [&](const Track& t) {
            return t.confirmed() && (!needGrowth || t.growing()); }));
    }
    bool settled(bool needGrowth = false) const { return confirmed(needGrowth) == tracks.size(); }
};

struct Basis { bool supported = false, controls = false, range = false; size_t confirmed = 0, unresolved = 0; };
inline State decide(const Basis& b) {
    if (!b.supported) return State::Unsupported;
    if (!b.controls) return State::Limited;
    if (b.confirmed) return State::Hit;
    return b.range && !b.unresolved ? State::Clear : State::Limited;
}

// pid_max is unreadable for apps. PIDs are handed out cyclically, so a scan whose upper half is
// empty has covered the whole space.
inline int scanLimit(int pidMax) { return pidMax <= 0 ? kDefaultRange : std::min(std::max(pidMax, kMinRange), kDefaultRange); }
inline bool rangeCovered(int pidMax, int limit, int maxSeen) {
    return pidMax > 0 ? limit >= pidMax : maxSeen > 0 && maxSeen < limit / 2;
}

// sysinfo().procs counts every task in the system. Scans race with births and deaths in both
// directions, so only a gap that stays positive and steady (+-1) for five rounds in a row counts.
inline int persistentGap(const std::vector<int>& gaps) {
    int best = 0;
    for (size_t i = 0; i + size_t(kConfirmations) <= gaps.size(); ++i) {
        const auto range = std::minmax_element(gaps.begin() + long(i), gaps.begin() + long(i) + kConfirmations);
        if (*range.first > best && *range.second - *range.first <= 1) best = *range.first;
    }
    return best;
}
inline bool gapSettled(const std::vector<int>& gaps) { return gaps.empty() || gaps.back() <= 0 || persistentGap(gaps) > 0; }

// A GPU directory outlives its process while another process holds its descriptor or memory, and its
// number may then be reused by an unrelated thread. Neither case is a contradiction by itself.
enum class Holder { Live, Conflict, Reused, Gone, Unknown };
inline Holder holder(const Sample& s) {
    if (conflicts(s) & (PidfdKill | SchedKill | ClockKill)) return Holder::Conflict;
    if (leaderProven(s)) return Holder::Live;
    if (exists(s.kill1) && exists(s.kill2)) return Holder::Reused;
    if (absent(s.kill1) && absent(s.kill2) && !exists(s.sched1) && !exists(s.prio1) && s.clock1 != 0 && s.pidfd != 0) return Holder::Gone;
    return Holder::Unknown;
}
inline const char* name(Holder h) {
    switch (h) {
        case Holder::Live: return "live"; case Holder::Conflict: return "conflict"; case Holder::Reused: return "thread_reused";
        case Holder::Gone: return "all_denied"; default: return "unknown";
    }
}
// All-denied holders count only together with a task the kernel counts but no interface can name.
inline bool hiddenHolder(size_t confirmedGone, int gap, bool accountingValid) { return confirmedGone > 0 && gap > 0 && accountingValid; }
}  // namespace guard_process
