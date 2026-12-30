#include "../native/guard_process_core.h"
#include <iostream>

using namespace guard_process;
static int failures = 0, total = 0;
#define EXPECT(x) do { ++total; if (!(x)) { ++failures; std::cerr << __LINE__ << ": " #x "\n"; } } while (0)

static Sample make(int kill, int sched, int prio, int clock, int pidfd, int tgkill) {
    Sample s; s.kill1 = s.kill2 = kill; s.sched1 = s.sched2 = sched; s.prio1 = s.prio2 = prio;
    s.clock1 = s.clock2 = clock; s.pidfd = pidfd; s.tgkill = tgkill; return s;
}

int main() {
    const Sample process = make(EPERM, EACCES, 0, 0, 0, EPERM), missing = make(ESRCH, ESRCH, ESRCH, EINVAL, ESRCH, ESRCH);
    EXPECT(conflicts(process) == 0); EXPECT(conflicts(missing) == 0);
    // Non-leader threads: EINVAL (5.x), ENOENT (new kernels), and a kernel that answers ESRCH.
    for (int e : {EINVAL, ENOENT}) EXPECT(conflicts(make(EPERM, EACCES, 0, EINVAL, e, ESRCH)) == 0);
    EXPECT(conflicts(make(0, 0, 0, EINVAL, ESRCH, ESRCH)) == Unproven);
    // pidfd hidden, leader proven by the clock or by tgkill.
    EXPECT(conflicts(make(EPERM, EACCES, 0, EINVAL, ESRCH, EPERM)) == PidfdKill);
    EXPECT(conflicts(make(0, 0, 0, 0, ESRCH, ESRCH)) == (PidfdKill | ClockKill));
    // kill hidden.
    EXPECT(conflicts(make(ESRCH, EACCES, ESRCH, EINVAL, ESRCH, ESRCH)) == SchedKill);
    EXPECT(conflicts(make(ESRCH, ESRCH, 0, EINVAL, ESRCH, ESRCH)) == SchedKill);
    EXPECT(conflicts(make(ESRCH, ESRCH, ESRCH, 0, ESRCH, ESRCH)) == ClockKill);
    EXPECT(conflicts(make(EPERM, EACCES, 0, 0, EINVAL, EPERM)) == ClockKill);
    // Blocked or failing interfaces never contribute.
    for (int e : {ENOSYS, EMFILE, EINTR}) {
        EXPECT(conflicts(make(EPERM, EACCES, 0, 0, e, EPERM)) == 0);
        EXPECT(conflicts(make(e, EACCES, 0, 0, 0, e)) == 0);
        EXPECT(conflicts(make(ESRCH, e, e, e, ESRCH, ESRCH)) == 0);
    }
    { // exit or birth between the bracketing queries
        Sample s = process; s.kill2 = s.sched2 = s.prio2 = s.pidfd = ESRCH; s.clock2 = EINVAL; EXPECT(conflicts(s) == 0);
        s = process; s.kill1 = s.sched1 = s.prio1 = ESRCH; s.clock1 = EINVAL; EXPECT(conflicts(s) == 0);
    }
    { // confirmation
        const int64_t s = 1000000000LL; Tracker t; using Seen = std::vector<std::pair<int, uint64_t>>;
        for (int i = 0; i < 4; ++i) t.round(Seen{{7, 100}}, 5 * s + i * s);
        EXPECT(!t.confirmed()); EXPECT(!t.settled());
        t.round(Seen{{7, 100}}, 8 * s + s / 2); EXPECT(!t.confirmed());            // too soon: not counted, not reset
        t.round(Seen{{7, 100}}, 9 * s); EXPECT(t.confirmed() == 1); EXPECT(t.confirmed(true) == 0);
        t.round(Seen{{7, 101}}, 10 * s); EXPECT(t.confirmed(true) == 1); EXPECT(t.settled(true));
        t.round(Seen{{7, 50}}, 11 * s); EXPECT(!t.confirmed());                    // CPU clock fell: PID reused
        t.round(Seen{}, 12 * s); EXPECT(t.tracks.empty());                         // one consistent round clears it
        t.round(Seen{{1, 0}, {2, 0}, {3, 0}, {4, 0}, {5, 0}}, 13 * s);
        EXPECT(t.tracks.size() == kMaxCandidates); EXPECT(t.overflow == 1);
        for (int i = 0; i < 4; ++i) t.round(Seen{{1, 0}}, 14 * s + i * s);
        EXPECT(t.confirmed() == 1);
        t.round(Seen{{1, 0}}, 40 * s); EXPECT(!t.confirmed());                     // gap above 10 s restarts
    }
    EXPECT(decide({false, true, true, 1, 0}) == State::Unsupported);
    EXPECT(decide({true, false, true, 1, 0}) == State::Limited);
    EXPECT(decide({true, true, false, 1, 0}) == State::Hit);
    EXPECT(decide({true, true, false, 0, 0}) == State::Limited);
    EXPECT(decide({true, true, true, 0, 1}) == State::Limited);
    EXPECT(decide({true, true, true, 0, 0}) == State::Clear);
    EXPECT(scanLimit(0) == 262144); EXPECT(scanLimit(32768) == 65536); EXPECT(scanLimit(4194304) == 262144);
    EXPECT(rangeCovered(32768, 65536, 100)); EXPECT(!rangeCovered(4194304, 262144, 100));
    EXPECT(rangeCovered(0, 262144, 32000)); EXPECT(!rangeCovered(0, 262144, 200000)); EXPECT(!rangeCovered(0, 262144, 0));
    EXPECT(persistentGap({-2, 1, 1, 2, 1, 1}) == 1); EXPECT(persistentGap({1, 1, 0, 1, 1, 1}) == 0);
    EXPECT(persistentGap({3, 9, 4, 1, 2}) == 0); EXPECT(persistentGap({9, 9}) == 0); EXPECT(persistentGap({}) == 0);
    EXPECT(gapSettled({1, 1, 0})); EXPECT(!gapSettled({0, 1})); EXPECT(gapSettled({1, 1, 1, 1, 1}));
    EXPECT(holder(process) == Holder::Live); EXPECT(holder(missing) == Holder::Gone);
    EXPECT(holder(make(EPERM, EACCES, 0, EINVAL, EINVAL, ESRCH)) == Holder::Reused);
    EXPECT(holder(make(ESRCH, EACCES, 0, EINVAL, ESRCH, ESRCH)) == Holder::Conflict);
    EXPECT(!hiddenHolder(1, 0, true)); EXPECT(!hiddenHolder(1, 1, false)); EXPECT(hiddenHolder(1, 1, true));
    std::cout << (total - failures) << "/" << total << " passed\n";
    return failures != 0;
}
