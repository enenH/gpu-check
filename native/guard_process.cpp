// Asks several kernel interfaces the same question, "does this PID exist?", and reports only
// contradictions that survive bracketing, thread exclusion and repeated confirmation.
// The only signal number ever passed to kill/tgkill is 0.
#include "guard_process_core.h"
#include <climits>
#include <cstdlib>
#include <fcntl.h>
#include <map>
#include <poll.h>
#include <pthread.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/vfs.h>
#include <sys/xattr.h>

using namespace guard_process;
using guard::Check;
using guard::Object;
using guard::Severity;

namespace {
constexpr int kHuge = 0x7FFFFFFF;
constexpr int kHugeClock = 0x0FFFFFFF;   // a clock id keeps 29 PID bits; kHuge would alias our own clock
constexpr int kRounds = 6, kMaxRounds = 14;
constexpr int64_t kRoundNs = 1200000000LL;
constexpr int64_t kDeadlineNs = 17000000000LL, kAbortNs = 21000000000LL;   // no new round / stop scanning
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

int code(long r) { return r >= 0 ? 0 : errno; }
int qKill(int pid) { return pid > 0 ? code(syscall(SYS_kill, pid, 0)) : EINVAL; }
int qTgkill(int pid) { return pid > 0 ? code(syscall(SYS_tgkill, pid, pid, 0)) : EINVAL; }
int qSched(int pid) { return code(syscall(SYS_sched_getscheduler, pid)); }
int qPrio(int pid) { return code(syscall(SYS_getpriority, PRIO_PROCESS, pid)); }
clockid_t cpuClock(int pid, unsigned type) { return clockid_t(int32_t((~uint32_t(pid) << 3) | type)); }
int qClock(int pid, uint64_t& ns, unsigned type = 2) {
    timespec t{}; const int e = code(syscall(SYS_clock_gettime, cpuClock(pid, type), &t));
    if (!e) ns = uint64_t(t.tv_sec) * 1000000000ULL + uint64_t(t.tv_nsec);
    return e;
}
int qPidfd(int pid) {
    const long fd = syscall(SYS_pidfd_open, pid, 0); const int e = code(fd);
    if (fd >= 0) close(int(fd));
    return e;
}
int qPath(const std::string& path) { struct statfs fs{}; return code(statfs(path.c_str(), &fs)); }

Sample sample(int pid) {
    Sample s; uint64_t ignored = 0;
    s.sched1 = qSched(pid); s.prio1 = qPrio(pid); s.kill1 = qKill(pid); s.clock1 = qClock(pid, ignored);
    s.pidfd = qPidfd(pid); s.tgkill = qTgkill(pid);
    s.clock2 = qClock(pid, s.cpuNs); s.kill2 = qKill(pid); s.prio2 = qPrio(pid); s.sched2 = qSched(pid);
    return s;
}
Object json(const Sample& s) {
    return Object().put("sched", s.sched1).put("prio", s.prio1).put("kill", s.kill1).put("clock", s.clock1)
        .put("pidfd", s.pidfd).put("tgkill", s.tgkill).put("clock2", s.clock2).put("kill2", s.kill2)
        .put("prio2", s.prio2).put("sched2", s.sched2);
}

// At most a third of one core. False once the time budget is gone.
const int64_t processStartNs = guard::nowNs();
bool throttle() {
    static int64_t last = 0;
    if (guard::nowNs() - processStartNs > kAbortNs) return false;
    const int64_t used = guard::nowNs(CLOCK_THREAD_CPUTIME_ID);
    if (used - last >= 2000000) { usleep(4000); last = guard::nowNs(CLOCK_THREAD_CPUTIME_ID); }
    return true;
}

// A second thread of ours: the live proof that a non-leader TID is not taken for a hidden process.
struct Worker {
    pthread_t thread{}; int stop[2]{-1, -1}, ready[2]{-1, -1}; int tid = 0; bool started = false;
    static void* run(void* arg) {
        auto& w = *static_cast<Worker*>(arg); const int id = int(syscall(SYS_gettid)); char c;
        if (write(w.ready[1], &id, sizeof id) != sizeof id) return nullptr;
        while (read(w.stop[0], &c, 1) < 0 && errno == EINTR) {}
        return nullptr;
    }
    Worker() {
        if (pipe2(stop, O_CLOEXEC) || pipe2(ready, O_CLOEXEC)) return;
        started = pthread_create(&thread, nullptr, run, this) == 0;
        if (started && read(ready[0], &tid, sizeof tid) != sizeof tid) tid = 0;
    }
    ~Worker() {
        if (stop[1] >= 0) close(stop[1]);
        if (started) pthread_join(thread, nullptr);
    }
};

struct Controls {
    Sample self, init, huge, thread;
    bool kill = false, pidfd = false, sched = false, clock = false, threadExcluded = false;
    explicit Controls(int tid) {
        self = sample(getpid()); init = sample(1); huge = sample(kHuge); thread = sample(tid);
        uint64_t ns = 0; huge.clock1 = huge.clock2 = qClock(kHugeClock, ns);
        kill = self.kill1 == 0 && absent(huge.kill1) && exists(init.kill1);
        pidfd = self.pidfd == 0 && absent(huge.pidfd) && init.pidfd == 0;
        sched = self.sched1 == 0 && self.prio1 == 0 && absent(huge.sched1) && absent(huge.prio1)
            && exists(init.sched1) && exists(init.prio1);
        clock = self.clock1 == 0 && init.clock1 == 0 && huge.clock1 == EINVAL;
        // The TID must be visible as a task, refused as a process, and must not be a candidate.
        threadExcluded = tid > 0 && thread.kill1 == 0 && thread.prio1 == 0 && thread.clock1 != 0
            && thread.pidfd != 0 && !leaderProven(thread) && !(conflicts(thread) & ~unsigned(Unproven));
    }
    Object json() const {
        return Object().put("self", ::json(self)).put("pid1", ::json(init)).put("impossiblePid", ::json(huge)).put("ownThread", ::json(thread))
            .put("killOk", kill).put("pidfdOk", pidfd).put("schedOk", sched).put("clockOk", clock).put("threadExcluded", threadExcluded);
    }
};

struct Scan {
    std::vector<std::pair<int, uint64_t>> pidfdKill, schedKill, clockKill;
    std::map<int, uint64_t> leaders;
    int visible = 0, maxSeen = 0, unproven = 0, gap = 0; int64_t endNs = 0; bool complete = true;
};
int taskCount() { struct sysinfo info{}; return syscall(SYS_sysinfo, &info) ? -1 : int(info.procs); }

// sched_getscheduler is asked only where kill says ESRCH: on live foreign PIDs every call would add
// an SELinux audit record.
Scan scan(int limit, const Controls& c) {
    Scan r; const int before = taskCount();
    for (int pid = 1; pid <= limit; ++pid) {
        if (!(pid & 63) && !throttle()) { r.complete = false; break; }
        Sample s; s.kill1 = s.kill2 = qKill(pid); s.clock1 = s.clock2 = qClock(pid, s.cpuNs);
        // Far above every PID seen so far (pid_max unknown) two interfaces are enough to find the end.
        const bool tail = pid > r.maxSeen + kMinRange / 2 && !exists(s.kill1) && s.clock1;
        if (!tail) s.prio1 = s.prio2 = qPrio(pid);
        if (!tail && absent(s.kill1)) s.sched1 = s.sched2 = qSched(pid);
        if (c.pidfd && (exists(s.kill1) || s.clock1 == 0)) s.pidfd = qPidfd(pid);
        if (!exists(s.kill1) && !exists(s.prio1) && s.clock1 && !exists(s.sched1)) continue;
        ++r.visible; r.maxSeen = pid;
        if (s.clock1 == 0) r.leaders[pid] = s.cpuNs;
        if (!conflicts(s)) continue;
        s = sample(pid);   // fully bracketed second look removes births and exits
        const unsigned kinds = conflicts(s);
        if (kinds & PidfdKill) r.pidfdKill.emplace_back(pid, s.cpuNs);
        if (kinds & SchedKill) r.schedKill.emplace_back(pid, s.cpuNs);
        if (kinds & ClockKill) r.clockKill.emplace_back(pid, s.cpuNs);
        if ((kinds & Unproven) && !absent(c.thread.pidfd)) ++r.unproven;
    }
    const int after = taskCount();
    r.gap = before < 0 || after < 0 ? INT_MIN : std::min(before, after) - r.visible;
    r.endNs = guard::nowNs();
    return r;
}

int procStat(int pid, struct stat& st) {
    return code(fstatat(AT_FDCWD, ("/proc/" + std::to_string(pid)).c_str(), &st, AT_SYMLINK_NOFOLLOW));
}
bool alive(int fd) { pollfd p{fd, POLLIN, 0}; return fd >= 0 && poll(&p, 1, 0) == 0; }

// The held pidfd stays live across the lookup, so ENOENT cannot come from an exit or PID reuse.
bool procHidden(int pid) {
    const int fd = int(syscall(SYS_pidfd_open, pid, 0)); struct stat st{};
    const bool hidden = alive(fd) && procStat(pid, st) == ENOENT && alive(fd);
    if (fd >= 0) close(fd);
    return hidden;
}

std::string firstLine(const std::string& path, int& error) {
    char b[160]; const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) { error = errno; return ""; }
    const ssize_t n = read(fd, b, sizeof b); error = n < 0 ? errno : 0; close(fd);
    std::string s(b, n > 0 ? size_t(n) : 0); return s.substr(0, s.find_first_of(std::string("\0\n", 2)));
}

// PID -> UID through named cgroup directories. statfs needs only path search permission, so it
// answers 0/ENOENT for apps without an SELinux denial per existing directory.
class UidMap {
    std::vector<std::pair<int, std::string>> dirs; bool built = false;
    void build() {
        built = true; const int base = int(getuid()) / 100000 * 100000;
        for (const char* root : {"/sys/fs/cgroup", "/sys/fs/cgroup/apps", "/sys/fs/cgroup/system"}) {
            const std::string prefix = std::string(root) + "/uid_";
            if (qPath(root) || qPath(prefix + std::to_string(kHuge)) != ENOENT) continue;
            // System, OEM and installed-app ranges in use; other UIDs stay "unknown" (-1).
            std::vector<std::pair<int, int>> ranges{{0, 2999}, {5000, 5999}, {10000, 12999}};
            if (base) ranges.emplace_back(base + 10000, base + 12999);
            for (const auto& range : ranges) {
                for (int uid = range.first; uid <= range.second; ++uid) {
                    if (!(uid & 63) && !throttle()) return;
                    if (qPath(prefix + std::to_string(uid)) == 0) dirs.emplace_back(uid, prefix + std::to_string(uid) + "/pid_");
                }
            }
        }
    }
public:
    size_t size() const { return dirs.size(); }
    int find(int pid) {
        if (!built) build();
        for (const auto& d : dirs) if (qPath(d.second + std::to_string(pid)) == 0) return d.first;
        return -1;
    }
};

Object identity(int pid, UidMap& uids) {
    Object o; uint64_t v = 0; struct stat st{}; char label[128]; timespec res{};
    const std::string dir = "/proc/" + std::to_string(pid);
    o.put("cgroupUid", uids.find(pid));
    const char* names[] = {"cpuTotalMs", "cpuUserMs", "cpuSchedMs"};
    for (unsigned t = 0; t < 3; ++t) if (!qClock(pid, v, t)) o.put(names[t], (unsigned long)(v / 1000000));
    o.put("clockGetres", code(syscall(SYS_clock_getres, cpuClock(pid, 2), &res)));
    o.put("getpgid", code(syscall(SYS_getpgid, pid))).put("getsid", code(syscall(SYS_getsid, pid)));
    const int e = procStat(pid, st); o.put("procErrno", e); if (!e) o.put("procUid", st.st_uid);
    const ssize_t n = lgetxattr(dir.c_str(), "security.selinux", label, sizeof label);
    o.put("labelErrno", code(n)); if (n > 0) o.put("label", std::string(label, strnlen(label, size_t(n))));
    int error = 0; const std::string cmd = firstLine(dir + "/cmdline", error);
    o.put("cmdlineErrno", error); if (!cmd.empty()) o.put("cmdline", cmd);
    return o;
}

std::string codes(const Sample& s) {
    const auto text = [](int c) { return c == 0 ? std::string("OK") : c == EPERM ? "EPERM" : c == ESRCH ? "ESRCH" : c == EACCES ? "EACCES"
        : c == EINVAL ? "EINVAL" : c == ENOENT ? "ENOENT" : c == ENOSYS ? "ENOSYS" : "errno" + std::to_string(c); };
    return "kill=" + text(s.kill1) + " pidfd=" + text(s.pidfd) + " sched=" + text(s.sched1) + " prio=" + text(s.prio1)
        + " clock=" + text(s.clock1) + " tgkill=" + text(s.tgkill);
}

struct Kgsl {
    std::string base; int rootErrno = ENOENT, underscore = 0, huge = 0, own = 0, ownThread = 0, global0 = 0, global1 = 0, subdirs = -1;
    bool present = false, negative = false;
    Kgsl(const char* path, int tid) : base(path) {
        rootErrno = qPath(base); present = rootErrno != ENOENT && rootErrno != ENOTDIR;
        if (!present) return;
        underscore = qPath(base + "/_"); huge = qPath(base + "/2147483647");
        own = qPath(at(getpid())); ownThread = qPath(at(tid)); global0 = qPath(at(0)); global1 = qPath(at(1));
        negative = underscore == ENOENT && huge == ENOENT && own == ENOENT && ownThread == ENOENT;
        struct stat st{}; if (!stat(base.c_str(), &st) && st.st_nlink >= 2) subdirs = int(st.st_nlink) - 2;
    }
    std::string at(int pid) const { return base + "/" + std::to_string(pid); }
    // 0..2 are the driver's own global/secure/LPAC tables, not processes.
    std::vector<int> holders(int limit) const {
        std::vector<int> out;
        for (int pid = 3; pid <= limit; ++pid) { if (!(pid & 63) && !throttle()) break; if (qPath(at(pid)) == 0) out.push_back(pid); }
        return out;
    }
    Object json() const {
        return Object().put("path", base).put("rootErrno", rootErrno).put("impossibleNameErrno", underscore).put("impossiblePidErrno", huge)
            .put("ownPidErrno", own).put("ownThreadErrno", ownThread).put("global0Errno", global0).put("global1Errno", global1)
            .put("subdirectories", subdirs).put("calibrated", negative);
    }
};

int readPidMax(int& error) {
    const std::string s = firstLine("/proc/sys/kernel/pid_max", error); const long v = strtol(s.c_str(), nullptr, 10);
    return !error && v >= 2 && v <= 4194304 ? int(v) : 0;
}
// Only in the initial PID namespace does sysinfo() count the same tasks we can address: inode
// 4026531836 (PROC_PID_INIT_INO), or no "pid" entry at all when the kernel lacks CONFIG_PID_NS.
bool initPidNamespace() {
    char b[64]; const ssize_t n = readlink("/proc/self/ns/pid", b, sizeof b);
    if (n > 0) return std::string(b, size_t(n)) == "pid:[4026531836]";
    return errno == ENOENT && readlink("/proc/self/ns/mnt", b, sizeof b) > 0;
}

void addCandidates(Check& c, const Tracker& t, UidMap& uids, bool needGrowth = false) {
    std::vector<std::string> rows;
    for (const Track& k : t.tracks) {
        const Sample s = sample(k.pid); const bool ok = k.confirmed() && (!needGrowth || k.growing());
        const Object id = identity(k.pid, uids);
        rows.push_back(Object().put("pid", k.pid).put("confirmed", ok).put("confirmations", k.count)
            .put("spanMs", (k.lastNs - k.firstNs) / 1000000).put("cpuGrowthUs", (unsigned long)((k.lastCpu - k.firstCpu) / 1000))
            .put("codes", json(s)).put("identity", id).str());
        if (ok) c.hits.emplace_back("PID " + std::to_string(k.pid), codes(s) + "；确认 " + std::to_string(k.count) + " 次；cgroup UID "
            + std::to_string(uids.find(k.pid)));
    }
    c.evidence.raw("candidates", guard::array(rows)).put("candidateOverflow", t.overflow);
}
std::string n(size_t v) { return std::to_string(v); }
}  // namespace

int main() {
    guard::installSigsys();
    const int64_t started = guard::nowNs();
    std::vector<Check> checks; Worker worker; UidMap uids;
    int pidMaxErrno = 0; const int pidMax = readPidMax(pidMaxErrno), limit = scanLimit(pidMax);
    const Controls first(worker.tid);
    const Kgsl pagetables("/sys/class/kgsl/kgsl/pagetables", worker.tid), kgslProc("/sys/class/kgsl/kgsl/proc", worker.tid);
    const Kgsl& kgsl = pagetables.negative || !kgslProc.negative ? pagetables : kgslProc;

    struct stat st{};
    const int procSelf = procStat(getpid(), st), procInit = procStat(1, st), procHuge = procStat(kHuge, st);
    const bool procVisible = first.pidfd && !procSelf && exists(procInit) && procHuge == ENOENT;

    Tracker pidfdKill, schedKill, clockKill, hiddenProc, goneHolder;
    std::vector<int> gaps, holders; std::map<int, uint64_t> firstLeaders, lastLeaders;
    int maxSeen = 0, roundLimit = limit, visible = 0, unproven = 0, rounds = 0; size_t procChecked = 0;
    int64_t firstEnd = 0, lastEnd = 0; bool truncated = false;
    for (; rounds < kMaxRounds; ++rounds) {
        const bool settled = pidfdKill.settled() && schedKill.settled() && clockKill.settled(true) && hiddenProc.settled()
            && goneHolder.settled() && gapSettled(gaps);
        if ((rounds >= kRounds && settled) || guard::nowNs() - started > kDeadlineNs) break;
        const int64_t begin = guard::nowNs();
        const Scan r = scan(roundLimit, first);
        if (!r.complete) { truncated = true; break; }
        maxSeen = std::max(maxSeen, r.maxSeen); visible = r.visible; unproven = r.unproven;
        if (r.gap != INT_MIN) gaps.push_back(r.gap);
        pidfdKill.round(r.pidfdKill, r.endNs); schedKill.round(r.schedKill, r.endNs); clockKill.round(r.clockKill, r.endNs);
        std::vector<std::pair<int, uint64_t>> hidden, gone;
        if (procVisible) {
            procChecked = r.leaders.size();
            for (const auto& p : r.leaders) if (procStat(p.first, st) == ENOENT && procHidden(p.first)) hidden.emplace_back(p.first, 0);
        }
        hiddenProc.round(hidden, guard::nowNs());
        if (!rounds) {
            firstLeaders = r.leaders; firstEnd = r.endNs;
            if (kgsl.negative) holders = kgsl.holders(std::min(limit, maxSeen + 8192));
        }
        // New PIDs are allocated upwards, so the next round may stop shortly above the highest one.
        roundLimit = std::min(limit, maxSeen + 8192);
        lastLeaders = r.leaders; lastEnd = r.endNs;
        for (int pid : holders) if (holder(sample(pid)) == Holder::Gone && qPath(kgsl.at(pid)) == 0) gone.emplace_back(pid, 0);
        goneHolder.round(gone, guard::nowNs());
        const int64_t rest = begin + kRoundNs - guard::nowNs();
        if (rest > 0 && rounds + 1 < kMaxRounds) usleep(useconds_t(rest / 1000));
    }
    const Controls last(worker.tid);
    const bool range = !truncated && rangeCovered(pidMax, limit, maxSeen), thread = first.threadExcluded && last.threadExcluded;
    const bool killOk = first.kill && last.kill;
    const int gap = persistentGap(gaps); const bool initNs = initPidNamespace(), countable = initNs && range && visible < 60000;
    const std::string scope = "PID 1–" + std::to_string(limit) + "，" + n(size_t(rounds)) + " 轮";
    const auto finish = [&](Check& c, const Basis& b, const std::string& clear, const std::string& hit, const char* blocked) {
        c.state = decide(b); c.severity = c.state == State::Hit ? Severity::High : Severity::Info;
        c.summary = c.state == State::Hit ? n(b.confirmed) + hit : c.state == State::Clear ? clear : c.state == State::Unsupported ? blocked
            : !b.controls ? "对照测试未通过，结果不作判断" : b.unresolved ? "有 " + n(b.unresolved) + " 个矛盾未达到确认条件"
            : "未发现矛盾，但无法确认 PID 范围已完整覆盖";
        checks.push_back(c);
    };

    {
        Check c; c.id = "process.pidfd_kill_conflict"; c.title = "pidfd 与零信号查询对照"; c.ref = "11 两种存在性查询对照";
        c.caveat = "线程编号和刚退出的进程会短暂不一致，已用线程组接口和 5 次复查排除";
        c.evidence.put("pidMax", pidMax).put("pidMaxErrno", pidMaxErrno).put("scanLimit", limit).put("highestPid", maxSeen)
            .put("rangeCovered", range).put("truncated", truncated).put("rounds", rounds).put("visibleTasks", visible).put("processes", lastLeaders.size())
            .put("unprovenThreads", unproven).put("ownThreadId", worker.tid).put("controls", first.json()).put("controlsAfterOk", killOk && last.pidfd && thread)
            .put("cpuMs", guard::nowNs(CLOCK_PROCESS_CPUTIME_ID) / 1000000);
        addCandidates(c, pidfdKill, uids);
        const size_t ok = pidfdKill.confirmed();
        finish(c, {first.self.pidfd == 0, first.pidfd && last.pidfd && killOk && thread, range, ok, pidfdKill.tracks.size() - ok + size_t(unproven)},
               scope + "，两种接口回答一致", " 个进程被 pidfd_open 否认，零信号却确认存在", "pidfd_open 不可用或被系统拦截");
    }
    {
        Check c; c.id = "process.sched_kill_conflict"; c.title = "调度查询与零信号对照"; c.ref = "11 四状态矛盾筛选";
        c.caveat = "目标恰好退出或编号被复用时会短暂不一致，已用前后两次查询和 5 次复查排除";
        c.evidence.put("rounds", rounds).put("controlsBeforeOk", first.kill && first.sched).put("controlsAfterOk", last.kill && last.sched);
        addCandidates(c, schedKill, uids);
        const size_t ok = schedKill.confirmed();
        finish(c, {first.self.sched1 == 0 && first.self.prio1 == 0, first.sched && last.sched && killOk && thread, range, ok, schedKill.tracks.size() - ok},
               scope + "，两类接口回答一致", " 个任务被零信号否认，调度接口却确认存在", "调度查询接口不可用或被系统拦截");
    }
    {
        Check c; c.id = "process.clock_kill_conflict"; c.title = "CPU 时钟与存在性查询对照"; c.ref = "11 进程 CPU 时间与身份画像";
        c.caveat = "只有 CPU 时间在复查期间继续增长的矛盾才算命中；休眠的隐藏进程只记为未确认";
        c.evidence.put("rounds", rounds).put("processes", lastLeaders.size()).put("controlsBeforeOk", first.kill && first.clock).put("controlsAfterOk", last.kill && last.clock);
        addCandidates(c, clockKill, uids, true);
        const size_t ok = clockKill.confirmed(true);
        finish(c, {first.self.clock1 == 0, first.clock && last.clock && killOk && thread, range, ok, clockKill.tracks.size() - ok},
               n(lastLeaders.size()) + " 个有 CPU 时钟的进程均能被其他接口确认", " 个进程 CPU 时间持续增长，却被其他接口否认存在", "进程 CPU 时钟不可用或被系统拦截");
    }
    {
        Check c; c.id = "process.kgsl_holders"; c.title = "显卡页表目录归属"; c.ref = "02 哪个进程在用显卡：KGSL 页表目录";
        c.caveat = "有界面的普通应用都会出现；进程退出后若句柄或显存仍被引用，目录也会残留";
        c.evidence.put("pagetables", pagetables.json()).put("proc", kgslProc.json());
        std::vector<std::string> rows; size_t live = 0, conflict = 0, reused = 0, gone = 0;
        for (int pid : holders) {
            if (qPath(kgsl.at(pid)) != 0) continue;   // exited or closed the GPU meanwhile
            const Sample s = sample(pid); const Holder h = holder(s); const int uid = uids.find(pid);
            live += h == Holder::Live; reused += h == Holder::Reused; gone += h == Holder::Gone;
            Object row; row.put("pid", pid).put("uid", uid).put("state", name(h)).put("codes", codes(s));
            const auto a = firstLeaders.find(pid), b = lastLeaders.find(pid);
            if (a != firstLeaders.end() && b != lastLeaders.end() && b->second >= a->second && lastEnd > firstEnd)
                row.put("cpuPercent", 100.0 * double(b->second - a->second) / double(lastEnd - firstEnd));
            if (rows.size() < 48) rows.push_back(row.str());
            const auto confirmed = [&](const Tracker& t, bool growth) { return std::any_of(t.tracks.begin(), t.tracks.end(), [&](const Track& k) {
                return k.pid == pid && k.confirmed() && (!growth || k.growing()); }); };
            const bool contradicted = h == Holder::Conflict && ((first.pidfd && confirmed(pidfdKill, false)) || confirmed(schedKill, false) || confirmed(clockKill, true));
            const bool unnamed = h == Holder::Gone && confirmed(goneHolder, false) && hiddenHolder(1, gap, countable);
            if (contradicted || unnamed) {
                ++conflict;
                c.hits.emplace_back("PID " + std::to_string(pid), codes(s) + "；持有显卡页表；cgroup UID " + std::to_string(uid));
            }
        }
        const size_t shown = live + reused + gone;
        c.evidence.put("holderCount", shown).put("live", live).put("threadReused", reused).put("allDenied", gone)
            .put("uidDirectories", uids.size()).raw("holders", guard::array(rows));
        if (!pagetables.present && !kgslProc.present) { c.state = State::Unsupported; c.summary = "本机没有 KGSL 显卡目录"; }
        else if (!kgsl.negative) { c.state = State::Unsupported; c.summary = "KGSL 目录被系统策略拦截，无法区分不存在与无权限"; }
        else if (conflict && killOk && thread) { c.state = State::Hit; c.severity = Severity::High; c.summary = n(conflict) + " 个持有显卡页表的进程被存在性接口否认"; }
        else if (!live) { c.state = State::Limited; c.summary = "没有查到存活的显卡进程，缺少正对照"; }
        else {
            c.state = State::Observed; c.summary = n(live) + " 个存活进程持有显卡页表";
            if (gone + reused) c.summary += "，另有 " + n(gone + reused) + " 个目录找不到对应进程（残留或隐藏，无法区分）";
        }
        checks.push_back(c);
    }
    {
        Check c; c.id = "process.proc_hidden"; c.title = "进程目录可见性"; c.ref = "11 进程 CPU 时间与身份画像";
        c.caveat = "系统默认对应用隐藏其他进程的目录，此时本项没有判断意义";
        c.evidence.put("ownErrno", procSelf).put("pid1Errno", procInit).put("impossiblePidErrno", procHuge).put("checked", procChecked);
        addCandidates(c, hiddenProc, uids);
        const size_t ok = hiddenProc.confirmed();
        finish(c, {procVisible, procVisible && last.pidfd && exists(procStat(1, st)), range, ok, hiddenProc.tracks.size() - ok},
               n(procChecked) + " 个存活进程的目录项均存在", " 个存活进程的 /proc 目录不存在",
               !first.pidfd ? "pidfd 不可用，无法绑定进程身份" : procInit == ENOENT ? "系统隐藏了所有外部进程目录（hidepid），无法对照" : "进程目录对照不成立");
    }
    {
        Check c; c.id = "process.task_count_gap"; c.title = "系统任务总数对账"; c.ref = "11 外部进程与其他应用";
        c.caveat = "进程频繁创建时单轮会有正负偏差；厂商内核的计数差异无法排除，因此不单独判定命中";
        std::vector<std::string> values; for (int g : gaps) values.push_back(std::to_string(g));
        c.evidence.put("initPidNamespace", initNs).put("rangeCovered", range).put("visibleTasks", visible).put("persistentGap", gap).raw("gapPerRound", guard::array(values));
        if (gaps.empty()) { c.state = State::Unsupported; c.summary = "sysinfo 不可用或被系统拦截"; }
        else if (!countable || gaps.size() < size_t(kConfirmations)) { c.state = State::Limited; c.summary = "命名空间、范围或轮数不满足对账条件"; }
        else if (gap) { c.state = State::Observed; c.summary = "内核计数连续 5 轮比可查询到的任务多，至少多 " + std::to_string(gap) + " 个"; }
        else { c.state = State::Clear; c.summary = "内核计数与逐个查询到的任务数没有持续差额"; }
        checks.push_back(c);
    }
    puts(guard::group("process", started, checks).c_str());
    return 0;
}
