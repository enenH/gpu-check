// Guard group "kernel": driver nodes, drop files, mounts and system-call behaviour, seen from an ordinary UID.
// Read-only by design: no pivot_root, reboot or mount, no KernelSU grant command, no KernelPatch key guessing.
#include "guard_common.h"
#include "guard_kernel_logic.h"
#include <climits>
#include <cmath>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <netinet/in.h>
#include <sched.h>
#include <set>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/utsname.h>

namespace {
using namespace guard_kernel;
using guard::Check; using guard::Object; using guard::Severity; using guard::State;
using std::string; using std::vector;

// ---- system-call plumbing ------------------------------------------------------------------------
struct Call { long ret; int err; bool trapped; };
template <class... A> Call sys(long nr, A... args) {
    guard::blockedSyscall = -1; errno = 0;
    const long r = syscall(nr, args...); const int e = errno;
    return {r, r == -1 ? e : 0, guard::blockedSyscall == nr};
}
const char* errName(int e) {                           // bionic has strerrorname_np only from API 35
    switch (e) {
        case 0: return "OK"; case EPERM: return "EPERM"; case ENOENT: return "ENOENT"; case EACCES: return "EACCES"; case EINVAL: return "EINVAL";
        case EFAULT: return "EFAULT"; case ENOSYS: return "ENOSYS"; case ENOTDIR: return "ENOTDIR"; case ESRCH: return "ESRCH"; case EBADF: return "EBADF";
        case EAGAIN: return "EAGAIN"; case EIO: return "EIO"; case EROFS: return "EROFS"; case EEXIST: return "EEXIST"; case EAFNOSUPPORT: return "EAFNOSUPPORT";
        default: { static char b[24]; snprintf(b, sizeof b, "errno %d", e); return b; }
    }
}
string callText(const Call& c) {
    return c.trapped ? "SECCOMP" : c.ret == -1 ? errName(c.err) : "ret=" + std::to_string(c.ret);
}
struct Text { string value; int err = 0; };
Text readText(const char* path, size_t limit = 1 << 16) {
    Text t; int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) { t.err = errno; return t; }
    char b[8192]; ssize_t n;
    while (t.value.size() < limit && (n = read(fd, b, sizeof b)) != 0) {
        if (n < 0) { if (errno == EINTR) continue; t.err = errno; break; }
        t.value.append(b, size_t(n));
    }
    close(fd); return t;
}
vector<string> lines(const string& s) {
    vector<string> v; size_t i = 0;
    while (i < s.size()) { size_t e = s.find('\n', i); if (e == string::npos) e = s.size(); v.push_back(s.substr(i, e - i)); i = e + 1; }
    return v;
}
string clip(const string& s, size_t n) { return s.size() <= n ? s : s.substr(0, n) + "…"; }
string jsonList(const vector<string>& v, size_t limit) {
    vector<string> out; for (const auto& s : v) { if (out.size() == limit) break; out.push_back(guard::quote(clip(s, 120))); }
    return guard::array(out);
}
uint64_t seed() {
    static uint64_t x = uint64_t(guard::nowNs()) ^ (uint64_t(getpid()) << 40) ^ 0x9e3779b97f4a7c15ULL;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x;
}
string randomName() { char b[24]; snprintf(b, sizeof b, "zq%013llx", static_cast<unsigned long long>(seed() >> 12)); return b; }
string when(time_t t) { tm v{}; char b[32]; localtime_r(&t, &v); strftime(b, sizeof b, "%Y-%m-%d %H:%M", &v); return b; }

struct Listing { std::map<string, uint64_t> names; int err = 0; };
Listing listDir(const string& path, size_t limit = 20000) {
    Listing l; int fd = int(syscall(__NR_openat, AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (fd < 0) { l.err = errno; return l; }
    alignas(8) char b[16384]; long n;
    while (l.names.size() < limit && (n = syscall(__NR_getdents64, fd, b, sizeof b)) != 0) {
        if (n < 0) { l.err = errno; break; }
        for (long p = 0; p < n;) {
            auto* e = reinterpret_cast<dirent64*>(b + p); p += e->d_reclen;
            if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) l.names[e->d_name] = e->d_ino;
        }
    }
    close(fd); return l;
}

// ---- path presence -------------------------------------------------------------------------------
int accessErr(const string& p) { Call c = sys(__NR_faccessat, AT_FDCWD, p.c_str(), F_OK); return c.trapped ? ENOSYS : c.err; }
int lstatErr(const string& p, struct stat* st = nullptr) {
    struct stat tmp {}; Call c = sys(__NR_newfstatat, AT_FDCWD, p.c_str(), st ? st : &tmp, AT_SYMLINK_NOFOLLOW);
    return c.trapped ? ENOSYS : c.err;
}
// A known entry per directory: without it ENOENT proves nothing (e.g. app data isolation hides /data/data/*).
const std::map<string, string> kPositive = {
    {"/dev", "/dev/null"}, {"/sys/module", "/sys/module/kernel"}, {"/data/data", "/data/data/android"}, {"/data", "/data/system"},
    {"/data/system", "/data/system/users"}, {"/data/local", "/data/local/tmp"}, {"/sdcard", "/sdcard/Android"},
    {"/storage/emulated/0", "/storage/emulated/0/Android"}, {"/system/bin", "/system/bin/sh"}, {"/system/xbin", "/system"}};
class Prober {
public:
    struct Result { Presence presence; bool viewsDiffer; int access, lstat; };
    Result probe(const string& path) {
        const string dir = parentOf(path), name = baseOf(path);
        auto dot = name.rfind('.'); const string ext = dot != string::npos && dot > 0 ? name.substr(dot) : "";
        const Control& c = control(dir, ext);
        Result r{}; r.access = accessErr(path); r.lstat = lstatErr(path);
        const Presence a = judge(r.access, c.access, c.positive), l = judge(r.lstat, c.lstat, c.positive);
        const auto found = [](Presence p) { return p == Presence::Present || p == Presence::PresentDenied; };
        r.viewsDiffer = (found(a) && r.lstat == ENOENT) || (found(l) && r.access == ENOENT);
        // lstat of an existing node may be denied by SELinux while access(F_OK) succeeds, so access leads.
        r.presence = found(a) ? a : found(l) ? l : a;
        return r;
    }
private:
    struct Control { int access, lstat, positive; };
    const Control& control(const string& dir, const string& ext) {
        auto it = cache.find(dir + ext); if (it != cache.end()) return it->second;
        const string sibling = dir + "/" + randomName() + ext; auto p = kPositive.find(dir);
        int positive = accessErr(p == kPositive.end() ? dir : p->second);
        // The directory itself does not exist: nothing below it can, provided the grandparent is searchable.
        if (positive == ENOENT && p == kPositive.end()) positive = 0;
        return cache[dir + ext] = Control{accessErr(sibling), lstatErr(sibling), positive};
    }
    std::map<string, Control> cache;
};
Prober prober;

struct Path { const char* family; const char* path; Severity severity; };
struct PathScan { size_t total = 0, present = 0, absent = 0; vector<string> undecided; };
int rank(Severity s) { return s == Severity::High ? 3 : s == Severity::Medium ? 2 : s == Severity::Low ? 1 : 0; }
void raise(Severity& to, Severity s) { if (rank(s) > rank(to)) to = s; }

bool scan(Check& c, PathScan& s, const string& family, const string& path, Severity severity) {
    ++s.total; const auto r = prober.probe(path);
    if (r.presence == Presence::Absent) { ++s.absent; return false; }
    if (r.presence == Presence::Undecided) { s.undecided.push_back(path); return false; }
    ++s.present; string detail = r.presence == Presence::PresentDenied ? "存在，无权访问" : "存在";
    struct stat st {};
    if (lstatErr(path, &st) == 0) {
        detail += S_ISDIR(st.st_mode) ? "，目录" : S_ISCHR(st.st_mode) ? "，字符设备" : S_ISLNK(st.st_mode) ? "，链接" : "，" + std::to_string(st.st_size) + " 字节";
        detail += "，修改于 " + when(st.st_mtime);
        // Shared storage reports MediaProvider as the owner of every file.
        if (!starts(path, "/sdcard/") && !starts(path, "/storage/")) detail += "，UID " + std::to_string(st.st_uid);
    }
    if (r.viewsDiffer) detail += "，access 与 lstat 结果矛盾";
    c.hits.push_back({family + " " + path, detail}); raise(c.severity, severity);
    return true;
}
// INFO-only findings are facts, not hits.
void conclude(Check& c, const PathScan& s, const string& what) {
    c.evidence.put("checked", s.total).put("present", s.present).put("absent", s.absent)
            .put("undecidedCount", s.undecided.size()).raw("undecided", jsonList(s.undecided, 12));
    const string tail = s.undecided.empty() ? "" : "，另有 " + std::to_string(s.undecided.size()) + " 条无法判定";
    if (!c.hits.empty()) {
        c.state = c.severity == Severity::Info ? State::Observed : State::Hit;
        c.summary = "发现 " + std::to_string(s.present) + " 条" + what + tail;
    } else if (s.absent == 0) { c.state = State::Unsupported; c.summary = "全部路径都无法判定，本进程看不到这些目录"; }
    else { c.state = s.undecided.empty() ? State::Clear : State::Limited; c.summary = std::to_string(s.absent) + " 条路径不存在" + tail; }
}
Check make(const char* id, const char* title, const char* ref, const char* caveat) {
    Check c; c.id = string("kernel.") + id; c.title = title; c.ref = ref; c.caveat = caveat; return c;
}

const auto H = Severity::High, M = Severity::Medium, L = Severity::Low, I = Severity::Info;
// Report chapter 16, one family per line. Short dictionary words and codenames are LOW on their own.
const Path kDrivers[] = {
    {"rwProcMem37", "/dev/rwProcMem37", H}, {"rwProcMem37", "/sys/module/rwProcMem37", H},
    {"rwProcMem33", "/dev/rwProcMem33", H}, {"rwProcMem33", "/sys/module/rwProcMem33", H},
    {"rwProcMem", "/dev/rwProcMem", H}, {"rwProcMem", "/sys/module/rwProcMem", H},
    {"WANBAI", "/dev/WANBAI", H}, {"WANBAI", "/sys/module/perfMast", M},
    {"CheckMe", "/dev/CheckMe", M}, {"CheckMe", "/sys/module/csj", L},
    {"dream", "/dev/dream", L}, {"dream", "/sys/module/ace", L}, {"dream", "/sys/module/xmh", L}, {"dream", "/sys/module/wanbai", H},
    {"wanbai", "/dev/wanbai", H}, {"wanbai", "/sys/module/qaq", M}, {"wanbai", "/dev/ascbei", M}, {"wanbai", "/sys/module/あ", H},
    {"wanbai", "/dev/&&&&&&", H}, {"wanbai", "/sys/module/lot", L}, {"wanbai", "/dev/$$$&&&", H}, {"wanbai", "/sys/module/$&$", H},
    {"beer", "/dev/beer", L}, {"beer", "/dev/rpm", L}, {"beer", "/sys/module/rpm", L},
    {"lxmem", "/dev/lxmem", H}, {"lxmem", "/dev/LX", M},
    {"milknh", "/dev/milknh", H}, {"milknh", "/dev/missnh", H},
    {"love2", "/dev/love2", M}, {"love2", "/dev/liqing", M}, {"love2", "/dev/777radar", H},
    {"!):", "/dev/!):!):", H}, {"!):", "/sys/module/!):", H},
    {"socket_name", "/sys/kernel/socket/device_name", M},
    {"dream_module", "/sys/module/dream", L},
    {"GdjKgk", "/dev/GdjKgk", H}, {"GdjKgk", "/sys/module/Lnx", M},
    {"sbmiss", "/dev/sbmiss", H}, {"scarecrow", "/sys/module/scarecrow", M}, {"afan", "/dev/afan", M},
    {"Mendacity", "/dev/Mendacity", H}, {"Mendacity", "/dev/Mendac1ty", H}, {"Mendacity", "/dev/stbz", M},
    {"cd:", "/dev/cd:", M}, {"XIHHYUE", "/dev/XIHHYUE", H}, {"hot", "/dev/hot", L},
    {"wnamby", "/dev/wnamby", H}, {"wnamby", "/sys/module/inal", M},
    {"!jdH7u", "/dev/!jdH7u", H}, {"!jdH7u", "/dev/!2HCgj", H}, {"!jdH7u", "/dev/kfG!Hc", H}, {"!jdH7u", "/dev/vhGk!5", H},
    {"emem", "/dev/emem", L}, {"hack", "/sys/module/hack", M}, {"paradise", "/sys/module/paradise", L},
    {"example", "/sys/module/example", L}};
const Path kArtifacts[] = {
    // A private parent directory answers EACCES for every child, so it is probed as well.
    {"自瞄配置", "/data/local/Hyacinth/MoveAim.json", H}, {"自瞄配置", "/data/local/Hyacinth", M}, {"自瞄配置", "/sdcard/52_三角洲行动.cfg", H},
    {"外挂数据", "/data/DFMSaveNum.bin", H}, {"外挂数据", "/data/DFMConfig", H},
    {"内存转储", "/data/local/tmp/w8_live.bin", M}, {"内存转储", "/data/local/tmp/ttd_regs.bin", M},
    {"内存转储", "/data/local/tmp/ttd_result.json.pages.bin", M},
    {"外挂数据", "/data/local/tmp/Config.b", M}, {"通用名称", "/data/local/tmp/devicedata", L}, {"通用名称", "/data/local/tmp/logindata", L},
    {"伪装目录", "/data/data/com.linux.permissionmanager", M}, {"伪装目录", "/data/system/neamsh_wnk_lien", H},
    {"伪装目录", "/data/system/Ormod", M}, {"通用名称", "/storage/emulated/0/Android/data/demo", L},
    {"伪装目录", "/storage/emulated/0/Android/data/com.tencent.infinity/files", M},
    {"伪装目录", "/storage/emulated/0/Android/data/com.tencent.infinity", L}, {"伪装目录", "/sdcard/.oukdtft", M},
    {"通用名称", "/storage/emulated/0/.out", L}, {"驱动文件", "/sdcard/xddkm", M},
    {"驱动文件", "/data/BBVV", M}, {"驱动文件", "/data/local/tmp/BBVV", M}, {"驱动文件", "/data/system/Ladsjw_dhf_ons64", H},
    {"伪装目录", "/storage/emulated/0/Android/data/com.deepseek.chat.ji", M},
    {"卡密文件", "/sdcard/km.txt", L}, {"卡密文件", "/data/local/tmp/km.txt", L},
    {"驱动文件", "/data/local/tmp/encrypt_binary", M}, {"驱动文件", "/sdcard/decrypt_ffman", M},
    {"驱动文件", "/sdcard/encrypt_binary", M}, {"驱动文件", "/sdcard/encrypt_driver", M}, {"驱动文件", "/data/local/tmp/dao.ko", H},
    {"Hook 数据", "/data/system/data_hook_address.txt", H}, {"通用名称", "/data/local/tmp/Mac_File", L}};
const Path kDebugTools[] = {
    {"Android Studio", "/data/local/tmp/.studio", L}, {"LLDB", "/data/local/tmp/start_lldb_server.sh", L},
    {"Shizuku", "/data/local/tmp/shizuku_starter", L}, {"PerfDog", "/data/local/tmp/PerfDogServer", L},
    {"Brevent", "/data/local/tmp/brevent", L}};
const Path kRoot[] = {
    {"APatch", "/data/adb/ap/bin/apd", H}, {"APatch", "/data/adb/apd", H}, {"KernelSU", "/data/adb/ksu/bin/ksud", H},
    {"SukiSU", "/data/adb/ksu/bin/sulogd", H}, {"KernelSU", "/data/adb/ksud", H}, {"Magisk", "/data/adb/magisk/magisk", H},
    {"Magisk", "/debug_ramdisk/magisk", H}, {"Magisk", "/sbin/magisk", H}, {"Magisk", "/system/bin/magisk", H},
    {"su", "/sbin/su", M}, {"su", "/system/bin/su", M}, {"su", "/system/xbin/su", M}, {"Magisk", "/debug_ramdisk/pts/0", M}};

Check driverNodes() {
    Check c = make("driver_nodes", "外挂驱动节点与模块名", "16 外挂驱动与内核模块名",
                   "名单来自分析样本，短名称可能与厂商驱动重名；驱动改名后查不到。");
    PathScan s; std::map<string, int> families;
    for (const auto& d : kDrivers) if (scan(c, s, d.family, d.path, d.severity)) ++families[d.family];
    for (int i = 0; i < 100; ++i) {
        char p[48]; snprintf(p, sizeof p, "/sys/module/module_%02d", i); if (scan(c, s, "编号模块", p, M)) ++families["编号模块"];
        if (i < 10) { snprintf(p, sizeof p, "/sys/module/module_%d", i); if (scan(c, s, "编号模块", p, M)) ++families["编号模块"]; }
    }
    // Two traces of one driver corroborate each other: LOW -> MEDIUM -> HIGH.
    for (const auto& f : families) if (f.second > 1 && c.severity != H) { c.severity = c.severity == L ? M : H; break; }
    conclude(c, s, "名单内的驱动痕迹");
    return c;
}
Check artifactFiles() {
    Check c = make("artifact_files", "外挂落地文件", "16 外挂落地文件", "文件只说明曾经存在，不代表外挂正在运行；通用文件名可能是巧合。");
    PathScan s; for (const auto& d : kArtifacts) scan(c, s, d.family, d.path, d.severity);
    const string docs = "/storage/emulated/" + std::to_string(getuid() / 100000) + "/Documents/";
    scan(c, s, "通用名称", docs + "custom", I); scan(c, s, "公共文档", docs + "r1n9t0ne", M);
    scan(c, s, "公共文档", docs + "ringtone/gamefree", M); scan(c, s, "通用名称", docs + "user/vendor", I);
    conclude(c, s, "名单内的文件");
    return c;
}
Check debugTools() {
    Check c = make("debug_tools", "调试与提权工具残留", "16 外挂落地文件", "开发者手机常见，工具本身合法。");
    PathScan s; for (const auto& d : kDebugTools) scan(c, s, d.family, d.path, d.severity);
    conclude(c, s, "工具残留");
    return c;
}
Check rootPaths() {
    Check c = make("root_paths", "Root 程序路径", "16 Root 管理器与注入框架名单",
                   "/data/adb 对普通应用不可搜索，其下路径在正常手机上也只能是“无法判定”；工程机可能自带 su。");
    PathScan s; std::set<string> done;
    for (const auto& d : kRoot) { done.insert(d.path); scan(c, s, d.family, d.path, d.severity); }
    // Magisk places its applets in whichever PATH directory it can overlay, e.g. /product/bin.
    for (const char* dir : {"/product/bin", "/system_ext/bin", "/system/bin", "/system/xbin", "/odm/bin", "/vendor/bin", "/vendor/xbin"})
        for (const char* n : {"magisk", "magiskpolicy", "resetprop", "su"}) {
            const string p = string(dir) + "/" + n; if (!done.insert(p).second) continue;
            scan(c, s, strcmp(n, "su") ? "Magisk" : "su", p, strcmp(n, "su") ? H : M);
        }
    c.evidence.put("dataAdb", accessErr("/data/adb") ? errName(accessErr("/data/adb")) : "存在");
    conclude(c, s, " Root 程序");
    return c;
}

// ---- directory views -----------------------------------------------------------------------------
Check dirSampling() {
    Check c = make("dir_sampling", "设备与模块目录抽样", "10 设备与模块目录抽样", "只列名称，不下结论；普通应用通常无权列出这些目录。");
    size_t readable = 0;
    for (const char* dir : {"/dev", "/sys/module", "/proc", "/sdcard"}) {
        const Listing l = listDir(dir); Object o;
        if (l.names.empty()) { c.evidence.put(dir, o.put("error", l.err ? errName(l.err) : "EMPTY")); continue; }
        ++readable; vector<string> odd; size_t shown = 0;
        for (const auto& e : l.names) {
            if (!strcmp(dir, "/proc") && isdigit(static_cast<unsigned char>(e.first[0]))) continue;
            ++shown; if (looksRandom(e.first)) odd.push_back(e.first);
            // Some tools reuse the first 8 characters of a 32-character storage name as their device node.
            if (!strcmp(dir, "/sdcard") && e.first.size() == 32 && alnum(e.first)) {
                const string node = "/dev/" + e.first.substr(0, 8);
                if (prober.probe(node).presence == Presence::Present) c.hits.push_back({"存储卡与设备同名", e.first + " ↔ " + node});
            }
        }
        c.evidence.put(dir, o.put("count", shown).put("randomLooking", odd.size()).raw("names", jsonList(odd, 8)));
    }
    if (!c.hits.empty()) { c.state = State::Hit; c.severity = H; c.summary = "存储卡随机目录与 /dev 节点共用名称前缀"; }
    else if (!readable) { c.state = State::Unsupported; c.summary = "四个目录都不允许列出"; }
    else { c.state = State::Observed; c.summary = "可列出 " + std::to_string(readable) + "/4 个目录，已记录形似随机的名称"; }
    return c;
}
Check moduleViews() {
    Check c = make("module_views", "内核模块双视图", "10 设备与模块目录抽样", "模块正在装卸时两边会短暂不一致，因此要求三次读取都矛盾。");
    std::map<string, int> onlyProc, onlySys; size_t procCount = 0, sysCount = 0; const int rounds = 3; bool sysList = true;
    for (int r = 0; r < rounds; ++r) {
        const Text t = readText("/proc/modules", 1 << 20);
        if (t.value.empty()) {
            c.state = State::Unsupported; c.summary = string("/proc/modules 不可读：") + (t.err ? errName(t.err) : "空"); return c;
        }
        std::set<string> loaded;
        for (const auto& l : lines(t.value)) loaded.insert(l.substr(0, l.find(' ')));
        procCount = loaded.size();
        for (const auto& m : loaded) if (accessErr("/sys/module/" + m) == ENOENT) ++onlyProc[m];
        const Listing l = listDir("/sys/module"); sysList = sysList && !l.names.empty(); sysCount = 0;
        // initstate exists only for loadable modules, so built-ins are not mistaken for hidden ones.
        for (const auto& m : l.names) if (accessErr("/sys/module/" + m.first + "/initstate") == 0) { ++sysCount; if (!loaded.count(m.first)) ++onlySys[m.first]; }
    }
    for (const auto& m : onlyProc) if (m.second == rounds) c.hits.push_back({m.first, "在 /proc/modules 中，/sys/module 中不存在"});
    for (const auto& m : onlySys) if (m.second == rounds) c.hits.push_back({m.first, "在 /sys/module 中，/proc/modules 未列出"});
    c.evidence.put("procModules", procCount).put("sysModules", sysCount).put("sysModuleListable", sysList).put("rounds", rounds);
    c.severity = c.hits.empty() ? I : M;
    c.state = !c.hits.empty() ? State::Hit : sysList ? State::Clear : State::Limited;
    c.summary = c.hits.empty() ? "已加载的 " + std::to_string(procCount) + " 个模块两边一致" : std::to_string(c.hits.size()) + " 个模块只在一侧可见";
    return c;
}

Text sysfsLink(int major, int minor) {
    char p[48], b[PATH_MAX]; snprintf(p, sizeof p, "/sys/dev/char/%d:%d", major, minor);
    Call r = sys(__NR_readlinkat, AT_FDCWD, p, b, sizeof b); Text t;
    if (r.ret < 0) t.err = r.trapped ? ENOSYS : r.err; else t.value.assign(b, size_t(r.ret));
    return t;
}
Check charDevices() {
    Check c = make("char_devices", "字符设备双向核对", "10 字符设备双向核对",
                   "厂商设备可放在 /dev 子目录或不建节点，单独缺失只作记录；命中还要求名称像随机生成。");
    const Text null = sysfsLink(1, 3), none = sysfsLink(4094, 0);
    c.evidence.put("positive", null.err ? errName(null.err) : baseOf(null.value)).put("negative", none.err ? errName(none.err) : "FOUND");
    if (null.err || baseOf(null.value) != "null" || none.err != ENOENT || accessErr("/dev/null") || accessErr("/dev/" + randomName()) != ENOENT) {
        c.state = State::Unsupported; c.summary = "sysfs 设备链接或 /dev 查询不可用，对照未通过"; return c;
    }
    size_t registered = 0, denied = 0, hidden = 0; vector<string> unmatched, randomPresent;
    const auto probe = [&](int major, int minor) {
        const Text l = sysfsLink(major, minor);
        if (l.err) { if (l.err != ENOENT) ++denied; return; }
        ++registered; string name = baseOf(l.value); const string cls = baseOf(parentOf(l.value));
        for (char& ch : name) if (ch == '!') ch = '/';       // sysfs spelling of a nested devnode
        const char* places[] = {"", "dma_heap/", "input/", "snd/", "dri/", "graphics/", "usb/", "v4l/", "socket/", "net/", "mapper/"};
        vector<string> nodes{"/dev/" + cls + "/" + name}; for (const char* d : places) nodes.push_back(string("/dev/") + d + name);
        bool found = false, blocked = false;
        for (const auto& n : nodes) { const int e = accessErr(n); if (e == 0) { found = true; break; } if (e != ENOENT && e != ENOTDIR) blocked = true; }
        const string label = std::to_string(major) + ":" + std::to_string(minor) + " " + cls + "/" + name;
        const bool random = looksRandom(name) && cls != "sound";
        if (!found && blocked) { ++hidden; return; }
        if (found) { if (random) randomPresent.push_back(label); return; }
        unmatched.push_back(label);
        if (random) { c.hits.push_back({label, "sysfs 已登记，/dev 无节点，名称像随机生成"}); raise(c.severity, M); }
    };
    for (int m = 384; m <= 511; ++m) probe(m, 0);
    for (int m = 234; m <= 254; ++m) probe(m, 0);
    for (int m = 0; m < 512; ++m) probe(10, m);              // newer kernels hand out misc minors above 255
    for (const auto& r : randomPresent) { c.hits.push_back({r, "节点存在，名称像随机生成"}); raise(c.severity, L); }
    c.evidence.put("registered", registered).put("denied", denied).put("nodeUndecided", hidden)
            .put("unmatchedCount", unmatched.size()).raw("unmatched", jsonList(unmatched, 16));
    if (!c.hits.empty()) { c.state = State::Hit; c.summary = std::to_string(c.hits.size()) + " 个设备名称或对应关系异常"; }
    else if (!registered) { c.state = State::Limited; c.summary = "扫描范围内没有读到任何登记"; }
    else {
        c.state = denied || hidden ? State::Limited : State::Clear;
        c.summary = std::to_string(registered) + " 个登记中没有随机名设备，" + std::to_string(unmatched.size()) + " 个未找到 /dev 节点（仅记录）";
    }
    return c;
}

// ---- mounts --------------------------------------------------------------------------------------
Check mounts() {
    Check c = make("proc_mount_overlay", "覆盖挂载", "10 挂载与时间痕迹",
                   "只反映本进程的挂载命名空间，Root 工具可对应用卸载痕迹；厂商自带的系统 overlay 只作记录。");
    const Text t = readText("/proc/self/mountinfo", 8 << 20); vector<Mount> all; size_t bad = 0;
    for (const auto& l : lines(t.value)) { Mount m; if (parseMount(l, m)) all.push_back(m); else ++bad; }
    string dataDev, procDev;
    for (const auto& m : all) {
        if (m.point == "/data" && m.fstype != "tmpfs") dataDev = m.dev;
        if (m.point == "/proc" && m.fstype == "proc") procDev = m.dev;
    }
    if (all.empty() || procDev.empty()) { c.state = State::Unsupported; c.summary = "mountinfo 不可读，或其中没有 /proc 挂载"; return c; }

    size_t root = 0, tmpfs = 0; vector<string> overlays;
    const auto add = [&](const string& label, const Mount& m, Severity s) {
        c.hits.push_back({label, clip(m.point + " ← " + m.fstype + " " + m.source + " " + m.root, 160)}); raise(c.severity, s);
    };
    for (const auto& m : all) switch (classify(m, dataDev)) {
        case MountKind::Normal: break;
        case MountKind::ProcTarget: add("系统信息文件被覆盖", m, H); break;
        case MountKind::ProcOther: add("/proc 下的单独挂载", m, M); break;
        case MountKind::RootTool: if (++root <= 10) add("Root 工具挂载", m, H); else raise(c.severity, H); break;
        case MountKind::TmpfsOnSystem: if (++tmpfs <= 4) add("系统目录上的 tmpfs", m, M); break;
        case MountKind::DataOnSystem: add("data 分区内容盖住系统文件", m, M); break;
        case MountKind::AdbRemount: add("adb remount 覆盖层", m, L); break;
        case MountKind::OverlayOnSystem: overlays.push_back(m.point); break;
    }
    // A mount hidden from mountinfo still changes st_dev of the covered file.
    struct stat ps {}, st {}; size_t compared = 0;
    if (stat("/proc", &ps) == 0)
        for (const char* p : {"/proc/devices", "/proc/uevents_records", "/proc/sched_debug", "/proc/version", "/proc/cpuinfo", "/proc/meminfo", "/proc/modules", "/proc/cmdline"}) {
            if (stat(p, &st)) continue;
            ++compared; if (st.st_dev == ps.st_dev) continue;
            const bool listed = std::any_of(all.begin(), all.end(), [&](const Mount& m) { return m.point == p; });
            c.hits.push_back({"/proc 文件来自其他文件系统", string(p) + (listed ? "" : "，且挂载表未列出")}); raise(c.severity, H);
        }
    const Text again = readText("/proc/self/mounts", 8 << 20);
    c.evidence.put("mounts", all.size()).put("mountsView", lines(again.value).size()).put("unparsed", bad).put("rootToolMounts", root)
            .put("tmpfsOnSystem", tmpfs).put("procFilesCompared", compared).put("systemOverlayCount", overlays.size())
            .raw("systemOverlays", jsonList(overlays, 8));
    if (!c.hits.empty()) { c.state = State::Hit; c.summary = "发现 " + std::to_string(c.hits.size() + (root > 10 ? root - 10 : 0)) + " 处异常挂载"; }
    else { c.state = bad || t.err ? State::Limited : State::Clear; c.summary = std::to_string(all.size()) + " 条挂载中没有覆盖 /proc 或 Root 工具特征"; }
    return c;
}

// ---- magic system calls --------------------------------------------------------------------------
const size_t kPage = size_t(sysconf(_SC_PAGESIZE));
// One never-touched page between two guard pages, so neither VMA merging nor large folios can populate it.
class Page {
public:
    Page() {
        void* p = mmap(nullptr, 3 * kPage, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); if (p == MAP_FAILED) return;
        base = static_cast<char*>(p); if (mprotect(base + kPage, kPage, PROT_READ | PROT_WRITE)) { munmap(base, 3 * kPage); base = nullptr; }
    }
    ~Page() { if (base) munmap(base, 3 * kPage); }
    Page(const Page&) = delete; Page& operator=(const Page&) = delete;
    char* at() const { return base ? base + kPage : nullptr; }
    int resident() const { unsigned char v = 0; const Call c = sys(__NR_mincore, at(), kPage, &v); return c.ret ? -1 : v & 1; }
private:
    char* base = nullptr;
};
struct Touch { int rounds = 0, resident = 0, failed = 0; Call last{-1, 0, false}; bool sameReturn = true; };
template <class F> Touch touch(int rounds, F call) {
    Touch t;
    for (int i = 0; i < rounds; ++i) {
        Page p; if (!p.at() || p.resident() != 0) { ++t.failed; continue; }
        const Call c = call(p.at()); const int r = p.resident();
        if (r < 0 || c.trapped) { ++t.failed; t.last = c; continue; }
        if (t.rounds && (c.ret != t.last.ret || c.err != t.last.err)) t.sameReturn = false;
        t.last = c; ++t.rounds; t.resident += r;
    }
    return t;
}
Object touchJson(const Touch& t) { return Object().put("rounds", t.rounds).put("touched", t.resident).put("failed", t.failed).put("result", callText(t.last)); }

Check magicSyscalls() {
    Check c = make("magic_syscalls", "魔数系统调用", "10 魔数系统调用",
                   "只能证明接口行为异常，不能指认模块；0xDEADBEEF 是旧版 KernelSU 的 prctl 接口，新版已改用其他入口。");
    const int N = 6; int usable = 0;
    // Controls: an untouched page stays absent; the same system calls do touch it when the arguments are valid.
    const Touch idle = touch(N, [](char*) { return Call{0, 0, false}; });
    const Touch prctlUses = touch(N, [](char* p) { return sys(__NR_prctl, long(PR_GET_NAME), p, 0L, 0L, 0L); });
    const Touch truncateUses = touch(N, [](char* p) { return sys(__NR_truncate, p, 0L); });   // empty path: ENOENT
    c.evidence.put("controlUntouched", touchJson(idle)).put("controlPrctl", touchJson(prctlUses)).put("controlTruncate", touchJson(truncateUses));
    const bool residencyOk = idle.rounds == N && idle.resident == 0;

    const bool prctlOk = residencyOk && prctlUses.rounds == N && prctlUses.resident == N;
    if (prctlOk) {
        const auto call = [](unsigned long option, long arg) { return touch(N, [=](char* p) { return sys(__NR_prctl, option, arg, p, 0L, 0L); }); };
        const Touch plain = call(0x5A17C3E9UL, 1), a = call(0xDEADBEEFUL, 1), b = call(0x2E2E4246UL, 0x2329);
        c.evidence.put("prctlControlOption", touchJson(plain)).put("prctlDEADBEEF", touchJson(a)).put("prctl2E2E4246", touchJson(b));
        if (plain.rounds == N && plain.resident == 0 && a.rounds == N && b.rounds == N) {
            ++usable;
            const std::pair<const char*, const Touch*> probes[] = {{"prctl(0xDEADBEEF, 1)", &a}, {"prctl(0x2E2E4246, 0x2329)", &b}};
            for (const auto& [label, t] : probes) {
                if (t->resident == N) { c.hits.push_back({label, "内核读写了从未使用的参数页，" + callText(t->last)}); raise(c.severity, H); }
                else if (t->sameReturn && plain.sameReturn && (t->last.ret != plain.last.ret || t->last.err != plain.last.err)) {
                    c.hits.push_back({label, "返回 " + callText(t->last) + "，普通无效选项返回 " + callText(plain.last)}); raise(c.severity, M);
                }
            }
            // Command 2 is the read-only version query of legacy KernelSU: arg3 = version, arg5 = 0xDEADBEEF acknowledgement.
            uint32_t version = 0, reply = 0, v0 = 0, r0 = 0;
            const Call q = sys(__NR_prctl, 0xDEADBEEFUL, 2L, &version, 0L, &reply); sys(__NR_prctl, 0x5A17C3E9UL, 2L, &v0, 0L, &r0);
            c.evidence.put("ksuVersionQuery", Object().put("result", callText(q)).put("version", version).put("reply", reply));
            if ((version || reply) && !v0 && !r0) { c.hits.push_back({"KernelSU 旧版接口应答", "版本值 " + std::to_string(version)}); raise(c.severity, H); }
        }
    }

    const bool truncateOk = residencyOk && truncateUses.rounds == N && truncateUses.resident == N && truncateUses.last.err == ENOENT;
    if (truncateOk) {
        // Negative lengths fail with EINVAL before the path is read. The last three carry KernelPatch supercall
        // command words (HELLO, version, old hash form), whose hook reads the key argument first. No key is sent.
        const std::pair<const char*, int64_t> lengths[] = {{"-1", -1}, {"0x1158/HELLO", int64_t(0xFFFFFFFF11581000ULL)},
                                                         {"0x1158/VERSION", int64_t(0xFFFFFFFF11581008ULL)}, {"-1847193592", -1847193592LL}};
        Object o; int complete = 0;
        for (const auto& [label, len] : lengths) {
            const long length = long(len); const Touch t = touch(N, [=](char* p) { return sys(__NR_truncate, p, length); });
            o.put(label, touchJson(t)); if (t.rounds != N) continue;
            ++complete;
            if (t.resident == N) { c.hits.push_back({string("truncate 负长度 ") + label, "内核读取了路径参数页，" + callText(t.last)}); raise(c.severity, H); }
            else if (t.sameReturn && t.last.err != EINVAL) { c.hits.push_back({string("truncate 负长度 ") + label, "应返回 EINVAL，实际 " + callText(t.last)}); raise(c.severity, M); }
        }
        c.evidence.put("truncateNegative", o); usable += complete == 4;
    }

    int remote = 123456, copied = 0, good = 0, trapped = 0; Call last{-1, 0, false};
    const auto readv = [&](pid_t pid, unsigned long flags) {
        copied = 0; iovec l{&copied, sizeof copied}, r{&remote, sizeof remote};
        return sys(__NR_process_vm_readv, long(pid), &l, 1UL, &r, 1UL, flags);
    };
    const Call plain = readv(getpid(), 0); const bool readOk = plain.ret == long(sizeof copied) && copied == remote;
    for (pid_t pid : {getpid() + 3569, getpid()}) for (int i = 0; i < 10; ++i) { last = readv(pid, 0x800); trapped += last.trapped; good += copied == 0 && last.err == EINVAL; }
    c.evidence.put("vmReadv", Object().put("control", callText(plain)).put("controlCopied", readOk).put("rounds", 20).put("rejected", good).put("trapped", trapped).put("last", callText(last)));
    if (readOk && !trapped) {
        ++usable; int copies = 0;
        for (pid_t pid : {getpid() + 3569, getpid()}) for (int i = 0; i < 10; ++i) { readv(pid, 0x800); copies += copied != 0; }
        if (copies >= 10) { c.hits.push_back({"process_vm_readv 标志 0x800", "非法标志仍复制了数据，" + std::to_string(copies) + "/20 次"}); raise(c.severity, H); }
        else if (!good && last.err != EINVAL) { c.hits.push_back({"process_vm_readv 标志 0x800", "应返回 EINVAL，实际 " + callText(last)}); raise(c.severity, M); }
    }
    c.evidence.put("usableProbes", usable);
    if (!c.hits.empty()) { c.state = State::Hit; c.summary = std::to_string(c.hits.size()) + " 个本应被拒绝的调用出现异常反应"; }
    else if (!usable) { c.state = State::Unsupported; c.summary = "调用被系统策略拦截，或对照未通过"; }
    else { c.state = usable == 3 ? State::Clear : State::Limited; c.summary = std::to_string(usable) + "/3 组调用按正常内核的方式拒绝了请求"; }
    return c;
}

// ---- timing --------------------------------------------------------------------------------------
inline uint64_t ticks() {
#if defined(__aarch64__)
    uint64_t v; __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v)); return v;
#else
    return uint64_t(guard::nowNs());
#endif
}
class CpuPin {                                               // pins to the current CPU, restores on exit
public:
    CpuPin() {
        CPU_ZERO(&old); saved = sched_getaffinity(0, sizeof old, &old) == 0; cpu = sched_getcpu();
        if (saved && cpu >= 0) { cpu_set_t one; CPU_ZERO(&one); CPU_SET(cpu, &one); pinned = sched_setaffinity(0, sizeof one, &one) == 0; }
    }
    ~CpuPin() { if (pinned) sched_setaffinity(0, sizeof old, &old); }
    bool pinned = false; int cpu = -1;
private:
    cpu_set_t old; bool saved = false;
};
Check syscallTiming() {
    Check c = make("syscall_timing", "系统调用耗时指纹", "10 系统调用耗时指纹", "没有同机型基线，比值受内核版本、频率和 seccomp 影响，只作记录。");
    struct Probe { const char* name; long nr, a, b, c, d, e; vector<double> ns; bool ok; };
    vector<Probe> probes = {{"dup3", __NR_dup3, -1, -1, 0, 0, 0, {}, true}, {"getpriority", __NR_getpriority, 99, 0, 0, 0, 0, {}, true},
        {"truncate", __NR_truncate, long("/"), -1, 0, 0, 0, {}, true}, {"setsockopt", __NR_setsockopt, -1, 0, 0, 0, 0, {}, true},
        {"faccessat", __NR_faccessat, AT_FDCWD, long("/"), 0x7f, 0, 0, {}, true}, {"prctl", __NR_prctl, 0x5A17C3E9L, 0, 0, 0, 0, {}, true}};
    for (auto& p : probes) { const Call r = sys(p.nr, p.a, p.b, p.c, p.d, p.e); p.ok = !r.trapped && r.ret == -1; }
    CpuPin pin; const int batch = 500, rounds = 120; const int64_t deadline = guard::nowNs() + 1500000000LL; int done = 0;
    for (; done < rounds && guard::nowNs() < deadline; ++done)
        for (size_t k = 0; k < probes.size(); ++k) {
            Probe& p = probes[(k + size_t(done)) % probes.size()]; if (!p.ok) continue;
            const int64_t t = guard::nowNs(); for (int i = 0; i < batch; ++i) syscall(p.nr, p.a, p.b, p.c, p.d, p.e);
            p.ns.push_back(double(guard::nowNs() - t) / batch);
        }
    const double ref = lowerMedian(probes[0].ns); double truncateRatio = 0; bool noisy = done < 30 || ref <= 0;
    for (const auto& p : probes) {
        if (!p.ok) { c.evidence.put(p.name, Object().put("error", "被拦截或返回异常")); continue; }
        const double m = lowerMedian(p.ns), d = mad(p.ns), ratio = ref > 0 ? m / ref : 0; if (m > 0 && d / m > 0.15) noisy = true;
        if (!strcmp(p.name, "truncate")) truncateRatio = ratio;
        c.evidence.put(p.name, Object().put("medianNs", m).put("madNs", d).put("ratio", ratio));
    }
    c.evidence.put("rounds", done).put("batch", batch).put("cpu", pin.cpu).put("pinned", pin.pinned);
    if (!probes[0].ok || !done) { c.state = State::Unsupported; c.summary = "参照调用不可用"; return c; }
    c.state = noisy || truncateRatio <= 0 ? State::Limited : State::Observed; char b[96];
    if (truncateRatio <= 0) snprintf(b, sizeof b, "truncate 被拦截，只有其余调用的耗时");
    else snprintf(b, sizeof b, "truncate 耗时为 dup3 的 %.2f 倍%s", truncateRatio, noisy ? "，本次噪声偏大" : ""); c.summary = b;
    return c;
}
// Sends to itself through one connected datagram socket pair; returns the failing errno or 0.
int lengthTrial(int tx, int rx, LengthResult& out) {
    static const int kOrders[4][4] = {{0, 1, 2, 3}, {1, 2, 3, 0}, {2, 3, 0, 1}, {3, 0, 1, 2}};
    char payload[17], sink[32]; vector<LengthRound> rounds;
    for (int r = 0; r < 8 + 96; ++r) {
        LengthRound row; row.order = r % 4;
        for (int k : kOrders[r % 4]) {
            for (char& b : payload) b = char(seed());
            const size_t len = size_t(14 + k); const uint64_t t = ticks(); int bad = 0;
            for (int i = 0; i < 8; ++i) if (send(tx, payload, len, 0) != ssize_t(len)) bad = errno ? errno : EIO;
            row.t[k] = double(ticks() - t); if (bad) return bad;
            for (int i = 0; i < 8; ++i) if (recv(rx, sink, sizeof sink, 0) != ssize_t(len)) return errno ? errno : EIO;
        }
        if (r >= 8) rounds.push_back(row);
    }
    out = analyzeLengths(rounds); return 0;
}
void lengthCheck(Check& c, int tx, int rx) {
    CpuPin pin; int valid = 0, spikes = 0, err = 0; size_t kept = 0; vector<string> rows; const int trials = 3;
    for (int i = 0; i < trials * 2 && valid < trials && !err; ++i) {
        LengthResult r; err = lengthTrial(tx, rx, r); kept = std::max(kept, r.kept); if (err || !r.valid) continue;
        ++valid; spikes += r.spike;
        rows.push_back(Object().put("t14", r.t[0]).put("t15", r.t[1]).put("t16", r.t[2]).put("t17", r.t[3]).put("d1", r.d1).put("d2", r.d2)
                               .put("d1Positive", r.d1Positive).put("d2Positive", r.d2Positive).put("spike", r.spike).str());
    }
    c.evidence.raw("trials", guard::array(rows)).put("spikes", spikes).put("bestKept", kept).put("pinned", pin.pinned);
    if (err) { c.state = State::Unsupported; c.summary = string("收发失败：") + errName(err); return; }
    c.state = valid == trials ? State::Observed : State::Limited;
    c.summary = valid < trials ? "有效样本不足，噪声过大" : spikes == trials ? "三次测量中 16 字节都单独偏慢，未定性"
              : "16 字节未稳定偏慢（" + std::to_string(spikes) + "/3 次）";
}
Check loopbackTiming() {
    Check c = make("loopback_length_timing", "回环 UDP 的 16 字节异常", "10 回环 UDP 的 16 字节异常", "应用未声明网络权限时无法创建 IPv4 套接字；单次结果不能归因。");
    const Call s = sys(__NR_socket, long(AF_INET), long(SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC), 0L);
    if (s.ret < 0) { c.state = State::Unsupported; c.summary = "无法创建 IPv4 套接字：" + callText(s); c.evidence.put("socket", callText(s)); return c; }
    const int fd = int(s.ret); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); socklen_t n = sizeof a;
    if (bind(fd, reinterpret_cast<sockaddr*>(&a), n) || getsockname(fd, reinterpret_cast<sockaddr*>(&a), &n) || connect(fd, reinterpret_cast<sockaddr*>(&a), n)) {
        c.state = State::Unsupported; c.summary = string("回环连接失败：") + errName(errno);
    } else lengthCheck(c, fd, fd);
    close(fd); return c;
}
Check unixTiming() {
    Check c = make("unix_length_timing", "本地套接字的 16 字节耗时", "10 回环 UDP 的 16 字节异常", "本项目的补充测量，只覆盖收发系统调用层，不经过 IP 协议栈。");
    int fd[2]; if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd)) { c.state = State::Unsupported; c.summary = string("无法创建：") + errName(errno); return c; }
    lengthCheck(c, fd[0], fd[1]); close(fd[0]); close(fd[1]); return c;
}

// ---- system state --------------------------------------------------------------------------------
Check selinuxState() {
    Check c = make("selinux_state", "SELinux 强制状态", "10 挂载与时间痕迹", "普通应用通常读不到该节点；时间只作锚点。");
    const Text e = readText("/sys/fs/selinux/enforce", 16), self = readText("/proc/self/attr/current", 256);
    string context = self.value; while (!context.empty() && (context.back() == '\0' || context.back() == '\n')) context.pop_back();
    c.evidence.put("enforce", e.value.empty() ? errName(e.err) : e.value.substr(0, 1)).put("context", context);
    for (const char* p : {"/sys/fs/selinux/load", "/sys/fs/selinux/enforce", "/sys/fs/selinux/policy"}) {
        struct stat st {}; const int err = lstatErr(p, &st);
        if (err) c.evidence.put(p, errName(err)); else c.evidence.put(p, Object().put("mtime", long(st.st_mtime)).put("ctime", long(st.st_ctime)));
    }
    c.evidence.put("bootTime", long(time(nullptr) - guard::elapsedMs() / 1000));
    if (e.value[0] == '0') { c.state = State::Hit; c.severity = M; c.summary = "SELinux 处于宽容模式"; c.hits.push_back({"enforce", "0"}); }
    else if (e.value[0] == '1') { c.state = State::Clear; c.summary = "SELinux 处于强制模式"; }
    // The node is world-readable (0644), so EACCES itself comes from an enforcing policy.
    else if (e.err == EACCES) { c.state = State::Observed; c.summary = "节点被策略拒绝读取，间接说明策略在强制执行"; }
    else { c.state = State::Unsupported; c.summary = string("无法读取状态：") + errName(e.err); }
    return c;
}
Check kernelIdentity() {
    Check c = make("kernel_identity", "内核版本文字", "16 样本会查的系统路径", "版本文字可以任意修改；刷第三方内核不等于作弊。");
    utsname u{}; if (uname(&u)) { c.state = State::Error; c.summary = "uname 失败"; return c; }
    const Text v = readText("/proc/version", 1024); const string name = string(u.release) + " " + u.version;
    c.evidence.put("release", u.release).put("version", u.version).put("procVersion", v.value.empty() ? errName(v.err) : clip(v.value, 300));
    string token;
    switch (kernelToken(name + " " + v.value, token)) {
        case KernelToken::RootKernel: c.hits.push_back({"Root 内核标识", token}); raise(c.severity, M); break;
        case KernelToken::CustomKernel: c.hits.push_back({"第三方内核标识", token}); raise(c.severity, L); break;
        case KernelToken::None: break;
    }
    // Both views print the same utsname, so a difference means one of them is rewritten.
    if (!v.value.empty() && (!has(v.value, string("Linux version ") + u.release + " ") || !has(v.value, u.version))) {
        c.hits.push_back({"uname 与 /proc/version 不一致", name}); raise(c.severity, M);
    }
    if (!c.hits.empty()) { c.state = State::Hit; c.summary = "内核版本文字异常"; }
    else { c.state = v.value.empty() ? State::Limited : State::Clear; c.summary = v.value.empty() ? "uname 无已知标识，/proc/version 不可读" : "两处版本文字一致，无已知标识"; }
    return c;
}

// ---- file-system views ---------------------------------------------------------------------------
struct Views { bool created = false; string wrong; };
Views fileViews(int dir, const string& dirPath, const string& name) {
    Views v; const Call o = sys(__NR_openat, long(dir), name.c_str(), long(O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW), 0600L);
    if (o.ret < 0) { v.wrong = "创建 " + callText(o); return v; }
    v.created = true; const int fd = int(o.ret); struct stat f {}, s {};
    if (write(fd, "gk16", 4) != 4 || fstat(fd, &f)) v.wrong += " 写入";
    close(fd);
    const Call st = sys(__NR_newfstatat, long(dir), name.c_str(), &s, long(AT_SYMLINK_NOFOLLOW));
    if (st.ret || s.st_ino != f.st_ino || s.st_size != 4) v.wrong += " stat:" + callText(st);
    const Call ac = sys(__NR_faccessat, long(dir), name.c_str(), long(F_OK)); if (ac.ret) v.wrong += " access:" + callText(ac);
    const Call ro = sys(__NR_openat, long(dir), name.c_str(), long(O_RDONLY | O_CLOEXEC)); char b[8] = {};
    if (ro.ret < 0) v.wrong += " open:" + callText(ro);
    else { if (read(int(ro.ret), b, sizeof b) != 4 || memcmp(b, "gk16", 4)) v.wrong += " 内容"; close(int(ro.ret)); }
    const Listing l = listDir(dirPath); auto it = l.names.find(name);
    if (it == l.names.end()) v.wrong += " 目录枚举"; else if (it->second != f.st_ino) v.wrong += " inode";
    const Call rm = sys(__NR_unlinkat, long(dir), name.c_str(), 0L); if (rm.ret) v.wrong += " 删除:" + callText(rm);
    if (sys(__NR_newfstatat, long(dir), name.c_str(), &s, long(AT_SYMLINK_NOFOLLOW)).err != ENOENT) v.wrong += " 删除后仍可见";
    return v;
}
Check vfsConsistency() {
    Check c = make("vfs_consistency", "文件系统视图一致性", "10 目录与文件系统视图", "只测试本应用目录；差异不能单独证明某个隐藏模块。");
    char b[PATH_MAX]; ssize_t n = readlink("/proc/self/exe", b, sizeof b); const string exe(b, n > 0 ? size_t(n) : 0), package = packageFromExe(exe);
    vector<string> bases;
    if (!package.empty()) {
        const string user = "/data/user/" + std::to_string(getuid() / 100000) + "/" + package;
        bases = {user + "/cache", user + "/files", user, "/data/data/" + package + "/cache", "/data/data/" + package};
    } else if (starts(exe, "/data/local/tmp/")) bases = {parentOf(exe)};     // manual run from adb shell
    string work;
    for (const auto& d : bases) { work = d + "/.gk_" + randomName(); if (sys(__NR_mkdirat, long(AT_FDCWD), work.c_str(), 0700L).ret == 0) break; work.clear(); }
    if (work.empty()) { c.state = State::Unsupported; c.summary = "没有可写的应用目录"; c.evidence.put("package", package); return c; }

    const int dir = int(sys(__NR_openat, long(AT_FDCWD), work.c_str(), long(O_RDONLY | O_DIRECTORY | O_CLOEXEC)).ret);
    int controlBad = 0, pairs = 0; const int rounds = 3;
    if (dir >= 0) {
        // A name such modules react to, and a control that differs by one character.
        const string pid = std::to_string(getpid());
        const std::pair<string, string> names[] = {{pid, "0" + pid}, {"1234", "01234"}, {".dfm_probe", ".dfm_prxbe"}, {"Ray.Virtual", "Ray.Virtuax"},
            {"magisk", "magxsk"}, {"kernelsu", "kernxlsu"}, {"frida-server", "frxda-server"}};
        for (const auto& p : names) {
            int bad = 0; string how; ++pairs;
            for (int r = 0; r < rounds; ++r) {
                const Views f = fileViews(dir, work, p.first), k = fileViews(dir, work, p.second);
                if (!k.wrong.empty()) { if (!controlBad++) c.evidence.put("controlFailure", p.second + ":" + k.wrong); }
                else if (!f.wrong.empty()) { ++bad; how = f.wrong; }
            }
            if (bad == rounds) { c.hits.push_back({p.first, "视图矛盾：" + how + "；对照名 " + p.second + " 正常"}); raise(c.severity, M); }
        }
        const string self = "/proc/self/fd/" + std::to_string(dir);
        const Call l = sys(__NR_readlinkat, long(AT_FDCWD), self.c_str(), b, long(sizeof b)); const string real(b, l.ret > 0 ? size_t(l.ret) : 0);
        const Call zero = sys(__NR_readlinkat, long(AT_FDCWD), self.c_str(), b, 0L);
        c.evidence.put("directory", work).put("descriptorPath", real).put("zeroLengthReadlink", callText(zero));
        if (l.ret > 0 && canonicalData(real) != canonicalData(work)) { c.hits.push_back({"目录被重定向", clip(real, 160)}); raise(c.severity, M); }
        if (!zero.trapped && zero.err != EINVAL) { c.hits.push_back({"零长度 readlinkat", "应返回 EINVAL，实际 " + callText(zero)}); raise(c.severity, M); }
        close(dir);
    }
    const bool cleaned = sys(__NR_unlinkat, long(AT_FDCWD), work.c_str(), long(AT_REMOVEDIR)).ret == 0;
    c.evidence.put("pairs", pairs).put("rounds", rounds).put("controlBad", controlBad).put("cleaned", cleaned);
    if (dir < 0) { c.state = State::Error; c.summary = "无法打开刚创建的目录"; }
    else if (!c.hits.empty()) { c.state = State::Hit; c.summary = std::to_string(c.hits.size()) + " 处文件系统视图矛盾"; }
    else if (controlBad) { c.state = State::Limited; c.summary = "普通名称的对照也不一致，无法下结论"; }
    else { c.state = State::Clear; c.summary = std::to_string(pairs) + " 组名称在各视图中一致"; }
    return c;
}
}  // namespace

int main() {
    guard::installSigsys();
    const int64_t started = guard::nowNs(); vector<Check> checks; Object durations;
    for (Check (*run)() : {driverNodes, artifactFiles, debugTools, rootPaths, dirSampling, moduleViews, charDevices, mounts, magicSyscalls,
                          syscallTiming, loopbackTiming, unixTiming, selinuxState, kernelIdentity, vfsConsistency}) {
        const int64_t t = guard::nowNs(); checks.push_back(run()); checks.back().evidence.put("ms", double(guard::nowNs() - t) / 1e6);
    }
    string out = guard::group("kernel", started, checks);
    // The collectors are bounded well below this; hostile names are the only way to reach it.
    for (auto& c : checks) { if (out.size() <= 24 * 1024) break; c.evidence = Object().put("truncated", true); if (c.hits.size() > 6) c.hits.resize(6); out = guard::group("kernel", started, checks); }
    puts(out.c_str());
    return 0;
}
