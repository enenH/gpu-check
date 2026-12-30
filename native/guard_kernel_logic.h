#pragma once
// Pure decision logic of the kernel guard group. No system access, so tests/guard_kernel_test.cpp can run anywhere.
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

namespace guard_kernel {

inline bool starts(const std::string& s, const std::string& p) { return s.compare(0, p.size(), p) == 0; }
inline bool has(const std::string& s, const std::string& p) { return s.find(p) != std::string::npos; }
inline std::string parentOf(const std::string& path) {
    auto p = path.rfind('/'); return p == std::string::npos ? "." : p == 0 ? "/" : path.substr(0, p);
}
inline std::string baseOf(const std::string& path) { auto p = path.rfind('/'); return p == std::string::npos ? path : path.substr(p + 1); }
inline std::string lower(std::string s) { for (char& c : s) if (c >= 'A' && c <= 'Z') c = char(c + 32); return s; }

// ---- path presence -------------------------------------------------------------------------------
enum class Presence { Present, PresentDenied, Absent, Undecided };
// target/sibling/positive are errno values (0 = found). sibling is a random name that cannot exist in the
// same directory, positive a path in that directory that must exist.
inline Presence judge(int target, int sibling, int positive) {
    if (sibling == 0) return Presence::Undecided;            // everything "exists" here: view is synthetic
    if (target == 0) return Presence::Present;
    if (target == EACCES || target == EPERM) return sibling == ENOENT ? Presence::PresentDenied : Presence::Undecided;
    if (target == ENOENT || target == ENOTDIR) return positive == 0 ? Presence::Absent : Presence::Undecided;
    return Presence::Undecided;
}

// ---- mountinfo -----------------------------------------------------------------------------------
struct Mount { long id = 0, parent = 0; std::string dev, root, point, fstype, source, superOptions; };
inline std::string unescapeMount(const std::string& s) {     // \040 style octal
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        auto oct = [&](size_t k) { return k < s.size() && s[k] >= '0' && s[k] <= '7'; };
        if (s[i] == '\\' && oct(i + 1) && oct(i + 2) && oct(i + 3)) {
            out += char(((s[i + 1] - '0') << 6) | ((s[i + 2] - '0') << 3) | (s[i + 3] - '0')); i += 3;
        } else out += s[i];
    }
    return out;
}
// "id parent maj:min root point options [optional...] - fstype source superoptions"
inline bool parseMount(const std::string& line, Mount& m) {
    std::vector<std::string> f;
    for (size_t i = 0; i < line.size();) {
        size_t e = line.find(' ', i); if (e == std::string::npos) e = line.size();
        f.push_back(line.substr(i, e - i)); i = e + 1;       // an empty source stays an empty field
    }
    size_t dash = 6; while (dash < f.size() && f[dash] != "-") ++dash;
    if (dash + 2 >= f.size() || !has(f[2], ":")) return false;
    char* end = nullptr;
    m.id = strtol(f[0].c_str(), &end, 10); if (end == f[0].c_str() || *end) return false;
    m.parent = strtol(f[1].c_str(), &end, 10); if (end == f[1].c_str() || *end) return false;
    m.dev = f[2]; m.root = unescapeMount(f[3]); m.point = unescapeMount(f[4]);
    m.fstype = f[dash + 1]; m.source = unescapeMount(f[dash + 2]);
    m.superOptions = dash + 3 < f.size() ? unescapeMount(f[dash + 3]) : "";
    return true;
}

enum class MountKind { Normal, ProcTarget, ProcOther, RootTool, TmpfsOnSystem, DataOnSystem, AdbRemount, OverlayOnSystem };
inline bool onSystem(const std::string& p) {
    for (const char* d : {"/system", "/system_ext", "/vendor", "/product", "/odm"})
        if (p == d || starts(p, std::string(d) + "/")) return true;
    return false;
}
// dataDev is the maj:min of the /data mount ("" = unknown).
inline MountKind classify(const Mount& m, const std::string& dataDev) {
    if (m.point == "/proc/devices" || m.point == "/proc/uevents_records" || m.point == "/proc/sched_debug") return MountKind::ProcTarget;
    if (starts(m.point, "/proc/")) {
        // Real sub-filesystems of procfs, and the private mounts procfs users create with a whole root.
        if (m.fstype == "binfmt_misc" || m.fstype == "nfsd" || m.fstype == "autofs") return MountKind::Normal;
        return MountKind::ProcOther;
    }
    const std::string source = lower(m.source);
    const bool virtualFs = m.fstype == "tmpfs" || m.fstype == "overlay";
    if (virtualFs && (source == "magisk" || source == "ksu" || source == "kernelsu" || source == "apatch")) return MountKind::RootTool;
    if (has(m.point, "/.magisk") || has(m.root, "/.magisk")) return MountKind::RootTool;
    for (const char* d : {"/adb/modules", "/adb/magisk", "/adb/ksu", "/adb/ap/"})
        if (starts(m.root, d) || starts(m.root, std::string("/data") + d)) return MountKind::RootTool;
    if (m.fstype == "overlay" && has(m.superOptions, "/data/adb/")) return MountKind::RootTool;
    if (!onSystem(m.point)) return MountKind::Normal;
    if (m.fstype == "tmpfs") return MountKind::TmpfsOnSystem;
    if (m.fstype == "overlay") return has(m.superOptions, "upperdir=/mnt/scratch/") ? MountKind::AdbRemount : MountKind::OverlayOnSystem;
    if (!dataDev.empty() && m.dev == dataDev) return MountKind::DataOnSystem;
    return MountKind::Normal;
}

// ---- names ---------------------------------------------------------------------------------------
inline bool alnum(const std::string& s) {
    return !s.empty() && std::all_of(s.begin(), s.end(), [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); });
}
// Deliberately strict: vendor abbreviations (ttyHS0, ipaIpv6CTTable, qce, wcd938x) must not match.
inline bool looksRandom(const std::string& s) {
    if (s.size() < 6 || s.size() > 32 || !alnum(s)) return false;
    for (const char* p : {"tty", "pcm", "hwC", "midi", "video", "event"}) if (starts(s, p)) return false;
    int up = 0, low = 0, digit = 0, vowel = 0, digitRuns = 0; bool hex = true, prevDigit = false;
    for (char c : s) {
        const bool d = c >= '0' && c <= '9';
        if (d) { ++digit; if (!prevDigit) ++digitRuns; }
        else {
            if (c >= 'A' && c <= 'Z') ++up; else ++low;
            const char l = char(c | 32); if (has("aeiouy", std::string(1, l))) ++vowel;
            if (l > 'f') hex = false;
        }
        prevDigit = d;
    }
    if (up && low && !vowel) return true;                                    // GdjKgk
    if (s.size() >= 8 && up && low && digitRuns >= 2) return true;           // a8Kd92Lx
    return s.size() >= 8 && hex && digit && (up || low) && digitRuns >= 2 && !(up && low);   // 3f9a1c2e
}

enum class KernelToken { None, RootKernel, CustomKernel };
inline KernelToken kernelToken(const std::string& version, std::string& matched) {
    const std::string v = lower(version);
    for (const char* t : {"kernelsu", "sukisu", "resukisu", "ksunext", "-ksu", "_ksu", "susfs", "apatch", "kernelpatch"})
        if (has(v, t)) { matched = t; return KernelToken::RootKernel; }
    for (const char* t : {"nethunter", "lineage", "elementalx", "kirisakura", "blu_spark", "franco", "sultan", "neutrino-kernel", "wildkernel", "wild_ksu"})
        if (has(v, t)) { matched = t; return KernelToken::CustomKernel; }
    return KernelToken::None;
}

// ---- statistics ----------------------------------------------------------------------------------
inline double lowerMedian(std::vector<double> v) {
    if (v.empty()) return 0;
    const size_t k = (v.size() - 1) / 2; std::nth_element(v.begin(), v.begin() + long(k), v.end()); return v[k];
}
inline double mad(const std::vector<double>& v) {
    const double m = lowerMedian(v); std::vector<double> d;
    for (double x : v) d.push_back(x > m ? x - m : m - x);
    return lowerMedian(d);
}
struct LengthRound { int order = 0; double t[4] = {}; };     // ticks for 14, 15, 16, 17 bytes
struct LengthResult { bool valid = false, spike = false; size_t kept = 0; double t[4] = {}, d1 = 0, d2 = 0; int d1Positive = 0, d2Positive = 0; };
// 96 candidates -> drop rounds with any outlier length -> at most 16 per order -> 64 -> middle 48 of D1/D2.
inline LengthResult analyzeLengths(const std::vector<LengthRound>& rounds) {
    LengthResult r; double med[4], limit[4];
    for (int k = 0; k < 4; ++k) {
        std::vector<double> v; for (const auto& x : rounds) v.push_back(x.t[k]);
        med[k] = lowerMedian(v); limit[k] = std::max(6 * mad(v), std::max(2.0, med[k] * 0.05)); r.t[k] = med[k];
    }
    int perOrder[4] = {}; std::vector<double> d1, d2;
    for (const auto& x : rounds) {
        bool ok = perOrder[x.order & 3] < 16;
        for (int k = 0; k < 4; ++k) if (std::abs(x.t[k] - med[k]) > limit[k]) ok = false;
        if (!ok) continue;
        ++perOrder[x.order & 3]; d1.push_back(x.t[2] - x.t[1]); d2.push_back(2 * x.t[2] - x.t[1] - x.t[3]);
    }
    r.kept = d1.size(); if (r.kept < 64) return r;
    r.valid = true; std::sort(d1.begin(), d1.end()); std::sort(d2.begin(), d2.end());
    d1 = {d1.begin() + 8, d1.begin() + 56}; d2 = {d2.begin() + 8, d2.begin() + 56};
    r.d1 = lowerMedian(d1); r.d2 = lowerMedian(d2);
    for (double x : d1) r.d1Positive += x > 0;
    for (double x : d2) r.d2Positive += x > 0;
    // Only the first condition is documented in the source; the other three are this project's own.
    r.spike = r.d1 >= 1 && r.d2 >= 1 && r.d1Positive >= 36 && r.d2Positive >= 36 && r.d1 >= med[1] * 0.03;
    return r;
}

// ---- app data directory --------------------------------------------------------------------------
// /data/app/~~x==/com.pkg-y==/lib/arm64/libfoo.so -> com.pkg
inline std::string packageFromExe(const std::string& exe) {
    auto lib = exe.rfind("/lib/");
    if (!starts(exe, "/data/app/") || lib == std::string::npos) return "";
    std::string dir = baseOf(exe.substr(0, lib)); auto dash = dir.find('-');
    if (dash == std::string::npos || dash == 0) return "";
    dir.resize(dash);
    return has(dir, ".") ? dir : "";
}
// /data/user/0 is an alias (symlink or bind mount) of /data/data.
inline std::string canonicalData(const std::string& p) {
    return starts(p, "/data/user/0/") ? "/data/data/" + p.substr(13) : p;
}

}  // namespace guard_kernel
