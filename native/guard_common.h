#pragma once
// Shared contract for the guard_* collectors. Header-only; every collector is one translation unit.
// Output model (docs/GUARD.md): a group holds checks, a check has exactly one State and one Severity.
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace guard {

// HIT: anomaly present and the check's own controls passed. CLEAR: the declared range was fully
// queried and nothing matched (never "safe"). OBSERVED: a fact without a verdict. LIMITED: ran, but
// coverage or controls were incomplete. UNSUPPORTED: interface absent/blocked here. ERROR: check failed.
enum class State { Hit, Clear, Observed, Limited, Unsupported, Error };
// Meaningful for HIT only; INFO never contributes to the verdict.
enum class Severity { High, Medium, Low, Info };

inline const char* name(State s) {
    switch (s) {
        case State::Hit: return "HIT"; case State::Clear: return "CLEAR"; case State::Observed: return "OBSERVED";
        case State::Limited: return "LIMITED"; case State::Unsupported: return "UNSUPPORTED"; default: return "ERROR";
    }
}
inline const char* name(Severity s) {
    switch (s) {
        case Severity::High: return "HIGH"; case Severity::Medium: return "MEDIUM";
        case Severity::Low: return "LOW"; default: return "INFO";
    }
}

inline int64_t nowNs(clockid_t clock = CLOCK_MONOTONIC) {
    timespec t{}; clock_gettime(clock, &t); return int64_t(t.tv_sec) * 1000000000LL + t.tv_nsec;
}
// Same clock as SystemClock.elapsedRealtime().
inline int64_t elapsedMs() { return nowNs(CLOCK_BOOTTIME) / 1000000; }

// Strict UTF-8 JSON quoting. Malformed bytes become U+FFFD so device-controlled names stay parseable;
// the replacement is what JNI NewStringUTF and org.json both accept. Supplementary code points are
// written as \u surrogate pairs because NewStringUTF expects modified UTF-8.
inline std::string quote(const std::string& in) {
    std::string out = "\""; char esc[16];
    for (size_t i = 0; i < in.size();) {
        unsigned char c = static_cast<unsigned char>(in[i]);
        if (c == '"' || c == '\\') { out += '\\'; out += char(c); ++i; continue; }
        if (c < 0x20 || c == 0x7f) { snprintf(esc, sizeof esc, "\\u%04x", c); out += esc; ++i; continue; }
        if (c < 0x80) { out += char(c); ++i; continue; }
        int n = c >= 0xc2 && c <= 0xdf ? 1 : c >= 0xe0 && c <= 0xef ? 2 : c >= 0xf0 && c <= 0xf4 ? 3 : 0;
        uint32_t cp = n == 1 ? c & 0x1fu : n == 2 ? c & 0x0fu : c & 0x07u;
        bool ok = n > 0 && i + size_t(n) < in.size();
        for (int k = 1; ok && k <= n; ++k) {
            unsigned char d = static_cast<unsigned char>(in[i + size_t(k)]);
            if ((d & 0xc0) != 0x80) ok = false; else cp = (cp << 6) | (d & 0x3fu);
        }
        if (ok && ((n == 2 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) || (n == 3 && (cp < 0x10000 || cp > 0x10ffff)))) ok = false;
        if (!ok) { out += "\\ufffd"; ++i; continue; }
        if (cp >= 0x10000) {
            uint32_t v = cp - 0x10000;
            snprintf(esc, sizeof esc, "\\u%04x\\u%04x", 0xd800u + (v >> 10), 0xdc00u + (v & 0x3ffu)); out += esc;
        } else out.append(in, i, size_t(n) + 1);
        i += size_t(n) + 1;
    }
    return out + "\"";
}

// Ordered JSON object builder.
class Object {
public:
    Object& put(const char* key, const std::string& v) { return raw(key, quote(v)); }
    Object& put(const char* key, const char* v) { return raw(key, quote(v ? v : "")); }
    Object& put(const char* key, bool v) { return raw(key, v ? "true" : "false"); }
    Object& put(const char* key, int v) { return raw(key, std::to_string(v)); }
    Object& put(const char* key, unsigned v) { return raw(key, std::to_string(v)); }
    Object& put(const char* key, long v) { return raw(key, std::to_string(v)); }
    Object& put(const char* key, unsigned long v) { return raw(key, std::to_string(v)); }
    Object& put(const char* key, long long v) { return raw(key, std::to_string(v)); }
    Object& put(const char* key, double v) {
        if (!(v > -1e15 && v < 1e15)) return raw(key, "null");
        char b[48]; snprintf(b, sizeof b, "%.3f", v); return raw(key, b);
    }
    Object& put(const char* key, const Object& v) { return raw(key, v.str()); }
    Object& raw(const char* key, const std::string& json) {
        if (!body.empty()) body += ',';
        body += quote(key) + ":" + json; return *this;
    }
    std::string str() const { return "{" + body + "}"; }
private:
    std::string body;
};
inline std::string array(const std::vector<std::string>& jsonValues) {
    std::string out = "[";
    for (size_t i = 0; i < jsonValues.size(); ++i) { if (i) out += ','; out += jsonValues[i]; }
    return out + "]";
}

struct Check {
    std::string id, title, summary, caveat, ref;   // id "group.snake_case"; ref = report section
    State state = State::Error;
    Severity severity = Severity::Info;
    std::vector<std::pair<std::string, std::string>> hits;   // label, detail
    Object evidence;                                          // raw measurements, bounded by the collector
    static constexpr size_t kMaxHits = 24;

    std::string json() const {
        std::vector<std::string> rows;
        for (const auto& h : hits) {
            if (rows.size() == kMaxHits) break;
            rows.push_back(Object().put("label", h.first).put("detail", h.second).str());
        }
        return Object().put("id", id).put("title", title).put("state", name(state)).put("severity", name(severity))
                .put("summary", summary).raw("hits", array(rows)).put("hitCount", hits.size())
                .put("evidence", evidence).put("caveat", caveat).put("ref", ref).str();
    }
};

inline std::string group(const char* id, int64_t startedNs, const std::vector<Check>& checks) {
    std::vector<std::string> rows; for (const auto& c : checks) rows.push_back(c.json());
    return Object().put("schema", 1).put("group", id).put("observedAtMs", elapsedMs())
            .put("durationMs", (nowNs() - startedNs) / 1000000).raw("checks", array(rows)).str();
}

// App seccomp policy traps some syscalls. Executable collectors call installSigsys() first; a trapped
// call then returns -1/ENOSYS and blockedSyscall holds its number. Do NOT install it in the App process.
inline volatile sig_atomic_t blockedSyscall = -1;
inline void onSigsys(int, siginfo_t* info, void* context) {
    blockedSyscall = info->si_syscall;
#if defined(__aarch64__)
    static_cast<ucontext_t*>(context)->uc_mcontext.regs[0] = static_cast<unsigned long long>(-ENOSYS);
#else
    (void)context;
#endif
}
inline bool installSigsys() {
    struct sigaction action {}; action.sa_sigaction = onSigsys; action.sa_flags = SA_SIGINFO; sigemptyset(&action.sa_mask);
    return sigaction(SIGSYS, &action, nullptr) == 0;
}

}  // namespace guard
