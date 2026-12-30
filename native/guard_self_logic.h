#pragma once
// Pure parsing and decision logic of guard_self. No Android or Linux headers, so tests run on any host.
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace guard_self {

inline bool starts(const std::string& s, const char* p) { return s.compare(0, strlen(p), p) == 0; }
inline bool ends(const std::string& s, const char* p) {
    const size_t n = strlen(p); return s.size() >= n && s.compare(s.size() - n, n, p) == 0;
}
inline bool has(const std::string& s, const char* p) { return s.find(p) != std::string::npos; }
inline std::string baseName(const std::string& path) {
    const std::string s = ends(path, " (deleted)") ? path.substr(0, path.size() - 10) : path;
    const size_t slash = s.rfind('/'); return slash == std::string::npos ? s : s.substr(slash + 1);
}

// ---- /proc/self/maps ----
struct Region {
    uint64_t start = 0, end = 0, offset = 0, inode = 0;
    uint32_t major = 0, minor = 0;
    char perm[5] = "----";
    std::string path;
    bool r() const { return perm[0] == 'r'; }
    bool w() const { return perm[1] == 'w'; }
    bool x() const { return perm[2] == 'x'; }
    uint64_t size() const { return end - start; }
    bool contains(uint64_t a) const { return a >= start && a < end; }
};
inline bool parseRegion(const std::string& line, Region* out) {
    const char* p = line.c_str(); char* e = nullptr;
    Region m;
    m.start = strtoull(p, &e, 16); if (e == p || *e != '-') return false;
    p = e + 1; m.end = strtoull(p, &e, 16); if (e == p || *e != ' ' || m.end <= m.start) return false;
    p = e + 1; if (strlen(p) < 5 || p[4] != ' ') return false;
    if (!strchr("r-", p[0]) || !strchr("w-", p[1]) || !strchr("x-", p[2]) || !strchr("ps", p[3])) return false;
    memcpy(m.perm, p, 4); p += 5;
    m.offset = strtoull(p, &e, 16); if (e == p || *e != ' ') return false;
    p = e + 1; m.major = uint32_t(strtoul(p, &e, 16)); if (e == p || *e != ':') return false;
    p = e + 1; m.minor = uint32_t(strtoul(p, &e, 16)); if (e == p || *e != ' ') return false;
    p = e + 1; m.inode = strtoull(p, &e, 10); if (e == p) return false;
    while (*e == ' ') ++e;
    m.path = e; *out = std::move(m); return true;
}
inline std::vector<Region> parseMaps(const std::string& text, size_t* malformed) {
    std::vector<Region> out; size_t bad = 0;
    for (size_t at = 0; at < text.size();) {
        size_t nl = text.find('\n', at); if (nl == std::string::npos) nl = text.size();
        Region m;
        if (parseRegion(text.substr(at, nl - at), &m)) out.push_back(std::move(m)); else if (nl > at) ++bad;
        at = nl + 1;
    }
    if (malformed) *malformed = bad;
    return out;
}
inline const Region* regionAt(const std::vector<Region>& maps, uint64_t address) {
    auto it = std::upper_bound(maps.begin(), maps.end(), address, [](uint64_t a, const Region& m) { return a < m.end; });
    return it != maps.end() && it->contains(address) ? &*it : nullptr;
}

// ---- Where does an executable mapping come from ----
enum class Origin { Anonymous, Jit, System, Own, OwnData, OemApp, OtherApp, Memfd, SharedMemory, RootPath, Storage, Unknown };
struct Paths { std::string appDir, dataDir; };   // directory of base.apk; ApplicationInfo.dataDir

inline const char* text(Origin o) {
    switch (o) {
        case Origin::Anonymous: return "匿名内存"; case Origin::Jit: return "JIT 缓存"; case Origin::System: return "系统文件";
        case Origin::Own: return "本应用安装目录"; case Origin::OwnData: return "本应用数据目录";
        case Origin::OemApp: return "系统组件应用"; case Origin::OtherApp: return "其他应用目录";
        case Origin::Memfd: return "memfd"; case Origin::SharedMemory: return "共享内存";
        case Origin::RootPath: return "Root/临时目录"; case Origin::Storage: return "外部存储"; default: return "未归类路径";
    }
}
inline bool under(const std::string& path, const std::string& dir) {
    return dir.size() > 1 && path.size() > dir.size() && path.compare(0, dir.size(), dir) == 0
        && (dir.back() == '/' || path[dir.size()] == '/');
}
inline Origin originOf(const std::string& path, const Paths& own) {
    if (path.empty() || starts(path, "[anon") || path == "[heap]" || path == "[stack]") return has(path, "jit-code-cache") ? Origin::Jit : Origin::Anonymous;
    if (path[0] == '[') return Origin::System;                      // [vdso], [vectors]; [uprobes] is handled by name
    const std::string base = baseName(path);
    if (starts(path, "/memfd:"))
        return base == "memfd:jit-cache" || base == "memfd:jit-zygote-cache" ? Origin::Jit : Origin::Memfd;
    if (starts(path, "/dev/ashmem"))
        return has(path, "jit-code-cache") || has(path, "jit-cache") || has(path, "jit-zygote-cache") ? Origin::Jit : Origin::SharedMemory;
    if (under(path, own.appDir)) return Origin::Own;
    if (under(path, own.dataDir)) return Origin::OwnData;
    for (const char* p : {"/system/", "/system_ext/", "/vendor/", "/product/", "/apex/", "/odm/", "/my_", "/oem/", "/cust/",
            "/mi_ext/", "/hw_product/", "/prism/", "/optics/", "/preload/", "/vendor_dlkm/", "/system_dlkm/", "/odm_dlkm/",
            "/data/dalvik-cache/", "/data/misc/apexdata/", "/data/misc/shared_relro/"}) if (starts(path, p)) return Origin::System;
    for (const char* p : {"/data/adb/", "/data/local/", "/debug_ramdisk/", "/sbin/", "/tmp/"}) if (starts(path, p)) return Origin::RootPath;
    for (const char* p : {"/sdcard/", "/storage/", "/mnt/", "/data/media/"}) if (starts(path, p)) return Origin::Storage;
    // Updated system components that stock ROMs load into every App process.
    for (const char* p : {".webview", "trichromelibrary", "contentcatcher", "gpudriver", "gpu.driver", ".ugd",
            "com.google.android.gms"}) if (has(path, p)) return Origin::OemApp;
    if (starts(path, "/data/app") || starts(path, "/data/data/") || starts(path, "/data/user")) return Origin::OtherApp;
    return Origin::Unknown;
}
// 3 = direct evidence, 2 = suspicious, 1 = hint, 0 = expected.
inline int moduleRisk(Origin o) {
    switch (o) {
        case Origin::RootPath: return 3;
        case Origin::Memfd: case Origin::SharedMemory: case Origin::Storage: return 2;
        case Origin::OwnData: case Origin::OtherApp: case Origin::Unknown: return 1;
        default: return 0;
    }
}

inline bool isUuid(const std::string& s) {
    if (s.size() != 36) return false;
    for (size_t i = 0; i < 36; ++i) {
        const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? s[i] != '-' : !isxdigit(static_cast<unsigned char>(s[i]))) return false;
    }
    return true;
}
// Name and executable permission are judged together. Random install-path segments are never searched.
struct Trace { const char* name; int risk; };
inline Trace frameworkTrace(const Region& m, const Paths& own) {
    if (m.path.empty()) return {nullptr, 0};
    if (has(m.path, "zn_tls_alloc")) return {"Zygisk Next 线程存储", 3};
    if (m.path == "[uprobes]") return {"uprobes 执行页", 1};
    const Origin origin = originOf(m.path, own);
    if (starts(m.path, "/dev/ashmem/") && isUuid(baseName(m.path))) return {"UUID 共享内存", m.x() ? 2 : 0};
    if (starts(m.path, "/data/adb/")) {
        const std::string b = baseName(m.path);
        return {"/data/adb 文件映射", ends(b, ".dex") || ends(b, ".jar") || ends(b, ".apk") || m.x() ? 3 : 1};
    }
    std::string name = origin == Origin::Own || origin == Origin::OtherApp || origin == Origin::OemApp || origin == Origin::System
        ? baseName(m.path) : m.path;
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return char(c >= 'A' && c <= 'Z' ? c + 32 : c); });
    static const char* const kNames[] = {"zygisk", "frida", "lsplant", "liblspd", "lsposed", "lspatch", "libdobby", "shadowhook",
        "xposed", "libsubstrate", "libriru", "libwhale", "libsandhook", "libpine.so", "libepic", "gadget"};
    for (const char* n : kNames) {
        if (!has(name, n)) continue;
        // Stock HALs are called android.hardware.usb.gadget; a system partition file is only a hint.
        if (origin == Origin::System && !strcmp(n, "gadget")) continue;
        return {n, origin == Origin::System ? 1 : m.x() ? 3 : 1};
    }
    return {nullptr, 0};
}

// ---- smaps: private copies inside selected mappings ----
struct Smap { Region region; uint64_t privateDirtyKb = 0, anonymousKb = 0; };
class SmapsParser {
public:
    explicit SmapsParser(std::function<bool(const Region&)> want) : want_(std::move(want)) {}
    void feed(const char* data, size_t n) {
        tail_.append(data, n);
        size_t at = 0;
        for (size_t nl; (nl = tail_.find('\n', at)) != std::string::npos; at = nl + 1) line(at, nl);
        tail_.erase(0, at);
    }
    std::vector<Smap> rows;
    size_t regions = 0, fields = 0;
private:
    void line(size_t from, size_t to) {
        const char c = tail_[from];
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
            Region m; keep_ = false;
            if (parseRegion(tail_.substr(from, to - from), &m)) {
                ++regions;
                if ((keep_ = want_(m))) { rows.emplace_back(); rows.back().region = std::move(m); }
            }
        } else if (keep_ && !tail_.compare(from, 14, "Private_Dirty:")) {
            rows.back().privateDirtyKb = strtoull(tail_.c_str() + from + 14, nullptr, 10); ++fields;
        } else if (keep_ && !tail_.compare(from, 10, "Anonymous:")) {
            rows.back().anonymousKb = strtoull(tail_.c_str() + from + 10, nullptr, 10); ++fields;
        }
    }
    std::function<bool(const Region&)> want_;
    std::string tail_;
    bool keep_ = false;
};

// ---- ELF64, from a file or from memory ----
struct Segment { uint32_t type, flags; uint64_t offset, vaddr, filesz, memsz; };
struct Symbol { uint64_t value = 0, size = 0; uint8_t type = 0; };
class Elf {
public:
    using Read = std::function<bool(uint64_t position, void* out, size_t size)>;
    // memoryBase 0: positions are file offsets. Otherwise positions are relative to the mapped image.
    bool open(Read read, bool memory, uint64_t memoryBase = 0) {
        read_ = std::move(read); memory_ = memory; memoryBase_ = memoryBase;
        uint8_t h[64];
        if (!read_(0, h, sizeof h) || memcmp(h, "\x7f" "ELF", 4) || h[4] != 2 || h[5] != 1) return false;
        if (u16(h + 18) != 183 || u16(h + 54) != 56) return false;             // EM_AARCH64, sizeof(Elf64_Phdr)
        const uint64_t phoff = u64(h + 32); const unsigned count = u16(h + 56);
        if (!count || count > 64 || phoff > 0x100000) return false;
        std::vector<uint8_t> p(count * 56u);
        if (!read_(phoff, p.data(), p.size())) return false;
        minVaddr = UINT64_MAX;
        for (unsigned i = 0; i < count; ++i) {
            const uint8_t* s = &p[i * 56u];
            segments.push_back({u32(s), u32(s + 4), u64(s + 8), u64(s + 16), u64(s + 32), u64(s + 40)});
            if (segments.back().type == 1) minVaddr = std::min(minVaddr, segments.back().vaddr & ~uint64_t(4095));
        }
        if (minVaddr == UINT64_MAX) return false;
        for (const Segment& s : segments) if (s.type == 2) readDynamic(s);
        return true;
    }
    bool position(uint64_t vaddr, uint64_t* out) const {
        if (memory_) { *out = vaddr - minVaddr; return vaddr >= minVaddr; }
        for (const Segment& s : segments)
            if (s.type == 1 && vaddr >= s.vaddr && vaddr - s.vaddr < s.filesz) { *out = vaddr - s.vaddr + s.offset; return true; }
        return false;
    }
    bool readVa(uint64_t vaddr, void* out, size_t n) const { uint64_t p; return position(vaddr, &p) && read_(p, out, n); }
    std::string soname() const { return hasDynamic && sonameOffset < strsz ? stringAt(sonameOffset) : ""; }
    bool find(const char* name, Symbol* out) const {
        if (!gnuHash || !symtab || !strtab) return false;
        uint32_t h[4]; if (!readVa(gnuHash, h, sizeof h) || !h[0] || !h[2] || h[2] > 1u << 20) return false;
        uint32_t hash = 5381; for (const char* c = name; *c; ++c) hash = hash * 33 + uint8_t(*c);
        const uint64_t buckets = gnuHash + 16 + uint64_t(h[2]) * 8, chains = buckets + uint64_t(h[0]) * 4;
        uint32_t index; if (!readVa(buckets + uint64_t(hash % h[0]) * 4, &index, 4) || index < h[1]) return false;
        for (int guard = 0; guard < 4096; ++guard, ++index) {
            uint32_t chain; if (!readVa(chains + uint64_t(index - h[1]) * 4, &chain, 4)) return false;
            if ((chain | 1) == (hash | 1)) {
                uint8_t s[24]; if (!readVa(symtab + uint64_t(index) * 24, s, sizeof s)) return false;
                if (stringAt(u32(s)) == name && u16(s + 6)) { *out = {u64(s + 8), u64(s + 16), uint8_t(s[4] & 15)}; return true; }
            }
            if (chain & 1) return false;
        }
        return false;
    }
    std::vector<Segment> segments;
    uint64_t minVaddr = 0;
    bool hasDynamic = false;
private:
    static uint16_t u16(const uint8_t* p) { uint16_t v; memcpy(&v, p, 2); return v; }
    static uint32_t u32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }
    static uint64_t u64(const uint8_t* p) { uint64_t v; memcpy(&v, p, 8); return v; }
    std::string stringAt(uint64_t offset) const {
        std::string s;
        for (char c; s.size() < 128 && offset + s.size() < strsz && readVa(strtab + offset + s.size(), &c, 1) && c;) s += c;
        return s;
    }
    void readDynamic(const Segment& s) {
        for (uint64_t i = 0; i < std::min<uint64_t>(s.memsz / 16, 256); ++i) {
            uint64_t d[2]; if (!readVa(s.vaddr + i * 16, d, sizeof d) || !d[0]) break;
            hasDynamic = true;
            // Some manual loaders relocate d_ptr in place.
            const uint64_t ptr = memory_ && memoryBase_ && d[1] >= memoryBase_ ? d[1] - memoryBase_ + minVaddr : d[1];
            if (d[0] == 5) strtab = ptr; else if (d[0] == 6) symtab = ptr; else if (d[0] == 0x6ffffef5) gnuHash = ptr;
            else if (d[0] == 10) strsz = d[1]; else if (d[0] == 14) sonameOffset = d[1];
        }
    }
    Read read_;
    bool memory_ = false;
    uint64_t memoryBase_ = 0, strtab = 0, symtab = 0, gnuHash = 0, strsz = 0, sonameOffset = UINT64_MAX;
};

// ---- Branch stubs at a modified code location ----
struct Stub { const char* kind = nullptr; uint64_t target = 0; };   // kind null: no known pattern
inline int64_t signExtend(uint64_t v, int bits) { return int64_t(v << (64 - bits)) >> (64 - bits); }
// readWord reads 8 bytes of memory (literal pools); it may fail.
inline Stub decodeStub(const uint32_t* w, size_t n, uint64_t pc, const std::function<bool(uint64_t, uint64_t*)>& read8) {
    size_t i = 0;
    while (i < n && (w[i] == 0xd503201f || w[i] == 0xd503245f || w[i] == 0xd503249f || w[i] == 0xd50324df)) ++i;   // nop, bti
    if (i >= n) return {};
    const uint64_t at = pc + i * 4; const uint32_t a = w[i];
    if ((a & 0xfc000000) == 0x14000000) return {"B", at + uint64_t(signExtend(a & 0x3ffffff, 26) * 4)};
    if ((a & 0xfc000000) == 0x94000000) return {"BL", at + uint64_t(signExtend(a & 0x3ffffff, 26) * 4)};
    if ((a & 0xffe0001f) == 0xd4200000) return {"BRK", 0};
    if ((a & 0xffe0001f) == 0xd4000001) return {"SVC", 0};
    if (a == 0xd65f03c0) return {"RET", 0};
    if ((a & 0xfffffc1f) == 0xd61f0000) return {"BR", 0};
    // Register loads followed by BR/BLR/RET through the same register.
    uint64_t value = 0; int reg = -1; bool known = false; const char* kind = nullptr;
    for (size_t k = i; k < n && k < i + 6; ++k) {
        const uint32_t v = w[k]; const int rd = v & 31, rn = (v >> 5) & 31;
        if ((v & 0xff000000) == 0x58000000) {                                                     // LDR Xt, literal
            const uint64_t literal = pc + k * 4 + uint64_t(signExtend((v >> 5) & 0x7ffff, 19) * 4);
            value = 0; known = read8(literal, &value); reg = rd; kind = "LDR+BR";
        } else if ((v & 0x9f000000) == 0x90000000) {                                              // ADRP
            const uint64_t imm = (uint64_t((v >> 5) & 0x7ffff) << 2) | ((v >> 29) & 3);
            value = ((pc + k * 4) & ~uint64_t(4095)) + uint64_t(signExtend(imm, 21) * 4096); known = true; reg = rd; kind = "ADRP+BR";
        } else if (kind && (v & 0xff800000) == 0x91000000 && rn == reg) {                         // ADD Xd, Xn, #imm
            value += uint64_t((v >> 10) & 0xfff) << ((v >> 22) & 1 ? 12 : 0); reg = rd;
        } else if (kind && (v & 0xffc00000) == 0xf9400000 && rn == reg) {                         // LDR Xt, [Xn, #imm]
            const uint64_t slot = value + uint64_t((v >> 10) & 0xfff) * 8;
            known = known && read8(slot, &value); reg = rd;
        } else if ((v & 0xff800000) == 0xd2800000) {                                              // MOVZ
            value = uint64_t((v >> 5) & 0xffff) << (((v >> 21) & 3) * 16); known = true; reg = rd; kind = "MOVZ+BR";
        } else if (kind && (v & 0xff800000) == 0xf2800000 && rd == reg) {                         // MOVK
            const int shift = int((v >> 21) & 3) * 16;
            value = (value & ~(uint64_t(0xffff) << shift)) | (uint64_t((v >> 5) & 0xffff) << shift);
        } else if (kind && ((v & 0xfffffc1f) == 0xd61f0000 || (v & 0xfffffc1f) == 0xd63f0000 || (v & 0xfffffc1f) == 0xd65f0000) && rn == reg) {
            return {kind, known ? value : 0};
        } else if ((v & 0xffc003e0) != 0xa98003e0) break;                                         // tolerate STP ..., [sp, #-n]!
    }
    return {};
}
// Severity of changed code: a redirect into memory without a trusted file is direct hook evidence.
inline int codeChangeRisk(const Stub& stub, const std::vector<Region>& maps, const Paths& own) {
    if (!stub.kind || !stub.target) return 2;
    const Region* m = regionAt(maps, stub.target);
    if (!m) return 2;
    const Origin o = originOf(m->path, own);
    return o == Origin::System || o == Origin::OemApp ? 1 : o == Origin::Own ? 2 : 3;
}

// ---- Address gaps ----
struct Gap { uint64_t start, end; bool belowStack; };
inline std::vector<Gap> gapsOf(const std::vector<Region>& maps) {
    std::vector<Gap> out;
    for (size_t i = 1; i < maps.size(); ++i)
        if (maps[i].start > maps[i - 1].end) out.push_back({maps[i - 1].end, maps[i].start, maps[i].path == "[stack]"});
    return out;
}
// Both edges plus evenly spaced pages.
inline std::vector<uint64_t> gapProbes(const Gap& g, uint64_t page, size_t limit) {
    const uint64_t pages = (g.end - g.start) / page; std::vector<uint64_t> out;
    if (!pages) return out;
    const uint64_t n = std::min<uint64_t>(pages, std::max<size_t>(limit, 2));
    for (uint64_t i = 0; i < n; ++i) {
        // 128-bit free: split the division so huge gaps cannot overflow.
        const uint64_t index = n == 1 ? 0 : (pages - 1) / (n - 1) * i + (pages - 1) % (n - 1) * i / (n - 1);
        out.push_back(g.start + index * page);
    }
    return out;
}

// ---- Main thread stack tail ----
enum class StackTail { Magisk, AppProcess, OtherExec, Zeroed, Other };
inline StackTail classifyTail(const std::string& tail) {
    if (has(tail, "MAGISKTMP")) return StackTail::Magisk;
    if (has(tail, "app_process")) return StackTail::AppProcess;
    if (tail.find_first_not_of('\0') == std::string::npos) return StackTail::Zeroed;
    size_t end = tail.find_last_not_of('\0'), begin = tail.rfind('\0', end);
    begin = begin == std::string::npos ? 0 : begin + 1;
    for (size_t i = begin; i <= end; ++i) if (tail[i] < 0x20 || tail[i] > 0x7e) return StackTail::Other;
    return StackTail::OtherExec;
}
inline std::string printable(const std::string& in) {
    std::string out;
    for (char c : in) if (c) out += c >= 0x20 && c < 0x7f ? c : '.'; else if (!out.empty() && out.back() != '|') out += '|';
    return out;
}

// ---- Decoy windows: only absent -> fully resident counts ----
struct DecoyState {
    bool armed = false; unsigned touches = 0;
    // Returns true when this observation is a new event. The caller re-arms by dropping the pages.
    bool observe(size_t resident, size_t pages) {
        if (resident == 0) { armed = true; return false; }
        if (!armed || resident != pages) return false;
        armed = false; ++touches; return true;
    }
};

// ---- ZIP directory: overlapping entries ----
struct ZipReport { bool ok = false; const char* error = ""; size_t entries = 0, overlaps = 0, duplicates = 0; std::string firstOverlap; };
inline ZipReport inspectZip(uint64_t size, const Elf::Read& read) {
    ZipReport out;
    const auto u16 = [](const uint8_t* p) { return unsigned(p[0] | p[1] << 8); };
    const auto u32 = [](const uint8_t* p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; };
    const size_t tailSize = size_t(std::min<uint64_t>(size, 65557));
    std::vector<uint8_t> tail(tailSize);
    if (tailSize < 22 || !read(size - tailSize, tail.data(), tailSize)) { out.error = "读取尾部失败"; return out; }
    size_t e = tailSize - 22;
    while (u32(&tail[e]) != 0x06054b50) { if (!e) { out.error = "没有目录结束标记"; return out; } --e; }
    const unsigned count = u16(&tail[e + 10]); const uint32_t dirSize = u32(&tail[e + 12]), dirOff = u32(&tail[e + 16]);
    if (count == 0xffff || dirOff == UINT32_MAX) { out.error = "ZIP64 未支持"; return out; }
    if (dirSize > 16u << 20 || uint64_t(dirOff) + dirSize > size) { out.error = "目录范围无效"; return out; }
    std::vector<uint8_t> dir(dirSize);
    if (dirSize && !read(dirOff, dir.data(), dirSize)) { out.error = "读取目录失败"; return out; }
    struct Entry { uint64_t start, end; std::string name; };
    std::vector<Entry> entries; std::map<std::string, int> names;
    for (size_t p = 0, i = 0; i < count; ++i) {
        if (p + 46 > dir.size() || u32(&dir[p]) != 0x02014b50) { out.error = "目录项损坏"; return out; }
        const size_t nameLen = u16(&dir[p + 28]), extra = u16(&dir[p + 30]), comment = u16(&dir[p + 32]);
        if (p + 46 + nameLen > dir.size()) { out.error = "目录项损坏"; return out; }
        const uint64_t local = u32(&dir[p + 42]), packed = u32(&dir[p + 20]);
        uint8_t h[30];
        if (local + 30 > size || !read(local, h, sizeof h) || u32(h) != 0x04034b50) { out.error = "本地文件头无效"; return out; }
        entries.push_back({local, local + 30 + u16(h + 26) + u16(h + 28) + packed,
            std::string(reinterpret_cast<const char*>(&dir[p + 46]), nameLen)});
        if (names[entries.back().name]++) ++out.duplicates;
        p += 46 + nameLen + extra + comment;
    }
    std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) { return a.start < b.start; });
    uint64_t reach = 0;
    for (const Entry& x : entries) {
        if (x.start < reach || x.end > dirOff) { if (!out.overlaps++) out.firstOverlap = x.name; }
        reach = std::max(reach, x.end);
    }
    out.entries = entries.size(); out.ok = true; return out;
}

inline uint32_t crc32(const uint8_t* p, size_t n) {
    uint32_t c = ~0u;
    while (n--) { c ^= *p++; for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1))); }
    return ~c;
}

}  // namespace guard_self
