// Integrity checks of the App's own process. Loaded in-process: foreign memory is only read through
// process_vm_readv or a pipe, no handler is ever installed here, and code pages are never modified.
#include "guard_common.h"
#include "guard_self_logic.h"
#include <atomic>
#include <climits>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <jni.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <linux/prctl.h>
#include <link.h>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <set>
#include <stdexcept>
#include <sys/auxv.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef NT_ARM_HW_BREAK
#define NT_ARM_HW_BREAK 0x402
#define NT_ARM_HW_WATCH 0x403
#endif

namespace {
using namespace guard_self;
using guard::Check; using guard::Object; using guard::Severity; using guard::State;

// Direct system calls: results are -errno, libc wrappers and errno are not involved.
__attribute__((always_inline)) inline long sys(long nr, long a = 0, long b = 0, long c = 0, long d = 0, long e = 0, long f = 0) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a; register long x1 __asm__("x1") = b; register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d; register long x4 __asm__("x4") = e; register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
inline long addr(const void* p) { return long(reinterpret_cast<uintptr_t>(p)); }

struct Fd {
    int fd = -1;
    explicit Fd(long value) : fd(int(value)) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { if (fd >= 0) sys(__NR_close, fd); }
};
inline long openFile(const char* path, int flags = O_RDONLY) { return sys(__NR_openat, AT_FDCWD, addr(path), flags | O_CLOEXEC, 0); }

const uint64_t kPage = uint64_t(sysconf(_SC_PAGESIZE));
constexpr size_t kRows = 8;                  // hits listed per check; the real count goes into evidence
constexpr int kHeavyEvery = 8;               // rounds between forked helper runs

bool readFile(const char* path, std::string* out, long* error, size_t cap = 16u << 20) {
    Fd f(openFile(path)); out->clear();
    if (f.fd < 0) { *error = -f.fd; return false; }
    std::vector<char> buffer(65536);
    for (;;) {
        const long n = sys(__NR_read, f.fd, addr(buffer.data()), long(buffer.size()));
        if (n == -EINTR) continue;
        if (n < 0) { *error = -n; return false; }
        if (n == 0) return true;
        out->append(buffer.data(), size_t(n));
        if (out->size() > cap) { *error = EOVERFLOW; return false; }
    }
}
bool readAt(int fd, uint64_t offset, void* out, size_t size) {
    for (size_t done = 0; done < size;) {
        const long n = sys(__NR_pread64, fd, addr(static_cast<char*>(out) + done), long(size - done), long(offset + done));
        if (n == -EINTR) continue;
        if (n <= 0) return false;
        done += size_t(n);
    }
    return true;
}

// Reads this process's memory without being able to fault.
class SafeMemory {
public:
    // 0 on success, otherwise a positive errno. EFAULT means "not readable".
    int read(uint64_t address, void* out, size_t size) {
        if (!usePipe_) {
            iovec local{out, size}, remote{reinterpret_cast<void*>(address), size};
            const long n = sys(__NR_process_vm_readv, sys(__NR_getpid), addr(&local), 1, addr(&remote), 1, 0);
            if (n == long(size)) return 0;
            if (n >= 0 || n == -EFAULT) return EFAULT;
            vmError_ = int(-n); usePipe_ = true;
        }
        if (pipe_[0] < 0 && sys(__NR_pipe2, addr(pipe_), O_CLOEXEC | O_NONBLOCK) < 0) { pipe_[0] = -1; return EMFILE; }
        for (size_t done = 0; done < size;) {
            const size_t part = std::min<size_t>(size - done, 4096);
            const long n = sys(__NR_write, pipe_[1], long(address + done), long(part));
            if (n <= 0) return n == 0 ? EIO : int(-n);
            if (sys(__NR_read, pipe_[0], addr(static_cast<char*>(out) + done), n) != n) return EIO;
            done += size_t(n);
        }
        return 0;
    }
    const char* method() const { return usePipe_ ? "pipe" : "process_vm_readv"; }
    int vmError() const { return vmError_; }
private:
    bool usePipe_ = false; int vmError_ = 0; int pipe_[2] = {-1, -1};
};
SafeMemory gMemory;

bool resident(uint64_t start, size_t pages, std::vector<unsigned char>* out, int* error = nullptr) {
    out->assign(pages, 0);
    const long r = sys(__NR_mincore, long(start), long(pages * kPage), addr(out->data()));
    if (error) *error = r < 0 ? int(-r) : 0;
    for (auto& v : *out) v &= 1;
    return r == 0;
}

std::string hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llx", static_cast<unsigned long long>(v)); return b; }
std::string clip(const std::string& s, size_t n = 120) { return s.size() <= n ? s : "…" + s.substr(s.size() - n); }
std::string describe(const Region& m) {
    return hex(m.start) + "-" + hex(m.end) + " " + m.perm + " " + (m.path.empty() ? "(无名)" : clip(m.path));
}
Severity severityOf(int risk) { return risk >= 3 ? Severity::High : risk == 2 ? Severity::Medium : risk == 1 ? Severity::Low : Severity::Info; }

struct Finding { int risk; std::string label, detail; };
// Highest risk first; adds bounded rows and sets HIT when anything was found.
bool report(Check& c, std::vector<Finding> found, const std::string& unit) {
    if (found.empty()) return false;
    std::stable_sort(found.begin(), found.end(), [](const Finding& a, const Finding& b) { return a.risk > b.risk; });
    for (size_t i = 0; i < found.size() && i < kRows; ++i) c.hits.emplace_back(found[i].label, found[i].detail);
    c.evidence.put("matched", found.size());
    c.state = State::Hit; c.severity = severityOf(found[0].risk);
    c.summary = "发现 " + std::to_string(found.size()) + " " + unit;
    return true;
}
Check make(const char* id, const char* title, const char* ref, const char* caveat) {
    Check c; c.id = std::string("self.") + id; c.title = title; c.ref = ref; c.caveat = caveat; return c;
}
void finish(Check& c, State s, const std::string& summary) { c.state = s; c.severity = Severity::Info; c.summary = summary; }

// Temporarily allows same-UID ptrace-style access. Release builds are non-dumpable, debug builds are not.
struct Dumpable {
    const long old = sys(__NR_prctl, PR_GET_DUMPABLE);
    const bool ok = old == 1 || (old == 0 && sys(__NR_prctl, PR_SET_DUMPABLE, 1) == 0);   // value 2 could not be restored
    ~Dumpable() { if (old == 0) sys(__NR_prctl, PR_SET_DUMPABLE, 0); }
};

struct Scan {
    Paths own; std::string apk;
    std::string raw; std::vector<Region> maps;
    size_t malformed = 0; long error = 0; bool ok = false;
    int64_t deadline = 0;
    bool late() const { return guard::nowNs() > deadline; }
    bool refresh() {
        ok = readFile("/proc/self/maps", &raw, &error);
        maps = parseMaps(raw, &malformed); raw.clear(); raw.shrink_to_fit();
        // Own code must be listed as executable, otherwise the list itself cannot be used.
        const Region* me = regionAt(maps, uint64_t(addr(reinterpret_cast<const void*>(&openFile))));
        ok = ok && !malformed && me && me->x();
        return ok;
    }
    // Which file or memory an address belongs to, for reports.
    std::string owner(uint64_t a) const {
        const Region* m = regionAt(maps, a);
        return m ? (m->path.empty() ? std::string("匿名内存 ") + m->perm : clip(m->path, 80)) + "+" + hex(a - m->start + m->offset) : "未映射地址 " + hex(a);
    }
};

// ---- Decoys (created first so every other check can prove it leaves them alone) ----
struct Decoy { const char* name; int prot; uint64_t window = 0; int error = 0; bool named = false; DecoyState state; };
constexpr size_t kDecoyPages = 4;
struct Decoys {
    Decoy items[5] = {{nullptr, PROT_READ, 0, 0, false, {}}, {nullptr, PROT_READ | PROT_WRITE, 0, 0, false, {}},
        {"libc_malloc", PROT_READ, 0, 0, false, {}}, {"libc_malloc", PROT_READ | PROT_WRITE, 0, 0, false, {}},
        {"libUE4.so", PROT_READ | PROT_WRITE, 0, 0, false, {}}};
    uint64_t control = 0; bool created = false;
    unsigned eventRounds = 0; int lastEvent = -1;
    static uint64_t window(int prot, const char* name, int* error, bool* named) {
        const size_t size = (kDecoyPages + 2) * kPage;     // PROT_NONE guards on both sides prevent VMA merging
        const long base = sys(__NR_mmap, 0, long(size), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base < 0) { *error = int(-base); return 0; }
        const long at = base + long(kPage), length = long(kDecoyPages * kPage);
        const long r = sys(__NR_mprotect, at, length, prot);
        if (r < 0) { *error = int(-r); sys(__NR_munmap, base, long(size)); return 0; }
        *named = name && sys(__NR_prctl, PR_SET_VMA, 0 /* PR_SET_VMA_ANON_NAME */, at, length, addr(name)) == 0;
        return uint64_t(at);
    }
    void create() {
        if (created) return;
        created = true;
        for (Decoy& d : items) d.window = window(d.prot, d.name, &d.error, &d.named);
        int e = 0; bool n = false; control = window(PROT_READ | PROT_WRITE, nullptr, &e, &n);
    }
    bool owns(const Region& m) const {
        for (const Decoy& d : items) if (d.window && m.contains(d.window)) return true;
        return control && m.contains(control);
    }
} gDecoys;

size_t residentCount(uint64_t window) {
    std::vector<unsigned char> v; if (!resident(window, kDecoyPages, &v)) return SIZE_MAX;
    return size_t(std::count(v.begin(), v.end(), 1));
}
void dropPages(uint64_t window) { sys(__NR_madvise, long(window), long(kDecoyPages * kPage), MADV_DONTNEED); }

Check decoyPages(int round) {
    Check c = make("decoy_pages", "内存诱饵页", "6 内存诱饵页", "崩溃转储和内存诊断工具也会读取这些页；只读已驻留页的工具不会触发。");
    bool control = false;
    if (gDecoys.control) {
        dropPages(gDecoys.control);
        const size_t before = residentCount(gDecoys.control); std::vector<char> buffer(kDecoyPages * kPage);
        const int error = gMemory.read(gDecoys.control, buffer.data(), buffer.size());
        control = before == 0 && error == 0 && residentCount(gDecoys.control) == kDecoyPages;
        dropPages(gDecoys.control);
        control = control && residentCount(gDecoys.control) == 0;
    }
    std::vector<Finding> found; std::vector<std::string> rows; size_t usable = 0; bool event = false;
    for (Decoy& d : gDecoys.items) {
        const size_t count = d.window ? residentCount(d.window) : SIZE_MAX;
        const bool ready = count != SIZE_MAX; usable += ready;
        if (ready && control && d.state.observe(count, kDecoyPages)) {
            event = true; dropPages(d.window); d.state.observe(residentCount(d.window), kDecoyPages);
        }
        if (d.state.touches) found.push_back({0, std::string(d.name ? d.name : "无名") + (d.prot & PROT_WRITE ? " 可写诱饵" : " 只读诱饵"),
            "由未驻留变为全部驻留，累计 " + std::to_string(d.state.touches) + " 次"});
        rows.push_back(Object().put("name", d.name ? d.name : "").put("writable", bool(d.prot & PROT_WRITE)).put("named", d.named)
            .put("resident", ready ? int(count) : -1).put("touches", d.state.touches).put("errno", d.error).str());
    }
    // One event may be a one-off dump; repeated events mean something keeps walking the address space.
    if (event) { ++gDecoys.eventRounds; gDecoys.lastEvent = round; }
    for (Finding& f : found) f.risk = gDecoys.eventRounds >= 2 ? 2 : 1;
    c.evidence.put("control", control).put("pagesPerWindow", kDecoyPages).put("eventRounds", gDecoys.eventRounds).put("lastEventRound", gDecoys.lastEvent).put("round", round).raw("windows", guard::array(rows));
    if (!control || !usable) finish(c, State::Unsupported, "驻留查询的对照未通过，诱饵不可用");
    else if (report(c, found, "组诱饵页被外部读取")) return c;
    else if (usable < 5) finish(c, State::Limited, "只有 " + std::to_string(usable) + " 组诱饵可用，未见读取");
    else finish(c, State::Clear, "5 组诱饵页未被读取");
    return c;
}

// ---- 1. Executable file mappings ----
Check injectedModules(const Scan& s) {
    Check c = make("injected_modules", "陌生可执行模块", "6 加载库白名单", "厂商系统组件和调试工具（如 Android Studio 的附加代理）也会加载额外模块。");
    struct stat data{}; const bool haveData = stat("/data", &data) == 0;
    std::map<std::string, Finding> found; std::set<std::string> files; std::map<std::string, int> origins; bool libc = false;
    for (const Region& m : s.maps) {
        if (!m.x() || m.path.empty() || m.path[0] == '[') continue;
        const Origin o = originOf(m.path, s.own);
        files.insert(m.path); ++origins[text(o)]; libc |= o == Origin::System && baseName(m.path) == "libc.so";
        int risk = moduleRisk(o); std::string why = text(o);
        // Bind-mounted module files keep a system path but live on the userdata filesystem.
        const bool partition = starts(m.path, "/system/") || starts(m.path, "/system_ext/") || starts(m.path, "/vendor/") || starts(m.path, "/product/") || starts(m.path, "/apex/");
        if (partition && haveData && m.inode && major(data.st_dev) && m.major == major(data.st_dev) && m.minor == minor(data.st_dev)) {
            risk = 2; why = "系统路径，但文件位于 data 分区";
        }
        if (risk) found.emplace(m.path, Finding{risk, baseName(m.path), why + "：" + describe(m)});
    }
    Object byOrigin; for (const auto& o : origins) byOrigin.put(o.first.c_str(), o.second);
    c.evidence.put("regions", s.maps.size()).put("executableFiles", files.size()).put("mappingsByOrigin", byOrigin).put("libcListed", libc);
    std::vector<Finding> rows; for (auto& f : found) rows.push_back(std::move(f.second));
    if (!libc) finish(c, State::Limited, "清单中没有系统 libc，模块清单不可信");
    else if (!report(c, rows, "个白名单以外的可执行模块")) finish(c, State::Clear, "已核对 " + std::to_string(files.size()) + " 个可执行文件，均来自系统或本应用");
    return c;
}

// ---- 2. ELF images without a file ----
struct Image { uint64_t base; std::string soname; uint32_t crc; bool codeInAnon, linker; const Region* region; };
struct Loaded { uint64_t base; bool found; };
bool knownToLinker(uint64_t base) {
    Loaded q{base, false};
    dl_iterate_phdr([](dl_phdr_info* info, size_t, void* p) {
        auto* want = static_cast<Loaded*>(p);
        for (int i = 0; i < info->dlpi_phnum; ++i)
            if (info->dlpi_phdr[i].p_type == PT_LOAD) {
                want->found |= ((info->dlpi_addr + info->dlpi_phdr[i].p_vaddr) & ~(kPage - 1)) == want->base; break;
            }
        return 0;
    }, &q);
    return q.found;
}
bool noFile(const Region& m, const Paths& own) {
    const Origin o = originOf(m.path, own);
    return o == Origin::Anonymous || o == Origin::Jit || o == Origin::Memfd || o == Origin::SharedMemory;
}
bool inspectImage(const Scan& s, const Region& m, uint64_t base, Image* out) {
    unsigned char magic[8];
    if (gMemory.read(base, magic, sizeof magic) || memcmp(magic, "\x7f" "ELF", 4) || magic[4] != 2) return false;
    Elf elf;
    if (!elf.open([base](uint64_t p, void* o, size_t n) { return gMemory.read(base + p, o, n) == 0; }, true, base)) return false;
    *out = Image{base, elf.soname(), 0, false, knownToLinker(base), &m};
    for (const Segment& g : elf.segments) {
        if (g.type != 1 || !(g.flags & 1)) continue;
        const Region* code = regionAt(s.maps, base + g.vaddr - elf.minVaddr);
        out->codeInAnon |= code && code->x() && noFile(*code, s.own);
    }
    std::vector<uint8_t> page(4096); if (!gMemory.read(base, page.data(), page.size())) out->crc = crc32(page.data(), page.size());
    return true;
}
// Minimal shared object whose only purpose is to be found by this check.
struct ControlImage {
    uint64_t base = 0; bool executable = false;
    ControlImage() {
        const long p = sys(__NR_mmap, 0, long(kPage), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p < 0) return;
        base = uint64_t(p); auto* b = reinterpret_cast<uint8_t*>(p);
        auto* h = reinterpret_cast<Elf64_Ehdr*>(b); memcpy(h->e_ident, "\x7f" "ELF\2\1\1", 7);
        h->e_type = ET_DYN; h->e_machine = EM_AARCH64; h->e_phoff = 64; h->e_phentsize = 56; h->e_phnum = 2;
        auto* ph = reinterpret_cast<Elf64_Phdr*>(b + 64);
        ph[0].p_type = PT_LOAD; ph[0].p_flags = PF_R | PF_X; ph[0].p_filesz = ph[0].p_memsz = 1024;
        ph[1].p_type = PT_DYNAMIC; ph[1].p_offset = ph[1].p_vaddr = 256; ph[1].p_filesz = ph[1].p_memsz = 64;
        auto* d = reinterpret_cast<Elf64_Dyn*>(b + 256);
        d[0].d_tag = DT_STRTAB; d[0].d_un.d_ptr = 512; d[1].d_tag = DT_STRSZ; d[1].d_un.d_val = 32; d[2].d_tag = DT_SONAME; d[2].d_un.d_val = 1;
        memcpy(b + 513, "guard-control.so", 17);
        executable = sys(__NR_mprotect, p, long(kPage), PROT_READ | PROT_EXEC) == 0;
    }
    ControlImage(const ControlImage&) = delete;
    ControlImage& operator=(const ControlImage&) = delete;
    ~ControlImage() { if (base) sys(__NR_munmap, long(base), long(kPage)); }
};
Check anonymousElf(const Paths& own) {
    Check c = make("anonymous_elf", "匿名可执行模块", "6 匿名可执行模块", "只覆盖仍保留 ELF 头的模块；抹去文件头后不会命中。");
    const ControlImage control; Scan s; s.own = own;
    if (!s.refresh()) { finish(c, State::Error, "映射清单读取失败"); return c; }
    std::vector<Finding> found; size_t regions = 0, pages = 0, skipped = 0; bool controlSeen = false;
    std::vector<unsigned char> present;
    const auto inspect = [&](const Region& m, uint64_t at) {
        Image image; if (!inspectImage(s, m, at, &image)) return;
        if (control.base && at == control.base) { controlSeen = image.soname == "guard-control.so" && image.codeInAnon; return; }
        // The linker itself copies incompatible-alignment libraries to anonymous memory on 16 KB devices.
        const int risk = image.linker || !image.codeInAnon ? 1 : 3;
        found.push_back({risk, image.soname.empty() ? "未命名 ELF" : clip(image.soname, 60),
            describe(m) + "，基址 " + hex(at) + "，首页 CRC32 " + hex(image.crc) + (image.linker ? "，由系统链接器加载" : "")});
    };
    for (size_t i = 0; i < s.maps.size(); ++i) {
        const Region& m = s.maps[i];
        if (!m.x() || !m.r() || !noFile(m, own) || gDecoys.owns(m)) continue;
        ++regions;
        const size_t total = size_t(m.size() / kPage), count = std::min<size_t>(total, 32768);
        skipped += total - count;
        if (!resident(m.start, count, &present)) continue;
        for (size_t p = 0; p < count; ++p) if (present[p]) { ++pages; inspect(m, m.start + p * kPage); }
        // A manual loader keeps the header in a read-only segment directly in front of the code.
        for (size_t k = i; k-- > 0 && i - k <= 3;) {
            const Region& h = s.maps[k];
            if (h.end != s.maps[k + 1].start || !h.r() || h.x() || !h.path.empty() || gDecoys.owns(h)) break;
            if (resident(h.start, 1, &present) && present[0]) { ++pages; inspect(h, h.start); }
        }
    }
    c.evidence.put("executableRegions", regions).put("residentPagesChecked", pages).put("pagesBeyondLimit", skipped)
        .put("controlExecutable", control.executable).put("controlRecovered", controlSeen);
    if (!controlSeen) finish(c, control.executable ? State::Limited : State::Unsupported, control.executable ? "自建匿名 ELF 未被找回，结果不可用" : "系统不允许建立匿名可执行对照页");
    else if (report(c, found, "个没有文件的 ELF 模块")) return c;
    else if (skipped) finish(c, State::Limited, "部分大区域未查完，已查部分没有 ELF");
    else finish(c, State::Clear, std::to_string(regions) + " 段无文件可执行内存中没有其他 ELF 头");
    return c;
}

// ---- 3. Framework names ----
Check hookFrameworks(const Scan& s) {
    Check c = make("hook_framework_maps", "Hook 框架映射", "6 注入框架痕迹分类", "改名后的框架不会命中；系统性能分析也可能使用 uprobes。");
    std::map<std::string, Finding> found; size_t uuidShared = 0;
    for (const Region& m : s.maps) {
        const Trace t = frameworkTrace(m, s.own); if (!t.name) continue;
        if (!t.risk) { ++uuidShared; continue; }
        const std::string key = std::string(t.name) + "|" + m.path; auto at = found.find(key);
        if (at == found.end() || at->second.risk < t.risk) found[key] = Finding{t.risk, t.name, describe(m)};
    }
    // Agent threads keep their names even when the mapping is renamed.
    size_t threads = 0; std::vector<std::string> generic;
    if (DIR* d = opendir("/proc/self/task")) {
        while (dirent* e = readdir(d)) {
            if (e->d_name[0] == '.') continue;
            std::string name; long error = 0;
            if (!readFile((std::string("/proc/self/task/") + e->d_name + "/comm").c_str(), &name, &error)) continue;
            while (!name.empty() && name.back() == '\n') name.pop_back();
            ++threads;
            if (has(name, "gum-js-loop") || has(name, "frida") || has(name, "linjector")) found["thread|" + name] = Finding{3, "注入框架线程", name};
        }
        closedir(d);
    }
    Region sample; const bool control = parseRegion("7000000000-7000001000 r-xp 00000000 00:01 7 /memfd:frida-agent-64.so (deleted)", &sample)
        && frameworkTrace(sample, s.own).risk == 3 && parseRegion("7000000000-7000001000 r-xp 00000000 fe:01 7 /system/lib64/android.hardware.usb.gadget@1.0.so", &sample)
        && !frameworkTrace(sample, s.own).name;
    c.evidence.put("regions", s.maps.size()).put("threads", threads).put("uuidSharedMemoryNotExecutable", uuidShared).put("classifierControl", control);
    std::vector<Finding> rows; for (auto& f : found) rows.push_back(std::move(f.second));
    if (!control || !threads) finish(c, State::Limited, "分类器或线程清单的对照未通过");
    else if (!report(c, rows, "处框架特征")) finish(c, State::Clear, "映射和 " + std::to_string(threads) + " 个线程名中没有已知框架特征");
    return c;
}

// ---- 4 and 5. Code in memory against the file it was mapped from ----
bool isCritical(const std::string& path, const Paths& own) {
    const Origin o = originOf(path, own); const std::string b = baseName(path);
    if (o == Origin::Own) return ends(b, ".so");
    if (o != Origin::System) return false;
    for (const char* n : {"libc.so", "libdl.so", "libart.so", "linker64", "libsigchain.so", "libbinder.so", "libandroid_runtime.so"}) if (b == n) return true;
    return false;
}
struct Module {
    std::string path, error; Fd file; Elf elf; uint64_t bias = 0, end = 0; bool ok = false;
    explicit Module(const Region& first) : path(first.path), file(openFile(first.path.c_str())), end(first.end) {
        struct stat st{};
        if (file.fd < 0) { error = "打开失败 errno " + std::to_string(-file.fd); return; }
        if (first.offset) { error = "没有首段映射"; return; }
        if (fstat(file.fd, &st) || uint64_t(st.st_ino) != first.inode) { error = "磁盘文件与映射文件不是同一个"; return; }
        const int fd = file.fd;
        if (!elf.open([fd](uint64_t p, void* o, size_t n) { return readAt(fd, p, o, n); }, false)) { error = "ELF 解析失败"; return; }
        bias = first.start - elf.minVaddr; ok = true;
        for (const Segment& g : elf.segments) if (g.type == 1) end = std::max(end, bias + g.vaddr + g.memsz);
    }
};
// One entry per loaded image. Small files map several segments from offset 0, so instances are separated by image size.
std::vector<std::unique_ptr<Module>> criticalModules(const Scan& s) {
    std::vector<std::unique_ptr<Module>> out;
    for (const Region& m : s.maps) {
        if (!isCritical(m.path, s.own)) continue;
        const bool known = std::any_of(out.begin(), out.end(), [&](const auto& q) { return q->path == m.path && (m.start < q->end || !q->ok); });
        if (!known) out.push_back(std::make_unique<Module>(m));
    }
    return out;
}
std::string stubText(const Scan& s, const Stub& stub) {
    if (!stub.kind) return "非跳转改动";
    return std::string(stub.kind) + (stub.target ? " → " + s.owner(stub.target) : "");
}
Stub stubAt(uint64_t address) {
    uint32_t w[8]; size_t n = 8;
    while (n && gMemory.read(address, w, n * 4)) n /= 2;
    return n ? decodeStub(w, n, address, [](uint64_t a, uint64_t* v) { return gMemory.read(a, v, 8) == 0; }) : Stub{};
}
Check codePages(const Scan& s) {
    Check c = make("rwx_pages", "代码页权限与改动", "7 代码页的脏页与权限；7 内存代码与磁盘文件对照", "调试器软件断点和系统热补丁也会改动代码页。");
    std::vector<Finding> found; size_t rwx = 0, jit = 0;
    for (const Region& m : s.maps) {
        if (!m.x() || !m.w()) continue;
        const Origin o = originOf(m.path, s.own);
        // V8 and other JIT engines in stock libraries use named or unnamed rwx pages.
        if (o == Origin::Jit || has(m.path, "[anon:v8") || has(m.path, "[anon:dalvik")) { ++jit; continue; }
        ++rwx; const int risk = isCritical(m.path, s.own) || o == Origin::RootPath || o == Origin::Memfd ? 2 : 1;
        found.push_back({risk, "可写可执行映射", describe(m)});
    }
    // smaps: anonymous pages inside a file-backed code mapping are pages somebody wrote to.
    // Private_Dirty alone is not used because freshly installed files are dirty in the page cache.
    SmapsParser smaps([&](const Region& m) { return m.x() && isCritical(m.path, s.own); });
    long smapsError = 0;
    { Fd f(openFile("/proc/self/smaps"));
      if (f.fd < 0) smapsError = -f.fd;
      std::vector<char> buffer(65536);
      for (long n; f.fd >= 0 && (n = sys(__NR_read, f.fd, addr(buffer.data()), long(buffer.size()))) != 0;) {
          if (n < 0) { smapsError = -n; break; }
          smaps.feed(buffer.data(), size_t(n));
      } }
    const bool smapsOk = !smapsError && !smaps.rows.empty() && smaps.fields == smaps.rows.size() * 2;
    uint64_t copiedKb = 0, dirtyKb = 0;
    for (const Smap& r : smaps.rows) {
        copiedKb += r.anonymousKb; dirtyKb += r.privateDirtyKb;
        if (r.anonymousKb) found.push_back({1, "代码页被写过", describe(r.region) + "，私有副本 " + std::to_string(r.anonymousKb) + " KB"});
    }
    std::vector<std::string> rows, unreadable; uint64_t compared = 0; size_t modules = 0, incomplete = 0, changedPages = 0;
    std::vector<uint8_t> a(65536), b(65536);
    for (const auto& module : criticalModules(s)) {
        const Module& m = *module; uint64_t bytes = 0, missed = 0; size_t changed = 0;
        if (!m.ok) { ++incomplete; if (unreadable.size() < kRows) unreadable.push_back(guard::quote(baseName(m.path) + "：" + m.error)); continue; }
        ++modules;
        for (const Segment& g : m.elf.segments) {
            if (g.type != 1 || !(g.flags & 1)) continue;
            const uint64_t from = m.bias + g.vaddr, to = from + g.filesz;
            for (const Region& r : s.maps) {
                if (r.end <= from || r.start >= to) continue;
                if (r.path != m.path) found.push_back({2, "代码段被其他内存替换", baseName(m.path) + "：" + describe(r)});
                else if (!r.x()) found.push_back({2, "代码段缺少执行权限", describe(r)});
            }
            for (uint64_t at = 0; at < g.filesz && !s.late();) {
                const size_t n = size_t(std::min<uint64_t>(a.size(), g.filesz - at));
                if (!readAt(m.file.fd, g.offset + at, a.data(), n)) { missed += g.filesz - at; break; }
                if (gMemory.read(from + at, b.data(), n)) { missed += n; at += n; continue; }
                bytes += n;
                if (memcmp(a.data(), b.data(), n)) for (size_t page = 0; page < n; page += 4096) {
                    const size_t length = std::min<size_t>(4096, n - page);
                    if (!memcmp(&a[page], &b[page], length)) continue;
                    size_t i = page; while (a[i] == b[i]) ++i;
                    const uint64_t where = (from + at + i) & ~uint64_t(3); const Stub stub = stubAt(where);
                    ++changed; ++changedPages;
                    if (changed <= 4) found.push_back({codeChangeRisk(stub, s.maps, s.own), "内存代码与文件不同",
                        baseName(m.path) + "+" + hex(where - m.bias) + "：" + stubText(s, stub)});
                }
                at += n;
            }
        }
        compared += bytes; incomplete += missed != 0 || !bytes;
        if (rows.size() < 12) rows.push_back(Object().put("module", clip(baseName(m.path), 48)).put("bytes", bytes).put("unread", missed).put("changedPages", changed).str());
    }
    c.evidence.put("rwxMappings", rwx).put("jitRwxMappings", jit).put("smapsUsable", smapsOk).put("smapsErrno", smapsError)
        .put("privateCopyKb", copiedKb).put("privateDirtyKb", dirtyKb).put("comparedBytes", compared).put("changedPages", changedPages)
        .raw("modules", guard::array(rows)).raw("notCompared", guard::array(unreadable));
    if (!modules || !compared) finish(c, State::Limited, "没有可对照的系统代码");
    else if (report(c, found, "处代码页异常")) return c;
    else if (incomplete || !smapsOk) finish(c, State::Limited, "部分模块未能完整对照，已查部分一致");
    else finish(c, State::Clear, std::to_string(modules) + " 个关键模块的代码与磁盘文件一致，没有可写可执行映射");
    return c;
}
Check libcEntries(const Scan& s) {
    Check c = make("libc_entry_integrity", "系统函数入口", "7 系统函数入口读回", "调试器会在函数入口写断点；只比较列出的函数。");
    static const char* const kLibc[] = {"open", "openat", "__openat", "read", "pread64", "write", "close", "ioctl", "__ioctl", "mmap", "mprotect", "munmap", "ptrace", "kill",
        "tgkill", "syscall", "fork", "execve", "fopen", "fgets", "readlinkat", "faccessat", "fstatat", "opendir", "readdir", "clock_gettime", "gettimeofday", "sigaction",
        "prctl", "process_vm_readv", "pthread_create", "connect", "sendto", "recvfrom", "strstr", "strcmp", "memcpy", "__system_property_get", "__system_property_read_callback"};
    static const char* const kDl[] = {"dlopen", "dlsym", "android_dlopen_ext", "dladdr", "dl_iterate_phdr"};
    std::vector<Finding> found; std::vector<std::string> missing; size_t checked = 0, resolvers = 0, foreign = 0; bool libc = false, dl = false;
    for (const auto& module : criticalModules(s)) {
        const Module& m = *module; const std::string b = baseName(m.path); const bool isLibc = b == "libc.so", isDl = b == "libdl.so";
        if ((!isLibc && !isDl) || originOf(m.path, s.own) != Origin::System) continue;
        if (!m.ok) { missing.push_back(guard::quote(b + "：" + m.error)); continue; }
        size_t good = 0;
        const auto one = [&](const char* name) {
            Symbol symbol; uint64_t offset; uint8_t disk[32], memory[32];
            if (!m.elf.find(name, &symbol) || !m.elf.position(symbol.value, &offset)) { missing.push_back(guard::quote(name)); return; }
            const uint64_t at = m.bias + symbol.value; const size_t n = std::max<size_t>(8, std::min<uint64_t>(sizeof disk, symbol.size ? symbol.size & ~3ull : 16));
            const Region* r = regionAt(s.maps, at);
            if (!r || r->path != m.path || r->offset + (at - r->start) != offset) {
                found.push_back({2, name, "入口不在 " + b + " 的文件映射内：" + s.owner(at)}); return;
            }
            if (!readAt(m.file.fd, offset, disk, n) || gMemory.read(at, memory, n)) { missing.push_back(guard::quote(name)); return; }
            ++checked; ++good; resolvers += symbol.type == 10;      // STT_GNU_IFUNC: the resolver's code is compared
            if (memcmp(disk, memory, n)) {
                const Stub stub = stubAt(at);
                found.push_back({codeChangeRisk(stub, s.maps, s.own), name, "入口字节与磁盘不同：" + stubText(s, stub)});
            }
            // Where callers actually end up. libsigchain legitimately overrides the signal functions.
            if (symbol.type != 10) if (void* p = dlsym(RTLD_DEFAULT, name)) {
                const uint64_t resolved = uint64_t(addr(p)); if (resolved == at) return;
                ++foreign; const Region* t = regionAt(s.maps, resolved);
                const int risk = t ? moduleRisk(originOf(t->path, s.own)) : 0;
                if (!t || risk || t->path.empty() || t->path[0] == '[') found.push_back({2, name, "符号解析到 " + s.owner(resolved)});
            }
        };
        if (isLibc) for (const char* n : kLibc) one(n);
        if (isDl) for (const char* n : kDl) one(n);
        libc |= isLibc && good > 20; dl |= isDl && good >= 3;
    }
    // Decoder control: LDR x17, #8; BR x17; literal.
    const uint32_t words[] = {0x58000051, 0xd61f0220}; const Stub control = decodeStub(words, 2, 0x1000, [](uint64_t a, uint64_t* v) { *v = 0x7788; return a == 0x1008; });
    const bool decoder = control.kind && control.target == 0x7788;
    if (missing.size() > 12) missing.resize(12);
    c.evidence.put("checked", checked).put("ifuncResolvers", resolvers).put("resolvedElsewhere", foreign).put("decoderControl", decoder).raw("notChecked", guard::array(missing));
    if (!libc || !decoder) finish(c, State::Limited, "libc 入口未能完整对照");
    else if (report(c, found, "个函数入口异常")) return c;
    else if (!dl) finish(c, State::Limited, "libc 入口一致，libdl 未能对照");
    else finish(c, State::Clear, std::to_string(checked) + " 个系统函数入口与磁盘文件一致");
    return c;
}

// ---- 6. Memory that exists but is not listed ----
Check mapsGap(const Scan& first) {
    Check c = make("maps_gap", "映射清单间隙", "6 映射间隙与匿名页", "大间隙只抽样；其他线程正在申请内存时需多次复核。");
    const auto occupied = [](uint64_t a, bool belowStack) {
        std::vector<unsigned char> v; unsigned char b;
        if (resident(a, 1, &v)) return true;                          // succeeds for any mapping, even PROT_NONE
        // Reading right below [stack] would grow the stack instead of failing.
        return !belowStack && gMemory.read(a, &b, 1) == 0;
    };
    const long page = sys(__NR_mmap, 0, long(kPage), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned char byte = 0; std::vector<unsigned char> v; int unmappedError = 0;
    const bool positive = page > 0 && occupied(uint64_t(page), false) && gMemory.read(uint64_t(addr(&byte)), &byte, 1) == 0;
    const bool negative = page > 0 && gMemory.read(uint64_t(page), &byte, 1) == EFAULT && !resident(0, 1, &v, &unmappedError) && unmappedError == ENOMEM;
    if (page > 0) sys(__NR_munmap, page, long(kPage));
    std::vector<Gap> gaps = gapsOf(first.maps); std::vector<std::pair<uint64_t, bool>> suspects; size_t probes = 0; bool complete = true;
    for (const Gap& g : gaps) {
        if (probes > 60000 || first.late()) { complete = false; break; }
        for (uint64_t a : gapProbes(g, kPage, 16)) { ++probes; if (occupied(a, g.belowStack)) suspects.emplace_back(a, g.belowStack); }
    }
    // A real hidden mapping stays occupied and unlisted across fresh lists; ordinary races do not.
    const size_t initial = suspects.size();
    for (int again = 0; again < 4 && !suspects.empty(); ++again) {
        const timespec pause{0, 30000000}; nanosleep(&pause, nullptr);
        Scan fresh; fresh.own = first.own; if (!fresh.refresh()) { complete = false; suspects.clear(); break; }
        suspects.erase(std::remove_if(suspects.begin(), suspects.end(), [&](const auto& a) {
            return regionAt(fresh.maps, a.first) || !occupied(a.first, a.second); }), suspects.end());
        // Listed again after the probe: mapped between the two steps.
        Scan after; after.own = first.own; if (!after.refresh()) { complete = false; suspects.clear(); break; }
        suspects.erase(std::remove_if(suspects.begin(), suspects.end(), [&](const auto& a) { return regionAt(after.maps, a.first) != nullptr; }), suspects.end());
    }
    std::vector<Finding> found; for (const auto& a : suspects) found.push_back({3, "清单外的内存", hex(a.first) + "，多次重读的清单均未列出"});
    c.evidence.put("gaps", gaps.size()).put("probes", probes).put("racesDiscarded", initial - suspects.size()).put("reader", gMemory.method())
        .put("readerErrno", gMemory.vmError()).put("positiveControl", positive).put("negativeControl", negative);
    if (!positive || !negative) finish(c, State::Unsupported, "内存占用查询的对照未通过");
    else if (report(c, found, "个地址有内存但不在清单中")) return c;
    else if (!complete) finish(c, State::Limited, "间隙未查完，已查部分为空");
    else finish(c, State::Clear, std::to_string(gaps.size()) + " 个间隙的抽样地址均为空");
    return c;
}

// ---- 7. Tracers and signal handlers ----
struct KernelAction { uint64_t handler, flags, restorer, mask; };
Check debugger(const Scan& s) {
    Check c = make("debugger", "调试器与信号处理器", "8 调试器与信号处理器", "系统生成崩溃或卡顿报告时会短暂附着；开发者调试本应用时必然命中。");
    std::map<int, int> tracers; size_t threads = 0; bool complete = true; std::string seccomp;
    // A tracer attaches to single threads; system stack dumps detach within moments.
    for (int again = 0; again < 3; ++again) {
        std::map<int, int> now; threads = 0;
        DIR* d = opendir("/proc/self/task"); if (!d) { complete = false; break; }
        while (dirent* e = readdir(d)) {
            if (e->d_name[0] == '.') continue;
            std::string text; long error = 0;
            if (!readFile((std::string("/proc/self/task/") + e->d_name + "/status").c_str(), &text, &error)) { complete &= error == ENOENT || error == ESRCH; continue; }
            const size_t at = text.find("\nTracerPid:"); if (at == std::string::npos) { complete = false; continue; }
            ++threads; if (const int pid = atoi(text.c_str() + at + 11)) now[atoi(e->d_name)] = pid;
            const size_t f = text.find("\nSeccomp:"); if (f != std::string::npos && atoi(e->d_name) == int(sys(__NR_gettid))) seccomp = std::to_string(atoi(text.c_str() + f + 9));
        }
        closedir(d);
        if (!again) tracers = now;
        else for (auto it = tracers.begin(); it != tracers.end();) it = now.count(it->first) && now[it->first] == it->second ? std::next(it) : tracers.erase(it);
        if (tracers.empty()) break;
        const timespec pause{0, 300000000}; nanosleep(&pause, nullptr);
    }
    std::vector<Finding> found; for (const auto& t : tracers) found.push_back({2, "线程被跟踪", "TID " + std::to_string(t.first) + "，跟踪者 PID " + std::to_string(t.second)});
    // Kernel view of the handlers: libsigchain filters what sigaction() reports.
    struct Row { int number; const char* name; };
    static const Row kSignals[] = {{SIGTRAP, "SIGTRAP"}, {SIGSEGV, "SIGSEGV"}, {SIGBUS, "SIGBUS"}, {SIGILL, "SIGILL"}, {SIGFPE, "SIGFPE"}, {SIGABRT, "SIGABRT"}, {SIGSYS, "SIGSYS"}};
    Object handlers; size_t readable = 0, installed = 0;
    for (const Row& r : kSignals) {
        KernelAction act{}; if (sys(__NR_rt_sigaction, r.number, 0, addr(&act), 8) < 0) continue;
        ++readable; if (act.handler <= 1) { handlers.put(r.name, act.handler ? "忽略" : "默认"); continue; }
        ++installed; const std::string owner = s.owner(act.handler); handlers.put(r.name, owner);
        const Region* m = regionAt(s.maps, act.handler);
        const int risk = !m || originOf(m->path, s.own) == Origin::Anonymous ? 2 : std::min(2, moduleRisk(originOf(m->path, s.own)));
        if (risk) found.push_back({risk, std::string(r.name) + " 处理器来源异常", owner});
    }
    KernelAction none{}; const bool negative = sys(__NR_rt_sigaction, 999, 0, addr(&none), 8) == -EINVAL;
    c.evidence.put("threads", threads).put("seccompMode", seccomp).put("handlers", handlers).put("handlersInstalled", installed).put("invalidSignalRejected", negative);
    if (!threads || !negative || readable != 7) finish(c, State::Limited, "线程状态或信号查询不完整");
    else if (report(c, found, "项调试或信号接管迹象")) return c;
    else if (!complete) finish(c, State::Limited, "部分线程状态不可读，已查部分无跟踪者");
    else finish(c, State::Clear, std::to_string(threads) + " 个线程无跟踪者，信号处理器均来自已知模块");
    return c;
}

// ---- 8 and 9. Forked helper: breakpoint registers and exception delivery ----
struct HwState { uint32_t info, pad; struct { uint64_t address; uint32_t control, pad; } regs[16]; };
struct Shared {                        // one MAP_SHARED page; the helper only ever writes plain values
    volatile int go, done, brk, segv, brkCode, stage, error, stopped, restored;
    volatile int slots[2], used[2], usable[2], readback[2], setError[2];
    uint64_t target, trapPage, brkSite, loadSite;
};
Shared* gShared = nullptr;             // read by the handlers, which run only inside the helper

__attribute__((naked, noinline)) void brkSite() { __asm__("brk #0x4742\n ret\n"); }
__attribute__((naked, noinline)) void loadSite(uint64_t) { __asm__("ldr xzr, [x0]\n ret\n"); }
__attribute__((naked, noinline, aligned(64))) void neverCalled() { __asm__("nop\n nop\n nop\n nop\n ret\n"); }

// Accepts only the two faults raised on purpose; anything else ends the helper.
void helperFault(int signal, siginfo_t*, void* context) {
    auto& mc = static_cast<ucontext_t*>(context)->uc_mcontext; Shared* p = gShared;
    if (signal == SIGTRAP && mc.pc == p->brkSite) { p->brk = p->brk + 1; mc.pc += 4; return; }
    if (signal == SIGSEGV && mc.pc == p->loadSite && mc.fault_address == p->trapPage) { p->segv = p->segv + 1; mc.pc += 4; return; }
    sys(__NR_exit_group, 90 + signal);
}
void helperSleep(long ns) { timespec t{0, ns}; sys(__NR_nanosleep, addr(&t), 0); }

// Runs in a raw clone of a multithreaded process: direct system calls and stack memory only.
__attribute__((noinline)) void helperMain(Shared* p, int parent) {
    for (int i = 1; i < 32; ++i) { KernelAction act{}; sys(__NR_rt_sigaction, i, addr(&act), 0, 8); }
    itimerval limit{}; limit.it_value.tv_sec = 2; sys(__NR_setitimer, ITIMER_REAL, addr(&limit), 0);
    uint64_t mask = 0; sys(__NR_rt_sigprocmask, SIG_SETMASK, addr(&mask), 0, 8);
    sys(__NR_prctl, PR_SET_PDEATHSIG, SIGKILL);
    if (sys(__NR_getppid) != parent) sys(__NR_exit_group, 2);
    KernelAction act{uint64_t(addr(reinterpret_cast<const void*>(&helperFault))), SA_SIGINFO, 0, 0};
    p->stage = 1;
    if (sys(__NR_rt_sigaction, SIGTRAP, addr(&act), 0, 8) == 0) for (int i = 0; i < 3; ++i) brkSite();
    if (sys(__NR_rt_sigaction, SIGSEGV, addr(&act), 0, 8) == 0) for (int i = 0; i < 3; ++i) loadSite(p->trapPage);
    p->stage = 2;
    for (int i = 0; i < 400 && !p->go; ++i) helperSleep(1000000);
    if (p->go != 1) { p->done = 1; sys(__NR_exit_group, 0); }
    const long tid = long(p->target); long r = sys(__NR_ptrace, PTRACE_SEIZE, tid, 0, 0);
    if (r == 0) r = sys(__NR_ptrace, PTRACE_INTERRUPT, tid, 0, 0);
    if (r < 0) { p->error = int(-r); p->done = 1; sys(__NR_exit_group, 0); }
    p->stage = 3;
    int status = 0; long got = 0;
    for (int i = 0; i < 500 && (got = sys(__NR_wait4, tid, addr(&status), __WALL | WNOHANG, 0)) == 0; ++i) helperSleep(1000000);
    if (got != tid || (status & 0xff) != 0x7f) { p->error = got < 0 ? int(-got) : ETIMEDOUT; p->done = 1; sys(__NR_exit_group, 0); }   // exiting detaches
    p->stopped = 1;
    for (int kind = 0; kind < 2; ++kind) {
        const long note = kind ? NT_ARM_HW_WATCH : NT_ARM_HW_BREAK;
        HwState now{}; iovec io{&now, sizeof now};
        r = sys(__NR_ptrace, PTRACE_GETREGSET, tid, note, addr(&io));
        if (r < 0) { p->setError[kind] = int(-r); p->slots[kind] = -1; continue; }
        const int count = int(now.info & 0xff) > 16 ? 16 : int(now.info & 0xff); int used = 0;
        for (int i = 0; i < count; ++i) used += now.regs[i].address != 0 || (now.regs[i].control & 1);
        p->slots[kind] = count; p->used[kind] = used;
        if (used) continue;                              // never overwrite somebody else's registers
        // Reserve disabled slots one by one on code the thread never runs, then read them back.
        HwState want{}; const uint64_t base = uint64_t(addr(reinterpret_cast<const void*>(&neverCalled))); int usable = 0;
        for (int n = 1; n <= count; ++n) {
            for (int i = 0; i < n; ++i) want.regs[i].address = (base & ~7ull) + uint64_t(i) * 8;
            io = {&want, 8 + size_t(n) * 16}; r = sys(__NR_ptrace, PTRACE_SETREGSET, tid, note, addr(&io));
            if (r < 0) { p->setError[kind] = int(-r); break; }
            usable = n;
        }
        HwState back{}; io = {&back, sizeof back}; int same = 0;
        if (sys(__NR_ptrace, PTRACE_GETREGSET, tid, note, addr(&io)) == 0) for (int i = 0; i < usable; ++i) same += back.regs[i].address == want.regs[i].address;
        p->usable[kind] = usable; p->readback[kind] = same;
        HwState zero{}; io = {&zero, 8 + size_t(usable) * 16}; if (usable) sys(__NR_ptrace, PTRACE_SETREGSET, tid, note, addr(&io));
    }
    p->restored = sys(__NR_ptrace, PTRACE_DETACH, tid, 0, 0) == 0;
    p->done = 1; sys(__NR_exit_group, 0);
}

struct Sacrifice { std::atomic<int> tid{0}, stop{0}, left{0}; };
void* sacrificeMain(void* arg) {
    auto* s = static_cast<Sacrifice*>(arg); s->tid = int(sys(__NR_gettid));
    while (!s->stop) helperSleep(5000000);
    s->left = 1; return nullptr;
}
struct HelperResult { bool forked = false, threadLeft = false, exited = false; int error = 0, status = 0, traceable = 0; int64_t cloneNs = 0; Shared data{}; };
HelperResult runHelper() {
    HelperResult out;
    const long shared = sys(__NR_mmap, 0, long(kPage), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    const long trap = sys(__NR_mmap, 0, long(kPage), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    auto* thread = new Sacrifice;                                  // leaked if the thread cannot be confirmed gone
    pthread_t handle{}; bool threadStarted = false;
    if (shared > 0 && trap > 0) {
        auto* p = reinterpret_cast<Shared*>(shared); gShared = p; p->trapPage = uint64_t(trap);
        p->brkSite = uint64_t(addr(reinterpret_cast<const void*>(&brkSite))); p->loadSite = uint64_t(addr(reinterpret_cast<const void*>(&loadSite)));
        // Both the thread and the helper start with every signal blocked: no ART handler can run in either.
        uint64_t all = ~0ull, old = 0; sys(__NR_rt_sigprocmask, SIG_SETMASK, addr(&all), addr(&old), 8);
        threadStarted = pthread_create(&handle, nullptr, sacrificeMain, thread) == 0;
        for (int i = 0; threadStarted && i < 200 && !thread->tid; ++i) helperSleep(1000000);
        p->target = uint64_t(thread->tid.load());
        const long parent = sys(__NR_getpid); const int64_t before = guard::nowNs();
        // Raw clone: libc atfork handlers would take allocator locks across the whole process.
        const long child = sys(__NR_clone, SIGCHLD, 0, 0, 0, 0);
        if (child == 0) { helperMain(p, int(parent)); for (;;) sys(__NR_exit_group, 1); }
        out.cloneNs = guard::nowNs() - before;
        sys(__NR_rt_sigprocmask, SIG_SETMASK, addr(&old), 0, 8);
        if (child < 0) out.error = int(-child);
        else {
            out.forked = true; int status = 0; long got = 0;
            {
                const Dumpable dumpable; const long allowed = sys(__NR_prctl, PR_SET_PTRACER, child);   // EINVAL without Yama
                out.traceable = dumpable.ok;
                p->go = p->target && dumpable.ok ? 1 : 2;
                for (int i = 0; i < 2500 && (got = sys(__NR_wait4, child, addr(&status), WNOHANG | __WALL, 0)) == 0; ++i) helperSleep(1000000);
                // Killing the tracer releases its tracee in the kernel.
                if (got == 0) { sys(__NR_kill, child, SIGKILL); for (int i = 0; i < 1000 && (got = sys(__NR_wait4, child, addr(&status), WNOHANG | __WALL, 0)) == 0; ++i) helperSleep(1000000); }
                if (allowed == 0) sys(__NR_prctl, PR_SET_PTRACER, 0);
            }
            out.exited = got == child && WIFEXITED(status) && WEXITSTATUS(status) == 0; out.status = status;
        }
        out.data = *p;
    } else out.error = ENOMEM;
    bool threadGone = !threadStarted;
    if (threadStarted) {
        thread->stop = 1;
        for (int i = 0; i < 1000 && !thread->left; ++i) helperSleep(1000000);
        threadGone = thread->left;
        if (threadGone) pthread_join(handle, nullptr); else pthread_detach(handle);
    }
    out.threadLeft = threadGone; if (threadGone) delete thread;
    if (shared > 0) sys(__NR_munmap, shared, long(kPage));
    if (trap > 0) sys(__NR_munmap, trap, long(kPage));
    gShared = nullptr; return out;
}

// Counts free breakpoint registers of a thread without stopping it. Events stay disabled.
int freeSlots(int tid, bool watch, int* error) {
    perf_event_attr attr{}; attr.type = PERF_TYPE_BREAKPOINT; attr.size = sizeof attr; attr.disabled = 1; attr.exclude_kernel = 1; attr.exclude_hv = 1;
    attr.sample_period = 1; attr.bp_type = watch ? HW_BREAKPOINT_W : HW_BREAKPOINT_X; attr.bp_len = HW_BREAKPOINT_LEN_4;
    attr.bp_addr = uint64_t(addr(reinterpret_cast<const void*>(&neverCalled)));
    int fds[17], n = 0;
    for (; n < 17; ++n) { const long f = sys(__NR_perf_event_open, addr(&attr), tid, -1, -1, PERF_FLAG_FD_CLOEXEC); if (f < 0) { *error = int(-f); break; } fds[n] = int(f); }
    for (int i = 0; i < n; ++i) sys(__NR_close, fds[i]);
    return n;
}
struct HelperHistory { HelperResult last; int lastRound = -1000; unsigned registerHits = 0, slotDeficits = 0, lostSignals = 0; } gHelper;

void updateHelper(int round) {
    // An unusual result is re-tested in the next rounds instead of waiting for the slow schedule.
    const auto open = [](unsigned n) { return n > 0 && n < 3; };
    const bool pending = open(gHelper.registerHits) || open(gHelper.slotDeficits) || open(gHelper.lostSignals);
    if (round - gHelper.lastRound < kHeavyEvery && !pending) return;
    gHelper.last = runHelper(); gHelper.lastRound = round;
    const HelperResult& h = gHelper.last; const Shared& d = h.data;
    const bool registers = h.exited && d.stopped && d.restored;
    gHelper.registerHits = registers && (d.used[0] > 0 || d.used[1] > 0) ? gHelper.registerHits + 1 : 0;
    gHelper.slotDeficits = registers && ((d.setError[0] == ENOSPC && !d.used[0]) || (d.setError[1] == ENOSPC && !d.used[1])) ? gHelper.slotDeficits + 1 : 0;
    // A helper stopped by a time limit proves nothing about delivery.
    const bool timeout = WIFSIGNALED(h.status) && (WTERMSIG(h.status) == SIGKILL || WTERMSIG(h.status) == SIGALRM);
    gHelper.lostSignals = h.forked && !timeout && d.stage >= 1 && (d.brk != 3 || d.segv != 3) ? gHelper.lostSignals + 1 : 0;
}
Check hwBreakpoints(int round, const Scan& s) {
    Check c = make("hw_breakpoints", "硬件断点槽位", "8 硬件断点寄存器盘点", "只能看到通过标准内核接口登记的断点；性能分析工具也会占用槽位。");
    const HelperResult& h = gHelper.last; const Shared& d = h.data; std::vector<Finding> found;
    // Variant A: compare free slots between all threads.
    int error = 0; std::map<int, std::pair<int, int>> free; int best[2] = {0, 0}; bool perf = false;
    if (freeSlots(0, false, &error) > 0) {
        perf = true;
        if (DIR* dir = opendir("/proc/self/task")) {
            while (dirent* e = readdir(dir)) {
                if (e->d_name[0] == '.' || free.size() >= 96 || s.late()) continue;
                const int tid = atoi(e->d_name); int e0 = 0, e1 = 0; const int x = freeSlots(tid, false, &e0), w = freeSlots(tid, true, &e1);
                if ((e0 != ENOSPC && x < 17) || (e1 != ENOSPC && w < 17)) continue;       // thread left or another limit
                free[tid] = {x, w}; best[0] = std::max(best[0], x); best[1] = std::max(best[1], w);
            }
            closedir(dir);
        }
        for (const auto& f : free) if (f.second.first < best[0] || f.second.second < best[1]) {
            bool stable = true;
            for (int again = 0; again < 3 && stable; ++again) {
                int e0 = 0, e1 = 0; const int x = freeSlots(f.first, false, &e0), w = freeSlots(f.first, true, &e1);
                stable = e0 == ENOSPC && e1 == ENOSPC && (x < best[0] || w < best[1]); helperSleep(20000000);
            }
            if (stable) found.push_back({2, "线程的断点槽已被占用", "TID " + std::to_string(f.first) + "：执行 " + std::to_string(f.second.first) + "/" + std::to_string(best[0])
                + "，观察 " + std::to_string(f.second.second) + "/" + std::to_string(best[1])});
        }
    }
    // Variant B: the helper read a dedicated thread's registers.
    const bool registers = h.exited && d.stopped && d.restored && d.slots[0] >= 0;
    if (gHelper.registerHits >= 2) found.push_back({2, "新线程已带有断点", "执行 " + std::to_string(d.used[0]) + "，观察 " + std::to_string(d.used[1])});
    if (gHelper.slotDeficits >= 3) found.push_back({1, "可用槽位少于硬件数量", "执行 " + std::to_string(d.usable[0]) + "/" + std::to_string(d.slots[0])
        + "，观察 " + std::to_string(d.usable[1]) + "/" + std::to_string(d.slots[1])});
    const bool control = registers && (d.usable[0] > 0 && d.readback[0] == d.usable[0]);
    c.evidence.put("perfUsable", perf).put("perfErrno", perf ? 0 : error).put("threadsCompared", free.size()).put("freeExecute", best[0]).put("freeWatch", best[1])
        .put("helperStarted", h.forked).put("helperExited", h.exited).put("helperStatus", h.status).put("ptraceErrno", d.error).put("dumpableSet", h.traceable)
        .put("threadReleased", h.threadLeft).put("detached", int(d.restored)).put("slotsExecute", int(d.slots[0])).put("slotsWatch", int(d.slots[1]))
        .put("usableExecute", int(d.usable[0])).put("usableWatch", int(d.usable[1])).put("readback", int(d.readback[0])).put("setErrno", int(d.setError[0]))
        .put("roundsSinceHelper", round - gHelper.lastRound).put("cloneMs", double(h.cloneNs) / 1e6);
    if (report(c, found, "项断点占用迹象")) return c;
    if (!perf && !control) finish(c, State::Unsupported, "系统不允许普通应用查询断点槽位（ptrace errno " + std::to_string(d.error) + "，perf errno " + std::to_string(error) + "）");
    else if (!perf) finish(c, State::Limited, "只检查了专用线程，未见占用；其他线程不可查询");
    else finish(c, State::Clear, std::to_string(free.size()) + " 个线程的空闲断点槽位一致");
    return c;
}
Check exceptionRoundtrip(int round) {
    Check c = make("exception_roundtrip", "异常回送", "8 主动制造异常，在处理函数里改现场继续执行", "只在辅助进程中测试，附着在本应用上的调试器不受影响。");
    const HelperResult& h = gHelper.last; const Shared& d = h.data;
    c.evidence.put("breakpointsDelivered", int(d.brk)).put("faultsDelivered", int(d.segv)).put("expectedEach", 3).put("stage", int(d.stage))
        .put("helperStatus", h.status).put("consecutiveFailures", gHelper.lostSignals).put("roundsSinceHelper", round - gHelper.lastRound);
    if (!h.forked) finish(c, State::Unsupported, "无法创建辅助进程，errno " + std::to_string(h.error));
    else if ((d.brk != 3 || d.segv != 3) && !gHelper.lostSignals) finish(c, State::Limited, "辅助进程超时，本轮没有结果");
    else if (!gHelper.lostSignals) finish(c, State::Clear, "断点异常与访问异常均按预期送达");
    else if (gHelper.lostSignals >= 3) report(c, {{2, "异常没有送达", "断点 " + std::to_string(d.brk) + "/3，访问 " + std::to_string(d.segv) + "/3，连续 " + std::to_string(gHelper.lostSignals) + " 轮"}}, "类异常被截留");
    else finish(c, State::Limited, "本轮异常未全部送达，等待复核");
    return c;
}

// ---- 11. Who opens /proc/<pid>/mem ----
struct MemWatch {
    int queue = -1, error = 0; bool tried = false;
    struct Item { std::string label, path; int wd = -1, pin = -1; unsigned opens = 0, reads = 0, rounds = 0; bool memory = false; };
    std::vector<Item> items;
    void create() {
        if (tried) return;
        tried = true;
        const long q = sys(__NR_inotify_init1, IN_CLOEXEC | IN_NONBLOCK); if (q < 0) { error = int(-q); return; }
        queue = int(q); const std::string pid = std::to_string(sys(__NR_getpid)), root = "/proc/" + pid;
        const Dumpable dumpable;
        for (const char* name : {"/mem", "/pagemap"}) for (const std::string& dir : {root, root + "/task/" + pid}) {
            Item i; i.path = dir + name; i.label = (dir == root ? "" : "主线程 ") + std::string(name + 1); i.memory = !strcmp(name, "/mem");
            // The O_PATH handle keeps the proc entry alive; a re-created entry would lose the watch.
            i.pin = int(openFile(i.path.c_str(), O_PATH));
            const long w = sys(__NR_inotify_add_watch, queue, addr(i.path.c_str()), IN_OPEN | IN_ACCESS | IN_MODIFY);
            if (w < 0) error = int(-w); else i.wd = int(w);
            items.push_back(std::move(i));
        }
    }
    struct Count { unsigned opens = 0, reads = 0; };
    bool drain(std::map<int, Count>* out) const {
        alignas(inotify_event) char b[4096]; bool overflow = false;
        for (long n; (n = sys(__NR_read, queue, addr(b), sizeof b)) > 0;)
            for (long p = 0; p + long(sizeof(inotify_event)) <= n;) {
                const auto* e = reinterpret_cast<const inotify_event*>(b + p); p += long(sizeof *e + e->len);
                overflow |= (e->mask & IN_Q_OVERFLOW) != 0; Count& c = (*out)[e->wd];
                c.opens += (e->mask & IN_OPEN) != 0; c.reads += (e->mask & (IN_ACCESS | IN_MODIFY)) != 0;
            }
        return !overflow;
    }
} gWatch;
Check memoryWatch() {
    Check c = make("mem_access_watch", "内存文件访问监视", "6 内存文件访问监视", "系统性能分析也会打开这些文件；看不到是谁打开的，也看不到内核驱动直接读内存。");
    gWatch.create(); std::map<int, MemWatch::Count> events, control; size_t active = 0, working = 0, extra = 0;
    if (gWatch.queue >= 0) {
        gWatch.drain(&events);
        { const Dumpable dumpable; for (auto& i : gWatch.items) if (i.wd >= 0) Fd(openFile(i.path.c_str())); }     // own access, expected once each
        gWatch.drain(&control);
    }
    std::vector<Finding> found; std::vector<std::string> rows;
    for (auto& i : gWatch.items) {
        const bool on = i.wd >= 0, seen = on && control[i.wd].opens >= 1; active += on; working += seen;
        const unsigned opens = on ? events[i.wd].opens : 0, reads = on ? events[i.wd].reads : 0; extra += seen && control[i.wd].opens > 1;
        if (seen && (opens || reads)) { i.opens += opens; i.reads += reads; ++i.rounds; }
        if (i.rounds) found.push_back({i.memory && i.rounds >= 2 ? 2 : 1, i.label, "至少打开 " + std::to_string(i.opens) + " 次，读写 " + std::to_string(i.reads) + " 次，出现在 " + std::to_string(i.rounds) + " 轮"});
        rows.push_back(Object().put("file", i.label).put("watched", on).put("control", seen).put("pinned", i.pin >= 0).put("opens", i.opens).put("accesses", i.reads).str());
    }
    c.evidence.put("errno", gWatch.error).put("active", active).put("controlsPassed", working).put("eventsDuringControl", extra).raw("files", guard::array(rows));
    if (!working) finish(c, State::Unsupported, active ? "监视已注册，但自测打开没有产生事件" : "系统不允许监视内存文件，errno " + std::to_string(gWatch.error));
    else if (report(c, found, "个内存文件被访问")) return c;
    else if (working < gWatch.items.size()) finish(c, State::Limited, "只有部分内存文件可监视，未见访问");
    else finish(c, State::Clear, "上次检查以来没有其他访问");
    return c;
}

// ---- 12. Start-up residue ----
Check stackTail(const Scan& s) {
    Check c = make("stack_tail", "启动栈残留", "10 启动来源残留", "只看主线程栈最后 48 字节，不扫描其他环境变量。");
    const Region* stack = nullptr; for (const Region& m : s.maps) if (m.path == "[stack]") stack = &m;
    char b[48];
    if (!stack) { finish(c, State::Unsupported, "清单中没有主线程栈"); return c; }
    if (const int error = gMemory.read(stack->end - sizeof b, b, sizeof b)) { finish(c, State::Unsupported, "主线程栈不可读，errno " + std::to_string(error)); return c; }
    const std::string tail(b, sizeof b); const StackTail kind = classifyTail(tail);
    // The kernel places the executable name (AT_EXECFN) at the very end of the same stack.
    const uint64_t execfn = getauxval(AT_EXECFN); const bool control = execfn && stack->contains(execfn);
    c.evidence.put("tail", printable(tail)).put("execNameInStack", control);
    if (kind == StackTail::Magisk) report(c, {{3, "MAGISKTMP", printable(tail)}}, "处 Magisk 启动残留");
    else if (!control) finish(c, State::Limited, "栈布局对照未通过");
    else if (kind == StackTail::AppProcess) finish(c, State::Clear, "栈末尾为正常的应用启动器");
    else if (kind == StackTail::Zeroed) finish(c, State::Observed, "栈末尾已被清零");
    else finish(c, State::Observed, kind == StackTail::OtherExec ? "由其他程序启动" : "栈末尾为其他内容");
    return c;
}

// ---- 13. Installed package file ----
Check apkIntegrity(const Scan& s) {
    Check c = make("apk_integrity", "安装包来源与结构", "6 安装包来源与结构", "更新安装过程中路径可能短暂变化；此项不验证签名是否为官方。");
    std::vector<Finding> found; const Region* mapped = nullptr;
    for (const Region& m : s.maps) {
        if (has(m.path, "/lspatch/")) found.push_back({3, "LSPatch 路径", describe(m)});
        if (!mapped && !s.apk.empty() && baseName(m.path) == baseName(s.apk) && under(m.path, s.own.appDir)) mapped = &m;
    }
    if (has(s.apk, "/lspatch/")) found.push_back({3, "LSPatch 安装包", clip(s.apk)});
    Fd f(openFile(s.apk.c_str())); struct stat st{}; char link[PATH_MAX]; std::string real;
    if (s.apk.empty() || f.fd < 0 || fstat(f.fd, &st)) { finish(c, State::Limited, "安装包无法打开，errno " + std::to_string(f.fd < 0 ? -f.fd : errno)); if (!found.empty()) report(c, found, "处重打包迹象"); return c; }
    const long n = sys(__NR_readlinkat, AT_FDCWD, addr(("/proc/self/fd/" + std::to_string(f.fd)).c_str()), addr(link), sizeof link);
    if (n > 0) real.assign(link, size_t(n));
    if (!real.empty() && real != s.apk) found.push_back({has(real, "/lspatch/") ? 3 : 2, "打开后指向其他文件", clip(real)});
    // Same directory and name, different inode: the running code came from another file.
    if (mapped && mapped->inode != uint64_t(st.st_ino)) found.push_back({2, "映射的安装包不是当前文件", describe(*mapped)});
    static ZipReport zip; static uint64_t zipInode = 0; static int64_t zipTime = 0;
    if (zipInode != uint64_t(st.st_ino) || zipTime != int64_t(st.st_mtime)) {
        const int fd = f.fd; zip = inspectZip(uint64_t(st.st_size), [fd](uint64_t p, void* o, size_t size) { return readAt(fd, p, o, size); });
        zipInode = uint64_t(st.st_ino); zipTime = int64_t(st.st_mtime);
    }
    if (zip.overlaps) found.push_back({2, "压缩包条目重叠", std::to_string(zip.overlaps) + " 处，首个为 " + clip(zip.firstOverlap, 80)});
    if (zip.duplicates) found.push_back({2, "压缩包条目重名", std::to_string(zip.duplicates) + " 个"});
    c.evidence.put("path", clip(s.apk)).put("size", st.st_size).put("realPathMatches", real == s.apk).put("mapped", mapped != nullptr)
        .put("entries", zip.entries).put("overlaps", zip.overlaps).put("duplicates", zip.duplicates).put("zipError", zip.error);
    if (report(c, found, "处安装包异常")) return c;
    if (!zip.ok || real.empty()) finish(c, State::Limited, std::string("安装包结构未能完整检查：") + zip.error);
    else if (!mapped) finish(c, State::Limited, "安装包结构正常，但当前没有它的映射可供对照");
    else finish(c, State::Clear, "路径、映射与压缩结构一致，共 " + std::to_string(zip.entries) + " 个条目");
    return c;
}

template <class F> void guarded(std::vector<Check>* out, const char* id, const char* title, F run) {
    try { out->push_back(run()); }
    catch (const std::exception& e) { Check c = make(id, title, "", ""); finish(c, State::Error, std::string("检测中断：") + e.what()); out->push_back(std::move(c)); }
}

std::vector<Check> collectSelf(const std::string& apk, const std::string& dataDir) {
    static int round = -1; ++round;
    Scan s; s.apk = apk; s.own.dataDir = dataDir; s.deadline = guard::nowNs() + 8000000000LL;
    const size_t slash = apk.rfind('/'); if (slash != std::string::npos && slash) s.own.appDir = apk.substr(0, slash);
    gDecoys.create();
    std::vector<Check> out;
    // Residency first: it reports what happened since the previous round.
    guarded(&out, "decoy_pages", "内存诱饵页", [&] { return decoyPages(round); });
    guarded(&out, "mem_access_watch", "内存文件访问监视", [&] { return memoryWatch(); });
    if (!s.refresh()) {
        Check c = make("maps", "映射清单", "6 加载库白名单", "");
        c.evidence.put("errno", s.error).put("malformed", s.malformed).put("regions", s.maps.size());
        finish(c, State::Limited, "映射清单不完整或缺少本模块，依赖它的检测已跳过"); out.push_back(std::move(c));
    } else {
        guarded(&out, "injected_modules", "陌生可执行模块", [&] { return injectedModules(s); });
        guarded(&out, "anonymous_elf", "匿名可执行模块", [&] { return anonymousElf(s.own); });
        guarded(&out, "hook_framework_maps", "Hook 框架映射", [&] { return hookFrameworks(s); });
        guarded(&out, "rwx_pages", "代码页权限与改动", [&] { return codePages(s); });
        guarded(&out, "libc_entry_integrity", "系统函数入口", [&] { return libcEntries(s); });
        guarded(&out, "maps_gap", "映射清单间隙", [&] { Scan now; now.own = s.own; now.deadline = s.deadline; if (!now.refresh()) throw std::runtime_error("maps"); return mapsGap(now); });
        guarded(&out, "debugger", "调试器与信号处理器", [&] { return debugger(s); });
        guarded(&out, "stack_tail", "启动栈残留", [&] { return stackTail(s); });
        guarded(&out, "apk_integrity", "安装包来源与结构", [&] { return apkIntegrity(s); });
        updateHelper(round);
        guarded(&out, "hw_breakpoints", "硬件断点槽位", [&] { return hwBreakpoints(round, s); });
        guarded(&out, "exception_roundtrip", "异常回送", [&] { return exceptionRoundtrip(round); });
    }
    return out;
}
std::string collectJson(const std::string& apk, const std::string& dataDir) {
    static std::mutex lock; const std::unique_lock<std::mutex> held(lock, std::try_to_lock);
    const int64_t started = guard::nowNs();
    std::vector<Check> checks; if (held.owns_lock()) checks = collectSelf(apk, dataDir);
    std::string out = guard::group("self", started, checks);
    // Contract limit is 24 KB for the group including the Java checks; evidence.matched keeps the full count.
    if (out.size() > 18000) { for (Check& c : checks) if (c.hits.size() > 2) c.hits.resize(2); out = guard::group("self", started, checks); }
    return out;
}
std::string fromJava(JNIEnv* env, jstring value) {
    if (!value) return "";
    const char* c = env->GetStringUTFChars(value, nullptr); if (!c) { env->ExceptionClear(); return ""; }
    std::string out(c); env->ReleaseStringUTFChars(value, c); return out;
}
}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_gpucheck_app_SelfGuardProbe_nativeCollect(JNIEnv* env, jclass, jstring apk, jstring dataDir) {
    try { return env->NewStringUTF(collectJson(fromJava(env, apk), fromJava(env, dataDir)).c_str()); }
    catch (...) { return nullptr; }      // the Java side reports the group as failed
}
