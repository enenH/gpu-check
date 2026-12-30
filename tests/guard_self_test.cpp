// Pure logic of guard_self: maps/smaps/ELF/ZIP parsing, classification, branch stubs, decoy state.
#include "../native/guard_self_logic.h"
#include <iostream>

using namespace guard_self;
static unsigned checks = 0, failures = 0;
#define CHECK(x) do { ++checks; if (!(x)) { ++failures; std::cerr << "line " << __LINE__ << ": " #x "\n"; } } while (0)

static Region region(const std::string& line) { Region m; CHECK(parseRegion(line, &m)); return m; }
template <class T> static void put(std::string* s, size_t at, T v) { if (s->size() < at + sizeof v) s->resize(at + sizeof v); memcpy(&(*s)[at], &v, sizeof v); }
static Elf::Read reader(const std::string& data) {
    return [&data](uint64_t p, void* o, size_t n) { if (p > data.size() || n > data.size() - p) return false; memcpy(o, data.data() + p, n); return true; };
}
static const auto noRead = [](uint64_t, uint64_t*) { return false; };

static void mapsAndOrigins() {
    size_t bad = 0;
    const auto maps = parseMaps("1000-3000 r-xp 00001000 fe:1a 42                    /system/lib64/a b.so\n"
        "3000-4000 rw-p 00000000 00:00 0 \n5000-6000 ---p 00000000 00:00 0      [stack]\nbroken line\n9000-8000 r--p 0 0:0 0\n", &bad);
    CHECK(maps.size() == 3 && bad == 2);
    CHECK(maps[0].path == "/system/lib64/a b.so" && maps[0].offset == 0x1000 && maps[0].major == 0xfe && maps[0].minor == 0x1a && maps[0].inode == 42);
    CHECK(maps[0].x() && !maps[0].w() && maps[1].path.empty());
    CHECK(regionAt(maps, 0x1000) == &maps[0] && regionAt(maps, 0x2fff) == &maps[0] && regionAt(maps, 0x3000) == &maps[1]);
    CHECK(!regionAt(maps, 0x4000) && !regionAt(maps, 0xfff) && !regionAt(maps, 0x6000));
    const auto gaps = gapsOf(maps);
    CHECK(gaps.size() == 1 && gaps[0].start == 0x4000 && gaps[0].end == 0x5000 && gaps[0].belowStack);
    CHECK(gapProbes({0x4000, 0x5000, false}, 4096, 16) == std::vector<uint64_t>{0x4000});
    const auto wide = gapProbes({0x1000, 0x7ffffffff000, false}, 4096, 16);
    CHECK(wide.size() == 16 && wide.front() == 0x1000 && wide.back() == 0x7fffffffe000 && std::is_sorted(wide.begin(), wide.end()));

    const Paths own{"/data/app/~~abc==/com.gpucheck.app-xyz==", "/data/user/0/com.gpucheck.app"};
    const auto risk = [&](const char* p) { return moduleRisk(originOf(p, own)); };
    CHECK(risk("/data/app/~~abc==/com.gpucheck.app-xyz==/lib/arm64/libguard_self.so") == 0);
    CHECK(risk("/data/app/~~abc==/com.gpucheck.app-xyz==2/lib/arm64/x.so") == 1);          // not the same directory
    for (const char* p : {"/apex/com.android.art/lib64/libart.so", "/my_product/lib64/x.so", "/odm/lib64/libq.so", "/vendor/lib64/egl/libGLESv2_adreno.so",
            "/data/dalvik-cache/arm64/x.oat", "/data/misc/apexdata/com.android.art/dalvik-cache/arm64/boot.oat", "/memfd:jit-cache (deleted)",
            "/memfd:jit-zygote-cache (deleted)", "/dev/ashmem/dalvik-jit-code-cache (deleted)", "[anon:dalvik-jit-code-cache]", "[vdso]", "",
            "/data/app/~~q/com.google.android.webview-1/base.apk", "/data/app/~~q/com.vivo.contentcatcher-1/lib/arm64/a.so"}) CHECK(risk(p) == 0);
    CHECK(risk("/data/local/tmp/a.so") == 3 && risk("/data/adb/modules/x/zygisk/arm64-v8a.so") == 3);
    CHECK(risk("/memfd:payload (deleted)") == 2 && risk("/data/user/0/com.gpucheck.app/code_cache/agent.so") == 1);

    const auto trace = [&](const char* perm, const char* path) { return frameworkTrace(region(std::string("1000-2000 ") + perm + " 00000000 00:01 7 " + path), own).risk; };
    CHECK(trace("r-xp", "/memfd:frida-agent-64.so (deleted)") == 3 && trace("r--p", "/memfd:frida-agent-64.so (deleted)") == 1);
    CHECK(trace("rw-p", "[anon:zn_tls_alloc]") == 3 && trace("r-xp", "[anon:shadowhook-island]") == 3 && trace("--xp", "[uprobes]") == 1);
    CHECK(trace("r--p", "/data/adb/modules/a/b.dex") == 3 && trace("r-xp", "/data/app/~~q/com.x/lib/arm64/libgadget.so") == 3);
    CHECK(trace("r-xp", "/dev/ashmem/3f2a9c1e-7b44-4c1d-9e02-5a6d8f0b1c2d (deleted)") == 2);
    CHECK(trace("rw-p", "/dev/ashmem/3f2a9c1e-7b44-4c1d-9e02-5a6d8f0b1c2d (deleted)") == 0);
    CHECK(trace("r-xp", "/system/lib64/android.hardware.usb.gadget@1.0.so") == 0 && trace("r-xp", "/system/lib64/libc.so") == 0);
    CHECK(trace("r-xp", "/data/app/~~zygiskfrida==/com.shop-1/lib/arm64/libshop.so") == 0);   // random path segment
    CHECK(!isUuid("3f2a9c1e-7b44-4c1d-9e02-5a6d8f0b1c2") && !isUuid("3f2a9c1e07b44-4c1d-9e02-5a6d8f0b1c2d"));
}

static void smaps() {
    SmapsParser p([](const Region& m) { return m.x(); });
    const std::string text = "1000-2000 r-xp 00000000 fe:01 7   /system/lib64/libc.so\nSize:   4 kB\nPrivate_Dirty:         8 kB\nAnonymous:             4 kB\nVmFlags: rd ex\n"
        "2000-3000 rw-p 00000000 00:00 0 \nPrivate_Dirty:        99 kB\nAnonymous:            99 kB\n";
    for (char c : text) p.feed(&c, 1);           // worst-case chunking
    CHECK(p.regions == 2 && p.rows.size() == 1 && p.fields == 2 && p.rows[0].privateDirtyKb == 8 && p.rows[0].anonymousKb == 4);
}

static void stubs() {
    const auto decode = [](std::vector<uint32_t> w, uint64_t pc = 0x10000) { return decodeStub(w.data(), w.size(), pc, [](uint64_t a, uint64_t* v) { *v = a + 0xab000000; return true; }); };
    CHECK(decode({0x14000002}).target == 0x10008 && decode({0x17ffffff}).target == 0xfffc);
    CHECK(decode({0x58000051, 0xd61f0220}).target == 0xab010008);                             // ldr x17,#8; br x17
    CHECK(decode({0xd503245f, 0x58000051, 0xd61f0220}).target == 0xab01000c);                 // bti c first
    const Stub adrp = decode({0xb0000010, 0x91048e10, 0xd61f0200});                          // adrp x16,+0x1000; add #0x123; br
    CHECK(adrp.kind && adrp.target == 0x11123);
    const Stub wide = decode({0xd2824691, 0xf2aacf11, 0xd61f0220});                          // movz x17,#0x1234; movk #0x5678,lsl16
    CHECK(wide.kind && wide.target == 0x56781234);
    CHECK(std::string(decode({0xd4200000}).kind) == "BRK" && std::string(decode({0xd65f03c0}).kind) == "RET");
    CHECK(!decode({0xa9bf7bfd, 0x910003fd, 0xd2800000}).kind && !decode({0x58000051, 0xd61f0200}).kind);   // prologue; other register
    CHECK(!decodeStub(nullptr, 0, 0, noRead).kind);
    const uint32_t unreadable[] = {0x58000051, 0xd61f0220}; const Stub u = decodeStub(unreadable, 2, 0x1000, noRead);
    CHECK(u.kind && !u.target);
    const auto maps = parseMaps("1000-2000 r-xp 00000000 fe:01 7 /system/lib64/libx.so\n3000-4000 r-xp 00000000 00:00 0 \n", nullptr);
    CHECK(codeChangeRisk({"B", 0x1100}, maps, {}) == 1 && codeChangeRisk({"B", 0x3100}, maps, {}) == 3);
    CHECK(codeChangeRisk({"BRK", 0}, maps, {}) == 2 && codeChangeRisk({}, maps, {}) == 2 && codeChangeRisk({"B", 0x9000}, maps, {}) == 2);
}

// A two-segment image: file offset 0x400 holds vaddr 0x1400 (dynamic data).
static std::string sampleElf() {
    std::string e(0x800, '\0');
    memcpy(&e[0], "\x7f" "ELF\2\1\1", 7); put<uint16_t>(&e, 18, 183); put<uint64_t>(&e, 32, 64); put<uint16_t>(&e, 54, 56); put<uint16_t>(&e, 56, 3);
    const auto segment = [&](int i, uint32_t type, uint32_t flags, uint64_t off, uint64_t va, uint64_t size) {
        const size_t p = 64 + size_t(i) * 56; put(&e, p, type); put(&e, p + 4, flags); put(&e, p + 8, off); put(&e, p + 16, va); put(&e, p + 32, size); put(&e, p + 40, size); };
    segment(0, 1, 5, 0, 0, 0x400); segment(1, 1, 6, 0x400, 0x1400, 0x400); segment(2, 2, 6, 0x400, 0x1400, 0x60);
    const uint64_t dyn[][2] = {{5, 0x1500}, {6, 0x1540}, {10, 32}, {14, 1}, {0x6ffffef5, 0x1600}, {0, 0}}; memcpy(&e[0x400], dyn, sizeof dyn);
    memcpy(&e[0x501], "libhack.so\0open\0", 16);
    put<uint32_t>(&e, 0x540 + 24, 12); e[0x540 + 28] = 0x12; put<uint16_t>(&e, 0x540 + 30, 9); put<uint64_t>(&e, 0x540 + 32, 0x320); put<uint64_t>(&e, 0x540 + 40, 64);
    uint32_t hash = 5381; for (char c : std::string("open")) hash = hash * 33 + uint8_t(c);
    const uint32_t gnu[] = {1, 1, 1, 0, 0xffffffff, 0xffffffff, 1, hash | 1}; memcpy(&e[0x600], gnu, sizeof gnu);
    return e;
}
static void elf() {
    const std::string file = sampleElf(); Elf f; Symbol s; uint64_t at;
    CHECK(f.open(reader(file), false) && f.soname() == "libhack.so" && f.minVaddr == 0);
    CHECK(f.find("open", &s) && s.value == 0x320 && s.size == 64 && s.type == 2 && !f.find("close", &s));
    CHECK(f.position(0x1410, &at) && at == 0x410 && !f.position(0x900, &at));
    // Mapped layout, dynamic pointers relocated by a manual loader.
    std::string image(0x2000, '\0'); memcpy(&image[0], &file[0], 0x400); memcpy(&image[0x1400], &file[0x400], 0x400);
    const uint64_t base = 0x7000000000; put<uint64_t>(&image, 0x1408, base + 0x1500);
    Elf m; CHECK(m.open(reader(image), true, base) && m.soname() == "libhack.so");
    for (size_t cut : {size_t(0), size_t(20), size_t(63), size_t(100), size_t(0x420)}) { const std::string part = file.substr(0, cut); Elf x; x.open(reader(part), false); CHECK(x.soname().empty()); }
    std::string wrong = file; wrong[18] = 62; Elf x; CHECK(!x.open(reader(wrong), false));
    // Every single-byte corruption must terminate without reading outside the buffer.
    for (size_t i = 0; i < 0x700; ++i) { std::string c = file; c[i] = char(c[i] ^ 0xff); Elf y; if (y.open(reader(c), false)) { y.soname(); y.find("open", &s); } }
    ++checks;
}

static std::string zip(bool overlap, bool duplicate) {
    std::string z, dir; const auto u16 = [](std::string* s, unsigned v) { *s += char(v); *s += char(v >> 8); }; const auto u32 = [&](std::string* s, uint32_t v) { u16(s, v & 0xffff); u16(s, v >> 16); };
    std::vector<uint32_t> offsets;
    for (int i = 0; i < 3; ++i) {
        offsets.push_back(uint32_t(z.size())); const std::string name(1, char(duplicate ? 'a' : 'a' + i));
        u32(&z, 0x04034b50); z.append(22, '\0'); u16(&z, 1); u16(&z, 0); z += name; z.append(10, 'x');
        u32(&dir, 0x02014b50); dir.append(16, '\0'); u32(&dir, 10); u32(&dir, 10); u16(&dir, 1); dir.append(12, '\0'); u32(&dir, overlap && i == 2 ? offsets[1] : offsets.back()); dir += name;
    }
    const uint32_t start = uint32_t(z.size()); z += dir; u32(&z, 0x06054b50); z.append(4, '\0'); u16(&z, 3); u16(&z, 3); u32(&z, uint32_t(dir.size())); u32(&z, start); u16(&z, 0);
    return z;
}
static void zipAndRest() {
    std::string z = zip(false, false); ZipReport r = inspectZip(z.size(), reader(z)); CHECK(r.ok && r.entries == 3 && !r.overlaps && !r.duplicates);
    z = zip(true, false); r = inspectZip(z.size(), reader(z)); CHECK(r.ok && r.overlaps == 1);
    z = zip(false, true); r = inspectZip(z.size(), reader(z)); CHECK(r.ok && r.duplicates == 2);
    CHECK(!inspectZip(10, reader(z)).ok);
    for (size_t i = 0; i < z.size(); ++i) { std::string c = z; c[i] = char(c[i] ^ 0xff); inspectZip(c.size(), reader(c)); }
    ++checks;

    const auto tail = [](const char* s) { std::string t(48, '\0'); memcpy(&t[4], s, strlen(s)); return classifyTail(t); };
    CHECK(tail("MAGISKTMP=/debug_ramdisk") == StackTail::Magisk && tail("/system/bin/app_process64") == StackTail::AppProcess);
    CHECK(tail("") == StackTail::Zeroed && tail("./selftest") == StackTail::OtherExec && tail("\x01\x02") == StackTail::Other);

    DecoyState d; CHECK(!d.observe(4, 4));                    // resident before it was ever absent
    CHECK(!d.observe(0, 4) && !d.observe(2, 4) && d.observe(4, 4) && !d.observe(4, 4) && d.touches == 1);
    CHECK(!d.observe(0, 4) && d.observe(4, 4) && d.touches == 2);
    CHECK(crc32(reinterpret_cast<const uint8_t*>("123456789"), 9) == 0xcbf43926);
}

int main() {
    mapsAndOrigins(); smaps(); stubs(); elf(); zipAndRest();
    std::cout << "guard_self logic: " << checks << " checks, " << failures << " failures\n";
    return failures != 0;
}
