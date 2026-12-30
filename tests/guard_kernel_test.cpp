// Pure logic of native/guard_kernel_logic.h. Runs on a host or a device; needs no permission.
#undef NDEBUG
#include "../native/guard_kernel_logic.h"
#include <cassert>
#include <cstdio>

using namespace guard_kernel;

static MountKind kind(const char* line, const char* dataDev = "254:77") {
    Mount m; assert(parseMount(line, m)); return classify(m, dataDev);
}

static void presence() {
    assert(judge(0, ENOENT, 0) == Presence::Present);
    assert(judge(0, EACCES, EACCES) == Presence::Present);
    assert(judge(0, 0, 0) == Presence::Undecided);                 // a synthetic "everything exists" view
    assert(judge(EACCES, ENOENT, 0) == Presence::PresentDenied);
    assert(judge(EACCES, EACCES, 0) == Presence::Undecided);       // stock /data/adb children
    assert(judge(ENOENT, ENOENT, 0) == Presence::Absent);
    assert(judge(ENOENT, ENOENT, ENOENT) == Presence::Undecided);  // app data isolation
    assert(judge(EIO, ENOENT, 0) == Presence::Undecided);
}

static void mounts() {
    Mount m;
    assert(parseMount("36 35 98:0 /a\\040b /mnt/x\\134y rw master:1 shared:7 - ext4 /dev/root rw,errors=continue", m));
    assert(m.id == 36 && m.parent == 35 && m.dev == "98:0" && m.root == "/a b" && m.point == "/mnt/x\\y");
    assert(m.fstype == "ext4" && m.source == "/dev/root" && m.superOptions == "rw,errors=continue");
    assert(parseMount("1 2 0:5 / /mnt rw - tmpfs  rw", m) && m.source.empty() && m.superOptions == "rw");
    assert(!parseMount("", m) && !parseMount("garbage", m) && !parseMount("1 2 0:5 / /p rw shared:1 ext4 x y", m));

    assert(kind("102 99 0:19 / /proc rw,relatime shared:4 - proc proc rw,gid=3009,hidepid=invisible") == MountKind::Normal);
    assert(kind("9 102 0:99 / /proc/devices rw - tmpfs tmpfs rw") == MountKind::ProcTarget);
    assert(kind("9 102 0:99 / /proc/devices2 rw - tmpfs tmpfs rw") == MountKind::ProcOther);
    assert(kind("9 102 0:99 / /proc/sys/fs/binfmt_misc rw - binfmt_misc binfmt_misc rw") == MountKind::Normal);
    assert(kind("390 122 0:24 /product/bin /product/bin ro,relatime shared:35 - tmpfs magisk rw,seclabel") == MountKind::RootTool);
    assert(kind("7 1 0:24 / /system rw - overlay KSU rw,lowerdir=/data/adb/modules/a/system:/system") == MountKind::RootTool);
    assert(kind("7 1 254:77 /adb/modules/a/system/bin/x /system/bin/x rw - f2fs /dev/block/dm-77 rw") == MountKind::RootTool);
    assert(kind("7 1 0:30 / /system/etc rw - tmpfs none rw") == MountKind::TmpfsOnSystem);
    assert(kind("7 1 254:77 /local/x /vendor/etc/x rw - f2fs /dev/block/dm-77 rw") == MountKind::DataOnSystem);
    assert(kind("7 1 0:31 / /system ro - overlay overlay ro,lowerdir=/system,upperdir=/mnt/scratch/overlay/system/upper") == MountKind::AdbRemount);
    // Stock OnePlus layout must stay out of the hits.
    assert(kind("123 122 0:27 / /product/app ro,noatime shared:23 - overlay overlay-overlay ro,lowerdir=/mnt/vendor/my_region/app") == MountKind::OverlayOnSystem);
    assert(kind("8 1 254:77 /media/0/Android/data /storage/emulated/0/Android/data rw - f2fs /dev/block/dm-77 rw") == MountKind::Normal);
    assert(kind("8 1 0:21 / /mnt rw - tmpfs tmpfs rw") == MountKind::Normal);
    assert(kind("8 1 0:21 / /vendorish rw - tmpfs tmpfs rw") == MountKind::Normal);
}

static void names() {
    for (const char* n : {"GdjKgk", "a8Kd92Lx", "3f9a1c2e", "XkQz81bTr4"}) assert(looksRandom(n));
    // Names taken from real vendor kernels.
    for (const char* n : {"oplus_chg", "ipaIpv6CTTable", "ipaNatTable", "ttyHS0", "ttyEUD0", "ttyUSB0", "qce", "wcd938x", "mali0",
                          "kgsl-3d0", "0:0:0:49488", "iio:device0", "mhi_1103_00.01.00_pipe_0", "pcmC0D0p", "hwC0D0", "btfmslim",
                          "osvelte", "smcinvoke", "adsprpc-smd", "qcom,system", "device-mapper", "gpiochip0", "remoteproc0", "MTK_SMI",
                          "ashmem2260678f-ff61-4d70-af52-6a447ac78a56", "rpmb0", "tcm0", "tee0", "teepriv0", "trustyipc", "sec-nfc", "nq-nci"})
        assert(!looksRandom(n));
    std::string t;
    assert(kernelToken("5.10.209-android12-9-o-g42212a7b9742 #1 SMP PREEMPT", t) == KernelToken::None);
    assert(kernelToken("6.1.75-android14-11-g0123456789ab-ab12345678", t) == KernelToken::None);
    assert(kernelToken("5.15.123-SukiSU-Ultra", t) == KernelToken::RootKernel && t == "sukisu");
    assert(kernelToken("5.10.1-KernelSU", t) == KernelToken::RootKernel);
    assert(kernelToken("4.19.0-LineageOS", t) == KernelToken::CustomKernel);
    assert(packageFromExe("/data/app/~~ab-c==/com.gpucheck.app-xY-z==/lib/arm64/libguard_kernel.so") == "com.gpucheck.app");
    assert(packageFromExe("/data/app/com.gpucheck.app-1/lib/arm64/libguard_kernel.so") == "com.gpucheck.app");
    assert(packageFromExe("/data/local/tmp/guardk/guard_kernel").empty());
    assert(canonicalData("/data/user/0/a.b/cache") == "/data/data/a.b/cache" && canonicalData("/data/user/10/a.b") == "/data/user/10/a.b");
}

static std::vector<LengthRound> rounds(double bump, double slope) {
    std::vector<LengthRound> v;
    for (int i = 0; i < 96; ++i) {
        LengthRound r; r.order = i % 4;
        for (int k = 0; k < 4; ++k) r.t[k] = 200 + (i * 7 + k * 3) % 3 + slope * k + (k == 2 ? bump : 0);
        if (i % 12 == 0) r.t[i % 4] += 500;                        // scheduler noise
        v.push_back(r);
    }
    return v;
}
static void statistics() {
    assert(lowerMedian({4, 1, 3, 2}) == 2 && lowerMedian({}) == 0 && mad({1, 1, 1, 9}) == 0 && mad({1, 2, 3, 4, 5}) == 1);
    auto flat = analyzeLengths(rounds(0, 0)), slope = analyzeLengths(rounds(0, 5)), bump = analyzeLengths(rounds(20, 0));
    assert(flat.valid && flat.kept == 64 && !flat.spike);
    assert(slope.valid && !slope.spike);                           // cost growing with length is normal
    assert(bump.valid && bump.spike && bump.d1 >= 17);
    assert(!analyzeLengths({}).valid);
}

int main() { presence(); mounts(); names(); statistics(); puts("guard_kernel_test OK"); return 0; }
