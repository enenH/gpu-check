package com.gpucheck.app;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Runs with the JDK only. "--queries" prints the manifest entries that the tables need. */
public final class EnvSignaturesTest {
    private static int passed;

    public static void main(String[] args) {
        if (args.length > 0 && args[0].equals("--queries")) {
            for (String name : EnvSignatures.queriedPackages()) System.out.println("        <package android:name=\"" + name + "\" />");
            return;
        }
        run("ordinary apps are not listed", EnvSignaturesTest::ordinary);
        run("tables are well formed", EnvSignaturesTest::wellFormed);
        run("complete fingerprint matches", EnvSignaturesTest::complete);
        run("incomplete fingerprint does not match", EnvSignaturesTest::incomplete);
        run("digest is required", EnvSignaturesTest::digest);
        run("truncated names match by tail", EnvSignaturesTest::tail);
        run("severity by kind", EnvSignaturesTest::severity);
        System.out.println("EnvSignatures: " + passed + " tests passed.");
    }

    private static void ordinary() {
        for (String name : ("com.uhaozu.app com.jym.mall com.zhanghaodaren.m_wzz com.tsy.tsy com.wanhaoba520.app "
                + "com.daofeng.zuhaowan com.wuba.zhuanzhuan com.bdkj.LightningGameRental com.jj.jiasu com.speed.chick com.xh.kancn "
                + "com.zx.a2_quickfox com.github.shadowsocks com.bige0.shadowsocksr co.solovpn com.fobwifi.transocks com.sticktoit "
                + "bin.mt.plus com.speedsoftware.rootexplorer com.keramidas.TitaniumBackup com.lbe.security com.ijinshan.duba "
                + "com.qihoo com.tencent.qqpimsecure com.android.settings com.android.chrome com.oasisfeng.greenify").split(" "))
            check(!EnvSignatures.queriedPackages().contains(name));
    }
    private static void wellFormed() {
        Set<String> names = new HashSet<>();
        for (EnvSignatures.Apk apk : EnvSignatures.APKS) {
            check(names.add(apk.name) && apk.items.size() + apk.digests.size() >= 2);
            for (String digest : apk.digests) check(java.util.Base64.getDecoder().decode(digest).length == 20);
        }
        names.clear();
        for (EnvSignatures.Group group : EnvSignatures.GROUPS) {
            check(names.add(group.name) && group.clues.size() >= 2);
            for (String clue : group.clues) check(clue.matches("(/|pkg:|svc:|prop:)[^:]+") && !clue.endsWith("/"));
        }
        for (String name : EnvSignatures.queriedPackages()) check(name.matches("[A-Za-z][\\w]*(\\.[A-Za-z]\\w*)+"));
    }
    private static List<EnvSignatures.Apk> match(String entries, String... digests) {
        EnvSignatures.ApkMatcher matcher = new EnvSignatures.ApkMatcher();
        for (String entry : entries.split(" ")) matcher.entry(entry);
        for (String digest : digests) matcher.manifestLine("SHA1-Digest: " + digest);
        return matcher.matches();
    }
    private static void complete() {
        check(match("lib/arm64-v8a/libkernelsu.so lib/arm64-v8a/libksud.so").get(0).name.equals("KernelSU"));
        check(match("lib/x86/libmagisk.so lib/x86/libmagiskinit.so assets/boot_patch.sh").get(0).name.equals("Magisk"));
        check(match("a", "4Phcl+LfLrruiOO+9ObpSWYpxCo=", "6IWEi9GOK4h2sGzT+K5bTJx6NvQ=", "Aka3PUsVP+x4mdEsDz4PqQho1BU=").size() == 1);
    }
    private static void incomplete() {
        check(match("lib/arm64-v8a/libksud.so res/layout/service_fuzzy_equal.xml").isEmpty());
        // boot_patch.sh outside assets/ is not the listed path
        check(match("libmagisk.so libmagiskinit.so res/raw/boot_patch.sh").isEmpty());
        check(match("a", "4Phcl+LfLrruiOO+9ObpSWYpxCo=", "6IWEi9GOK4h2sGzT+K5bTJx6NvQ=").isEmpty());
    }
    private static void digest() {
        String names = "r/btn_background_lxx_dark.9.png r/service_busy_dialog.xml r/ic_record_white_24dp.png r/tv_sw.png";
        check(match(names).isEmpty() && match(names, "gu3K/nINnXXhAAH4zO13huqBsmM=").size() == 1);
        EnvSignatures.ApkMatcher matcher = new EnvSignatures.ApkMatcher();
        for (String name : names.split(" ")) matcher.entry(name);
        check(matcher.namesOnly().size() == 2);
    }
    private static void tail() {
        String rest = " ceserver fragment_addresslist.xml fragment_main_gui.xml";
        check(match("res/layout/activity_add_address_manually.xml" + rest, "iiduy+zQS9SY7h8Npuz9Wn7AF24=").size() == 1);
        check(match("res/layout/add_address_manually.xml" + rest, "iiduy+zQS9SY7h8Npuz9Wn7AF24=").isEmpty());
    }
    private static void severity() {
        check(EnvSignatures.PACKAGES.get("com.topjohnwu.magisk").severity.equals("MEDIUM"));
        check(EnvSignatures.PACKAGES.get("catch_.me_.if_.you_.can_").severity.equals("HIGH"));
        check(EnvSignatures.PACKAGES.get("com.yicu.yichujifa").severity.equals("LOW"));
    }

    private static void check(boolean condition) { if (!condition) throw new AssertionError(); }
    private static void run(String name, Runnable test) {
        try { test.run(); passed++; } catch (Throwable error) { throw new AssertionError(name, error); }
    }
}
