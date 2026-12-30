package com.gpucheck.app;

import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

/** Runs with the JDK only. Stock values are taken from a locked retail OnePlus device (Android 15). */
public final class EnvPolicyTest {
    private static int passed;

    public static void main(String[] args) {
        run("build.prop syntax", EnvPolicyTest::syntax);
        run("generic partition names are not conflicts", EnvPolicyTest::stockFiles);
        run("changed partition field is a conflict", EnvPolicyTest::changedFile);
        run("SoC table", EnvPolicyTest::soc);
        run("stock boot state", EnvPolicyTest::stockBoot);
        run("abnormal boot states", EnvPolicyTest::boot);
        run("data directory", EnvPolicyTest::dataDir);
        run("interfaces and address classes", EnvPolicyTest::network);
        run("environment variables", EnvPolicyTest::variables);
        run("presence needs its control", EnvPolicyTest::presence);
        run("accessibility setting", EnvPolicyTest::services);
        System.out.println("EnvPolicy: " + passed + " tests passed.");
    }

    private static Function<String, String> props(String... pairs) {
        Map<String, String> map = new HashMap<>();
        for (int i = 0; i < pairs.length; i += 2) map.put(pairs[i], pairs[i + 1]);
        return key -> map.getOrDefault(key, "");
    }

    private static void syntax() {
        Map<String, String> p = EnvPolicy.parseBuildProp("# x=1\nimport /a.prop k=v\na=b=c\r\n ro.x?=1\n=z\nnovalue\nempty=\n");
        check(p.size() == 2 && p.get("a").equals("b=c") && p.get("empty").isEmpty());
    }
    private static final String PRODUCT = "ro.product.product.brand=oplus\nro.product.product.model=ossi\n"
            + "ro.product.product.device=ossi\nro.product.build.id=AP3A\nro.product.model=generic\n";
    private static EnvPolicy.FileComparison compare(Function<String, String> api) {
        Map<String, Map<String, String>> files = new LinkedHashMap<>();
        files.put("product", EnvPolicy.parseBuildProp(PRODUCT));
        return EnvPolicy.compareFiles(files, api);
    }
    private static void stockFiles() {
        EnvPolicy.FileComparison c = compare(props("ro.product.product.brand", "oplus", "ro.product.product.model", "ossi",
                "ro.product.product.device", "ossi", "ro.product.build.id", "AP3A", "ro.product.model", "CPH2415"));
        check(c.controlled() && c.conflicts.isEmpty() && c.equal == 4);
        check(compare(props()).conflicts.isEmpty() && !compare(props()).controlled());
    }
    private static void changedFile() {
        EnvPolicy.FileComparison c = compare(props("ro.product.product.brand", "oplus", "ro.product.product.model", "PJZ110",
                "ro.product.product.device", "ossi", "ro.product.build.id", "AP3A"));
        check(c.controlled() && c.conflicts.size() == 1 && c.conflicts.get(0)[0].equals("ro.product.product.model"));
    }
    private static void soc() {
        expect(EnvPolicy.soc("CPH2415", "Snapdragon", "530", "SM8475"), "OBSERVED", "INFO");
        expect(EnvPolicy.soc("PHB110", "Snapdragon", "519", null), "CLEAR", "INFO");
        expect(EnvPolicy.soc("PJZ110", "Snapdragon", "519", null), "HIT", "MEDIUM");
        expect(EnvPolicy.soc("PJZ110", "Snapdragon", "700", null), "LIMITED", "INFO");
        expect(EnvPolicy.soc("PJZ110", "Exynos", "519", null), "UNSUPPORTED", "INFO");
        expect(EnvPolicy.soc("PJZ110", null, null, "SM8550"), "HIT", "MEDIUM");
        expect(EnvPolicy.soc("PJZ110", null, null, "SM8750"), "CLEAR", "INFO");
        expect(EnvPolicy.soc("PJZ110", null, null, "SM8750P"), "LIMITED", "INFO");
    }

    private static String[] stock(String... changes) {
        Map<String, String> map = new LinkedHashMap<>();
        String[] base = {"ro.boot.verifiedbootstate", "green", "ro.boot.flash.locked", "1", "ro.boot.vbmeta.device_state", "locked",
                "ro.debuggable", "0", "ro.secure", "1", "ro.build.type", "user", "ro.build.tags", "release-keys"};
        for (String[] set : new String[][] {base, changes}) for (int i = 0; i < set.length; i += 2) map.put(set[i], set[i + 1]);
        String[] out = new String[map.size() * 2];
        int at = 0;
        for (Map.Entry<String, String> entry : map.entrySet()) { out[at++] = entry.getKey(); out[at++] = entry.getValue(); }
        return out;
    }
    private static void stockBoot() {
        expect(EnvPolicy.boot(props(stock()), null), "CLEAR", "INFO");
        expect(EnvPolicy.boot(props(stock()), true), "CLEAR", "INFO");
        expect(EnvPolicy.boot(props(), null), "LIMITED", "INFO");
        check(EnvPolicy.claimsLocked(props(stock())) && !EnvPolicy.claimsLocked(props()));
    }
    private static void boot() {
        expect(EnvPolicy.boot(props(stock("ro.boot.verifiedbootstate", "orange")), null), "HIT", "MEDIUM");
        expect(EnvPolicy.boot(props(stock("ro.boot.vbmeta.device_state", "unlocked")), null), "HIT", "MEDIUM");
        expect(EnvPolicy.boot(props(stock("ro.boot.verifiedbootstate", "yellow")), null), "HIT", "LOW");
        expect(EnvPolicy.boot(props(stock("ro.debuggable", "1")), null), "HIT", "MEDIUM");
        expect(EnvPolicy.boot(props(stock("ro.debuggable", "1", "ro.build.type", "userdebug")), null), "HIT", "LOW");
        expect(EnvPolicy.boot(props(stock("ro.build.tags", "test-keys")), null), "HIT", "LOW");
        expect(EnvPolicy.boot(props(stock()), false), "HIT", "HIGH");
        // A later weaker finding must not lower the level.
        expect(EnvPolicy.boot(props(stock("ro.boot.verifiedbootstate", "orange", "ro.build.tags", "test-keys")), null), "HIT", "MEDIUM");
    }
    private static void dataDir() {
        String own = "com.gpucheck.app";
        for (String good : new String[] {"/data/user/0/" + own, "/data/data/" + own, "/data/user/999/" + own,
                "/data/user_de/0/" + own, "/mnt/expand/1a2b-3c/user/0/" + own})
            check(EnvPolicy.unusualDataDir(good, own) == null);
        for (String bad : new String[] {"/data/user/0/com.host/virtual/data/user/0/" + own, "/data/data/com.host", "/sdcard/x", null})
            check(EnvPolicy.unusualDataDir(bad, own) != null);
    }
    private static void network() {
        for (String name : new String[] {"tun0", "ppp1", "wg0", "tap3"}) check(EnvPolicy.classifyInterface(name) == EnvPolicy.Interface.TUNNEL);
        for (String name : new String[] {"tunl0", "ip6tnl0", "gre0", "sit0", "ipsec1", "epdg0", "ip_vti0"})
            check(EnvPolicy.classifyInterface(name) == EnvPolicy.Interface.OTHER);
        check(EnvPolicy.classifyInterface("v4-rmnet_data0") == EnvPolicy.Interface.CLAT);
        check(EnvPolicy.classifyInterface("r_rmnet_data0") == EnvPolicy.Interface.CELLULAR);
        check(EnvPolicy.classifyInterface("wlan0") == EnvPolicy.Interface.WIFI);
        check(EnvPolicy.addressClass(new byte[] {(byte) 198, 19, 0, 1}) != null);
        check(EnvPolicy.addressClass(new byte[] {(byte) 192, (byte) 168, 1, 5}) == null && EnvPolicy.addressClass(new byte[16]) == null);
        check(EnvPolicy.addressClass(new byte[] {(byte) 172, 20, 10, 2}) != null && EnvPolicy.addressClass(new byte[] {(byte) 172, 20, 10, 20}) == null);
    }
    private static void variables() {
        check(EnvPolicy.suspiciousVariable("PATH", "/system/bin") == null && EnvPolicy.suspiciousVariable("LD_PRELOAD", "") == null);
        check(EnvPolicy.suspiciousVariable("LD_PRELOAD", "libNimsWrap.so") == null);
        check(EnvPolicy.suspiciousVariable("LD_PRELOAD", "/data/local/tmp/libsigchain.so")[0].equals("MEDIUM"));
        check(EnvPolicy.suspiciousVariable("LD_PRELOAD", "/vendor/lib64/x.so")[0].equals("LOW"));
        check(EnvPolicy.suspiciousVariable("V_REPLACE_ITEM_SRC_0", "/a")[0].equals("MEDIUM"));
    }
    private static void presence() {
        EnvPolicy.Presence yes = EnvPolicy.Presence.YES, no = EnvPolicy.Presence.NO, denied = EnvPolicy.Presence.DENIED;
        check(EnvPolicy.present(yes, no) && EnvPolicy.present(denied, no) && !EnvPolicy.present(no, no));
        check(EnvPolicy.present(denied, denied) == null && EnvPolicy.present(yes, yes) == null);
        check(EnvPolicy.groupMatches(Arrays.asList(true, true)) && !EnvPolicy.groupMatches(Arrays.asList(true, null)));
        check(!EnvPolicy.groupMatches(Arrays.asList(true, false)) && !EnvPolicy.groupMatches(Arrays.asList()));
    }
    private static void services() {
        check(EnvPolicy.servicePackages("a.b/c.D:e.f/.G:broken").toString().equals("[a.b, e.f]"));
        check(EnvPolicy.servicePackages(null).isEmpty() && EnvPolicy.mappingDevice("scrcpy") && !EnvPolicy.mappingDevice("touchpanel"));
    }

    private static void expect(EnvPolicy.Verdict v, String state, String severity) {
        if (!v.state.equals(state) || !v.severity.equals(severity)) throw new AssertionError(v.state + " " + v.severity + " " + v.summary);
    }
    private static void check(boolean condition) { if (!condition) throw new AssertionError(); }
    private static void run(String name, Runnable test) {
        try { test.run(); passed++; } catch (Throwable error) { throw new AssertionError(name, error); }
    }
}
