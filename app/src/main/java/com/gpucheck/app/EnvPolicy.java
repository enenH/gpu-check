package com.gpucheck.app;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Decision rules of the environment group. No Android or JSON types, so tests run on the host JVM. */
final class EnvPolicy {
    private EnvPolicy() { }

    /** Outcome of a rule. state and severity use the GuardCheck strings. */
    static final class Verdict {
        final String state, severity, summary;
        final List<String[]> hits = new ArrayList<>();
        Verdict(String state, String severity, String summary) {
            this.state = state; this.severity = severity; this.summary = summary;
        }
        Verdict hit(String label, String detail) { hits.add(new String[] {label, detail}); return this; }
    }
    private static final List<String> LEVELS = Arrays.asList("INFO", "LOW", "MEDIUM", "HIGH");
    static String worst(String a, String b) { return LEVELS.indexOf(a) >= LEVELS.indexOf(b) ? a : b; }
    static boolean filled(String value) { return value != null && !value.isEmpty() && !value.equals("unknown"); }

    // ---- build.prop against the property API ----

    static final String[] PARTITIONS = {"product", "system_ext", "vendor", "odm", "system"};

    /** Keys in file order; "import" lines, comments and optional "key?=value" assignments are skipped. */
    static Map<String, String> parseBuildProp(String text) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String raw : text.split("\n")) {
            String line = raw.trim();
            int equals = line.indexOf('=');
            if (equals <= 0 || line.startsWith("#") || line.startsWith("import ")) continue;
            String key = line.substring(0, equals).trim();
            if (!key.endsWith("?")) out.put(key, line.substring(equals + 1).trim());
        }
        return out;
    }

    static final class FileComparison {
        int compared, equal;
        /** {partition key, file value, API value} */
        final List<String[]> conflicts = new ArrayList<>();
        /** A match proves that files and API describe the same keys; without one a difference means nothing. */
        boolean controlled() { return equal >= 3; }
    }

    /**
     * Compares only keys that belong to the partition their file came from. Main keys such as ro.product.model, and the
     * same field of another partition, legitimately differ (generic system image, vendor kept across an OTA). A value
     * counts as a conflict only if no readable file contains it, since files of other partitions may override it.
     */
    static FileComparison compareFiles(Map<String, Map<String, String>> byPartition, Function<String, String> property) {
        FileComparison out = new FileComparison();
        Set<String> identity = new LinkedHashSet<>();
        for (Map.Entry<String, Map<String, String>> file : byPartition.entrySet()) {
            String part = file.getKey();
            for (String field : new String[] {"brand", "model", "device", "name", "manufacturer"})
                identity.add("ro.product." + part + "." + field);
            identity.add("ro." + part + ".build.fingerprint");
            for (Map.Entry<String, String> line : file.getValue().entrySet()) {
                String key = line.getKey();
                if (!key.startsWith("ro.product." + part + ".") && !key.startsWith("ro." + part + ".build.")) continue;
                String actual = property.apply(key);
                if (!filled(actual) || line.getValue().isEmpty()) continue;
                out.compared++;
                if (actual.equals(line.getValue())) { out.equal++; continue; }
                boolean elsewhere = false;
                for (Map<String, String> other : byPartition.values()) elsewhere |= actual.equals(other.get(key));
                if (!elsewhere && identity.contains(key)) out.conflicts.add(new String[] {key, line.getValue(), actual});
            }
        }
        return out;
    }

    // ---- SoC against model ----

    private static final Map<String, Integer> MODEL_SOC = new LinkedHashMap<>();
    private static final Map<Integer, String> SOC_NAME = new LinkedHashMap<>();
    static {
        MODEL_SOC.put("PHB110", 519); MODEL_SOC.put("PJE110", 519); MODEL_SOC.put("PJD110", 557);
        MODEL_SOC.put("PKG110", 557); MODEL_SOC.put("PJZ110", 618); MODEL_SOC.put("PKR110", 618);
        // Linux dt-bindings/arm/qcom,ids.h
        SOC_NAME.put(519, "SM8550"); SOC_NAME.put(557, "SM8650"); SOC_NAME.put(618, "SM8750");
    }

    /**
     * @param socId /sys/devices/soc0/soc_id, or null if unreadable
     * @param socModel Build.SOC_MODEL, used as the second source (an App often cannot read soc0)
     */
    static Verdict soc(String model, String family, String socId, String socModel) {
        Integer expected = MODEL_SOC.get(model), actual = null;
        if (socId != null) {
            if (!"Snapdragon".equalsIgnoreCase(family)) return new Verdict("UNSUPPORTED", "INFO", "平台不是 Snapdragon，不适用");
            try { actual = Integer.parseInt(socId.trim()); }
            catch (NumberFormatException malformed) { return new Verdict("LIMITED", "INFO", "芯片编号格式无法识别"); }
        }
        if (expected == null) return new Verdict("OBSERVED", "INFO", "机型不在 6 个已知机型内，只记录芯片信息");
        // An ID outside the table (another speed bin, for example) is unknown, not wrong.
        if (actual != null && SOC_NAME.containsKey(actual))
            return actual.equals(expected) ? new Verdict("CLEAR", "INFO", "机型与芯片编号相符")
                    : new Verdict("HIT", "MEDIUM", "机型与芯片编号不符").hit(model, "应为 " + expected + "，实际 " + actual);
        if (socModel != null && SOC_NAME.containsValue(socModel))
            return socModel.equals(SOC_NAME.get(expected)) ? new Verdict("CLEAR", "INFO", "机型与系统声明的芯片型号相符")
                    : new Verdict("HIT", "MEDIUM", "机型与系统声明的芯片型号不符")
                            .hit(model, "应为 " + SOC_NAME.get(expected) + "，实际 " + socModel);
        return new Verdict("LIMITED", "INFO", "机型在表内，但芯片编号读不到或不在表内");
    }

    // ---- boot state ----

    static boolean claimsLocked(Function<String, String> p) {
        return !claimsUnlocked(p) && ("green".equals(p.apply("ro.boot.verifiedbootstate"))
                || "locked".equals(p.apply("ro.boot.vbmeta.device_state")) || "1".equals(p.apply("ro.boot.flash.locked")));
    }
    static boolean claimsUnlocked(Function<String, String> p) {
        return "orange".equals(p.apply("ro.boot.verifiedbootstate")) || "unlocked".equals(p.apply("ro.boot.vbmeta.device_state"));
    }

    /** @param enforcing null when the SELinux mode cannot be determined */
    static Verdict boot(Function<String, String> p, Boolean enforcing) {
        String vbs = p.apply("ro.boot.verifiedbootstate"), state = p.apply("ro.boot.vbmeta.device_state"),
                flash = p.apply("ro.boot.flash.locked"), type = p.apply("ro.build.type"), tags = p.apply("ro.build.tags");
        List<String[]> hits = new ArrayList<>();
        String level = "INFO";
        if ("orange".equals(vbs)) { hits.add(new String[] {"验证启动", "orange：引导已解锁"}); level = "MEDIUM"; }
        if ("red".equals(vbs)) { hits.add(new String[] {"验证启动", "red：校验失败"}); level = "MEDIUM"; }
        if ("yellow".equals(vbs)) { hits.add(new String[] {"验证启动", "yellow：使用自定义密钥"}); level = worst(level, "LOW"); }
        if ("unlocked".equals(state)) {
            hits.add(new String[] {"vbmeta 状态", "green".equals(vbs) ? "unlocked，与 green 矛盾" : "unlocked"}); level = "MEDIUM";
        }
        if ("0".equals(flash)) { hits.add(new String[] {"ro.boot.flash.locked", "0"}); level = worst(level, "LOW"); }
        if ("1".equals(p.apply("ro.debuggable"))) {
            boolean contradiction = "user".equals(type);
            hits.add(new String[] {"ro.debuggable", contradiction ? "1，与 user 版本矛盾" : "1"});
            level = worst(level, contradiction ? "MEDIUM" : "LOW");
        }
        if ("0".equals(p.apply("ro.secure"))) { hits.add(new String[] {"ro.secure", "0"}); level = worst(level, "MEDIUM"); }
        if (filled(type) && !type.equals("user")) { hits.add(new String[] {"版本类型", type}); level = worst(level, "LOW"); }
        // Some low-cost retail firmware really ships with test keys, hence LOW.
        if (filled(tags) && !tags.contains("release-keys")) { hits.add(new String[] {"签名标签", tags}); level = worst(level, "LOW"); }
        if (Boolean.FALSE.equals(enforcing)) {
            hits.add(new String[] {"SELinux", "未强制执行"}); level = "user".equals(type) ? "HIGH" : worst(level, "MEDIUM");
        }
        Verdict out;
        if (!hits.isEmpty()) out = new Verdict("HIT", level, "启动或系统安全状态有 " + hits.size() + " 项异常");
        else if (!filled(type) || !filled(vbs) && !filled(state) && !filled(flash))
            out = new Verdict("LIMITED", "INFO", "启动锁属性缺失或读不到，无法比较");
        else out = new Verdict("CLEAR", "INFO", "已读到的启动属性均为锁定、正式版状态");
        out.hits.addAll(hits);
        return out;
    }

    // ---- hardware attestation ----

    static final class AttestationFacts {
        boolean challengeMatches, chainSigned, googleRoot, keyMatches = true;
        String chainProblem = "";
        /** null: own package or signature could not be read. */
        Boolean applicationMatches;
        boolean claimsLocked, claimsUnlocked;
        EnvAttestation parsed;
    }

    static Verdict attestation(AttestationFacts f) {
        EnvAttestation a = f.parsed;
        if (!f.challengeMatches) return new Verdict("HIT", "MEDIUM", "证明中的挑战值与本次请求不同").hit("挑战值", "不一致");
        if (!f.keyMatches) return new Verdict("HIT", "MEDIUM", "证明证书与临时密钥不对应").hit("密钥", "证书公钥无法验证临时密钥的签名");
        if (a.securityLevel < 1) return new Verdict("LIMITED", "INFO", "证明由软件签发，不能反映硬件状态");
        if (!a.hasRootOfTrust || !a.rootOfTrustInHardware) return new Verdict("LIMITED", "INFO", "证明中没有硬件签发的启动信任根");
        if (!f.chainSigned || !f.googleRoot) {
            String why = !f.chainSigned ? "证书链未能验证（" + f.chainProblem + "）" : "根证书不是已知的 Google 根";
            return new Verdict("LIMITED", "INFO", why + "，启动锁结论不采用");
        }
        if (!a.deviceLocked) return f.claimsLocked
                ? new Verdict("HIT", "HIGH", "系统属性声称已锁定，硬件证明为未锁定").hit("启动锁", "属性：锁定；硬件：未锁定")
                : new Verdict("HIT", "MEDIUM", "硬件证明引导未锁定").hit("启动锁", "硬件：未锁定");
        if (Boolean.FALSE.equals(f.applicationMatches))
            return new Verdict("HIT", "MEDIUM", "证明中的应用身份与本应用不符").hit("应用身份", "包名或签名摘要不一致");
        if (a.bootState == 1) return new Verdict("HIT", "LOW", "引导已锁定，但使用自定义密钥").hit("验证启动", "自签名");
        if (a.bootState != 0) return new Verdict("HIT", "LOW", "引导已锁定，但验证启动未通过").hit("验证启动", "状态 " + a.bootState);
        if (f.claimsUnlocked) return new Verdict("HIT", "LOW", "系统属性声称未锁定，硬件证明为已锁定").hit("启动锁", "属性与硬件不一致");
        return new Verdict("CLEAR", "INFO", "硬件证明引导已锁定，验证启动通过");
    }

    // ---- paths, interfaces, environment, input ----

    private static final Pattern DATA_DIR = Pattern.compile(
            "(?:/data/data|/data/user(?:_de)?/\\d+|/mnt/expand/[0-9A-Fa-f-]+/user(?:_de)?/\\d+)/([^/]+)/?");

    /** null when the private directory is a normal one, otherwise a short reason. */
    static String unusualDataDir(String path, String ownPackage) {
        if (path == null) return "路径为空";
        Matcher match = DATA_DIR.matcher(path);
        if (match.matches()) return match.group(1).equals(ownPackage) ? null : "目录属于 " + match.group(1);
        Matcher host = Pattern.compile("/data/(?:data|user(?:_de)?/\\d+)/([^/]+)/.+").matcher(path);
        return host.matches() ? "目录嵌套在 " + host.group(1) + " 内" : "目录位置不属于标准应用目录";
    }

    enum Interface { TUNNEL, WIFI, CELLULAR, CLAT, LOCAL, OTHER }
    /**
     * tunl0, ip6tnl0, gre0 and similar idle devices exist in stock kernels, and ipsec/epdg devices carry VoWiFi, so only
     * numbered user tunnels count. The caller additionally requires an address on the interface.
     */
    static Interface classifyInterface(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        if (n.startsWith("v4-") || n.startsWith("clat")) return Interface.CLAT;
        if (n.matches("(tun|tap|ppp|wg|utun|vpn)\\d+")) return Interface.TUNNEL;
        if (n.matches("(wlan|swlan|ap|p2p|wifi).*")) return Interface.WIFI;
        if (n.matches("(r_)?(rmnet|ccmni|seth|pdp|wwan|usb_rmnet).*")) return Interface.CELLULAR;
        return n.matches("lo|dummy\\d*|ifb\\d*") ? Interface.LOCAL : Interface.OTHER;
    }

    /** Coarse class of an own IPv4 address; the address itself is never recorded. null = nothing notable. */
    static String addressClass(byte[] a) {
        if (a == null || a.length != 4) return null;
        int first = a[0] & 255, second = a[1] & 255, third = a[2] & 255;
        if (first == 198 && (second & 0xFE) == 18) return "198.18/15（代理常用）";
        if (first == 192 && second == 168 && third == 137) return "192.168.137/24（电脑热点常用）";
        if (first == 172 && second == 20 && third == 10 && (a[3] & 255) < 16) return "172.20.10/28（iPhone 热点常用）";
        return null;
    }

    /** @return {severity, reason} for a variable an injector or virtual space leaves behind, or null */
    static String[] suspiciousVariable(String key, String value) {
        if (value == null || value.isEmpty()) return null;
        if (key.matches("V_(REPLACE_ITEM|KEEP_ITEM|FORBID_ITEM|SO_PATH).*")) return new String[] {"MEDIUM", "VirtualApp 重定向变量"};
        if (key.matches("(MAGISK|ZYGISK|KSU|KERNELSU|APATCH|FRIDA|XPOSED).*")) return new String[] {"MEDIUM", "Root 或注入工具变量"};
        if (key.equals("LD_PRELOAD")) {
            for (String library : value.split("[: ]+")) {
                String base = library.substring(library.lastIndexOf('/') + 1);
                // Samsung and AOSP wrappers preload these system libraries themselves.
                boolean system = !library.startsWith("/data/") && !library.contains("..")
                        && base.matches("libNimsWrap\\.so|libsigchain\\.so|libclang_rt\\..*|libc_malloc_.*\\.so");
                if (!library.isEmpty() && !system)
                    return new String[] {library.startsWith("/data/") ? "MEDIUM" : "LOW", "预加载 " + base};
            }
        }
        if (key.equals("LD_LIBRARY_PATH") && value.contains("/data/")) return new String[] {"LOW", "库搜索路径包含 /data"};
        return null;
    }

    /** Package names in the colon-separated enabled_accessibility_services value. */
    static Set<String> servicePackages(String setting) {
        Set<String> out = new LinkedHashSet<>();
        if (setting != null) for (String component : setting.split(":")) {
            int slash = component.indexOf('/');
            if (slash > 0) out.add(component.substring(0, slash));
        }
        return out;
    }

    static boolean mappingDevice(String name) {
        String n = name == null ? "" : name.toLowerCase(Locale.ROOT);
        return n.contains("scrcpy") || n.contains("geekgamer") || n.contains("padtool") || n.contains("keymapper")
                || n.contains("key mapper");
    }

    // ---- file presence ----

    enum Presence { YES, NO, DENIED, ERROR }

    /** null = unknown. A denied path only counts as present when a sibling that cannot exist is reported as absent. */
    static Boolean present(Presence path, Presence impossibleSibling) {
        if (impossibleSibling != Presence.NO) return null;
        return path == Presence.YES || path == Presence.DENIED ? Boolean.TRUE : path == Presence.NO ? Boolean.FALSE : null;
    }

    /** Clue results: TRUE holds, FALSE does not, null unknown. A group matches only when every clue holds. */
    static boolean groupMatches(List<Boolean> clues) {
        for (Boolean clue : clues) if (!Boolean.TRUE.equals(clue)) return false;
        return !clues.isEmpty();
    }
}
