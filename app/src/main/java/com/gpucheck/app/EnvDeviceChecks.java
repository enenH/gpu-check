package com.gpucheck.app;

import android.hardware.Sensor;
import android.hardware.SensorManager;
import android.os.Build;
import android.system.Os;
import android.system.StructStat;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import static com.gpucheck.app.GuardCheck.*;

/** Does the device tell one consistent story: properties, SoC, property areas, boot state, attestation, emulation. */
final class EnvDeviceChecks {
    private final EnvSystem system;
    EnvDeviceChecks(EnvSystem system) { this.system = system; }

    static void apply(GuardCheck check, EnvPolicy.Verdict verdict) throws JSONException {
        check.result(verdict.state, verdict.severity, verdict.summary);
        for (String[] hit : verdict.hits) check.hit(hit[0], hit[1]);
    }
    private static String shorten(String text) { return text.length() <= 90 ? text : text.substring(0, 90) + "…"; }

    void propertyConsistency(GuardCheck check) throws Exception {
        check.caveat("定制系统会改写机型字段；各分区名称不同属于正常情况，不计入冲突。");
        Map<String, Map<String, String>> files = new LinkedHashMap<>();
        JSONObject access = new JSONObject();
        for (String part : EnvPolicy.PARTITIONS) {
            String state = "不存在";
            for (String path : new String[] {"/" + part + "/etc/build.prop", "/" + part + "/build.prop"}) {
                EnvPolicy.Presence presence = EnvSystem.stat(path);
                if (presence == EnvPolicy.Presence.NO) continue;
                try {
                    files.put(part, EnvPolicy.parseBuildProp(new String(EnvSystem.read(path, 512 * 1024), "UTF-8")));
                    state = "可读"; break;
                } catch (IOException denied) { state = "无权读取"; }
            }
            access.put(part, state);
        }
        EnvPolicy.FileComparison compared = EnvPolicy.compareFiles(files, system::property);
        for (String[] conflict : compared.conflicts)
            if (compared.controlled()) check.hit(conflict[0], "文件 " + shorten(conflict[1]) + "；接口 " + shorten(conflict[2]));

        String[][] fields = {{"MODEL", Build.MODEL, "ro.product.model"}, {"BRAND", Build.BRAND, "ro.product.brand"},
                {"DEVICE", Build.DEVICE, "ro.product.device"}, {"MANUFACTURER", Build.MANUFACTURER, "ro.product.manufacturer"},
                {"PRODUCT", Build.PRODUCT, "ro.product.name"}, {"HARDWARE", Build.HARDWARE, "ro.hardware"},
                {"FINGERPRINT", Build.FINGERPRINT, "ro.build.fingerprint"}, {"TAGS", Build.TAGS, "ro.build.tags"},
                {"TYPE", Build.TYPE, "ro.build.type"}};
        int equal = 0, different = 0;
        boolean fingerprint = false;
        for (String[] field : fields) {
            String property = system.property(field[2]);
            if (!EnvPolicy.filled(field[1]) || !EnvPolicy.filled(property)) continue;
            if (field[1].equals(property)) { equal++; continue; }
            different++;
            fingerprint |= field[0].equals("FINGERPRINT");
            check.hit("Build." + field[0], shorten(field[1]) + "；属性 " + shorten(property));
        }
        boolean absentIsEmpty = system.property("ro." + EnvSystem.ABSENT).isEmpty(),
                sdk = system.property("ro.build.version.sdk").equals(String.valueOf(Build.VERSION.SDK_INT));
        check.evidence("files", access).evidence("fileKeysCompared", compared.compared).evidence("fileKeysEqual", compared.equal)
                .evidence("buildFieldsEqual", equal).evidence("buildFieldsDifferent", different)
                .evidence("control", absentIsEmpty && sdk);
        if (!absentIsEmpty || !sdk || equal + different < 3) {
            check.result(LIMITED, INFO, "属性接口对照未通过，差异不作结论"); return;
        }
        if (check.hitCount() > 0) {
            // One differing Build field is seen on vendor builds; the fingerprint or several fields are not.
            check.result(HIT, different > 1 || fingerprint ? MEDIUM : LOW, "同一字段有 " + check.hitCount() + " 处来源不一致");
        } else if (!compared.controlled()) check.result(LIMITED, INFO, "Build 与属性一致；分区文件不可读，未比较");
        else check.result(CLEAR, INFO, "可读分区文件、属性接口和 Build 字段一致");
    }

    void soc(GuardCheck check) throws Exception {
        check.caveat("只覆盖 PHB110、PJE110、PJD110、PKG110、PJZ110、PKR110。");
        String family = EnvSystem.line("/sys/devices/soc0/family"), id = EnvSystem.line("/sys/devices/soc0/soc_id"),
                model = Build.VERSION.SDK_INT >= 31 ? Build.SOC_MODEL : null;
        check.evidence("socIdReadable", id != null).evidence("socId", id).evidence("family", family)
                .evidence("socModel", model).evidence("model", Build.MODEL);
        if (id == null && !EnvPolicy.filled(model)) check.result(UNSUPPORTED, INFO, "芯片编号和芯片型号都读不到");
        else apply(check, EnvPolicy.soc(Build.MODEL, family, id, model));
    }

    // ---- raw property areas ----

    private static final String[] AREAS = {"bootloader_prop", "build_prop", "exported_default_prop", "userdebug_or_eng_prop",
            "build_bootimage_prop", "build_odm_prop", "build_vendor_prop", "soc_prop", "vendor_security_patch_level_prop",
            "fingerprint_prop", "default_prop"};
    private static final String AREA_DIR = "/dev/__properties__/";

    private static EnvPropertyArea area(String context) throws IOException {
        return EnvPropertyArea.parse(EnvSystem.read(AREA_DIR + "u:object_r:" + context + ":s0", EnvPropertyArea.MAX_FILE));
    }

    /** Findings of one area as stable text keys, so that two reads can be intersected. */
    private Map<String, String> inspect(String context, EnvPropertyArea area, int[] counts) {
        Map<String, String> out = new LinkedHashMap<>();
        for (EnvPropertyArea.Entry entry : area.entries) {
            if (!entry.name.startsWith("ro.")) continue;
            counts[0]++;
            if (entry.counter != 0) out.put(entry.name + " 被改写", "修改计数 " + entry.counter);
            if (!entry.ascii) continue;
            String api = system.property(entry.name);
            if (api.equals(entry.value)) counts[1]++;
            else if (!overridden(context, entry.name, api)) out.put(entry.name + " 读回不符", "接口与原始属性区内容不同");
        }
        if (area.holes > 0) out.put(context + " 有空洞", area.holes + " 处，共 " + area.holeBytes + " 字节");
        return out;
    }
    /** Android 15 can serve compatibility values to selected Apps from a second, official set of areas. */
    private static boolean overridden(String context, String name, String api) {
        try {
            EnvPropertyArea.Entry entry = EnvPropertyArea.parse(EnvSystem.read(
                    AREA_DIR + "appcompat_override/u:object_r:" + context + ":s0", EnvPropertyArea.MAX_FILE)).find(name);
            return entry != null && entry.value.equals(api);
        } catch (IOException | IllegalArgumentException none) { return false; }
    }

    void propertyArea(GuardCheck check) throws Exception {
        check.caveat("少数定制系统可能在启动后调整属性；锁定的原厂机上启动锁属性也可能排在末尾，因此末尾位置只记录。");
        int[] counts = new int[2];
        int parsed = 0, compact = 0, denied = 0, malformed = 0;
        Map<String, String> found = new LinkedHashMap<>();
        JSONArray tails = new JSONArray();
        for (String context : AREAS) {
            try {
                EnvPropertyArea area = area(context);
                parsed++;
                if (area.holes == 0 && !area.entries.isEmpty()) compact++;
                Map<String, String> first = inspect(context, area, counts);
                if (!first.isEmpty()) {
                    Thread.sleep(40);  // Keep only what a second, independent read confirms.
                    first.keySet().retainAll(inspect(context, area(context), new int[2]).keySet());
                    found.putAll(first);
                }
                if (area.last != null && area.last.name.matches("ro\\.boot\\.(flash\\.?locked|selinux|verifiedbootstate|"
                        + "vbmeta\\.device_state)|ro\\.build\\.selinux")) tails.put(area.last.name);
            } catch (IOException unreadable) { denied++; }
            catch (IllegalArgumentException broken) { malformed++; }
        }
        check.evidence("areasParsed", parsed).evidence("areasUnreadable", denied).evidence("areasMalformed", malformed)
                .evidence("areasWithoutHoles", compact).evidence("readOnlyProperties", counts[0])
                .evidence("equalToApi", counts[1]).evidence("bootPropertyLast", tails);
        StructStat index = EnvSystem.statOrNull(AREA_DIR + "property_info"),
                boot = EnvSystem.statOrNull(AREA_DIR + "u:object_r:bootloader_prop:s0");
        // init fills the area within seconds of creating it. A later writer maps the page anew and moves its mtime.
        boolean late = index != null && boot != null && boot.st_mtime - index.st_mtime > 31 && boot.st_mtime > 0x5E0BE100L;
        check.evidence("bootAreaWrittenLate", index == null || boot == null ? null : late);
        if (parsed == 0) { check.result(UNSUPPORTED, INFO, "原始属性区不可读"); return; }
        // Positive control: most values must agree and some area must be gap-free, or the layout is not the expected one.
        if (counts[1] < 5 || counts[1] * 2 < counts[0] || compact == 0) {
            check.result(LIMITED, INFO, "属性区布局对照未通过，不作结论"); return;
        }
        for (Map.Entry<String, String> entry : found.entrySet()) check.hit(entry.getKey(), entry.getValue());
        if (late) check.hit("bootloader_prop 时间", "在启动阶段之后被写入");
        if (!found.isEmpty()) check.result(HIT, MEDIUM, "只读属性区有 " + found.size() + " 项改写痕迹");
        else if (late) check.result(HIT, LOW, "启动属性区在启动后被写入");
        else check.result(CLEAR, INFO, "已解析 " + parsed + " 个属性区，" + counts[1] + " 个只读属性与接口一致");
    }

    void bootState(GuardCheck check) throws Exception {
        check.caveat("属性可被 Root 工具改写，需与硬件证明一起看；工程机和自行解锁的设备会命中。");
        Boolean enforcing = null;
        String node = EnvSystem.line("/sys/fs/selinux/enforce");
        if (node != null) enforcing = !"0".equals(node);
        for (String name : new String[] {"ro.boot.verifiedbootstate", "ro.boot.flash.locked", "ro.boot.vbmeta.device_state",
                "ro.boot.veritymode", "ro.debuggable", "ro.secure", "ro.build.type", "ro.build.tags"})
            check.evidence(name, system.property(name));
        // A policy denial on this node is itself only possible while SELinux is active, but does not prove enforcing mode.
        check.evidence("selinux", enforcing == null ? "无权读取" : enforcing ? "强制" : "宽容");
        apply(check, EnvPolicy.boot(system::property, enforcing));
    }

    void attestation(GuardCheck check, long limitMs) throws Exception {
        check.caveat("本地不能查询吊销列表；泄露的厂商密钥可以伪造“已锁定”，未命中不代表证明可信。");
        EnvKeyAttestation.Result result = EnvKeyAttestation.await(system, limitMs);
        if (result == null) { check.result(LIMITED, INFO, "硬件证明尚未完成，下一轮再读取结果"); return; }
        check.evidence("durationMs", result.durationMs).evidence("temporaryKeyDeleted", result.keyDeleted);
        if (result.facts == null) {
            check.evidence("failure", EnvKeyAttestation.describe(result.failure)).result(UNSUPPORTED, INFO, "本机未能生成硬件证明"); return;
        }
        EnvPolicy.AttestationFacts facts = result.facts;
        EnvAttestation parsed = facts.parsed;
        check.evidence("version", parsed.version).evidence("securityLevel", parsed.securityLevel)
                .evidence("challengeMatches", facts.challengeMatches).evidence("keyMatches", facts.keyMatches)
                .evidence("chainLength", result.chainLength).evidence("chainSigned", facts.chainSigned)
                .evidence("chainProblem", facts.chainProblem).evidence("googleRoot", facts.googleRoot)
                .evidence("certificateExpired", result.expired).evidence("revocation", "未查询")
                .evidence("deviceLocked", parsed.hasRootOfTrust ? parsed.deviceLocked : null)
                .evidence("verifiedBootState", parsed.bootState).evidence("osPatchLevel", parsed.osPatch)
                .evidence("bootHashEqualsProperty", result.bootHashMatches)
                .evidence("applicationMatches", facts.applicationMatches);
        apply(check, EnvPolicy.attestation(facts));
    }

    // ---- emulators and cloud phones ----

    void emulator(GuardCheck check) throws Exception {
        check.caveat("瑞芯微、x86 和指令转译也出现在正常平板或电脑上，只有整组特征同时成立才算命中。");
        boolean control = Boolean.TRUE.equals(system.exists("/system/bin/sh"))
                && Boolean.FALSE.equals(system.exists("/system/bin/" + EnvSystem.ABSENT + "_2"))
                && !system.property("ro.build.version.sdk").isEmpty();
        int unknown = 0, partial = 0;
        String level = INFO;
        if (control) for (EnvSignatures.Group group : EnvSignatures.GROUPS) {
            List<Boolean> clues = new ArrayList<>();
            int held = 0;
            for (String clue : group.clues) {
                Boolean value = clue(clue);
                clues.add(value);
                if (value == null) unknown++; else if (value) held++;
            }
            if (EnvPolicy.groupMatches(clues)) {
                level = MEDIUM;
                check.hit((group.cloud ? "云手机：" : "模拟器：") + group.name, held + " 条特征全部成立");
            } else if (held > 0) partial++;
        }
        List<String> direct = new ArrayList<>();
        for (String name : new String[] {"ro.kernel.qemu", "ro.boot.qemu"}) if (system.property(name).equals("1")) direct.add(name);
        String hardware = system.property("ro.hardware").toLowerCase(Locale.ROOT);
        if (hardware.matches("goldfish|ranchu|vbox86p?|ttvm_x86|android_x86(_64)?|cutf_.*|nox|windows_x86_64"))
            direct.add("ro.hardware=" + hardware);
        for (String path : new String[] {"/dev/qemu_pipe", "/dev/goldfish_pipe", "/dev/socket/genyd", "/dev/socket/qemud",
                "/sys/module/vboxguest", "/sys/module/vboxsf"}) if (control && Boolean.TRUE.equals(system.exists(path))) direct.add(path);
        int sensors = -1;
        SensorManager manager = system.context.getSystemService(SensorManager.class);
        if (manager != null) {
            List<Sensor> list = manager.getSensorList(Sensor.TYPE_ALL);
            sensors = list.size();
            for (Sensor sensor : list) if (sensor.getName().toLowerCase(Locale.ROOT).contains("goldfish")) {
                direct.add("Goldfish 虚拟传感器"); break;
            }
        }
        for (String item : direct) { check.hit("虚拟硬件", item); level = MEDIUM; }
        boolean x86 = system.property("ro.product.cpu.abilist").contains("x86")
                || String.valueOf(System.getProperty("os.arch")).matches("x86.*|i.86|amd64");
        String bridge = system.property("ro.dalvik.vm.native.bridge");
        boolean translated = EnvPolicy.filled(bridge) && !bridge.equals("0");
        if (x86) { check.hit("处理器", translated ? "x86，通过 " + bridge + " 转译" : "x86"); level = EnvPolicy.worst(level, LOW); }
        check.evidence("control", control).evidence("groups", EnvSignatures.GROUPS.size()).evidence("partialGroups", partial)
                .evidence("unknownClues", unknown).evidence("sensorCount", sensors).evidence("x86", x86)
                .evidence("nativeBridge", bridge).evidence("kvmModule", system.exists("/sys/module/kvm"));
        if (check.hitCount() > 0) check.result(HIT, level, "发现 " + check.hitCount() + " 项模拟器或云手机特征");
        else if (!control) check.result(LIMITED, INFO, "文件或属性查询对照未通过");
        else check.result(CLEAR, INFO, EnvSignatures.GROUPS.size() + " 组特征均未完整成立");
    }

    private Boolean clue(String clue) {
        if (clue.startsWith("/")) return system.exists(clue);
        String name = clue.substring(clue.indexOf(':') + 1);
        if (clue.startsWith("pkg:")) return system.application(name) != null ? Boolean.TRUE : visible(name) ? false : null;
        if (clue.startsWith("svc:")) return system.hasService(name);
        int equals = name.indexOf('=');
        String value = system.property(equals < 0 ? name : name.substring(0, equals));
        return equals < 0 ? !value.isEmpty() : value.equals(name.substring(equals + 1));
    }
    private boolean visible(String name) {
        return Build.VERSION.SDK_INT < 30 || system.declaredQueries() != null && system.declaredQueries().contains(name);
    }

    // ---- system commands and process environment ----

    void deviceTools(GuardCheck check) throws Exception {
        check.caveat("厂商或调试包装可能设置预加载变量。");
        String level = INFO;
        int readable = 0;
        for (String path : new String[] {"/system/bin/getprop", "/system/bin/service", "/system/bin/sh", "/system/bin/toybox"}) {
            StructStat stat = EnvSystem.statOrNull(path);
            if (stat != null && stat.st_uid != 0) { check.hit(path, "属主 UID " + stat.st_uid); level = MEDIUM; }
            byte[] head = new byte[4];
            try (java.io.FileInputStream in = new java.io.FileInputStream(path)) { if (in.read(head) != 4) continue; }
            catch (IOException denied) { continue; }
            readable++;
            if (!Arrays.equals(head, new byte[] {0x7F, 'E', 'L', 'F'})) {
                check.hit(path, head[0] == '#' && head[1] == '!' ? "被替换为脚本" : "不是 ELF 文件"); level = MEDIUM;
            }
        }
        int variables = 0;
        for (String item : Os.environ()) {
            variables++;
            int equals = item.indexOf('=');
            if (equals <= 0) continue;
            String[] reason = EnvPolicy.suspiciousVariable(item.substring(0, equals), item.substring(equals + 1));
            if (reason != null) { check.hit(item.substring(0, equals), reason[1]); level = EnvPolicy.worst(level, reason[0]); }
        }
        // PATH is always set by init, so an environment without it was not read correctly.
        boolean control = Os.getenv("PATH") != null && Os.getenv("GPUCHECK_ABSENT_7F31") == null;
        check.evidence("commandsRead", readable).evidence("variables", variables).evidence("control", control);
        if (check.hitCount() > 0) check.result(HIT, level, "系统命令或环境变量有 " + check.hitCount() + " 项异常");
        else if (!control || readable < 2) check.result(LIMITED, INFO, "系统命令不可读或环境变量对照未通过");
        else check.result(CLEAR, INFO, "系统命令为 ELF 且属主为 root，环境变量无可疑项");
    }

    /** Pseudo terminals: owner 0 = a root shell, 2000 = adb shell, 10000+ = a terminal App. */
    void terminals(GuardCheck check) throws Exception {
        check.caveat("开发调试会产生同样的终端。");
        int root = 0, shell = 0, app = 0, denied = 0;
        for (int i = 0; i < 32; i++) {
            String path = "/dev/pts/" + i;
            StructStat stat = EnvSystem.statOrNull(path);
            if (stat == null) { if (EnvSystem.stat(path) == EnvPolicy.Presence.DENIED) denied++; continue; }
            if (stat.st_uid == 0) root++; else if (stat.st_uid == 2000) shell++; else app++;
        }
        EnvPolicy.Presence absent = EnvSystem.stat("/dev/pts/987654"), ptmx = EnvSystem.stat("/dev/ptmx");
        check.evidence("root", root).evidence("shell", shell).evidence("app", app).evidence("denied", denied)
                .evidence("absentControl", absent.name()).evidence("ptmx", ptmx.name());
        if (root > 0) check.hit("root 终端", root + " 个").result(HIT, LOW, "存在 root 属主的终端");
        else if (absent != EnvPolicy.Presence.NO || ptmx != EnvPolicy.Presence.YES)
            check.result(UNSUPPORTED, INFO, "终端目录被系统策略拦截");
        else if (denied > 0) check.result(LIMITED, INFO, denied + " 个终端无权查看属主");
        else check.result(shell + app > 0 ? OBSERVED : CLEAR, INFO, shell + app > 0
                ? "adb 终端 " + shell + " 个，应用终端 " + app + " 个" : "没有打开的终端");
    }
}
