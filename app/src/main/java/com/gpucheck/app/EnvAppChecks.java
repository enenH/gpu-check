package com.gpucheck.app;

import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Process;
import android.os.SystemClock;
import android.system.StructStat;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import static com.gpucheck.app.GuardCheck.*;

/** Installed tools: package lookups, APK fingerprints, data directories and overlay declarations. */
final class EnvAppChecks {
    private static final int MAX_ENTRIES = 60000, MAX_MANIFEST_LINES = 400000;
    private final EnvSystem system;
    /** Fingerprint results by install path; the path changes with every installation or update. */
    private final Map<String, EnvSignatures.ApkMatcher> scanned = new HashMap<>();
    private int visibleApps, skippedApps, unreadableApps;
    private boolean scanComplete;

    EnvAppChecks(EnvSystem system) { this.system = system; }

    /** Reads entry names of visible user-installed APKs. Continues in the next round when the budget runs out. */
    void scan(long budgetMs, BooleanSupplier cancelled) {
        long deadline = SystemClock.elapsedRealtime() + budgetMs;
        visibleApps = skippedApps = unreadableApps = 0;
        for (ApplicationInfo app : userApps()) {
            visibleApps++;
            if (scanned.containsKey(app.sourceDir)) continue;
            if (cancelled.getAsBoolean() || SystemClock.elapsedRealtime() > deadline) { skippedApps++; continue; }
            try { scanned.put(app.sourceDir, fingerprint(app.sourceDir)); }
            catch (IOException | RuntimeException unreadable) { unreadableApps++; }
        }
        scanComplete = skippedApps == 0 && unreadableApps == 0;
    }
    private List<ApplicationInfo> userApps() {
        List<ApplicationInfo> out = new ArrayList<>();
        for (ApplicationInfo app : system.packages.getInstalledApplications(0))
            if ((app.flags & ApplicationInfo.FLAG_SYSTEM) == 0 && app.sourceDir != null && !app.packageName.equals(system.self))
                out.add(app);
        return out;
    }

    static EnvSignatures.ApkMatcher fingerprint(String path) throws IOException {
        EnvSignatures.ApkMatcher matcher = new EnvSignatures.ApkMatcher();
        try (ZipFile zip = new ZipFile(path)) {
            int count = 0;
            for (Enumeration<? extends ZipEntry> all = zip.entries(); all.hasMoreElements() && count++ < MAX_ENTRIES; ) {
                ZipEntry entry = all.nextElement();
                if (!entry.isDirectory() && entry.getSize() != 0) matcher.entry(entry.getName());
            }
            ZipEntry manifest = zip.getEntry("META-INF/MANIFEST.MF");
            if (manifest != null) try (BufferedReader in = new BufferedReader(new InputStreamReader(zip.getInputStream(manifest), "UTF-8"))) {
                int lines = 0;
                for (String line; lines++ < MAX_MANIFEST_LINES && (line = in.readLine()) != null; ) matcher.manifestLine(line);
            }
        }
        return matcher;
    }

    void rootManagers(GuardCheck check) throws Exception {
        check.caveat("安装管理器不等于已获得 Root，也不等于作弊；随机包名的管理器只有在可见时才能识别。");
        installed(check, true);
    }
    void toolApps(GuardCheck check) throws Exception {
        check.caveat("只说明已安装，不说明正在使用；租号、交易、代理、文件管理和安全类应用不在名单内。");
        installed(check, false);
    }

    private void installed(GuardCheck check, boolean root) throws Exception {
        if (!system.packageControl()) { check.result(LIMITED, INFO, "应用查询对照未通过"); return; }
        Set<String> declared = system.declaredQueries();
        boolean filtered = Build.VERSION.SDK_INT >= 30;
        int looked = 0, undeclared = 0;
        String level = INFO;
        Map<String, String> found = new LinkedHashMap<>();
        for (Map.Entry<String, EnvSignatures.Kind> row : EnvSignatures.PACKAGES.entrySet()) {
            EnvSignatures.Kind kind = row.getValue();
            if (kind.root() != root) continue;
            looked++;
            if (system.application(row.getKey()) != null) {
                found.put(row.getKey(), kind.label + "，按包名"); level = EnvPolicy.worst(level, kind.severity);
            } else if (filtered && (declared == null || !declared.contains(row.getKey()))) undeclared++;
        }
        List<String> partial = new ArrayList<>();
        for (ApplicationInfo app : userApps()) {
            EnvSignatures.ApkMatcher matcher = scanned.get(app.sourceDir);
            if (matcher == null) continue;
            List<String> names = new ArrayList<>();
            EnvSignatures.Kind kind = null;
            for (EnvSignatures.Apk apk : matcher.matches()) {
                if (apk.kind.root() != root) continue;
                names.add(apk.name);
                if (kind == null || !EnvPolicy.worst(kind.severity, apk.kind.severity).equals(kind.severity)) kind = apk.kind;
            }
            if (kind != null) {
                // Variants of one tool share fingerprints, so several rows can match the same APK.
                String detail = "安装包特征 " + names.get(0) + (names.size() > 1 ? " 等 " + names.size() + " 组" : "");
                found.merge(app.packageName, kind.label + "，" + detail, (known, ignored) -> known + "；" + detail);
                level = EnvPolicy.worst(level, kind.severity);
            }
            if (!root && partial.size() < 6) for (String name : matcher.namesOnly()) partial.add(name);
        }
        for (Map.Entry<String, String> row : found.entrySet()) check.hit(row.getKey(), row.getValue());
        check.evidence("namesChecked", looked).evidence("namesNotDeclaredInQueries", undeclared)
                .evidence("visibleUserApps", visibleApps).evidence("apksPending", skippedApps).evidence("apksUnreadable", unreadableApps)
                .evidence("visibility", filtered ? "Android 11 起，被过滤的应用与未安装的应用返回相同结果" : "不过滤");
        if (!root) check.evidence("namesOnlyMatches", new org.json.JSONArray(partial));
        if (!found.isEmpty()) check.result(HIT, level, "发现 " + found.size() + (root ? " 个 Root 或 Hook 管理器" : " 个工具应用"));
        else if (undeclared > 0) check.result(LIMITED, INFO, "未发现；" + undeclared + " 个名称未在清单中声明，无法查询");
        else check.result(scanComplete ? CLEAR : LIMITED, INFO, looked + " 个名称均未查到"
                + (scanComplete ? "" : "，部分安装包尚未比对"));
    }

    void dataDirOwner(GuardCheck check) throws Exception {
        check.caveat("卸载后可能残留目录；Android 11 起系统通常会隐藏其他应用的目录。");
        String base = "/storage/emulated/" + system.user + "/Android/data/";
        EnvPolicy.Presence parent = EnvSystem.stat(base), absent = EnvSystem.stat(base + EnvSystem.ABSENT_PACKAGE);
        check.evidence("parent", parent.name()).evidence("absentControl", absent.name());
        if (parent != EnvPolicy.Presence.YES || absent != EnvPolicy.Presence.NO) {
            check.result(UNSUPPORTED, INFO, "外部存储应用目录不可访问"); return;
        }
        // Positive control: the directory of some other App that is known to be installed must be visible with its owner.
        int tried = 0, seen = 0;
        for (ApplicationInfo app : system.packages.getInstalledApplications(0)) {
            if (app.packageName.equals(system.self) || EnvSignatures.PACKAGES.containsKey(app.packageName)) continue;
            if (tried++ == 400 || seen == 3) break;
            StructStat stat = EnvSystem.statOrNull(base + app.packageName);
            if (stat != null && stat.st_uid == app.uid) seen++;
        }
        String level = INFO;
        for (Map.Entry<String, EnvSignatures.Kind> row : EnvSignatures.PACKAGES.entrySet()) {
            StructStat stat = EnvSystem.statOrNull(base + row.getKey());
            if (stat == null) continue;
            boolean owned = stat.st_uid % 100000 >= Process.FIRST_APPLICATION_UID, known = system.application(row.getKey()) != null;
            check.hit(row.getKey(), row.getValue().label + "，属主 UID " + stat.st_uid + (known ? "" : "，应用查询不到"));
            level = EnvPolicy.worst(level, owned && known ? row.getValue().severity : LOW);
        }
        check.evidence("otherAppsTried", tried).evidence("otherAppsVisible", seen).evidence("namesChecked", EnvSignatures.PACKAGES.size());
        if (check.hitCount() > 0 && seen > 0) check.result(HIT, level, "发现 " + check.hitCount() + " 个工具应用的数据目录");
        else if (seen == 0) check.result(LIMITED, INFO, "系统隐藏了其他应用的目录，查不到不代表不存在");
        else check.result(CLEAR, INFO, "名单内应用没有数据目录");
    }

    /**
     * System list of packages that declare SYSTEM_ALERT_WINDOW. Only names from our own table are looked at; everything
     * else is counted, never reported.
     */
    void overlayDeclarations(GuardCheck check) throws Exception {
        check.caveat("声明悬浮窗权限不等于已授权或正在显示；多用户和冻结应用也会造成查询差异。");
        String[] names;
        try {
            names = (String[]) system.packages.getClass().getMethod("getAppOpPermissionPackages", String.class)
                    .invoke(system.packages, "android.permission.SYSTEM_ALERT_WINDOW");
        } catch (ReflectiveOperationException unavailable) { names = null; }
        if (names == null || names.length == 0) { check.result(UNSUPPORTED, INFO, "本机不提供悬浮窗声明名单"); return; }
        Set<String> declared = system.declaredQueries();
        int hidden = 0, listed = 0;
        String level = INFO;
        for (String name : names) {
            EnvSignatures.Kind kind = EnvSignatures.PACKAGES.get(name);
            if (kind == null) continue;
            listed++;
            // A missing package is only a contradiction if our manifest makes it visible in the first place.
            boolean missing = system.application(name) == null
                    && (Build.VERSION.SDK_INT < 30 || declared != null && declared.contains(name));
            if (missing) { hidden++; check.hit(name, kind.label + "，名单中存在，应用查询却找不到"); level = LOW; }
        }
        check.evidence("declaring", names.length).evidence("knownTools", listed).evidence("hidden", hidden);
        if (hidden > 0) check.result(HIT, level, hidden + " 个工具应用对查询隐藏");
        else check.result(OBSERVED, INFO, names.length + " 个应用声明悬浮窗权限，其中工具应用 " + listed + " 个");
    }

    /** Is this App itself running inside a virtual space or a cloned user? */
    void virtualSpace(GuardCheck check) throws Exception {
        check.caveat("工作资料、系统分身和多用户会使用非 0 用户编号，属于正常功能。");
        String level = INFO, path = system.context.getDataDir().getAbsolutePath();
        String unusual = EnvPolicy.unusualDataDir(path, system.self);
        if (unusual != null) { check.hit("私有目录", unusual); level = MEDIUM; }
        StructStat own = EnvSystem.statOrNull(path);
        if (own != null && own.st_uid != Process.myUid()) { check.hit("目录属主", "不是本应用 UID"); level = MEDIUM; }
        String[] shared = system.packages.getPackagesForUid(Process.myUid());
        List<String> others = new ArrayList<>();
        if (shared != null) for (String name : shared) if (!name.equals(system.self)) others.add(name);
        if (!others.isEmpty()) { check.hit("本应用 UID", "同时属于 " + others.get(0)); level = MEDIUM; }
        String command = EnvSystem.line("/proc/self/cmdline");
        if (command != null) {
            int end = command.indexOf('\0');
            if (end >= 0) command = command.substring(0, end);
            if (!command.equals(system.self) && !command.startsWith(system.self + ":")) {
                check.hit("进程名", "与包名不同"); level = EnvPolicy.worst(level, LOW);
            }
        }
        check.evidence("user", system.user).evidence("standardDataDir", unusual == null).evidence("packagesOfUid", shared == null ? 0 : shared.length)
                .evidence("processNameReadable", command != null);
        if (check.hitCount() > 0) check.result(HIT, level, "本应用可能运行在虚拟空间内");
        else if (own == null || shared == null) check.result(LIMITED, INFO, "自身目录或 UID 对照不可用");
        else if (system.user != 0) check.result(OBSERVED, INFO, "运行在用户 " + system.user + "（工作资料或系统分身）");
        else check.result(CLEAR, INFO, "数据目录、UID 和进程名均属于本应用");
    }
}
