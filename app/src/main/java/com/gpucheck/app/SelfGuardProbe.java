package com.gpucheck.app;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Debug;
import android.os.Looper;
import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.TreeSet;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

/** Checks whose subject is this App's own process. Native checks come from libguard_self, Java-visible ones are added here. */
final class SelfGuardProbe implements GuardProbe {
    private static final boolean NATIVE_READY;
    static {
        boolean ready;
        try { System.loadLibrary("guard_self"); ready = true; }
        catch (LinkageError | SecurityException error) { ready = false; }
        NATIVE_READY = ready;
    }
    private static final String[] HOOK_CLASSES = {
            "de.robv.android.xposed.XposedBridge", "de.robv.android.xposed.XC_MethodHook", "de.robv.android.xposed.XposedInit",
            "io.github.libxposed.api.XposedInterface", "org.lsposed.lspd.core.Main", "org.lsposed.lspatch.loader.LSPApplication",
            "org.lsposed.lspatch.metaloader.LSPAppComponentFactoryStub", "com.saurik.substrate.MS", "me.weishu.epic.art.Epic",
            "com.swift.sandhook.SandHook", "top.canyie.pine.Pine"};
    private static final String[] HOOK_FRAMES = {"xposed", "lsposed", "lspatch", "lsphooker", "edxp", "sandhook",
            "com.saurik.substrate", "me.weishu.epic", "top.canyie.pine"};
    private static final int MAX_FRAMES = 6, MAX_ROWS = 8;

    private final Context context;
    private TreeSet<String> archiveSigners;
    private boolean archiveRead;

    SelfGuardProbe(Context context) {
        Context app = context == null ? null : context.getApplicationContext();
        this.context = app == null ? context : app;
    }

    private static native String nativeCollect(String apkPath, String dataDir);

    @Override public JSONObject collect(BooleanSupplier cancelled) throws Exception {
        long started = SystemClock.elapsedRealtime();
        ApplicationInfo info = context.getApplicationInfo();
        JSONArray checks = new JSONArray();
        if (NATIVE_READY) {
            String text = nativeCollect(info.sourceDir, info.dataDir);
            JSONArray rows = text == null ? null : new JSONObject(text).optJSONArray("checks");
            if (rows == null || rows.length() == 0) checks.put(failed("native", "原生自检", "原生检测没有返回结果"));
            else checks = rows;
        } else checks.put(failed("native", "原生自检", "自身完整性原生库不可用"));
        if (cancelled.getAsBoolean()) throw new CancellationException();
        checks.put(run("java_hooks", "Java 层 Hook 痕迹", this::javaHooks));
        checks.put(run("art_debugger", "Java 调试器", () -> artDebugger(info)));
        checks.put(run("apk_identity", "安装包身份", () -> apkIdentity(info)));
        long now = SystemClock.elapsedRealtime();
        return new JSONObject().put("schema", 1).put("group", "self").put("observedAtMs", now)
                .put("durationMs", now - started).put("checks", checks);
    }

    private interface Body { GuardCheck run() throws Exception; }
    private static JSONObject run(String id, String title, Body body) throws JSONException {
        try { return body.run().json(); }
        catch (Exception | LinkageError error) { return failed(id, title, "检测中断：" + error.getClass().getSimpleName()); }
    }
    private static JSONObject failed(String id, String title, String summary) throws JSONException {
        return new GuardCheck("self." + id, title, "").result(GuardCheck.ERROR, GuardCheck.INFO, summary).json();
    }

    /** Collects hits together with the highest severity among them. */
    private static final class Hits {
        final GuardCheck check;
        int count, risk;
        Hits(GuardCheck check) { this.check = check; }
        void add(int risk, String label, String detail) throws JSONException {
            if (count < MAX_ROWS) check.hit(label, detail == null || detail.length() <= 160 ? detail : detail.substring(0, 160) + "…");
            this.risk = Math.max(this.risk, risk); count++;
        }
        boolean finish(String unit) {
            if (count > 0) check.result(GuardCheck.HIT, risk >= 3 ? GuardCheck.HIGH : risk == 2 ? GuardCheck.MEDIUM : GuardCheck.LOW,
                    "发现 " + count + " " + unit);
            return count > 0;
        }
    }

    private static Class<?> find(String name, ClassLoader loader) {
        try { return Class.forName(name, false, loader); } catch (ClassNotFoundException | LinkageError absent) { return null; }
    }
    private static boolean hookFrame(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        for (String token : HOOK_FRAMES) if (lower.contains(token)) return true;
        return false;
    }

    private GuardCheck javaHooks() throws JSONException {
        GuardCheck check = new GuardCheck("self.java_hooks", "Java 层 Hook 痕迹", "6 注入框架痕迹分类；6 Java 方法是否被挂钩")
                .caveat("隐藏了类名和调用栈的框架不会命中。");
        Hits hits = new Hits(check);
        ClassLoader app = SelfGuardProbe.class.getClassLoader(), boot = Context.class.getClassLoader();
        for (String name : HOOK_CLASSES) {
            Class<?> found = find(name, app);
            if (found == null) found = find(name, ClassLoader.getSystemClassLoader());
            if (found != null) hits.add(3, "Hook 框架类", name);
        }
        boolean control = find("android.app.Activity", app) != null && find("com.gpucheck.app.AbsentControl", app) == null;

        JSONArray loaders = new JSONArray();
        for (ClassLoader loader = app; loader != null && loaders.length() < 8; loader = loader.getParent()) {
            String type = loader.getClass().getName(), text = String.valueOf(loader);
            loaders.put(type);
            if (text.contains("/data/adb/") || text.contains("/lspatch/")) hits.add(3, "类加载器来源异常", text);
            else if (type.endsWith("InMemoryDexClassLoader")) hits.add(1, "内存类加载器", type);
        }
        if (context.getClassLoader() != app) hits.add(1, "类加载器不一致", String.valueOf(context.getClassLoader()));
        String bootPath = System.getProperty("java.boot.class.path", "");
        for (String path : bootPath.split(":"))
            if (path.startsWith("/data/") && !path.startsWith("/data/misc/apexdata/")) hits.add(2, "启动类路径含可写目录", path);

        // A failing framework call returns the real call chain, including any bridge between caller and callee.
        PackageManager packages = context.getPackageManager();
        StackTraceElement[] known = {};
        try { packages.getPackageInfo("invalid.guard.probe", 0); }
        catch (PackageManager.NameNotFoundException expected) { known = expected.getStackTrace(); }
        boolean ownFrame = false, frameworkFrame = false;
        JSONArray frames = new JSONArray();
        for (StackTraceElement frame : known) {
            String name = frame.getClassName();
            if (hookFrame(name)) hits.add(3, "调用栈含 Hook 框架", name + "." + frame.getMethodName());
            ownFrame |= name.startsWith(SelfGuardProbe.class.getName());
            frameworkFrame |= name.startsWith("android.app.");
            if (!ownFrame && frames.length() < MAX_FRAMES) frames.put(name + "." + frame.getMethodName());
        }
        StackTraceElement[] main = Looper.getMainLooper() == null ? known : Looper.getMainLooper().getThread().getStackTrace();
        for (StackTraceElement frame : main)
            if (hookFrame(frame.getClassName())) hits.add(3, "主线程由 Hook 框架启动", frame.getClassName());

        // Older frameworks take a method over by turning it into a native one.
        int inspected = 0;
        Object[][] methods = {
                {packages.getClass(), "getPackageInfo", new Class<?>[]{String.class, int.class}},
                {packages.getClass(), "getInstalledPackages", new Class<?>[]{int.class}},
                {android.provider.Settings.Secure.class, "getString", new Class<?>[]{android.content.ContentResolver.class, String.class}},
                {android.net.NetworkCapabilities.class, "hasTransport", new Class<?>[]{int.class}},
                {android.app.Activity.class, "onResume", new Class<?>[]{}}};
        for (Object[] row : methods) {
            try {
                Class<?> owner = (Class<?>) row[0];
                Method method = "onResume".equals(row[1]) ? owner.getDeclaredMethod((String) row[1]) : owner.getMethod((String) row[1], (Class<?>[]) row[2]);
                inspected++;
                if (Modifier.isNative(method.getModifiers())) hits.add(2, "系统方法变为本地方法", owner.getName() + "." + row[1]);
            } catch (NoSuchMethodException absent) { /* counted through inspected */ }
        }
        boolean nativeControl = false;
        try { nativeControl = Modifier.isNative(System.class.getMethod("nanoTime").getModifiers()); }
        catch (NoSuchMethodException absent) { /* control stays false */ }
        // Signature spoofing commonly replaces the Parcelable creator that unpacks PackageInfo.
        if (PackageInfo.CREATOR.getClass().getClassLoader() != boot)
            hits.add(2, "PackageInfo 解包器被替换", PackageInfo.CREATOR.getClass().getName());

        check.evidence("loaderChain", loaders).evidence("packageManager", packages.getClass().getName()).evidence("knownCallFrames", frames)
                .evidence("mainThreadRoot", main.length == 0 ? "" : main[main.length - 1].getClassName())
                .evidence("methodsInspected", inspected).evidence("classControl", control).evidence("nativeFlagControl", nativeControl);
        if (hits.finish("处 Java Hook 痕迹")) return check;
        if (!control || !ownFrame || !frameworkFrame || !nativeControl || inspected == 0)
            return check.result(GuardCheck.LIMITED, GuardCheck.INFO, "部分对照未通过，已查部分没有痕迹");
        return check.result(GuardCheck.CLEAR, GuardCheck.INFO, "类、加载器和调用栈中没有已知框架");
    }

    private static GuardCheck artDebugger(ApplicationInfo info) throws JSONException {
        boolean debuggable = (info.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        boolean connected = Debug.isDebuggerConnected(), waiting = Debug.waitingForDebugger();
        GuardCheck check = new GuardCheck("self.art_debugger", "Java 调试器", "8 调试器与信号处理器")
                .caveat("开发者用 Android Studio 调试本应用时必然命中。")
                .evidence("debuggable", debuggable).evidence("connected", connected).evidence("waiting", waiting);
        if (connected || waiting) return check.hit(connected ? "调试器已连接" : "正在等待调试器", "JDWP")
                .result(GuardCheck.HIT, GuardCheck.LOW, "Java 调试器正在使用");
        return debuggable ? check.result(GuardCheck.OBSERVED, GuardCheck.INFO, "调试版应用，当前没有连接 Java 调试器")
                : check.result(GuardCheck.CLEAR, GuardCheck.INFO, "不可调试，且没有连接 Java 调试器");
    }

    private static TreeSet<String> digests(PackageInfo info) throws Exception {
        TreeSet<String> result = new TreeSet<>();
        if (info == null) return result;
        Signature[] signatures = Build.VERSION.SDK_INT >= 28
                ? info.signingInfo == null ? null : info.signingInfo.getApkContentsSigners() : legacySignatures(info);
        if (signatures == null) return result;
        for (Signature signature : signatures) {
            StringBuilder text = new StringBuilder(64);
            for (byte value : MessageDigest.getInstance("SHA-256").digest(signature.toByteArray()))
                text.append(Character.forDigit((value >> 4) & 15, 16)).append(Character.forDigit(value & 15, 16));
            result.add(text.toString());
        }
        return result;
    }
    @SuppressWarnings("deprecation")
    private static Signature[] legacySignatures(PackageInfo info) { return info.signatures; }
    @SuppressWarnings("deprecation")
    private static int signatureFlag() {
        return Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES;
    }

    private GuardCheck apkIdentity(ApplicationInfo info) throws Exception {
        GuardCheck check = new GuardCheck("self.apk_identity", "安装包身份", "6 安装包来源与结构")
                .caveat("没有内置官方证书摘要，需要人工与发布者公布的摘要比较。");
        Hits hits = new Hits(check);
        PackageManager packages = context.getPackageManager();
        ApplicationInfo queried = packages.getApplicationInfo(context.getPackageName(), 0);
        if (!String.valueOf(info.sourceDir).equals(queried.sourceDir))
            hits.add(2, "安装路径不一致", info.sourceDir + " / " + queried.sourceDir);
        if (!String.valueOf(info.sourceDir).equals(context.getPackageCodePath()))
            hits.add(2, "代码路径不一致", context.getPackageCodePath());
        String factory = Build.VERSION.SDK_INT >= 28 ? info.appComponentFactory : null, factorySource = "";
        if (factory != null) {
            Class<?> type = find(factory, context.getClassLoader());
            ClassLoader loader = type == null ? null : type.getClassLoader();
            factorySource = type == null ? "未找到" : loader == SelfGuardProbe.class.getClassLoader() ? "本应用"
                    : loader == Context.class.getClassLoader() ? "系统" : String.valueOf(loader);
            if (hookFrame(factory)) hits.add(3, "组件工厂来自重打包框架", factory);
            else if (type != null && !"本应用".equals(factorySource) && !"系统".equals(factorySource))
                hits.add(2, "组件工厂来自其他加载器", factory + " / " + factorySource);
        }
        TreeSet<String> signers = digests(packages.getPackageInfo(context.getPackageName(), signatureFlag()));
        if (!archiveRead) {   // parses the whole APK, once per process
            archiveRead = true;
            archiveSigners = digests(packages.getPackageArchiveInfo(info.sourceDir, signatureFlag()));
        }
        // The system service and the file itself must name the same signer.
        if (!signers.isEmpty() && !archiveSigners.isEmpty() && !signers.equals(archiveSigners))
            hits.add(2, "签名与安装包文件不一致", "文件 " + archiveSigners);
        check.evidence("signerSha256", new JSONArray(signers)).evidence("fileSignerRead", !archiveSigners.isEmpty())
                .evidence("componentFactory", factory).evidence("factorySource", factorySource);
        if (hits.finish("处身份不一致")) return check;
        if (signers.isEmpty()) return check.result(GuardCheck.LIMITED, GuardCheck.INFO, "无法读取签名证书");
        return check.result(GuardCheck.OBSERVED, GuardCheck.INFO, "签名证书 SHA-256：" + signers.first().substring(0, 16) + "…");
    }
}
