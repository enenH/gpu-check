package com.gpucheck.app;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.XmlResourceParser;
import android.os.IBinder;
import android.os.Process;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import org.xmlpull.v1.XmlPullParser;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Read-only system access shared by the environment checks. Every query is an ordinary-app call without permissions. */
final class EnvSystem {
    static final String ABSENT = "gpucheck_absent_7f31c2", ABSENT_PACKAGE = "com.gpucheck.absent.x7f31c2";

    final Context context;
    final PackageManager packages;
    final String self;
    final int user = Process.myUid() / 100000;
    private final Method getProperty, checkService;
    private final Map<String, EnvPolicy.Presence> presence = new HashMap<>();
    private Set<String> declared;

    EnvSystem(Context context) {
        this.context = context;
        packages = context.getPackageManager();
        self = context.getPackageName();
        getProperty = method("android.os.SystemProperties", "get");
        checkService = method("android.os.ServiceManager", "checkService");
    }
    private static Method method(String type, String name) {
        try { return Class.forName(type).getMethod(name, String.class); }
        catch (ReflectiveOperationException | LinkageError unavailable) { return null; }
    }

    boolean hasProperties() { return getProperty != null; }
    /** Empty for a missing property and for one this App may not read; the two cannot be told apart. */
    String property(String name) {
        if (getProperty == null) throw new UnsupportedOperationException("系统属性接口不可用");
        try { return String.valueOf(getProperty.invoke(null, name)); }
        catch (ReflectiveOperationException error) { return ""; }
    }
    /** null when the lookup itself is unavailable or refused. */
    Boolean hasService(String name) {
        if (checkService == null) return null;
        try { return checkService.invoke(null, name) instanceof IBinder; }
        catch (ReflectiveOperationException error) { return null; }
    }

    // ---- files ----

    /** Drops cached results so that every round looks again. */
    void newRound() { presence.clear(); }

    static EnvPolicy.Presence stat(String path) {
        try { Os.stat(path); return EnvPolicy.Presence.YES; }
        catch (ErrnoException error) {
            if (error.errno == OsConstants.ENOENT || error.errno == OsConstants.ENOTDIR) return EnvPolicy.Presence.NO;
            return error.errno == OsConstants.EACCES || error.errno == OsConstants.EPERM
                    ? EnvPolicy.Presence.DENIED : EnvPolicy.Presence.ERROR;
        }
    }
    private EnvPolicy.Presence cached(String path) {
        EnvPolicy.Presence known = presence.get(path);
        if (known == null) presence.put(path, known = stat(path));
        return known;
    }
    Boolean exists(String path) {
        return EnvPolicy.present(cached(path), cached(path.substring(0, path.lastIndexOf('/') + 1) + ABSENT));
    }
    static StructStat statOrNull(String path) {
        try { return Os.stat(path); } catch (ErrnoException error) { return null; }
    }
    static byte[] read(String path, int limit) throws IOException {
        try (InputStream in = new FileInputStream(path)) { return read(in, limit); }
    }
    static byte[] read(InputStream in, int limit) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[16384];
        for (int n; (n = in.read(buffer)) > 0; ) {
            if (out.size() + n > limit) throw new IOException("超过读取上限");
            out.write(buffer, 0, n);
        }
        return out.toByteArray();
    }
    /** Trimmed text of a small file, or null if it cannot be read. */
    static String line(String path) {
        try { return new String(read(path, 65536), "UTF-8").trim(); } catch (IOException unreadable) { return null; }
    }

    // ---- packages ----

    /** null when not found. From Android 11 a package outside this App's visibility looks exactly the same. */
    ApplicationInfo application(String name) {
        try { return packages.getApplicationInfo(name, 0); }
        catch (PackageManager.NameNotFoundException absent) { return null; }
    }
    boolean packageControl() { return application(self) != null && application(ABSENT_PACKAGE) == null; }

    /** Packages named in the &lt;queries&gt; of this App's own installed manifest; null if it cannot be read. */
    synchronized Set<String> declaredQueries() {
        if (declared != null) return declared;
        for (int cookie = 0; cookie < 24; cookie++) {
            try (XmlResourceParser xml = context.getAssets().openXmlResourceParser(cookie, "AndroidManifest.xml")) {
                Set<String> found = new HashSet<>();
                boolean own = false, inside = false;
                for (int event = xml.next(); event != XmlPullParser.END_DOCUMENT; event = xml.next()) {
                    String tag = xml.getName();
                    if (event == XmlPullParser.START_TAG && tag.equals("manifest")) {
                        own = self.equals(xml.getAttributeValue(null, "package"));
                        if (!own) break;
                    } else if ("queries".equals(tag)) inside = event == XmlPullParser.START_TAG;
                    else if (inside && event == XmlPullParser.START_TAG && "package".equals(tag)) {
                        String name = xml.getAttributeValue("http://schemas.android.com/apk/res/android", "name");
                        if (name != null) found.add(name);
                    }
                }
                if (own) return declared = found;
            } catch (Exception wrongCookie) { /* Framework and WebView assets share the cookie space. */ }
        }
        return null;
    }
}
