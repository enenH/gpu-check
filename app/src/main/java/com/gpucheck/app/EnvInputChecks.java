package com.gpucheck.app;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.Context;
import android.hardware.display.DisplayManager;
import android.os.Build;
import android.provider.Settings;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.view.Display;
import android.view.InputDevice;
import android.view.accessibility.AccessibilityManager;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.FileDescriptor;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import static com.gpucheck.app.GuardCheck.*;

/** Network path, input devices, accessibility services and developer settings. Nothing here sends network traffic. */
final class EnvInputChecks {
    private final EnvSystem system;
    EnvInputChecks(EnvSystem system) { this.system = system; }

    void networkPath(GuardCheck check) throws Exception {
        check.caveat("加速器、公司 VPN 和广告过滤都会命中；这里不判断用途。");
        String proxy = System.getProperty("http.proxyHost");
        boolean hasProxy = proxy != null && !proxy.isEmpty();
        boolean loopback = false, tunnel = false, clat = false;
        Set<String> kinds = new TreeSet<>(), classes = new TreeSet<>();
        int interfaces = 0;
        String failure = null;
        try {
            // isUp() needs an inet socket and therefore the INTERNET permission; an assigned address says the same.
            for (NetworkInterface item : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                interfaces++;
                EnvPolicy.Interface kind = EnvPolicy.classifyInterface(item.getName());
                kinds.add(kind.name());
                clat |= kind == EnvPolicy.Interface.CLAT;
                boolean addressed = false;
                for (InetAddress address : Collections.list(item.getInetAddresses())) {
                    loopback |= address.isLoopbackAddress();
                    addressed |= !address.isLinkLocalAddress();
                    String type = EnvPolicy.addressClass(address.getAddress());
                    if (type != null) classes.add(type);
                }
                if (kind == EnvPolicy.Interface.TUNNEL && addressed) {
                    tunnel = true; check.hit("隧道接口", item.getName());
                }
            }
        } catch (SocketException | RuntimeException blocked) { failure = blocked.getClass().getSimpleName(); }
        for (String type : classes) if (type.startsWith("198.18")) check.hit("本机地址段", type);
        if (hasProxy) check.hit("系统 HTTP 代理", "已设置");
        String route = EnvSystem.line("/proc/net/route");
        check.evidence("interfaces", interfaces).evidence("kinds", new JSONArray(kinds)).evidence("addressClasses", new JSONArray(classes))
                .evidence("clat", clat).evidence("httpProxy", hasProxy).evidence("routeTable", route == null ? "无权读取" : defaultRoutes(route))
                .evidence("linkQueryAccepted", linkQueryAccepted()).evidence("failure", failure);
        if (check.hitCount() > 0) check.result(HIT, LOW, tunnel ? "存在隧道接口（VPN 或加速器）" : "存在代理线索");
        else if (failure != null) check.result(UNSUPPORTED, INFO, "网络接口枚举被系统拦截");
        else if (!loopback) check.result(LIMITED, INFO, "接口名单不完整，看不到本机回环接口");
        else check.result(CLEAR, INFO, "没有隧道接口和系统代理");
    }
    private static String defaultRoutes(String table) {
        Set<String> out = new TreeSet<>();
        for (String line : table.split("\n")) {
            String[] cell = line.trim().split("\\s+");
            if (cell.length > 7 && cell[1].equals("00000000") && cell[7].equals("00000000"))
                out.add(EnvPolicy.classifyInterface(cell[0]).name());
        }
        return out.isEmpty() ? "主表没有默认路由" : out.toString();
    }
    /**
     * Asks the local kernel, not the network, for the interface list. Android 11+ policy refuses this to Apps, but
     * upgraded devices with an older kernel still accept it, so the answer is recorded and never judged.
     */
    private static Boolean linkQueryAccepted() {
        if (Build.VERSION.SDK_INT < 30) return null;
        FileDescriptor socket = null;
        try {
            socket = Os.socket(OsConstants.AF_NETLINK, OsConstants.SOCK_RAW, 0);
            ByteBuffer request = ByteBuffer.allocate(20).order(ByteOrder.nativeOrder());
            request.putInt(20).putShort((short) 18).putShort((short) 0x301).putInt(1).putInt(0).putInt(0).flip();
            return Os.write(socket, request) == 20;
        } catch (ErrnoException | java.io.IOException refused) { return false; }
        finally { if (socket != null) try { Os.close(socket); } catch (ErrnoException ignored) { } }
    }

    void inputDevices(GuardCheck check) throws Exception {
        check.caveat("接入键盘或手柄不等于使用映射器；外接触摸屏也会被列出。");
        JSONArray devices = new JSONArray();
        int total = 0, external = 0, virtual = 0, firmwareKeys = 0;
        boolean builtInTouch = false;
        for (int id : InputDevice.getDeviceIds()) {
            InputDevice device = InputDevice.getDevice(id);
            if (device == null) continue;
            total++;
            Boolean outside = external(device);
            boolean touch = device.supportsSource(InputDevice.SOURCE_TOUCHSCREEN), mapper = EnvPolicy.mappingDevice(device.getName());
            if (device.isVirtual()) virtual++;
            if (touch && !Boolean.TRUE.equals(outside) && !device.isVirtual()) builtInTouch = true;
            String kind = touch ? "触摸屏" : device.supportsSource(InputDevice.SOURCE_GAMEPAD)
                    || device.supportsSource(InputDevice.SOURCE_JOYSTICK) ? "手柄" : device.supportsSource(InputDevice.SOURCE_MOUSE)
                    ? "鼠标" : device.getKeyboardType() == InputDevice.KEYBOARD_TYPE_ALPHABETIC ? "键盘" : "按键";
            if (mapper) check.hit("映射或投屏输入设备", name(device));
            else if (touch && Boolean.TRUE.equals(outside)) check.hit("外接触摸设备", name(device));
            if (!Boolean.TRUE.equals(outside)) continue;
            // Firmware registers navigation or fingerprint keys through uinput without any vendor ID; not a peripheral.
            if (kind.equals("按键") && device.getVendorId() == 0 && device.getProductId() == 0) { firmwareKeys++; continue; }
            external++;
            if (devices.length() < 8) devices.put(new JSONObject().put("kind", kind).put("name", name(device))
                    .put("vendor", device.getVendorId()).put("product", device.getProductId()));
        }
        int displays = 0;
        DisplayManager manager = system.context.getSystemService(DisplayManager.class);
        if (manager != null) for (Display display : manager.getDisplays()) {
            if (display.getDisplayId() == Display.DEFAULT_DISPLAY) continue;
            displays++;
            if (String.valueOf(display.getName()).toLowerCase(Locale.ROOT).contains("scrcpy")) check.hit("投屏显示", "scrcpy");
        }
        check.evidence("total", total).evidence("external", external).evidence("virtual", virtual)
                .evidence("firmwareKeyDevices", firmwareKeys)
                .evidence("externalDevices", devices).evidence("extraDisplays", displays).evidence("builtInTouchscreen", builtInTouch);
        if (check.hitCount() > 0) check.result(HIT, LOW, "发现映射、投屏或外接触摸设备");
        else if (total == 0) check.result(UNSUPPORTED, INFO, "系统没有返回输入设备");
        else if (external > 0 || displays > 0) check.result(OBSERVED, INFO, "外接输入设备 " + external + " 个，附加显示 " + displays + " 个");
        else if (!builtInTouch) check.result(LIMITED, INFO, "名单中没有内置触摸屏，结果不完整");
        else check.result(CLEAR, INFO, "共 " + total + " 个输入设备，没有外接设备");
    }
    /** isExternal is public only from Android 10. */
    private static Boolean external(InputDevice device) {
        if (Build.VERSION.SDK_INT >= 29) return device.isExternal();
        try { return (Boolean) InputDevice.class.getMethod("isExternal").invoke(device); }
        catch (ReflectiveOperationException unavailable) { return null; }
    }
    private static String name(InputDevice device) {
        String name = String.valueOf(device.getName());
        return name.length() > 40 ? name.substring(0, 40) : name;
    }

    private interface Reader { String read() throws Exception; }
    /** Distinguishes "not set" (null) from "this App may not read it". */
    private static Object setting(Reader reader) {
        try { return reader.read(); } catch (Exception refused) { return refused; }
    }
    private static Object shown(Object value) { return value instanceof Exception ? "无权读取（" + value.getClass().getSimpleName() + "）" : value == null ? "未设置" : value; }

    void accessibility(GuardCheck check) throws Exception {
        check.caveat("读屏、密码管理和手势工具也使用无障碍服务；开发者选项和 USB 调试本身不是异常。");
        android.content.ContentResolver resolver = system.context.getContentResolver();
        Object services = setting(() -> Settings.Secure.getString(resolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES));
        Object adb = setting(() -> Settings.Global.getString(resolver, Settings.Global.ADB_ENABLED)),
                developer = setting(() -> Settings.Global.getString(resolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED));
        Set<String> enabled = new TreeSet<>(EnvPolicy.servicePackages(services instanceof String ? (String) services : null));
        int fromManager = -1;
        AccessibilityManager manager = (AccessibilityManager) system.context.getSystemService(Context.ACCESSIBILITY_SERVICE);
        if (manager != null) {
            List<AccessibilityServiceInfo> running = manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            fromManager = running == null ? 0 : running.size();
            if (running != null) for (AccessibilityServiceInfo info : running)
                if (info.getId() != null) enabled.addAll(EnvPolicy.servicePackages(info.getId()));
        }
        String level = INFO;
        for (String name : enabled) {
            EnvSignatures.Kind kind = EnvSignatures.PACKAGES.get(name);
            if (kind == null) continue;
            check.hit(name, kind.label + "，无障碍服务已启用");
            level = EnvPolicy.worst(level, EnvPolicy.worst(MEDIUM, kind.severity));
        }
        check.evidence("enabledServicePackages", enabled.size()).evidence("fromManager", fromManager)
                .evidence("secureSettingReadable", !(services instanceof Exception))
                .evidence("adbEnabled", shown(adb)).evidence("developerOptions", shown(developer))
                .evidence("usbState", system.property("sys.usb.state"));
        if (check.hitCount() > 0) check.result(HIT, level, "自动点击或脚本工具正在使用无障碍服务");
        else if (services instanceof Exception && fromManager < 0) check.result(UNSUPPORTED, INFO, "无障碍服务状态不可读");
        else check.result(OBSERVED, INFO, enabled.size() + " 个应用启用了无障碍服务，"
                    + ("1".equals(adb) ? "USB 调试已开启" : "USB 调试未开启或未知"));
    }

    /** Global switch that lets touches pass through untrusted overlays; blocking is the default since Android 12. */
    void touchPassthrough(GuardCheck check) throws Exception {
        check.caveat("部分厂商固件或开发者会关闭此开关；不能指出是哪个应用在利用。");
        if (Build.VERSION.SDK_INT < 31) { check.result(UNSUPPORTED, INFO, "Android 12 之前没有此开关"); return; }
        Object value = setting(() -> Settings.Global.getString(system.context.getContentResolver(), "block_untrusted_touches"));
        check.evidence("block_untrusted_touches", shown(value));
        if (value instanceof Exception) check.result(UNSUPPORTED, INFO, "系统不允许应用读取此开关");
        else if (Build.VERSION.SDK_INT >= 35) check.result(OBSERVED, INFO, "此版本不再公开该开关，取值只作记录");
        else if ("0".equals(value)) check.hit("block_untrusted_touches", "0").result(HIT, LOW, "系统未拦截穿过悬浮窗的触摸");
        else check.result(CLEAR, INFO, value == null ? "未修改默认设置" : "拦截模式为 " + value);
    }
}
