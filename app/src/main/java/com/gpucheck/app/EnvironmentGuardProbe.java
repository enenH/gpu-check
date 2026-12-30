package com.gpucheck.app;

import android.content.Context;
import android.os.SystemClock;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

/** Device truthfulness, installed-tool and network-environment checks available to an ordinary App. */
final class EnvironmentGuardProbe implements GuardProbe {
    /** Leaves room below the group's 30 s limit in GuardMonitor. */
    private static final long BUDGET_MS = 24000, APK_SCAN_MS = 6000, ATTESTATION_WAIT_MS = 8000;
    private final EnvSystem system;
    private final EnvDeviceChecks device;
    private final EnvAppChecks apps;
    private final EnvInputChecks input;

    EnvironmentGuardProbe(Context context) {
        system = new EnvSystem(context.getApplicationContext() == null ? context : context.getApplicationContext());
        device = new EnvDeviceChecks(system);
        apps = new EnvAppChecks(system);
        input = new EnvInputChecks(system);
    }

    private interface Body { void run(GuardCheck check) throws Exception; }

    @Override public JSONObject collect(BooleanSupplier cancelled) throws Exception {
        long started = SystemClock.elapsedRealtime();
        List<GuardCheck> checks = new ArrayList<>();
        system.newRound();
        Object[][] plan = {
                {"boot_state", "启动锁与系统安全状态", "12 机型信息多源对照", (Body) device::bootState},
                {"property_consistency", "机型信息多源对照", "12 机型信息多源对照", (Body) device::propertyConsistency},
                {"soc_model", "芯片与机型对照", "12 机型信息多源对照", (Body) device::soc},
                {"property_area", "原始属性区", "12 原始属性区解析", (Body) device::propertyArea},
                {"emulator_cloud", "模拟器与云手机", "16 模拟器特征", (Body) device::emulator},
                {"virtual_space", "虚拟空间与分身", "16 云手机、云游戏与虚拟空间特征", (Body) apps::virtualSpace},
                {"device_tools", "系统命令与环境变量", "12 云手机与模拟环境", (Body) device::deviceTools},
                {"terminals", "终端", "12 终端与环境时间", (Body) device::terminals},
                {"network_path", "网络路径", "13 路由与接口画像", (Body) input::networkPath},
                {"input_devices", "输入设备", "5 外接设备与映射工具", (Body) input::inputDevices},
                {"accessibility_overlay", "无障碍与调试开关", "5 外接设备与映射工具", (Body) input::accessibility},
                {"touch_passthrough", "触摸穿透设置", "2 触摸穿透设置", (Body) input::touchPassthrough},
                {"overlay_declarations", "悬浮窗声明", "2 隐藏自己的悬浮窗应用", (Body) apps::overlayDeclarations},
                {"root_managers", "Root 管理器", "10 Root 管理器识别", (Body) check -> {
                    apps.scan(APK_SCAN_MS, cancelled); apps.rootManagers(check);
                }},
                {"tool_apps", "修改器与辅助工具", "16 应用、进程与模块名单", (Body) apps::toolApps},
                {"data_dir_owner", "外部存储目录归属", "11 外部存储目录归属", (Body) apps::dataDirOwner},
                {"key_attestation", "硬件密钥证明", "12 硬件密钥证明",
                        (Body) check -> device.attestation(check, ATTESTATION_WAIT_MS)}};
        for (Object[] row : plan) {
            if (cancelled.getAsBoolean()) throw new CancellationException();
            GuardCheck check = new GuardCheck("environment." + row[0], (String) row[1], (String) row[2]);
            checks.add(check);
            if (SystemClock.elapsedRealtime() - started > BUDGET_MS) {
                check.result(GuardCheck.LIMITED, GuardCheck.INFO, "本轮时间用尽，未执行"); continue;
            }
            // One failing check must not take the others down.
            try { ((Body) row[3]).run(check); }
            catch (InterruptedException | CancellationException stop) { throw stop; }
            catch (SecurityException | UnsupportedOperationException refused) {
                check.evidence("failure", refused.getClass().getSimpleName())
                        .result(GuardCheck.UNSUPPORTED, GuardCheck.INFO, "本机不提供或不允许此查询");
            } catch (Exception | LinkageError error) {
                check.evidence("failure", error.getClass().getSimpleName())
                        .result(GuardCheck.ERROR, GuardCheck.INFO, "检测执行失败");
            }
        }
        return GuardCheck.group("environment", started, checks);
    }
}
