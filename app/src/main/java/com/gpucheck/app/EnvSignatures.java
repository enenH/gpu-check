package com.gpucheck.app;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Name tables from report chapter 16. Pure data and matching. Rental, second-hand market, proxy, file-manager and
 * security apps from the source list are deliberately absent: they are ordinary apps.
 */
final class EnvSignatures {
    enum Kind {
        ROOT("Root 管理器", "MEDIUM"), HOOK("Hook 框架管理器", "MEDIUM"), CHEAT("游戏修改/变速器", "HIGH"),
        PATCHER("应用破解补丁工具", "MEDIUM"), ASSIST("带修改功能的游戏助手", "MEDIUM"), CLICKER("自动点击/脚本工具", "LOW"),
        MAPPER("键鼠手柄映射工具", "LOW"), VIRTUAL("虚拟空间/虚拟机", "LOW");
        final String label, severity;
        Kind(String label, String severity) { this.label = label; this.severity = severity; }
        boolean root() { return this == ROOT || this == HOOK; }
    }

    static final Map<String, Kind> PACKAGES = new LinkedHashMap<>();
    private static void add(Kind kind, String names) {
        for (String name : names.trim().split("\\s+")) if (PACKAGES.put(name, kind) != null) throw new AssertionError(name);
    }
    static {
        add(Kind.ROOT, "com.topjohnwu.magisk io.github.vvb2060.magisk io.github.huskydg.magisk moe.rellw.magisk.kitsune "
                + "me.weishu.kernelsu com.rifsxd.ksunext com.sukisu.ultra io.github.sukisu.ultra com.resukisu.resukisu "
                + "me.bmax.apatch eu.chainfire.supersu com.koushikdutta.superuser com.noshufou.android.su "
                + "com.kingroot.kinguser com.kingroot.master");
        add(Kind.HOOK, "org.lsposed.manager de.robv.android.xposed.installer org.meowcat.edxposed.manager com.saurik.substrate");
        add(Kind.CHEAT, "catch_.me_.if_.you_.can_ android.bgtmt.ggxgqn cn.mc.sq cn.mc1.sq pj.ishuaji.cheat com.lizimodifier "
                + "com.huang.hl org.sbtools.gamespeed org.sbtools.master org.sbtools.gamehack com.gmd.speedtime "
                + "com.xxAssistant com.xmodgame com.xmodlite com.cih.game_cih com.cdfociencbanbfcd.wxjn "
                + "com.cdfociencbanbfcd.sjxg com.urkretqwwvurevoajaix");
        add(Kind.PATCHER, "com.dimonvideo.luckypatcher com.chelpus.luckypatcher com.chelpus.lackypatch "
                + "com.android.vending.billing.InAppBillingService.LUCK com.android.vending.billing.InAppBillingService.COIN "
                + "com.android.vending.billing.InAppBillingService.CLON com.android.vending.billing.InAppBillingService.CRAC "
                + "com.android.vending.billing.InAppBillingService.BINN");
        add(Kind.ASSIST, "com.huluxia.gametools com.iplay.assistant");
        add(Kind.CLICKER, "com.cyjh.mobileanjian com.cyjh.gundam com.scriptelf com.scriptelf.oneclickplay "
                + "net.aisence.Touchelper com.touchsprite.android com.steady.autosimulate com.jbbl.handjingling "
                + "com.surcumference.xscript com.i_cool.auto_clicker com.kongshan.aidianji com.xptech.catclicker "
                + "com.tingniu.autoclick com.yicu.yichujifa com.smallyin.autoclick com.ksxkq.autoclick com.x2.clicker "
                + "com.scott.autoclickhelper com.truedevelopersstudio.automatictap.autoclicker org.autojs.autojs "
                + "org.autojs.autojspro");
        add(Kind.MAPPER, "com.padtool.geekgamer com.padtool.geekgamer.global com.rawmtech.game com.hcetmwar.game "
                + "com.geekwon.moyuplayer com.dengshentech.dswz.rogplugin com.zjx.jyandroid com.rmhknd.upsw");
        add(Kind.VIRTUAL, "com.vmos.app com.vmos.pro com.vmos.glb com.lbe.parallel com.lbe.parallel.intl "
                + "com.excelliance.dualaid com.excelliance.multiaccounts com.bly.dkplat com.qihoo.magic "
                + "com.ludashi.dualspace io.virtualapp com.x8zs.sandbox");
    }

    /**
     * One APK fingerprint. Every item is required. An item is a base file name; a leading '*' accepts a name that ends
     * with it (the source table stores some names with their head cut off), and one containing '/' is a full entry path.
     * digests are META-INF/MANIFEST.MF values.
     */
    static final class Apk {
        final String name; final Kind kind; final List<String> items, digests;
        Apk(Kind kind, String name, String items, String digests) {
            this.kind = kind; this.name = name; this.items = words(items); this.digests = words(digests);
        }
    }
    private static List<String> words(String text) {
        return text.trim().isEmpty() ? new ArrayList<>() : Arrays.asList(text.trim().split("\\s+"));
    }
    private static final String GG_NEW = "btn_background_lxx_dark.9.png service_busy_dialog.xml ic_record_white_24dp.png tv_sw.png",
            CLICK = "item_text_group_detail.xml window_touch_point.xml round_shape_white_gold_10.xml ic_float_text_match.png";
    /** Source groups made only of generic words (speed, fuzzy, search...) are omitted: they match ordinary apps. */
    static final List<Apk> APKS = Arrays.asList(
            new Apk(Kind.ROOT, "KernelSU", "libkernelsu.so libksud.so", ""),
            new Apk(Kind.ROOT, "Magisk", "libmagisk.so libmagiskinit.so assets/boot_patch.sh", ""),
            new Apk(Kind.ROOT, "APatch", "libapd.so libapjni.so assets/InstallAP.sh", ""),
            new Apk(Kind.ROOT, "SukiSU/KPM", "libkernelsu.so assets/kpimg assets/kptools assets/5_10-mkbootfs", ""),
            new Apk(Kind.CHEAT, "GG 修改器 8.8", "list_speeds_config.xml service_fuzzy_equal.xml service_filter_search.xml", ""),
            new Apk(Kind.CHEAT, "GG 修改器 8.4", "lib3.so ic_nolock_24dp.png libgg_time.so lib9.so", ""),
            new Apk(Kind.CHEAT, "GG 修改器 6.0–8.0", "",
                    "X4Xr13Gvnouhy4krXYsdW40JXUw= 9fT4/jUpMomH33pyd5RppTDjzAY= wYdLW70+rLQ98n++vUED7kO1bQY="),
            new Apk(Kind.CHEAT, "GG 修改器 8.05", "",
                    "29HO5kDS8eY862Y9i5wFar9FNtE= YXuehnIsuGbWj8QgwB8xMWpE/Nc= cfj49w4UAwaiFzAscWE8EQwWOag="),
            new Apk(Kind.CHEAT, "GG 修改器 8.10", "",
                    "29HO5kDS8eY862Y9i5wFar9FNtE= exvttcuF40Yt+K+zAsLCFmItNBA= vrQhW/ufT4nV4oYbc3soUjHor30="),
            new Apk(Kind.CHEAT, "GG 修改器 8.10–8.6X", "",
                    "4Phcl+LfLrruiOO+9ObpSWYpxCo= 6IWEi9GOK4h2sGzT+K5bTJx6NvQ= Aka3PUsVP+x4mdEsDz4PqQho1BU="),
            new Apk(Kind.CHEAT, "GG 修改器 8.25", "",
                    "x1+0bwyJcoaM/GKdxU5hhtmpm9w= /4KJrZpqKZISezV2cSzZOkJVqso= iDQW4VgamlHo9iA1cufy801XC3g="),
            new Apk(Kind.CHEAT, "GG 修改器 NOX", "",
                    "OLzRQgWkbop6331vD8Yb6rCKuZ8= ZIPEAnffnMGKpm27edIzkbw+hPQ= waySTr4EMgBccf5pm9dZ/yhV/Ao="),
            new Apk(Kind.CHEAT, "GG 修改器变体 A", GG_NEW, "gu3K/nINnXXhAAH4zO13huqBsmM="),
            new Apk(Kind.CHEAT, "GG 修改器变体 B", GG_NEW, "YvSHfqf4POCjIIEjH2rC5SVN8hA="),
            new Apk(Kind.CHEAT, "GG 修改器变体 C", "service_busy_dialog.xml ic_record_white_24dp.png tv_sw.png "
                    + "ic_folder_plus_white_24dp.png", "c3/o98V0OU8T+rbPCc6NDCftlLg="),
            new Apk(Kind.CHEAT, "GG 修改器变体 D", "",
                    "nSoEjWZpqHwUUoDmquk/cU6Lh0Y= fXOa85Y3qAFUL/Dj4eRJ8pWJX2A= HpmWJfIF5N+sBjpIFDNWJmRP1OE="),
            new Apk(Kind.CHEAT, "GG 修改器变体 E", "",
                    "qNfUyRbWTridyZDk/ZCJXTbEhEg= ySPXu+Aj0yXvE0SpKBFQgaCv6lI= wzKVDtY5Zj5WLqsRk/F7kWColPs="),
            new Apk(Kind.CHEAT, "GG 修改器变体 F", "",
                    "79WqScAwwxZY9LGACW0GZ1jFmwY= nSoEjWZpqHwUUoDmquk/cU6Lh0Y= fXOa85Y3qAFUL/Dj4eRJ8pWJX2A="),
            new Apk(Kind.CHEAT, "GG 修改器变体 G", "",
                    "s3zo8o0mO9NrtK/AlCbN/N9D3dI= NiXHqDeKrk5f/AxnpfmQb+bLcVA= I+CuYZEcUSTl6asQRe4ZZCCr+R4="),
            new Apk(Kind.CHEAT, "GG 修改器变体 H", "", "PwwEDF6jR1xVRZ4P38tUyk7LNFo= usRpbDWu8m6y8w2MeMTGwul7Pzc= "
                    + "yHHthPcZiIvdqja95Nij11uHpuI= +DBu2d/NHmmQeTgX5qpYM+zsRNA="),
            new Apk(Kind.CHEAT, "Cheat Engine", "ceserver *tivity_add_address_manually.xml fragment_addresslist.xml "
                    + "fragment_main_gui.xml", "iiduy+zQS9SY7h8Npuz9Wn7AF24="),
            new Apk(Kind.CHEAT, "八门神器", "activity_search_in_bamen.xml speed_up_selecor.xml speed_pause_selecor.xml "
                    + "ic_float_window_bg fragment_bamen_coin_list", ""),
            new Apk(Kind.CHEAT, "八门神器 2", "gamekillerengine5 libhideme.so dlg_hex_search.xml game_killer.xml", ""),
            new Apk(Kind.CHEAT, "八门神器 3", "memory_view.xml libgamekiller.so dlg_hex_search.xml", ""),
            new Apk(Kind.CHEAT, "八门破解版", "ic_menu_s.png dlg_modify_value.xml color_red.xml sys_file_item.xml",
                    "tn5as8k+/uJBWH5c9RS2b3D6aTM="),
            new Apk(Kind.CHEAT, "烧饼修改器", "ic_key_hide.png ic_speed_dashboard.png memorytools_save_selector.xml "
                    + "item_edit_layout2.xml", "APTwlN5Sz8KQoRBN8UEDOoAMDb4="),
            new Apk(Kind.CHEAT, "粒子单机修改器", "lt_tutorial_2.png pp_decelerate_quint.xml lt_selector_min_button.xml "
                    + "lt_tab_indicator.xml", "rGl24qpCdf/Xq7Hx1XkR45EVeU0="),
            new Apk(Kind.CHEAT, "黄油修改大师", "tab_plug_p.png ic_normal_search.png style_edit_white.xml ico_normal_tab.png",
                    "Ruvjq4lQq+BgfSBLcpgnhItbykw="),
            new Apk(Kind.CHEAT, "gamecheater", "blur_filt_type_dialog.xml disagree_btn.xml gamecheat_task_item.xml ts_1.jpg",
                    "EeG0rf80NGbRXCm/gYzI1dWE+Bw="),
            new Apk(Kind.CHEAT, "XX 助手", "xxplugin_speed.so libxxspeedmanager.so", ""),
            new Apk(Kind.CLICKER, "XScript", "libxcriptenv.so script.zip libxscriptcore.so libxscriptdaemon.so", ""),
            new Apk(Kind.CLICKER, "XScript 2", "xscript.lua libxscript.so xscript.js", ""),
            new Apk(Kind.CLICKER, "XScript 3", "libxcriptenv.so script.zip app_memory.lua", ""),
            new Apk(Kind.CLICKER, "按键精灵", "item_find_search_tool.xml bg_index_phone_other_msg.xml "
                    + "view_float_point_drag_item.xml activity_ddy_register.xml", "uqV87tzOJqI2jyxDTAKe8zIDx9Y="),
            // The fifth item of these rows is a damaged digest in the source table; the complete list of names is required.
            new Apk(Kind.CLICKER, "自动点击器 A", "view_gesture_item.xml bg_float_window_style_white.xml first_buy.png "
                    + "save_mango_tango.png", ""),
            new Apk(Kind.CLICKER, "触动精灵", "*riptlist_t_ic_scan_selector.xml *morelist_l_ic_contact.png "
                    + "scriptlist_menu_ic_resrun.png painting_edit_2.xml", ""),
            new Apk(Kind.CLICKER, "爱点击", "menu_large_layout.xml ic_click_small.xml loadingCircle.png ic_reset_settings.xml", ""),
            new Apk(Kind.CLICKER, "猫点击", "icon_attach_right.png mzdjq_512.png icon_outapp.png icon_task_r.png", ""),
            new Apk(Kind.CLICKER, "自动点击器 B", CLICK, ""),
            new Apk(Kind.CLICKER, "一触即发", "ic_ops_camara.png select_var.xml apk_icon_bg.xml file_write_str.xml", ""),
            new Apk(Kind.CLICKER, "X2 点击器", "timefloaty.js *ular_connected_no_internet_3_ba __plugins__.js "
                    + "*t_legroom_normal_black_48dp.png", "6OdQrAwSBn8mdwKUnore8CAa7I8="),
            new Apk(Kind.CLICKER, "自动点击助手", "*it_text_info_confirm_layout.xml guide_record_tap_layout.xml "
                    + "*tom_button_container_layout.xml *xwidget_release.kotlin_module", ""),
            new Apk(Kind.VIRTUAL, "VMOS", "libhalbox.so p_text1.png float_item_bg.xml", ""),
            new Apk(Kind.VIRTUAL, "VirtualApp", "activity_users.xml user_menu.xml", "0rgIvwGx367lPvoYKNw/wgiMrHY="),
            new Apk(Kind.VIRTUAL, "XX 助手 400", "xx_script_tag_yellow.xml small_float_3.png small_float_move.png", ""));

    /** Collects which fingerprint items occur in one APK while its entry names are streamed through. */
    static final class ApkMatcher {
        private static final Set<String> EXACT = new HashSet<>();
        private static final List<String> TAILS = new ArrayList<>();
        static {
            for (Apk apk : APKS) for (String item : apk.items) {
                if (item.startsWith("*")) TAILS.add(item); else EXACT.add(item);
            }
        }
        private final Set<String> found = new HashSet<>();
        private final Set<String> digests = new HashSet<>();

        void entry(String path) {
            String base = path.substring(path.lastIndexOf('/') + 1);
            int dot = base.lastIndexOf('.');
            String stem = dot > 0 ? base.substring(0, dot) : base;
            if (EXACT.contains(path)) found.add(path);
            if (EXACT.contains(base)) found.add(base);
            if (EXACT.contains(stem)) found.add(stem);
            for (String tail : TAILS)
                if (base.regionMatches(base.length() - tail.length() + 1, tail, 1, tail.length() - 1)
                        || stem.regionMatches(stem.length() - tail.length() + 1, tail, 1, tail.length() - 1)) found.add(tail);
        }
        void manifestLine(String line) {
            int at = line.indexOf("-Digest: ");
            if (at > 0) digests.add(line.substring(at + 9).trim());
        }
        List<Apk> matches() {
            List<Apk> out = new ArrayList<>();
            for (Apk apk : APKS) if (found.containsAll(apk.items) && digests.containsAll(apk.digests)) out.add(apk);
            return out;
        }
        /** Every file name matched but a required digest did not: reported as a fact, never as a match. */
        List<String> namesOnly() {
            List<String> out = new ArrayList<>();
            for (Apk apk : APKS)
                if (!apk.items.isEmpty() && found.containsAll(apk.items) && !digests.containsAll(apk.digests)) out.add(apk.name);
            return out;
        }
    }

    /** A clue is "/path", "pkg:name", "svc:name", "prop:name" (non-empty) or "prop:name=value". All clues must hold. */
    static final class Group {
        final String name; final boolean cloud; final List<String> clues;
        Group(boolean cloud, String name, String clues) { this.cloud = cloud; this.name = name; this.clues = words(clues); }
    }
    private static Group emulator(String name, String clues) { return new Group(false, name, clues); }
    private static Group cloud(String name, String clues) { return new Group(true, name, clues); }
    private static final String X86 = "/init.x86.rc /x86.prop ", QEMU = "/system/lib/libc_malloc_debug_qemu.so ",
            TENC = "/vendor/etc/init/hw/init.tenc.rc /vendor/sys_cpu prop:ro.vendor.platform=cloudmatrix";
    static final List<Group> GROUPS = Arrays.asList(
            emulator("KaopuBlueStacks", "/system/lib/libKaopuSdk.so " + X86 + "pkg:com.kapou.launcher"),
            emulator("Sina", QEMU + X86 + "pkg:org.adwfreak.launcher"),
            emulator("多玩", X86 + "pkg:com.duowan.coreserver"),
            emulator("QingTing", X86 + "pkg:com.pop.store"),
            emulator("YZZ", X86 + "pkg:cn.yzz.app.launcher"),
            emulator("DDZS", "/system/lib/libc_malloc_debug_qemu.so-arm " + X86 + "pkg:com.kapou.launcher pkg:com.ddzs.mkt"),
            emulator("蓝叠", QEMU + X86),
            emulator("手游岛", "/init.vbox86.rc /system/bin/androVM-prop pkg:com.shouyoudao.launcher2"),
            emulator("逍遥 511", "/init.intel.rc pkg:com.microvirt.launcher pkg:com.microvirt.installer"),
            emulator("夜神 607", "/system/bin/nox-prop pkg:com.vphone.launcher pkg:com.vphone.helper"),
            emulator("蓝叠 7", "pkg:com.bluestacks.appmart /system/lib/libhoudini.so"),
            emulator("凤凰 9", "/init.android_x86_64.rc /system/lib/libhoudini.so pkg:com.chaozhuo.filemanager.phoenixos"),
            emulator("逍遥 5119", "/init.intel.rc pkg:com.microvirt.launcher pkg:com.microvirt.market"),
            emulator("蓝叠 255", "/init.x86.rc pkg:com.bluestacks.appmart pkg:com.bluestacks.settings"),
            emulator("51-3", "/init.android_x86.rc /system/lib/libhoudini.so pkg:com.anddoes.launcher pkg:com.bluestacks.settings"),
            emulator("鲁大师", "/init.ludashi.rc /system/bin/ludashi-prop /system/lib/arm/libhoudini.so"),
            emulator("Leyou", "/init.vbox2345_x86.rc /system/bin/lybox_sf /system/lib/liblybox_prop.so pkg:com.emulator.app.market"),
            emulator("天天 9", "/fstab.ttVM_x86 /system/bin/ttVM-vbox-sf pkg:com.tiantian.ime"),
            emulator("夜神 6079", "/system/bin/nox /system/lib/libnoxd.so /system/lib/libhoudini.so"),
            emulator("Windows 11 安卓子系统", "pkg:com.microsoft.windows.systemapp /fstab.windows_x86_64 "
                    + "/product/framework/com.amazon.device.messaging.jar /product/priv-app/amazon-store-release"),
            emulator("腾讯系模拟器 Ao", "/init.vbox86.rc /dev/socket/genyd pkg:com.tencent.tinput /dev/virtpipe-sec "
                    + "/dev/virtpipe-common-syzsaow"),
            emulator("腾讯系模拟器", "pkg:com.tencent.tinput /dev/awd /dev/virtpipe-common-syzsaow"),
            emulator("夜神 605", "pkg:com.vphone.launcher pkg:com.vphone.helper prop:ro.hardware=samsungexynox8895"),
            emulator("网易 MuMu", "/system/bin/nemuVM-prop /x86.prop prop:init.svc.nemu-service "
                    + "pkg:com.netease.nemu_android_launcher.nemu"),
            emulator("逍遥", "/system/bin/microvirt-prop /system/lib/libmicrovirt.so prop:init.svc.vbox86-setup "
                    + "prop:init.svc.microvirtd pkg:com.microvirt.launcher"),
            emulator("51", X86 + "prop:ro.product.oem=51mnq pkg:com.anddoes.launcher"),
            emulator("KaopuTianTian", "/system/bin/ttVM-prop /init.ttVM_x86.rc /system/lib/libKaopuSdk.so "
                    + "prop:init.svc.ttVM_x86-setup pkg:com.kapou.launcher"),
            emulator("StartLight", "/system/bin/droid4x-prop /system/lib/libdroid4x.so /init.vbox86.rc prop:init.svc.droid4x "
                    + "pkg:com.starlight.helper.task"),
            emulator("9981", "/system/lib/libdroidbox-ril.so /system/bin/droidbox-prop /init.droidbox.rc "
                    + "prop:ro.kernel.droidbox pkg:com.droidbox.market"),
            emulator("ChangWan", "/system/bin/androVM-prop /dev/socket/genyd /init.vbox86p.rc prop:init.svc.vbox86-setup "
                    + "pkg:cn.itools.vm.launcher"),
            emulator("雷电", QEMU + "/system/lib/libldutils.so /init.android_x86.rc prop:init.svc.ldinit pkg:com.android.flysilkworm"),
            emulator("天天", "/system/bin/ttVM-prop /init.ttVM_x86.rc prop:init.svc.ttVM_x86-setup pkg:com.tiantian.ime"),
            emulator("海马玩", "/system/bin/droid4x-prop /system/lib/libdroid4x.so prop:init.svc.droid4x pkg:me.haima.androidassist"),
            emulator("XCPlay", "/system/bin/XCPlayer-prop /system/lib/libxcplayerd.so /init.XCPlayerVbox.rc "
                    + "prop:init.svc.xcplayerd pkg:com.xcplay.xclauncher"),
            emulator("XiaoPi", "/system/bin/xiaopiVM-prop /system/lib/libc_malloc_debug_qemu_d.so /init.XPV36.rc "
                    + "prop:init.svc.xiaopiVM-setup pkg:com.xiaopi.appplant"),
            emulator("雷电 9", "/system/lib/libldutils.so /init.android_x86.rc prop:init.svc.ldinit pkg:com.android.flysilkworm"),
            emulator("逍遥 502", "prop:microvirt.inited pkg:com.microvirt.launcher pkg:com.microvirt.installer"),
            emulator("腾讯系模拟器 syzs", "/system/bin/androVM-prop /init.vbox86.rc /dev/socket/genyd "
                    + "prop:init.svc.vbox86-setup /dev/virtpipe-common-syzs"),
            emulator("雷电 99", "/system/lib/libldutils.so /init.android_x86.rc prop:init.svc.ldinit pkg:com.electric.appstore"),
            emulator("雷电 999", "prop:init.svc.ldinit /system/lib/libldutils.so /system/lib/arm/libhoudini.so"),
            emulator("网易 MuMu 9", "/init.x86.rc prop:nemud.vt.status prop:nemud.device.id /sys/kernel/debug/x86 /sys/module/nemusf"),
            emulator("网易 MuMu 99", "/init.cancro.rc prop:nemud.vt.status prop:nemud.device.id /sys/kernel/debug/x86 "
                    + "/sys/module/nemusf"),
            emulator("Peak", "/init.androidVM_x86.rc prop:init.svc.pkVM_x86-setup pkg:com.pk.peak.launcher3"),
            emulator("夜神", "/system/lib/libnoxd.so /system/bin/nox-prop prop:init.svc.noxd"),
            emulator("QEMU 通用", QEMU + "/dev/socket/qemud /system/bin/qemu-props /init.goldfish.rc prop:init.svc.qemu-props"),
            emulator("凤凰系统", "/init.android_x86_64.rc pkg:com.chaozhuo.filemanager.phoenixos prop:ro.phoenix.version.build"),
            emulator("lgshouyou", QEMU + "/system/lib/libldutils.so /init.android_x86.rc prop:init.svc.ldinit"),
            emulator("TencentQQ", "/dev/pipe_mouse /dev/pipe_opengles /dev/qqgame-socket "
                    + "prop:ro.product.model=tencent_game_emulator"),
            cloud("nenly", "/init.android_x86_64.rc /ueventd.android_x86_64.rc /fstab.android_x86_64 pkg:com.nenly.agent "
                    + "/system/bin/is_nenly_cloud_env"),
            cloud("云游戏 InstanPlay", "/system/bin/houdini64 /vendor/lib/hw/gralloc.ranchu.so "
                    + "prop:ro.vendor.platform=Cloud_InstanPlay"),
            cloud("云游戏 CloudMatrix 3", TENC + "3"), cloud("云游戏 CloudMatrix 2", TENC + "2"),
            cloud("云游戏 CloudMatrix 1", TENC + "1"),
            // The vendor table of the source (0x47) mixes many software versions per vendor. These rows keep only
            // files that carry the vendor's own name and require at least two of them together.
            cloud("CPH 云手机 64 位", "/system/lib64/libCPHMediaEngine.so /system/lib64/libCPHVideoEngine.so"),
            cloud("CPH 云手机 32 位", "/system/lib/libCPHMediaEngine.so /system/lib/libCPHVideoEngine.so"),
            cloud("CloudAppEngine", "/vendor/bin/CloudAppEngine prop:ro.boottime.cloudAppEngine"),
            cloud("红手指", "/system/app/RedFingerAppStore /system/app/RFLauncher3"),
            cloud("红手指 ROM", "/device_update/software/cloudphone_version.conf svc:RedfingerRomService"),
            cloud("红手指容器", "/sys/class/redfinger_audio /acct/docker"),
            cloud("ecalc", "/vendor/ecalc.prop /vendor/etc/init/hw/init.ecalc.rc"),
            cloud("ecalc HAL", "/vendor/lib64/hw/hwcomposer.ecalc.so /vendor/lib64/hw/sensors.ecalc.so"),
            cloud("海马云", "/dev/haima-rfifo /dev/haima-wfifo"),
            cloud("海马云代理", "/system/etc/haima.agent.d /system/priv-app/CloudPhoneLauncher"),
            cloud("双子星", "/system/app/AndroidAgent /system/app/MatrixLauncher /system/bin/AnServerAgent"),
            cloud("云派", "/system/bin/iptables_yp /system/bin/yp_log /system/bin/ypremoteview"),
            cloud("金手指", "/fstab.pscloud /init.pscloud.rc"),
            cloud("蓝光", "/dev/lginput /sys/module/lgwdog /system/bin/lgserver"),
            cloud("河马", "/dev/hippo_emulator /dev/hippofifo /dev/hippopipe"),
            cloud("雷电云", "/anbox-init.sh /init.hi3660.rc /system/cpuinfo_merge"),
            cloud("kydroid 容器", "/dev/kydroid_audio /sockets/mkdroid_camera"),
            cloud("GameMatrix", "/vendor/etc/fstab.tenc /vendor/lib/hw/gps.tenc.so /vendor/bin/tenc-ethernet.sh"));

    /** Every package name this group looks up; the manifest needs a <queries> entry for each on Android 11+. */
    static Collection<String> queriedPackages() {
        Set<String> out = new LinkedHashSet<>(PACKAGES.keySet());
        for (Group group : GROUPS) for (String clue : group.clues) if (clue.startsWith("pkg:")) out.add(clue.substring(4));
        return out;
    }
    private EnvSignatures() { }
}
