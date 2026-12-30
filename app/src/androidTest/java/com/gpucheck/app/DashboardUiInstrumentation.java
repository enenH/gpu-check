package com.gpucheck.app;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.os.Bundle;
import android.os.SystemClock;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Synthetic UI-only regression.
 *
 * This runner never starts MonitorService or a native collector. It writes synthetic reports into the published
 * fields and checks what the real polling, parsing and rendering path puts on screen. It is no evidence that any
 * detection works. Theme, font scale and density are overridden inside the launched Activity; device settings stay untouched.
 *
 * Arguments: -e screenshots false; -e only idle,light,dark,large,tablet,rotation; -e replay FILE (a recorded report in the
 * App's external files directory, for layout and timing with real data).
 */
public final class DashboardUiInstrumentation extends Instrumentation {
    private static final Pattern PID_LABEL = Pattern.compile("\\bPID (\\d+)\\b");
    private static final int ROOT_PID = 910041, FIRST_TIE_PID = 910051, SECOND_TIE_PID = 910052, UNKNOWN_PID = 910061, COLLECTOR_PID = 910091;

    private final List<String> screenshots = new ArrayList<>(), screenshotErrors = new ArrayList<>(), scenarios = new ArrayList<>();
    private Bundle arguments;
    private volatile MainActivity activity;
    private volatile Configuration override;
    private File screenshotDirectory;
    private String prefix = "";
    private int assertions, serial;

    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        this.arguments = arguments == null ? new Bundle() : new Bundle(arguments);
        start();
    }

    @Override public void onStart() {
        super.onStart();
        new Thread(this::runChecks, "dashboard-ui-fixture").start();
    }

    /** Applied before the Activity is attached, which also covers instances recreated by a rotation. */
    @Override public Activity newActivity(ClassLoader loader, String name, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        Activity created = super.newActivity(loader, name, intent);
        if (override != null && created instanceof MainActivity) created.applyOverrideConfiguration(new Configuration(override));
        return created;
    }

    @Override public void callActivityOnResume(Activity target) {
        super.callActivityOnResume(target);
        if (target instanceof MainActivity) activity = (MainActivity) target;
    }

    private void runChecks() {
        boolean previousRunning = MonitorService.running;
        String previousReport = MonitorService.latestReport, previousError = MonitorService.lastError;
        Bundle result = new Bundle();
        result.putString("test", "dashboard_ui_synthetic_fixture");
        result.putBoolean("synthetic", true);
        result.putBoolean("nativeCollectorStarted", false);
        int resultCode = Activity.RESULT_CANCELED;
        try {
            check(!previousRunning, "Refusing to replace an active collector with UI fixtures");
            parserRules();
            List<String> only = Arrays.asList(arguments.getString("only", "idle,light,dark,large,tablet,rotation").split(","));
            if (only.contains("idle")) scenario("idle", null, this::idle);
            if (only.contains("light")) scenario("light", configuration(false, 1f), this::everyState);
            if (only.contains("dark")) scenario("dark", configuration(true, 1f), this::tour);
            if (only.contains("large")) scenario("large", configuration(false, 2f), this::tour);
            if (only.contains("tablet")) scenario("tablet", tablet(), this::tour);
            if (only.contains("rotation")) scenario("rotation", configuration(false, 1f), this::rotation);
            if (arguments.getString("replay") != null) scenario("replay", null, () -> replay(result));
            result.putString("result", "PASS");
            resultCode = Activity.RESULT_OK;
        } catch (Throwable error) {
            result.putString("result", "FAIL");
            result.putString("trace", stackTrace(error));
            screenshot("failure");
        } finally {
            try { close(); }
            catch (Throwable cleanupError) {
                resultCode = Activity.RESULT_CANCELED;
                result.putString("result", "FAIL");
                result.putString("cleanupTrace", stackTrace(cleanupError));
            } finally {
                MonitorService.running = previousRunning;
                MonitorService.latestReport = previousReport;
                MonitorService.lastError = previousError;
            }
            result.putInt("assertions", assertions);
            result.putString("scenarios", scenarios.toString());
            result.putString("screenshots", new JSONArray(screenshots).toString());
            result.putString("screenshotErrors", new JSONArray(screenshotErrors).toString());
            if (screenshotDirectory != null) result.putString("screenshotDirectory", screenshotDirectory.getAbsolutePath());
            finish(resultCode, result);
        }
    }

    // ---- Scenarios ---------------------------------------------------------------------------------------------

    private void idle() throws Exception {
        publish(null, false, null);
        onMain(() -> {
            check(selected(UiPage.OVERVIEW), "The overview must open first");
            check(activity.shell.tabs.length == 4, "Four destinations expected");
            checkCleared();
            check(title().equals(string(R.string.verdict_idle)), "Idle headline: " + title());
            check(!allText(activity.shell.root).contains(string(R.string.verdict_clear)), "Idle must not claim a result");
            check(activity.shell.control.getText().toString().equals("开始检测"), "Idle must offer start");
            touchTargets();
        });
        screenshot("idle");
        icon();
    }

    /** Usable but incomplete cgroup coverage is neither "available" nor "unavailable", and must not go stale. */
    private void cgroupCoverage() throws Exception {
        JSONObject report = clean();
        JSONObject scan = report.getJSONObject("cgroupScan");
        String available = string(R.string.cgroup_check_available), partial = string(R.string.cgroup_check_partial),
                unavailable = string(R.string.cgroup_check_unavailable);
        for (String missing : new String[]{"missingDetectionAvailable", "freshCoverageThisSample"}) {
            scan.put("available", true).put("calibrationValid", true).put("complete", false).put("status", "partial")
                    .put("missingDetectionAvailable", true).put("freshCoverageThisSample", true).put(missing, false);
            coverage(report, partial, available, unavailable);
        }
        scan.put("missingDetectionAvailable", true).put("freshCoverageThisSample", true).put("complete", true).put("status", "complete");
        coverage(report, available, partial, unavailable);
        scan.put("available", false).put("calibrationValid", false).put("missingDetectionAvailable", false).put("freshCoverageThisSample", false);
        coverage(report, unavailable, partial, available);
    }

    private void coverage(JSONObject report, String expected, String... absent) throws Exception {
        UiReport complete = UiReport.parse(clean().toString(), 0, 0);
        publish(report.toString(), true, null);
        onMain(() -> {
            String text = allText(activity.evidence.root), limits = activity.evidence.limits.getText().toString();
            check(text.contains(expected), "cgroup coverage state is missing: " + expected);
            for (String other : absent) check(!text.contains(other), "Contradictory cgroup coverage state: " + other);
            check(activity.report().channelCoverage.limited == complete.channelCoverage.limited
                    + (expected.equals(string(R.string.cgroup_check_available)) ? 0 : 1), "Restricted cgroup coverage must count as limited");
            check(limits.contains(expected) != expected.equals(string(R.string.cgroup_check_available)),
                    "Session limits must list exactly the restricted cgroup states: " + limits);
        });
    }

    private void everyState() throws Exception {
        tour();
        cgroupCoverage();

        publish(clean().toString(), true, null);
        onMain(() -> {
            check(title().equals(string(R.string.verdict_clear)), "Clean headline: " + title());
            String coverage = activity.overview.verdictCoverage.getText().toString();
            check(coverage.contains("完成 6") && coverage.contains("受限 3") && coverage.contains("不可用 2") && coverage.contains("失败 1"),
                    "A clean headline must state its coverage: " + coverage);
            check(activity.overview.verdictCoverage.isShown(), "Coverage sentence is hidden");
            check(activity.overview.verdictDetail.getText().toString().contains("不代表设备没有风险"), "Clean headline lacks its limit");
        });
        select(UiPage.OVERVIEW);
        screenshot("overview-no-findings");
        select(UiPage.CHECKS);
        clickFilter(UiChecksPage.Filter.HITS);
        onMain(() -> check(activity.checks.visibleChecks().isEmpty() && allText(activity.checks.root).contains("受限 3"),
                "An empty hit list must repeat what was not covered"));
        screenshot("checks-no-hits");
        clickFilter(UiChecksPage.Filter.ALL);

        publish(partial().toString(), true, null);
        onMain(() -> {
            check(title().equals(string(R.string.verdict_partial_clear)), "Partial headline: " + title());
            String text = allText(activity.checks.root);
            check(text.contains(string(R.string.group_checking_detail)), "CHECKING group is not visible");
            check(text.contains("采集器超时：process"), "FAILED group must show its reason");
            check(text.contains(string(R.string.group_stale)), "STALE group is not visible");
            check(!text.contains("STALE_OLD_HIT") && !allText(activity.overview.root).contains("STALE_OLD_HIT"),
                    "Results carried by a stale group must not be shown");
            check(activity.overview.verdictCoverage.getText().toString().contains("1 组仍在检测"), "Pending groups missing from the headline scope");
            check(activity.overview.verdictCoverage.getText().toString().contains("2 组没有当前结果"), "Lost groups missing from the headline scope");
        });
        screenshot("checks-group-states");
        for (UiChecksPage.Filter filter : UiChecksPage.Filter.values()) {
            clickFilter(filter);
            onMain(() -> check(allText(activity.checks.root).contains("采集器超时：process"), "Filter hides a failed group: " + filter));
        }
        clickFilter(UiChecksPage.Filter.ALL);
        select(UiPage.OVERVIEW);
        screenshot("overview-group-states");

        JSONObject missing = clean();
        missing.remove("guard");
        publish(missing.toString(), true, null);
        onMain(() -> {
            check(title().equals(string(R.string.verdict_guard_missing)), "Missing guard headline: " + title());
            check(!title().contains(string(R.string.verdict_clear)), "Missing guard must not read as clean");
        });
        screenshot("overview-missing-guard");
        select(UiPage.CHECKS);
        onMain(() -> check(allText(activity.checks.root).contains(string(R.string.coverage_guard_missing)), "Missing guard is not explained"));
        select(UiPage.OVERVIEW);

        publish(new JSONObject().put("schema", 1).put("samplingState", "STARTING").put("processes", new JSONArray())
                .put("collectorUid", android.os.Process.myUid()).put("guard", guard(pending("kernel", "内核与驱动"),
                        pending("process", "隐藏进程"), pending("self", "注入与自身完整性"), pending("environment", "设备与环境"))).toString(), true, null);
        onMain(() -> {
            check(title().contains("基线"), "Baseline headline: " + title());
            check(processPids().isEmpty(), "Rows of the previous report survived");
            checkMetricsUnknown();
        });
        screenshot("overview-baseline");

        frequencyExpiry();

        publish(findings().toString(), true, null);
        String broken = "{not-valid-json: UI fixture";
        publish(broken, true, null);
        onMain(() -> {
            check(title().equals(string(R.string.verdict_malformed)), "Malformed headline: " + title());
            checkCleared();
            check(activity.evidence.limits.isShown() || activity.evidence.limits.getText().length() > 0, "Malformed report has no explanation");
            check(MonitorService.running, "An invalid report must not stop the session");
        });
        screenshot("overview-malformed");

        publish(null, false, "采集失败\n用户态采集器已退出。请重试并查看采集限制。");
        onMain(() -> {
            check(title().equals(string(R.string.verdict_failed)), "Session error headline: " + title());
            check(activity.overview.verdictDetail.getText().toString().contains("用户态采集器已退出"), "Session error is not explained");
            checkCleared();
            check(activity.shell.control.getText().toString().equals("开始检测"), "A failed session must offer start");
        });
        screenshot("overview-session-error");

        publish(null, false, null);
        onMain(() -> { check(title().equals(string(R.string.verdict_idle)), "Error survived cleanup"); checkCleared(); });
    }

    /** All four pages and the main sheets with one report that contains every signal and every check state. */
    private void tour() throws Exception {
        String raw = findings().toString();
        publish(raw, true, null);
        onMain(() -> { checkFindings(); touchTargets(); noForbiddenWords(); });
        screenshot("overview-1");
        scrollBy(0.85f); screenshot("overview-2");
        scrollBy(0.85f); screenshot("overview-3");
        scrollBy(0.85f); screenshot("overview-4");

        select(UiPage.CHECKS);
        onMain(() -> {
            check(activity.checks.visibleChecks().size() == 15, "All filter must list every check: " + activity.checks.visibleChecks().size());
            String text = allText(activity.checks.root);
            for (int state : new int[]{R.string.state_hit, R.string.state_clear, R.string.state_observed, R.string.state_limited,
                    R.string.state_unsupported, R.string.state_error}) check(text.contains(string(state)), "State is not written out: " + string(state));
            touchTargets(); noForbiddenWords();
        });
        screenshot("checks-all");
        scrollBy(0.85f); screenshot("checks-all-2");
        clickFilter(UiChecksPage.Filter.HITS);
        onMain(() -> {
            for (UiReport.Check check : activity.checks.visibleChecks()) check(check.state == UiReport.State.HIT, "Hit filter shows " + check.state);
            check(activity.checks.visibleChecks().size() == 5, "Hit filter count " + activity.checks.visibleChecks().size());
        });
        screenshot("checks-hits");
        clickFilter(UiChecksPage.Filter.INCOMPLETE);
        onMain(() -> {
            check(activity.checks.visibleChecks().size() == 5, "Limited filter count " + activity.checks.visibleChecks().size());
            for (UiReport.Check check : activity.checks.visibleChecks()) check(check.incomplete(), "Limited filter shows " + check.state);
        });
        screenshot("checks-limited");
        clickFilter(UiChecksPage.Filter.HITS);
        sheet("sheet-check", () -> activity.checks.sections.get(0).rows.get(0).entry.root.performClick());
        clickFilter(UiChecksPage.Filter.ALL);

        select(UiPage.PROCESSES);
        onMain(() -> { checkProcesses(); touchTargets(); noForbiddenWords(); });
        screenshot("processes");
        scrollBy(0.85f); screenshot("processes-2");
        sheet("sheet-process", () -> activity.processes.rowViews().get(0).performClick());

        select(UiPage.EVIDENCE);
        onMain(() -> { touchTargets(); check(activity.evidence.exec.meta.getText().toString().contains("槽 23"), "Multi-slot rows missing"); });
        screenshot("evidence");
        scrollBy(0.85f); screenshot("evidence-2");
        sheet("sheet-overlay", () -> activity.evidence.overlay.root.performClick());
        AtomicReference<android.app.Dialog> dialog = new AtomicReference<>();
        onMain(() -> dialog.set(EvidenceSheet.show(activity, new UiDetails(new UiText(activity), new UiTheme(activity)).guard(activity.report()))));
        waitForIdleSync();
        onMain(() -> check(clickText(dialog.get().getWindow().getDecorView(), string(R.string.sheet_raw)), "Raw record is not offered"));
        SystemClock.sleep(500);
        screenshot("sheet-raw");
        back();
        select(UiPage.OVERVIEW);

        // A new publication with equal content must neither rebuild rows nor move the reader.
        onMain(() -> activity.overview.scroll.scrollTo(0, 400));
        waitForIdleSync();
        AtomicReference<View> before = new AtomicReference<>();
        AtomicReference<Integer> position = new AtomicReference<>();
        onMain(() -> { before.set(activity.overview.overlayRow.entry.root); position.set(activity.overview.scroll.getScrollY()); });
        publish(new String(raw), true, null);
        onMain(() -> {
            check(before.get().getParent() != null && before.get() == activity.overview.overlayRow.entry.root, "Finding row was rebuilt");
            check(!activity.overview.root.isLayoutRequested(), "An unchanged report requested a layout");
            check(activity.overview.scroll.getScrollY() == position.get(), "An unchanged report moved the scroll position");
            activity.overview.scroll.scrollTo(0, 0);
        });
    }

    private void frequencyExpiry() throws Exception {
        JSONObject report = clean();
        report.getJSONObject("globalGpu").put("slotFrequency", frequency(1500));
        publish(report.toString(), true, null);
        onMain(() -> check(activity.overview.frequencyRow.title.isShown()
                && activity.overview.frequencyRow.title.getText().toString().equals("疑似后台悬浮窗 · 约 120.3 FPS")
                && activity.overview.frequencyRow.title.getCurrentTextColor() == activity.getColor(R.color.ui_danger),
                "Fresh frequency warning is not a red finding"));
        SystemClock.sleep(2100);
        onMain(() -> {
            check(activity.overview.frequencyRow.title.getVisibility() == View.GONE && activity.overview.frequencyRow.title.length() == 0,
                    "Frequency warning outlived its expiry without a new report");
            check(title().equals(string(R.string.verdict_clear)), "Headline kept counting an expired warning: " + title());
        });
    }

    /** Rotation keeps the session, page, filter and scroll position. */
    private void rotation() throws Exception {
        String raw = findings().toString();
        publish(raw, true, null);
        select(UiPage.CHECKS);
        clickFilter(UiChecksPage.Filter.INCOMPLETE);
        onMain(() -> activity.checks.scroll.scrollTo(0, 180));
        select(UiPage.PROCESSES);
        onMain(() -> activity.processes.scroll.scrollTo(0, 240));
        MainActivity portrait = activity;
        onMain(() -> activity.setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE));
        await(() -> activity != portrait && raw.equals(activity.renderedSource), "Activity was not recreated in landscape");
        SystemClock.sleep(500);
        onMain(() -> {
            check(MonitorService.running, "Rotation stopped the session");
            check(selected(UiPage.PROCESSES), "Rotation lost the selected page");
            check(activity.checks.filter() == UiChecksPage.Filter.INCOMPLETE, "Rotation lost the filter");
            check(activity.processes.scroll.position() == 240, "Rotation lost the scroll position: " + activity.processes.scroll.position());
            check(activity.checks.scroll.position() == 180, "Rotation lost the position of a hidden page");
            checkProcesses();
        });
        screenshot("processes");
        select(UiPage.CHECKS);
        screenshot("checks");
        select(UiPage.OVERVIEW);
        onMain(this::touchTargets);
        screenshot("overview");
        select(UiPage.EVIDENCE);
        screenshot("evidence");
        sheet("sheet", () -> activity.evidence.overlay.root.performClick());
        MainActivity landscape = activity;
        onMain(() -> activity.setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_PORTRAIT));
        await(() -> activity != landscape && raw.equals(activity.renderedSource), "Activity was not recreated in portrait");
        SystemClock.sleep(400);
    }

    private void replay(Bundle result) throws Exception {
        File file = new File(getTargetContext().getExternalFilesDir(null), arguments.getString("replay"));
        String raw = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
        long[] parse = new long[5], bind = new long[5];
        AtomicReference<UiReport> parsed = new AtomicReference<>();
        for (int i = 0; i < parse.length; i++) {
            long start = System.nanoTime();
            parsed.set(UiReport.parse(raw, android.os.Process.myPid(), android.os.Process.myUid()));
            parse[i] = (System.nanoTime() - start) / 1000;
        }
        publish(raw, true, null);
        onMain(() -> { for (int i = 0; i < bind.length; i++) {
            long start = System.nanoTime();
            for (UiPage page : new UiPage[]{activity.overview, activity.checks, activity.processes, activity.evidence}) page.bind(parsed.get());
            bind[i] = (System.nanoTime() - start) / 1000;
        } });
        result.putInt("replayChars", raw.length());
        result.putString("replayParseUs", Arrays.toString(parse));
        result.putString("replayBindUs", Arrays.toString(bind));
        for (int page = 0; page < UiPage.COUNT; page++) { select(page); screenshot("page-" + page); }
        select(UiPage.PROCESSES);
        sheet("sheet-process", () -> activity.processes.rowViews().get(0).performClick());
        AtomicReference<android.app.Dialog> dialog = new AtomicReference<>();
        onMain(() -> dialog.set(EvidenceSheet.show(activity, new UiDetails(new UiText(activity), new UiTheme(activity)).session(activity.report()))));
        waitForIdleSync();
        onMain(() -> check(clickText(dialog.get().getWindow().getDecorView(), string(R.string.sheet_raw)), "Raw report is not offered"));
        SystemClock.sleep(1500);
        onMain(() -> check(!allText(dialog.get().getWindow().getDecorView()).contains(string(R.string.sheet_raw_loading)), "Raw report did not load"));
        screenshot("sheet-raw");
        back();
    }

    // ---- Assertions --------------------------------------------------------------------------------------------

    private void parserRules() throws Exception {
        UiReport report = UiReport.parse(findings().toString(), android.os.Process.myPid(), android.os.Process.myUid());
        List<String> order = new ArrayList<>();
        for (UiReport.Finding finding : report.findings(true)) order.add(finding.level + ":" + (finding.check == null ? finding.signal : finding.check.id));
        check(order.equals(Arrays.asList("HIGH:OVERLAY", "HIGH:ENVIRONMENT", "HIGH:kernel.module", "HIGH:self.inline_hook",
                "HIGH:PROCESS_RISK", "HIGH:LIFECYCLE", "HIGH:GPU_FREQUENCY", "MEDIUM:process.gap", "LOW:env.vpn", "LOW:CGROUP",
                "INFO:env.developer")), "Finding priority is wrong: " + order);
        check(report.guardCoverage.completed == 10 && report.guardCoverage.limited == 2 && report.guardCoverage.unsupported == 2
                && report.guardCoverage.failed == 1, "Coverage counts are wrong");
        JSONObject unknown = new JSONObject().put("id", "x").put("state", "SOMETHING_NEW").put("severity", "HIGH");
        UiReport odd = UiReport.of(new JSONObject().put("sampleIndex", 1).put("guard", guard(ready("kernel", "内核与驱动", unknown))), 1, 1);
        check(odd.guardCoverage.failed == 1 && odd.findings(false).isEmpty(), "An unknown state must count as a failed check");
        for (String raw : new String[]{"", "[]", "null", "{\"guard\":3,\"processes\":{},\"sampleIndex\":1}", "{\"guard\":{\"groups\":[null,3]},\"sampleIndex\":1}"}) {
            UiReport value = UiReport.parse(raw, 1, 1);
            check(!value.guardPresent && value.leaders.isEmpty() && value.findings(false).isEmpty(), "Odd input produced content: " + raw);
        }
    }

    private void checkFindings() throws Exception {
        check(MonitorService.running, "Rendering stopped the synthetic session");
        check(title().equals("发现 7 项告警"), "Headline must count every alarm: " + title());
        check(activity.overview.verdictDetail.getText().toString().contains("1 项可疑、2 项提示"), "Lower levels missing from the headline detail");
        check(activity.overview.verdictCoverage.getText().toString().contains("完成 10 · 受限 2 · 不可用 2 · 失败 1"), "Headline lacks its coverage");
        int danger = activity.getColor(R.color.ui_danger);
        for (String red : new String[]{"外挂悬浮窗", "环境异常", "疑似后台悬浮窗 · 约 120.3 FPS", "确认使用gpu悬浮窗"})
            check(hasText(activity.overview.root, red, danger), "Red finding is missing: " + red);
        check(activity.overview.globalGpu.body.getText().toString().contains("未归属任何 PID"), "Global GPU activity lacks its attribution limit");
        check(activity.overview.highRiskMetric.getText().toString().equals("1"), "High-risk count must exclude own and kernel rows");
        check(activity.overview.monitoredMetric.getText().toString().equals("5"), "Monitored count " + activity.overview.monitoredMetric.getText());
        check(activity.overview.gpuMetric.getText().toString().equals("1"), "GPU metric includes excluded rows");
        check(activity.overview.cpuMetric.getText().toString().equals("172.4%"), "Maximum CPU " + activity.overview.cpuMetric.getText());
        check(activity.shell.control.getText().toString().equals("停止检测"), "A running session must offer stop");
        checkProcesses();
    }

    private void checkProcesses() {
        check(processPids().equals(Arrays.asList(ROOT_PID, 910045, FIRST_TIE_PID, SECOND_TIE_PID, UNKNOWN_PID)),
                "CPU ranking, filtering or ordering is wrong: " + processPids());
        String text = allText(activity.processes.root);
        check(text.contains("UID 10123（厂商）") && text.contains("UID 未知") && text.contains("—"), "UID source or unknown CPU label is missing");
        String last = allText(activity.processes.rowViews().get(4));
        check(last.contains("—") && !last.contains("0.0%"), "Unknown CPU must not be shown as zero");
    }

    private void checkCleared() {
        check(activity.report().json == null, "Previous report survived");
        checkMetricsUnknown();
        check(processPids().isEmpty(), "Old process rows survived");
        check(activity.checks.visibleChecks().isEmpty(), "Old checks survived");
        for (UiOverviewPage.FindingRow row : new UiOverviewPage.FindingRow[]{activity.overview.overlayRow, activity.overview.environmentRow, activity.overview.frequencyRow})
            check(row.title.length() == 0 && row.body.length() == 0 && row.entry.root.getParent() == null, "Old finding survived: " + row.title.getText());
        check(activity.evidence.exec.meta.length() == 0, "Old multi-slot rows survived");
        String text = allText(activity.shell.root);
        for (String old : new String[]{"UI_FIXTURE", "外挂悬浮窗", "计数有进展", "kernel_hook_demo"}) check(!text.contains(old), "Old value survived: " + old);
    }

    private void checkMetricsUnknown() {
        for (TextView metric : new TextView[]{activity.overview.monitoredMetric, activity.overview.highRiskMetric, activity.overview.cpuMetric, activity.overview.gpuMetric})
            check(metric.getText().toString().equals("—"), "Stale number: " + metric.getText());
    }

    private void noForbiddenWords() {
        String text = allText(activity.shell.root);
        check(!text.contains("安全") && !text.contains("评分") && !text.contains("健康"), "A page shows a safety claim or a score");
        check(!activity.overview.verdictTitle.getText().toString().contains("%"), "The headline shows a percentage");
    }

    /** Every enabled control that is on screen offers at least 48 x 48 dp. */
    private void touchTargets() {
        float density = activity.getResources().getDisplayMetrics().density;
        List<View> small = new ArrayList<>();
        collectSmall(activity.shell.root, 48 * density - 1, small);
        List<String> names = new ArrayList<>();
        for (View view : small) names.add(view.getWidth() + "x" + view.getHeight() + " " + allText(view).trim());
        check(small.isEmpty(), "Touch targets below 48dp: " + names);
    }

    private static void collectSmall(View view, float minimum, List<View> result) {
        if (view.getVisibility() != View.VISIBLE) return;
        if (view.hasOnClickListeners() && view.getWidth() > 0 && (view.getWidth() < minimum || view.getHeight() < minimum)) result.add(view);
        if (view instanceof ViewGroup) for (int i = 0; i < ((ViewGroup) view).getChildCount(); i++) collectSmall(((ViewGroup) view).getChildAt(i), minimum, result);
    }

    // ---- Fixtures ----------------------------------------------------------------------------------------------

    private JSONObject findings() throws Exception {
        JSONObject report = base();
        report.put("guard", guard(
                ready("kernel", "内核与驱动",
                        check("kernel.module", "可疑内核模块与驱动节点", "HIT", "HIGH", "发现 2 个只在外挂驱动中出现的设备节点，且对照路径返回 ENOENT。", "10 魔数系统调用")
                                .put("hits", new JSONArray().put(hit("/dev/kernel_hook_demo", "stat 返回 EACCES；同目录不存在的对照路径返回 ENOENT"))
                                        .put(hit("/proc/kernel_hook_demo_with_a_very_long_generated_identifier_0123456789", "存在但无权访问"))).put("hitCount", 2)
                                .put("caveat", "少数厂商调试固件会保留同名节点，需要结合其他检测判断。")
                                .put("evidence", new JSONObject().put("controls", new JSONObject().put("missing", "ENOENT").put("present", "OK"))
                                        .put("queried", 128).put("UI_FIXTURE", true)),
                        check("kernel.syscall", "系统调用返回值一致性", "CLEAR", "INFO", "对照与目标调用返回一致，共 6 轮。", "10 魔数系统调用"),
                        check("kernel.mount", "挂载命名空间", "OBSERVED", "INFO", "记录到 214 个挂载点。", "04 挂载痕迹"),
                        check("kernel.kallsyms", "内核符号可见性", "UNSUPPORTED", "INFO", "系统策略拒绝读取 /proc/kallsyms。", "09 内核符号")),
                ready("process", "隐藏进程",
                        check("process.gap", "PID 可见性差异", "HIT", "MEDIUM", "3 个 PID 对 kill(0) 有响应，但 /proc 目录返回不存在，连续 3 轮一致。", "06 隐藏进程")
                                .put("hits", new JSONArray().put(hit("PID 23011", "kill(0)=EPERM，stat=ENOENT"))).put("hitCount", 3),
                        check("process.scan", "全范围 PID 扫描", "LIMITED", "INFO", "本轮在时限内扫描了 65536 个 PID 中的 41200 个，下一轮从游标继续。", "06 隐藏进程"),
                        check("process.sched", "调度接口交叉查询", "CLEAR", "INFO", "四种接口的 PID 集合一致。", "06 隐藏进程")),
                ready("self", "注入与自身完整性",
                        check("self.inline_hook", "libc 关键函数内联 Hook", "HIT", "HIGH", "open 与 read 的入口指令和磁盘文件不一致。", "12 内联 Hook")
                                .put("hits", new JSONArray().put(hit("libc.so!open", "入口 16 字节被替换为跳转")).put(hit("libc.so!read", "入口 16 字节被替换为跳转"))).put("hitCount", 2)
                                .put("caveat", "部分厂商性能框架会修改 libc 入口。"),
                        check("self.maps", "匿名可执行内存", "CLEAR", "INFO", "没有来源不明的可执行映射。", "11 内存映射"),
                        check("self.ptrace", "调试器附加", "CLEAR", "INFO", "TracerPid 为 0。", "13 调试"),
                        check("self.gadget", "注入框架端口与线程", "ERROR", "INFO", "读取线程名时发生异常：IOException", "12 注入框架")),
                ready("environment", "设备与环境",
                        check("env.vpn", "网络代理与 VPN", "HIT", "LOW", "当前网络经过 VPN。", "15 网络环境").put("hitCount", 1),
                        check("env.developer", "开发者选项", "HIT", "INFO", "USB 调试已开启。", "15 设备状态").put("hitCount", 1),
                        check("env.root_app", "Root 管理器应用", "LIMITED", "INFO", "包可见性限制下只能查询 4 个声明过的包名。", "03 Root 痕迹"),
                        check("env.bootloader", "启动状态证明", "UNSUPPORTED", "INFO", "本机没有返回硬件证明链。", "02 设备真实性"))));
        report.put("overlay", new JSONObject().put("suspected", true).put("availableRoutes", 1).put("suspiciousCount", 4)
                .put("routes", overlayRoutes())
                .put("suspects", new JSONArray().put(layer("UI_FIXTURE_6frfg88tb3tj#594")).put(layer("UI_FIXTURE_overlay_with_an_unusually_long_surface_name_that_wraps#12"))
                        .put(layer("UI_FIXTURE_ImGui#5")).put(layer("UI_FIXTURE_ESP#8"))));
        report.put("environmentAnomaly", true).put("environmentChecks", new JSONArray().put(new JSONObject()
                .put("type", "avc_kernel_userspace").put("status", "ANOMALY").put("pid", FIRST_TIE_PID)));
        report.getJSONObject("globalGpu").put("slotFrequency", frequency(60000));
        JSONArray processes = report.getJSONArray("processes");
        for (int i = 0; i < processes.length(); i++) {
            JSONObject row = processes.getJSONObject(i);
            if (row.getInt("pid") == ROOT_PID) row.put("cpuGpuLifecycle", new JSONObject().put("state", "ONSET_MATCH").put("pid", ROOT_PID)
                    .put("slots", new JSONArray().put(23)).put("identityToken", "ui-fixture").put("reason", "UI fixture"))
                    .put("risk", "HIGH").put("riskBasis", "avc_root_domain_cpu_global_memstore").put("avcTargetContext", "u:r:su:s0");
            if (row.getInt("pid") == FIRST_TIE_PID) row.put("kernelDomainMismatch", true).put("avcTargetContext", "u:r:kernel:s0");
            if (row.getInt("pid") == 910045) row.put("cgroupAnomaly", true).put("risk", "WATCH").put("cgroupWatch",
                    new JSONObject().put("consecutive", 5).put("required", 3)).put("cgroupCheck", new JSONObject().put("state", "MISSING").put("procPresent", true));
        }
        return report.put("errors", new JSONArray().put("UI fixture · 读取限制示例：部分进程的状态文件不可读取，字段保持未知。"));
    }

    private JSONObject clean() throws Exception {
        return base().put("guard", guard(
                ready("kernel", "内核与驱动", check("a", "可疑内核模块与驱动节点", "CLEAR", "INFO", "查询 128 个已知路径，没有匹配。", "10"),
                        check("b", "系统调用返回值一致性", "CLEAR", "INFO", "对照与目标调用返回一致。", "10"), check("c", "内核符号可见性", "UNSUPPORTED", "INFO", "系统策略拒绝读取。", "09")),
                ready("process", "隐藏进程", check("d", "PID 可见性差异", "CLEAR", "INFO", "连续 3 轮一致。", "06"),
                        check("e", "全范围 PID 扫描", "LIMITED", "INFO", "本轮未扫描完整范围。", "06"), check("f", "调度接口交叉查询", "LIMITED", "INFO", "一个对照没有返回。", "06")),
                ready("self", "注入与自身完整性", check("g", "匿名可执行内存", "CLEAR", "INFO", "没有来源不明的可执行映射。", "11"),
                        check("h", "调试器附加", "CLEAR", "INFO", "TracerPid 为 0。", "13"), check("i", "注入框架端口与线程", "ERROR", "INFO", "读取失败。", "12")),
                ready("environment", "设备与环境", check("j", "网络代理与 VPN", "OBSERVED", "INFO", "未使用代理。", "15"),
                        check("k", "Root 管理器应用", "LIMITED", "INFO", "只能查询声明过的包名。", "03"), check("l", "启动状态证明", "UNSUPPORTED", "INFO", "没有硬件证明链。", "02"))));
    }

    private JSONObject partial() throws Exception {
        JSONObject stale = pending("self", "注入与自身完整性").put("status", "STALE")
                .put("checks", new JSONArray().put(check("old", "STALE_OLD_HIT", "HIT", "HIGH", "旧结果", "")));
        return clean().put("guard", guard(clean().getJSONObject("guard").getJSONArray("groups").getJSONObject(0),
                pending("process", "隐藏进程").put("status", "FAILED").put("failure", "采集器超时：process"), stale,
                pending("environment", "设备与环境").put("inFlight", true)));
    }

    private JSONObject base() throws Exception {
        int external = android.os.Process.myUid() + 100000;
        JSONArray processes = new JSONArray()
                .put(process(UNKNOWN_PID, -1, "", null, "MONITORING").put("reason", "尚未取得有效的 CPU 样本。"))
                .put(process(SECOND_TIE_PID, external, "fixture.worker.beta", 12.5, "MONITORING"))
                .put(process(android.os.Process.myPid(), 0, "fixture.excluded.app-pid", 990.0, "HIGH").put("gpuActive", true))
                .put(process(ROOT_PID, 0, "/data/local/tmp/fixture.render.worker.with.a.very.long.executable.name.arm64", 172.4, "MONITORING")
                        .put("gpuDeviceOpen", true).put("gpuActive", true).put("background", "background"))
                .put(process(FIRST_TIE_PID, -1, "fixture.worker.alpha", 12.5, "MONITORING").put("reportedUid", 10123).put("reportedUidSource", "fixture"))
                .put(process(910045, external + 3, "com.example.some.really.long.package.name:remote_service_process", 48.7, "MONITORING"))
                .put(process(910081, android.os.Process.myUid(), "fixture.excluded.same-uid", 980.0, "HIGH").put("gpuActive", true))
                .put(process(COLLECTOR_PID, 0, "fixture.excluded.collector", 970.0, "HIGH").put("gpuActive", true))
                .put(process(910071, 0, "fixture.excluded.kernel", 960.0, "HIGH").put("threadType", KernelThreadPolicy.KERNEL).put("gpuActive", true));
        JSONObject slot = new JSONObject().put("slot", 23).put("eligible", true).put("measuredSamples", 30).put("completedSamples", 30)
                .put("meanWaitUs", 184.6).put("minWaitUs", 42).put("maxWaitUs", 390).put("observationsPerSecond", 60)
                .put("timedOutSamples", 0).put("unfinishedSamples", 0);
        JSONObject global = new JSONObject().put("supported", true).put("sampled", true).put("active", true).put("observedSlots", 11).put("advancedSlots", 3)
                .put("execMulti", new JSONObject().put("status", "complete").put("ageMs", 1200).put("candidateCount", 1).put("slots", new JSONArray().put(slot)))
                .put("slotFrequency", new JSONObject().put("status", "complete").put("alert", false).put("ageMs", 0).put("slots", new JSONArray()));
        JSONArray oem = new JSONArray();
        for (String route : new String[]{"miui_cpu", "miui_memory", "oplus_cpu", "mindsync", "vivo_rms"}) {
            boolean ready = "oplus_cpu".equals(route);
            oem.put(new JSONObject().put("route", route).put("available", ready).put("status", ready ? "OK" : "UNSUPPORTED").put("coverageLimited", true)
                    .put("detail", ready ? "" : "Service absent or inaccessible").put("rows", new JSONArray()));
        }
        return new JSONObject().put("fixtureKind", "dashboard_ui_only").put("synthetic", true).put("schema", 1).put("serial", ++serial)
                .put("sampleIndex", 7).put("samplingState", "SAMPLING").put("timestampEpochMs", System.currentTimeMillis())
                .put("collectorPid", COLLECTOR_PID).put("collectorUid", android.os.Process.myUid()).put("scannedProcesses", 65536)
                .put("deniedProcesses", 958).put("processes", processes).put("globalGpu", global)
                .put("overlay", new JSONObject().put("suspected", false).put("availableRoutes", 1).put("routes", overlayRoutes()).put("suspects", new JSONArray()))
                .put("oemProcesses", new JSONObject().put("routes", oem)).put("futexPi", new JSONObject().put("available", true)).put("avcReaderRunning", true)
                .put("cgroupScan", new JSONObject().put("method", "stat_uid_pid_paths").put("available", true).put("calibrationValid", true))
                .put("appVersion", "fixture").put("deviceModel", "UI fixture").put("androidVersion", "15").put("errors", new JSONArray());
    }

    private static JSONArray overlayRoutes() throws Exception {
        return new JSONArray().put(new JSONObject().put("route", "oplus").put("status", "AVAILABLE").put("available", true).put("coverageLimited", true))
                .put(new JSONObject().put("route", "nubia").put("status", "FAILED").put("error", "77: BLOCKED; 73: FAILED"))
                .put(new JSONObject().put("route", "zui").put("status", "UNSUPPORTED").put("error", "ZUI log receiver absent"));
    }

    private static JSONObject frequency(long expiryMs) throws Exception {
        return new JSONObject().put("status", "complete").put("alert", true).put("ageMs", 0).put("expiryMs", expiryMs).put("peakFps", 120.3)
                .put("sampledAtUptimeMs", SystemClock.uptimeMillis()).put("slots", new JSONArray().put(new JSONObject().put("slot", 23)
                        .put("eligible", true).put("alert", true).put("observationsPerSecond", 120.3).put("stableForMs", 4200)));
    }

    private static JSONObject layer(String name) throws Exception {
        return new JSONObject().put("name", name).put("reason", "仅用于界面回归的合成名称，不是实际检测结果").put("ownerPid", JSONObject.NULL);
    }
    private static JSONObject hit(String label, String detail) throws Exception { return new JSONObject().put("label", label).put("detail", detail); }
    private static JSONObject check(String id, String title, String state, String severity, String summary, String ref) throws Exception {
        return new JSONObject().put("id", id).put("title", title).put("state", state).put("severity", severity).put("summary", summary)
                .put("hits", new JSONArray()).put("hitCount", 0).put("evidence", new JSONObject()).put("caveat", "").put("ref", ref);
    }
    private static JSONObject pending(String id, String title) throws Exception {
        return new JSONObject().put("id", id).put("title", title).put("status", "CHECKING").put("failure", "").put("checks", new JSONArray());
    }
    private static JSONObject ready(String id, String title, JSONObject... checks) throws Exception {
        return pending(id, title).put("status", "READY").put("observedAtMs", SystemClock.elapsedRealtime()).put("durationMs", 1240).put("checks", new JSONArray(Arrays.asList(checks)));
    }
    private static JSONObject guard(JSONObject... groups) throws Exception {
        return new JSONObject().put("schema", 1).put("groupCount", groups.length).put("groups", new JSONArray(Arrays.asList(groups)));
    }
    private static JSONObject process(int pid, int uid, String name, Double cpu, String risk) throws Exception {
        JSONObject process = new JSONObject().put("pid", pid).put("uid", uid).put("name", name).put("risk", risk).put("threadType", KernelThreadPolicy.USER)
                .put("reason", "UI fixture / 合成界面样本，不是实际检测结果").put("identityVerified", true).put("identityToken", "ui-fixture:" + pid);
        if (cpu != null) process.put("cpuPercent", cpu);
        return process;
    }

    // ---- Driving the Activity ----------------------------------------------------------------------------------

    private interface Step { void run() throws Exception; }
    private interface Condition { boolean holds() throws Exception; }

    private void scenario(String name, Configuration configuration, Step step) throws Exception {
        close();
        prefix = name + "-";
        override = configuration;
        startActivitySync(new Intent(getTargetContext(), MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
        waitForIdleSync();
        await(() -> activity != null && activity.hasWindowFocus(), "MainActivity did not come to the front; is the screen locked?");
        step.run();
        scenarios.add(name);
    }

    private void close() throws Exception {
        MainActivity open = activity;
        if (open == null) return;
        onMain(() -> {
            // Activity.onStop must not take a fixture for a real service.
            MonitorService.running = false; MonitorService.latestReport = null; MonitorService.lastError = null;
            open.finish();
        });
        activity = null;
        waitForIdleSync();
    }

    private static Configuration configuration(boolean night, float fontScale) {
        Configuration value = new Configuration();
        value.setToDefaults();
        value.uiMode = night ? Configuration.UI_MODE_NIGHT_YES : Configuration.UI_MODE_NIGHT_NO;
        value.fontScale = fontScale;
        return value;
    }

    /** The same screen at a density that makes it at least 720dp wide. */
    private Configuration tablet() {
        android.util.DisplayMetrics screen = getTargetContext().getResources().getDisplayMetrics();
        int shorter = Math.min(screen.widthPixels, screen.heightPixels), longer = Math.max(screen.widthPixels, screen.heightPixels);
        Configuration value = configuration(false, 1f);
        value.densityDpi = shorter * 160 / 720;
        value.screenWidthDp = value.smallestScreenWidthDp = shorter * 160 / value.densityDpi;
        value.screenHeightDp = longer * 160 / value.densityDpi;
        return value;
    }

    /** Publishes like MonitorService does and waits until the poll loop has put exactly this snapshot on screen. */
    private void publish(String raw, boolean running, String error) throws Exception {
        onMain(() -> { MonitorService.running = running; MonitorService.lastError = error; MonitorService.latestReport = raw; });
        if (raw != null) await(() -> activity.renderedSource == raw, "The published snapshot was not rendered");
        else await(() -> activity.renderedSource == null && activity.report().phase == (error != null ? UiReport.Phase.FAILED
                : running ? UiReport.Phase.WAITING : UiReport.Phase.IDLE), "The cleared session was not rendered");
        waitForIdleSync();
    }

    private void await(Condition condition, String message) throws Exception {
        long deadline = SystemClock.elapsedRealtime() + 5000;
        AtomicReference<Boolean> held = new AtomicReference<>(false);
        while (SystemClock.elapsedRealtime() < deadline) {
            onMain(() -> held.set(condition.holds()));
            if (held.get()) return;
            SystemClock.sleep(40);
        }
        check(false, message);
    }

    private void select(int page) throws Exception {
        onMain(() -> { check(activity.shell.tabs[page].performClick(), "Navigation did not accept a click: " + page); check(selected(page), "Wrong page after click"); });
        waitForIdleSync();
        onMain(() -> currentPage().scroll.scrollTo(0, 0));
    }

    private void clickFilter(UiChecksPage.Filter filter) throws Exception {
        onMain(() -> {
            check(activity.checks.filters[filter.ordinal()].performClick(), "Filter did not accept a click");
            check(activity.checks.filter() == filter && activity.checks.filters[filter.ordinal()].isSelected(), "Filter was not selected");
        });
        waitForIdleSync();
    }

    private void scrollBy(float share) throws Exception {
        onMain(() -> currentPage().scroll.scrollBy(0, Math.round(currentPage().scroll.getHeight() * share)));
    }

    private void sheet(String name, Condition open) throws Exception {
        onMain(() -> check(open.holds(), "Evidence did not open: " + name));
        await(() -> !activity.hasWindowFocus(), "Evidence sheet did not take focus: " + name);
        screenshot(name);
        back();
    }

    private void back() throws Exception {
        sendKeyDownUpSync(KeyEvent.KEYCODE_BACK);
        await(() -> activity.hasWindowFocus(), "Evidence sheet did not close");
        check(MonitorService.running, "Closing evidence stopped the session");
    }

    private UiPage currentPage() {
        UiPage[] pages = {activity.overview, activity.checks, activity.processes, activity.evidence};
        for (UiPage page : pages) if (page.root.getVisibility() == View.VISIBLE) return page;
        throw new AssertionError("No page is visible");
    }

    private boolean selected(int page) {
        UiPage[] pages = {activity.overview, activity.checks, activity.processes, activity.evidence};
        for (int i = 0; i < pages.length; i++)
            if (activity.shell.tabs[i].isSelected() != (i == page) || (pages[i].root.getVisibility() == View.VISIBLE) != (i == page)) return false;
        return true;
    }

    private String title() { return activity.overview.verdictTitle.getText().toString(); }
    private String string(int id) { return getTargetContext().getString(id); }

    private List<Integer> processPids() {
        List<Integer> pids = new ArrayList<>();
        for (View row : activity.processes.rowViews()) {
            Matcher matcher = PID_LABEL.matcher(allText(row));
            if (matcher.find()) pids.add(Integer.parseInt(matcher.group(1)));
        }
        return pids;
    }

    private static String allText(View view) {
        StringBuilder text = new StringBuilder();
        if (view instanceof TextView) text.append(((TextView) view).getText()).append('\n');
        if (view instanceof ViewGroup) for (int i = 0; i < ((ViewGroup) view).getChildCount(); i++) text.append(allText(((ViewGroup) view).getChildAt(i)));
        return text.toString();
    }

    private static boolean hasText(View view, String text, int color) {
        if (view.getVisibility() != View.VISIBLE) return false;
        if (view instanceof TextView && ((TextView) view).getText().toString().equals(text) && ((TextView) view).getCurrentTextColor() == color) return true;
        if (view instanceof ViewGroup) for (int i = 0; i < ((ViewGroup) view).getChildCount(); i++) if (hasText(((ViewGroup) view).getChildAt(i), text, color)) return true;
        return false;
    }

    private static boolean clickText(View view, String text) {
        if (view instanceof Button && ((Button) view).getText().toString().equals(text)) return view.performClick();
        if (view instanceof ViewGroup) for (int i = 0; i < ((ViewGroup) view).getChildCount(); i++) if (clickText(((ViewGroup) view).getChildAt(i), text)) return true;
        return false;
    }

    private void onMain(Step step) throws Exception {
        AtomicReference<Throwable> failure = new AtomicReference<>();
        runOnMainSync(() -> { try { step.run(); } catch (Throwable error) { failure.set(error); } });
        if (failure.get() != null) throw new AssertionError(prefix + failure.get().getMessage(), failure.get());
    }

    private void check(boolean condition, String message) {
        assertions++;
        if (!condition) throw new AssertionError(message);
    }

    private void screenshot(String name) {
        if (!Boolean.parseBoolean(arguments.getString("screenshots", "true"))) return;
        String file = prefix + name + "-ui-fixture.png";
        try {
            waitForIdleSync();
            SystemClock.sleep(260);
            if (screenshotDirectory == null) screenshotDirectory = getTargetContext().getExternalFilesDir("ui-smoke");
            if (screenshotDirectory == null) throw new IllegalStateException("Screenshot directory is unavailable");
            Bitmap bitmap = getUiAutomation().takeScreenshot();
            if (bitmap == null) throw new IllegalStateException("UiAutomation returned no screenshot");
            try (FileOutputStream output = new FileOutputStream(new File(screenshotDirectory, file))) {
                if (!bitmap.compress(Bitmap.CompressFormat.PNG, 100, output)) throw new IllegalStateException("PNG compression failed");
                screenshots.add(file);
            } finally { bitmap.recycle(); }
        } catch (Exception error) { screenshotErrors.add(file + ": " + error); }
    }

    /** The launcher icon as the system masks it. */
    private void icon() throws Exception {
        if (screenshotDirectory == null) return; // Screenshots are switched off.
        Bitmap bitmap = Bitmap.createBitmap(432, 432, Bitmap.Config.ARGB_8888);
        android.graphics.drawable.Drawable icon = getTargetContext().getApplicationInfo().loadIcon(getTargetContext().getPackageManager());
        icon.setBounds(0, 0, 432, 432);
        icon.draw(new android.graphics.Canvas(bitmap));
        try (FileOutputStream output = new FileOutputStream(new File(screenshotDirectory, "icon-ui-fixture.png"))) {
            check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, output), "Icon could not be written");
        } finally { bitmap.recycle(); }
    }

    private static String stackTrace(Throwable error) {
        StringWriter text = new StringWriter();
        error.printStackTrace(new PrintWriter(text));
        return text.toString();
    }
}
