package com.gpucheck.app;

import android.app.Activity;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.List;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Lifecycle, report polling and navigation. Parsing is in UiReport, wording in UiText, layout in the Ui*Page classes. */
public final class MainActivity extends Activity implements UiPage.Host {
    static final int MAX_DISPLAYED_PROCESSES = UiReport.MAX_PROCESSES;
    private static final long POLL_MS = 250;
    /** Real reports exceed one megabyte, so they are never parsed on the main thread. */
    private static final ExecutorService PARSER = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "ui-report-parser"); thread.setDaemon(true); return thread;
    });

    UiShell shell;
    UiOverviewPage overview;
    UiChecksPage checks;
    UiProcessesPage processes;
    UiEvidencePage evidence;
    private UiPage[] pages;
    private UiReport model = UiReport.empty(false, null);
    /** The snapshot behind {@link #model}; tests compare it to know when a published report is on screen. */
    volatile String renderedSource;

    // Reflection contract: KernelThreadChecks, OemProcessChecks and OemProcessInstrumentation read these names.
    private int RED;
    private JSONObject currentReport;
    private Button startButton;
    private Button[] pageTabs;
    private int selectedPage;
    private LinearLayout processList;
    private View environmentCard;
    private TextView environmentSummary;
    private TextView oemProcessStatus;
    boolean refreshActive;
    boolean monitorStopRequested;
    long gpuFrequencyReceivedAtMs;

    private String seenSource, seenError;
    private boolean seenRunning, seenAnything, parsing, frequencyShown;
    private int generation;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable poll = new Runnable() {
        @Override public void run() {
            if (!refreshActive) return;
            poll();
            handler.postDelayed(this, POLL_MS);
        }
    };

    private static final class Retained {
        final UiReport model; final String source; final long receivedAtMs;
        Retained(UiReport model, String source, long receivedAtMs) { this.model = model; this.source = source; this.receivedAtMs = receivedAtMs; }
    }

    // ---- Lifecycle ---------------------------------------------------------------------------------------------

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        MonitorService.clearPreviousResults(this);
        buildUi();
        if (state != null) {
            checks.select(UiChecksPage.Filter.values()[Math.floorMod(state.getInt("filter", 2), 3)]);
            int[] positions = state.getIntArray("scroll");
            for (int i = 0; positions != null && i < pages.length && i < positions.length; i++) pages[i].scroll.restore(positions[i]);
            selectPage(Math.floorMod(state.getInt("page", 0), UiPage.COUNT));
        }
        // Rotation keeps the running session: show its last parsed report at once instead of an empty frame.
        Object retained = getLastNonConfigurationInstance();
        if (retained instanceof Retained && MonitorService.running) {
            Retained last = (Retained) retained;
            seenSource = last.source; seenRunning = true; seenError = MonitorService.lastError; seenAnything = true;
            show(last.model, last.source, last.receivedAtMs);
        } else poll();
    }

    @Override public Object onRetainNonConfigurationInstance() { return new Retained(model, renderedSource, gpuFrequencyReceivedAtMs); }

    @Override protected void onSaveInstanceState(Bundle state) {
        int[] positions = new int[pages.length];
        for (int i = 0; i < pages.length; i++) positions[i] = pages[i].scroll.position();
        state.putInt("page", selectedPage);
        state.putInt("filter", checks.filter().ordinal());
        state.putIntArray("scroll", positions);
        super.onSaveInstanceState(state);
    }

    @Override protected void onResume() {
        super.onResume();
        refreshActive = true;
        handler.removeCallbacks(poll);
        handler.post(poll);
    }

    @Override protected void onPause() {
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        refreshActive = false;
        handler.removeCallbacks(poll);
        updateFrequency();
        super.onPause();
    }

    @Override protected void onStop() {
        // Leaving this screen stops collection and clears results; rotation keeps the session.
        if (!isChangingConfigurations()) {
            if (MonitorService.running) stopService(new Intent(this, MonitorService.class));
            seenAnything = false;
            clear(UiReport.empty(false, null));
        }
        super.onStop();
    }

    // ---- Layout and navigation ---------------------------------------------------------------------------------

    private void buildUi() {
        UiKit kit = new UiKit(this);
        UiText words = new UiText(this);
        shell = new UiShell(kit, this::openPage, this::toggleMonitor);
        overview = new UiOverviewPage(kit, words, this);
        checks = new UiChecksPage(kit, words, this);
        processes = new UiProcessesPage(kit, words, this);
        evidence = new UiEvidencePage(kit, words, this);
        pages = new UiPage[]{overview, checks, processes, evidence};
        for (UiPage page : pages) shell.pages.addView(page.root, new FrameLayout.LayoutParams(-1, -1));
        if (Build.VERSION.SDK_INT >= 29) getWindow().setNavigationBarContrastEnforced(false);
        setContentView(shell.root);

        RED = kit.theme.danger;
        startButton = shell.control;
        pageTabs = shell.tabs;
        processList = processes.list;
        environmentCard = overview.environmentRow.entry.root;
        environmentSummary = overview.environmentRow.body;
        oemProcessStatus = evidence.oem.body;
        selectPage(selectedPage);
    }

    private void selectPage(int page) {
        selectedPage = page;
        for (int i = 0; i < pages.length; i++) UiKit.show(pages[i].root, i == page);
        shell.select(page);
    }

    @Override public void openPage(int page) { if (page != selectedPage) selectPage(page); }

    @Override public void openChecks(UiChecksPage.Filter filter, String groupId) {
        checks.select(filter);
        checks.reveal(groupId);
        selectPage(UiPage.CHECKS);
        checks.bind(model);
    }

    @Override public void openEvidence(EvidenceSheet.Content content) { EvidenceSheet.show(this, content); }
    @Override public UiReport report() { return model; }

    @Override public boolean frequencyWarning() { return frequencyShown; }

    private boolean frequencyFresh() {
        return refreshActive && MonitorService.running && !monitorStopRequested
                && model.frequencyWarning(gpuFrequencyReceivedAtMs, SystemClock.elapsedRealtime(), SystemClock.uptimeMillis());
    }

    private void toggleMonitor() {
        Intent intent = new Intent(this, MonitorService.class);
        boolean stopping = MonitorService.running;
        monitorStopRequested = stopping;
        try {
            startService(intent.setAction(stopping ? MonitorService.ACTION_STOP : MonitorService.ACTION_START));
        } catch (RuntimeException error) {
            monitorStopRequested = false;
            clear(UiReport.empty(false, getString(R.string.start_failed, error.getMessage())));
            return;
        }
        // The service answers asynchronously; a second tap in between would undo the first.
        startButton.setEnabled(false);
        startButton.postDelayed(() -> startButton.setEnabled(true), stopping ? 500 : 800);
        updateFrequency();
        shell.bind(model, MonitorService.running, monitorStopRequested);
    }

    // ---- Report polling ----------------------------------------------------------------------------------------

    private void poll() {
        boolean running = MonitorService.running;
        String source = MonitorService.latestReport, error = MonitorService.lastError;
        if (running) getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        else getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        // Every publication creates a new String, so identity is enough and avoids comparing megabytes.
        if (seenAnything && source == seenSource && running == seenRunning && Objects.equals(error, seenError)) {
            updateFrequency(); // The warning expires even when a stalled collector leaves the same report in memory.
            return;
        }
        if (source == null || source.isEmpty()) {
            seen(source, running, error);
            clear(UiReport.empty(running, error));
            return;
        }
        if (parsing) { updateFrequency(); return; } // The next tick picks up whatever is newest then.
        seen(source, running, error);
        parsing = true;
        long receivedAt = SystemClock.elapsedRealtime();
        int token = generation, pid = android.os.Process.myPid(), uid = android.os.Process.myUid();
        PARSER.execute(() -> {
            UiReport parsed = UiReport.parse(source, pid, uid);
            handler.post(() -> {
                parsing = false;
                // A session that ended while this was being parsed must not reappear.
                if (token == generation && !isDestroyed() && MonitorService.latestReport != null) show(parsed, source, receivedAt);
            });
        });
    }

    private void seen(String source, boolean running, String error) {
        seenSource = source; seenRunning = running; seenError = error; seenAnything = true;
    }

    private void clear(UiReport empty) { generation++; show(empty, null, 0); }

    private void show(UiReport next, String source, long receivedAt) {
        model = next;
        currentReport = next.json;
        gpuFrequencyReceivedAtMs = receivedAt;
        if (!MonitorService.running) monitorStopRequested = false;
        frequencyShown = frequencyFresh(); // Decided once, so all pages of one frame agree.
        for (UiPage page : pages) page.bind(next);
        shell.bind(next, MonitorService.running, monitorStopRequested);
        renderedSource = source;
    }

    private void updateFrequency() {
        if (frequencyFresh() == frequencyShown) return;
        frequencyShown = !frequencyShown;
        overview.bindFindings(model);
        evidence.bindFrequency(model);
    }

    // ---- Entry points used by device tests ---------------------------------------------------------------------

    /** Renders whatever {@link #currentReport} holds; device checks replace that field with synthetic rows. */
    private UiReport current() {
        if (currentReport == model.json) return model;
        return currentReport == null ? UiReport.empty(MonitorService.running, null)
                : UiReport.of(currentReport, android.os.Process.myPid(), android.os.Process.myUid());
    }
    private void updateEnvironmentStatus() { overview.bindFindings(current()); }
    private void renderProcesses() { processes.bind(current()); }

    static List<JSONObject> cpuLeaders(JSONArray values, int collectorPid) {
        return UiReport.leaders(values, collectorPid, android.os.Process.myPid(), android.os.Process.myUid());
    }
    static String processUidLabel(JSONObject process) { return UiText.uid(process); }
}
