package com.gpucheck.app;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;
import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Runs the real guard collectors inside the App UID, SELinux domain and seccomp filter, without an Activity.
 * Arguments: -e rounds N (default 2), -e groups kernel,self (default all), -e expectStock true (no HIGH/MEDIUM hit allowed).
 * The complete result is written to externalFilesDir/guard/result.json.
 */
public final class GuardInstrumentation extends Instrumentation {
    private static final List<String> STATES = Arrays.asList("HIT", "CLEAR", "OBSERVED", "LIMITED", "UNSUPPORTED", "ERROR");
    private static final List<String> SEVERITIES = Arrays.asList("HIGH", "MEDIUM", "LOW", "INFO");
    private Bundle arguments;

    @Override public void onCreate(Bundle args) { super.onCreate(args); arguments = args == null ? new Bundle() : args; start(); }

    @Override public void onStart() {
        super.onStart();
        Bundle result = new Bundle();
        int code = Activity.RESULT_CANCELED;
        JSONArray rounds = new JSONArray();
        try {
            schedulerChecks();
            int count = Integer.parseInt(arguments.getString("rounds", "2"));
            boolean stock = Boolean.parseBoolean(arguments.getString("expectStock", "false"));
            Set<String> selected = new HashSet<>(Arrays.asList(arguments.getString("groups",
                    String.join(",", GuardMonitor.GROUPS)).split(",")));
            GuardProbe[] probes = {new GuardNativeProbe(getTargetContext(), "libguard_kernel.so", "kernel", 25000),
                    new GuardNativeProbe(getTargetContext(), "libguard_process.so", "process", 30000),
                    new SelfGuardProbe(getTargetContext()), new EnvironmentGuardProbe(getTargetContext())};
            StringBuilder text = new StringBuilder();
            for (int round = 0; round < count; round++) {
                JSONArray groups = new JSONArray();
                rounds.put(groups);
                for (int i = 0; i < probes.length; i++) {
                    if (!selected.contains(GuardMonitor.GROUPS[i])) continue;
                    long started = SystemClock.elapsedRealtime();
                    JSONObject group = probes[i].collect(() -> false);
                    groups.put(group);
                    int bytes = group.toString().getBytes(StandardCharsets.UTF_8).length;
                    text.append("\n[").append(round).append("] ").append(GuardMonitor.GROUPS[i]).append(' ')
                            .append(SystemClock.elapsedRealtime() - started).append("ms ").append(bytes).append("B");
                    validate(group, GuardMonitor.GROUPS[i], stock, text);
                    check(bytes <= 40 * 1024, "group too large: " + GuardMonitor.GROUPS[i] + " " + bytes);
                }
            }
            result.putString("checks", text.toString());
            code = Activity.RESULT_OK;
        } catch (Throwable error) {
            result.putString("failure", android.util.Log.getStackTraceString(error));
        }
        try {
            File directory = new File(getTargetContext().getExternalFilesDir(null), "guard");
            if (!directory.isDirectory() && !directory.mkdirs()) throw new java.io.IOException("Cannot create " + directory);
            File file = new File(directory, "result.json");
            try (FileOutputStream output = new FileOutputStream(file)) { output.write(rounds.toString(1).getBytes(StandardCharsets.UTF_8)); }
            result.putString("resultFile", file.getPath());
        } catch (Exception error) { result.putString("resultFileError", error.toString()); }
        finish(code, result);
    }

    private static void validate(JSONObject group, String id, boolean stock, StringBuilder text) throws Exception {
        check(group.getInt("schema") == 1 && id.equals(group.getString("group")), "group identity");
        check(Math.abs(SystemClock.elapsedRealtime() - group.getLong("observedAtMs")) < 60000, "clock domain: " + id);
        JSONArray checks = group.getJSONArray("checks");
        check(checks.length() > 0, "no checks in " + id);
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < checks.length(); i++) {
            JSONObject row = checks.getJSONObject(i);
            String name = row.getString("id"), state = row.getString("state"), severity = row.getString("severity");
            check(name.startsWith(id + ".") && seen.add(name), "check id: " + name);
            check(STATES.contains(state) && SEVERITIES.contains(severity), "state: " + name);
            check(!row.getString("title").isEmpty() && !row.getString("summary").isEmpty() && !row.getString("ref").isEmpty(), "text: " + name);
            check(!row.toString().contains("安全的") && !row.getString("summary").contains("设备安全"), "claims safety: " + name);
            check(row.getJSONArray("hits").length() <= GuardCheck.MAX_HITS, "hits: " + name);
            check(!"HIT".equals(state) || row.getInt("hitCount") > 0, "HIT without a hit row: " + name);
            check(!stock || !"HIT".equals(state) || !("HIGH".equals(severity) || "MEDIUM".equals(severity)),
                    "unexpected hit on a stock device: " + row);
            text.append("\n  ").append(state).append('/').append(severity).append(' ').append(name).append(" · ").append(row.getString("summary"));
        }
    }

    /** Synthetic probes: a failing, hanging or cancelled group must not affect the others. */
    private static void schedulerChecks() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        GuardProbe good = cancelled -> {
            calls.incrementAndGet();
            GuardCheck hit = new GuardCheck("kernel.fixture", "fixture", "test").result(GuardCheck.HIT, GuardCheck.MEDIUM, "fixture").hit("a", "b");
            return GuardCheck.group("kernel", SystemClock.elapsedRealtime(), java.util.Collections.singletonList(hit));
        };
        GuardProbe broken = cancelled -> { throw new IllegalStateException("fixture failure"); };
        GuardProbe hanging = cancelled -> { while (!cancelled.getAsBoolean()) Thread.sleep(10); throw new java.util.concurrent.CancellationException(); };
        GuardMonitor monitor = new GuardMonitor(good, broken, hanging, good);
        try {
            check("PENDING".equals(monitor.snapshot().getString("verdict")), "initial verdict");
            JSONObject report = null;
            for (int i = 0; i < 100; i++) {
                Thread.sleep(20);
                report = monitor.snapshot();
                if (report.getInt("readyGroups") == 2 && "FAILED".equals(status(report, 1))) break;
            }
            check(report.getInt("readyGroups") == 2 && "READY".equals(status(report, 0)) && "FAILED".equals(status(report, 1))
                    && "CHECKING".equals(status(report, 2)), "group isolation: " + report);
            check("SUSPICIOUS".equals(report.getString("verdict")) && calls.get() == 2, "verdict or scheduling");
        } finally { monitor.close(); }
        JSONObject closed = monitor.snapshot();
        check("CANCELLED".equals(status(closed, 0)) && closed.getJSONObject("summary").getInt("total") == 0, "closed monitor kept results");
        Thread.sleep(200);
        GuardMonitor next = new GuardMonitor(good, good, good, good);
        try {
            next.snapshot(); Thread.sleep(300);
            check(next.snapshot().getInt("readyGroups") == 4, "worker not released after cancel");
        } finally { next.close(); }
    }

    private static String status(JSONObject report, int index) throws Exception {
        return report.getJSONArray("groups").getJSONObject(index).getString("status");
    }
    private static void check(boolean condition, String message) { if (!condition) throw new AssertionError(message); }
}
