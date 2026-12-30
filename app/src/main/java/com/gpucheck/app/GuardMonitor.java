package com.gpucheck.app;

import android.content.Context;
import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

/** Schedules the guard groups on independent, App-wide bounded workers and merges their latest results. */
final class GuardMonitor implements AutoCloseable {
    static final String[] GROUPS = {"kernel", "process", "self", "environment"};
    private static final String[] TITLES = {"内核与驱动", "隐藏进程", "注入与自身完整性", "设备与环境"};
    private static final long[] INTERVAL_MS = {60000, 180000, 15000, 60000};
    private static final long[] TIMEOUT_MS = {25000, 30000, 20000, 30000};
    private static final ExecutorService[] WORKERS = new ExecutorService[GROUPS.length];
    private static final AtomicBoolean[] BUSY = new AtomicBoolean[GROUPS.length];
    static {
        for (int i = 0; i < GROUPS.length; i++) {
            final String name = GROUPS[i];
            WORKERS[i] = Executors.newSingleThreadExecutor(task -> {
                Thread thread = new Thread(task, "guard-" + name); thread.setDaemon(true); return thread;
            });
            BUSY[i] = new AtomicBoolean();
        }
    }

    private final GuardProbe[] probes;
    private final String[] results = new String[GROUPS.length], failures = new String[GROUPS.length];
    private final long[] nextAt = new long[GROUPS.length], startedAt = new long[GROUPS.length];
    private final boolean[] inFlight = new boolean[GROUPS.length];
    private volatile boolean closed;

    GuardMonitor(Context context) {
        this(new GuardNativeProbe(context, "libguard_kernel.so", "kernel", TIMEOUT_MS[0]),
                new GuardNativeProbe(context, "libguard_process.so", "process", TIMEOUT_MS[1]),
                new SelfGuardProbe(context), new EnvironmentGuardProbe(context));
    }

    GuardMonitor(GuardProbe... probes) {
        if (probes.length != GROUPS.length) throw new IllegalArgumentException("Unexpected guard probe count");
        this.probes = probes;
    }

    synchronized JSONObject snapshot() throws JSONException {
        long now = SystemClock.elapsedRealtime();
        JSONArray groups = new JSONArray();
        GuardVerdict verdict = new GuardVerdict();
        int ready = 0;
        for (int i = 0; i < GROUPS.length; i++) {
            if (!closed && !inFlight[i] && now >= nextAt[i] && BUSY[i].compareAndSet(false, true)) {
                inFlight[i] = true; startedAt[i] = now;
                final int index = i;
                WORKERS[i].execute(() -> collect(index));
            }
            JSONObject latest = results[i] == null ? null : new JSONObject(results[i]);
            boolean stale = latest != null
                    && now - latest.optLong("observedAtMs") > INTERVAL_MS[i] + TIMEOUT_MS[i] + 15000;
            if (stale) latest = null;
            String status = closed ? "CANCELLED" : latest != null ? "READY" : failures[i] != null ? "FAILED"
                    : stale ? "STALE" : "CHECKING";
            JSONArray checks = latest == null || closed ? new JSONArray() : latest.getJSONArray("checks");
            for (int j = 0; j < checks.length(); j++) {
                JSONObject check = checks.getJSONObject(j);
                verdict.add(check.optString("state"), check.optString("severity"));
            }
            if ("READY".equals(status)) ready++;
            groups.put(new JSONObject().put("id", GROUPS[i]).put("title", TITLES[i]).put("status", status)
                    .put("inFlight", inFlight[i]).put("failure", failures[i] == null ? "" : failures[i])
                    .put("observedAtMs", latest == null ? 0 : latest.optLong("observedAtMs"))
                    .put("durationMs", latest == null ? 0 : latest.optLong("durationMs")).put("checks", checks));
        }
        return new JSONObject().put("schema", 1).put("groups", groups).put("readyGroups", ready)
                .put("groupCount", GROUPS.length).put("verdict", verdict.verdict())
                .put("summary", new JSONObject().put("total", verdict.total).put("hits", verdict.hits())
                        .put("high", verdict.high).put("medium", verdict.medium).put("low", verdict.low)
                        .put("info", verdict.info).put("clear", verdict.clear).put("observed", verdict.observed)
                        .put("limited", verdict.limited).put("unsupported", verdict.unsupported).put("error", verdict.error));
    }

    private void collect(int index) {
        String result = null, failure = null;
        try { result = probes[index].collect(() -> closed).toString(); }
        catch (CancellationException cancelled) { failure = null; }
        catch (TimeoutException timeout) { failure = timeout.getMessage(); }
        catch (Exception | LinkageError error) {
            failure = error.getMessage() == null ? error.toString() : error.getMessage();
        } finally { BUSY[index].set(false); }
        synchronized (this) {
            inFlight[index] = false;
            if (closed) return;
            // A failed round clears the previous result: old evidence must not look current.
            results[index] = result;
            failures[index] = failure;
            nextAt[index] = SystemClock.elapsedRealtime() + INTERVAL_MS[index];
        }
    }

    @Override public synchronized void close() {
        closed = true;
        java.util.Arrays.fill(results, null);
    }
}
