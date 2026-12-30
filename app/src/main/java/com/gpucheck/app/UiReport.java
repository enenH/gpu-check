package com.gpucheck.app;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Immutable view model of one published report. Parsing has no View, Context or clock dependency, so it runs on the
 * parser thread and can be checked with synthetic JSON. It carries facts and enums only; wording lives in {@link UiText}.
 */
final class UiReport {
    static final int MAX_PROCESSES = 10;

    enum Phase { IDLE, FAILED, WAITING, STARTING, SAMPLING, MALFORMED }

    /** Display priority. HIGH, MEDIUM and LOW mirror the guard severities; INFO never changes the headline. */
    enum Level { HIGH, MEDIUM, LOW, INFO }

    /** Declaration order is the tie-break inside one level. */
    enum Signal { OVERLAY, ENVIRONMENT, GUARD, PROCESS_RISK, LIFECYCLE, GPU_FREQUENCY, CGROUP, ROOT_WATCH, PROCESS_CLUE, LIFECYCLE_AMBIGUOUS }

    enum State { HIT, CLEAR, OBSERVED, LIMITED, UNSUPPORTED, ERROR, CHECKING }

    enum Status { CHECKING, READY, FAILED, STALE, CANCELLED }

    static final class Hit {
        final String label, detail;
        Hit(String label, String detail) { this.label = label; this.detail = detail; }
    }

    static final class Check {
        final Group group;
        final String id, title, summary, caveat, ref;
        final State state;
        final Level level;
        final List<Hit> hits;
        final int hitCount;
        final JSONObject json;

        Check(Group group, JSONObject json) {
            this.group = group;
            this.json = json;
            id = json.optString("id");
            title = json.optString("title").trim().isEmpty() ? id : json.optString("title").trim();
            summary = json.optString("summary").trim();
            caveat = json.optString("caveat").trim();
            ref = json.optString("ref").trim();
            state = state(json.optString("state"));
            level = level(json.optString("severity"));
            List<Hit> values = new ArrayList<>();
            JSONArray rows = json.optJSONArray("hits");
            for (int i = 0; rows != null && i < rows.length(); i++) {
                JSONObject row = rows.optJSONObject(i);
                if (row != null) values.add(new Hit(row.optString("label"), row.optString("detail")));
            }
            hits = Collections.unmodifiableList(values);
            hitCount = Math.max(json.optInt("hitCount", 0), values.size());
        }

        /** Everything that is neither a hit nor a completed scope: the reader must not take these for "no match". */
        boolean incomplete() { return state == State.LIMITED || state == State.UNSUPPORTED || state == State.ERROR; }

        private static State state(String value) {
            switch (value) {
                case "HIT": return State.HIT;
                case "CLEAR": return State.CLEAR;
                case "OBSERVED": return State.OBSERVED;
                case "LIMITED": return State.LIMITED;
                case "UNSUPPORTED": return State.UNSUPPORTED;
                default: return State.ERROR; // Same rule as GuardVerdict: an unknown state is a failed check.
            }
        }

        private static Level level(String value) {
            switch (value) {
                case "HIGH": return Level.HIGH;
                case "MEDIUM": return Level.MEDIUM;
                case "LOW": return Level.LOW;
                default: return Level.INFO;
            }
        }
    }

    /** Completed means HIT, CLEAR or OBSERVED; the other columns are what the result does not cover. */
    static final class Coverage {
        int completed, limited, unsupported, failed, checking;

        void add(State state) {
            switch (state) {
                case LIMITED: limited++; break;
                case UNSUPPORTED: unsupported++; break;
                case ERROR: failed++; break;
                case CHECKING: checking++; break;
                default: completed++;
            }
        }
        void add(Coverage other) {
            completed += other.completed; limited += other.limited; unsupported += other.unsupported;
            failed += other.failed; checking += other.checking;
        }
        int total() { return completed + limited + unsupported + failed + checking; }
    }

    static final class Group {
        final String id, title, failure;
        final Status status;
        final boolean inFlight;
        final long observedAtMs, durationMs;
        final List<Check> checks;
        final Coverage coverage = new Coverage();

        Group(JSONObject json) {
            id = json.optString("id");
            title = json.optString("title").isEmpty() ? id : json.optString("title");
            failure = json.optString("failure").trim();
            status = status(json.optString("status"));
            inFlight = json.optBoolean("inFlight");
            observedAtMs = json.optLong("observedAtMs");
            durationMs = json.optLong("durationMs");
            List<Check> values = new ArrayList<>();
            JSONArray rows = json.optJSONArray("checks");
            // Results of a group that is not current must not look current, whatever the report still carries.
            for (int i = 0; status == Status.READY && rows != null && i < rows.length(); i++) {
                JSONObject row = rows.optJSONObject(i);
                if (row == null) continue;
                Check check = new Check(this, row);
                values.add(check);
                coverage.add(check.state);
            }
            checks = Collections.unmodifiableList(values);
        }

        private static Status status(String value) {
            switch (value) {
                case "READY": return Status.READY;
                case "CHECKING": return Status.CHECKING;
                case "STALE": return Status.STALE;
                case "CANCELLED": return Status.CANCELLED;
                default: return Status.FAILED;
            }
        }
    }

    static final class Finding {
        final Signal signal;
        final Level level;
        final Check check;
        /** Processes or lifecycle signals this finding refers to; empty for guard, overlay and GPU findings. */
        final List<JSONObject> subjects;

        Finding(Signal signal, Level level, Check check, List<JSONObject> subjects) {
            this.signal = signal; this.level = level; this.check = check;
            this.subjects = subjects == null ? Collections.emptyList() : Collections.unmodifiableList(subjects);
        }
    }

    final Phase phase;
    /** Session error (FAILED) or parser message (MALFORMED). */
    final String error;
    final JSONObject json;
    /** False when the report has no usable `guard` object: absence is shown, never read as "no hits". */
    final boolean guardPresent;
    final List<Group> groups;
    final Coverage guardCoverage = new Coverage(), channelCoverage = new Coverage();
    final List<JSONObject> leaders;
    final List<String> limits;
    final int monitored, highRisk, rootCandidates, cgroupAnomalies, gpuAttributed, scanned, denied, collectorUid;
    final double maxCpu;
    final long timestampMs;
    private final List<Finding> findings;

    static UiReport empty(boolean running, String error) {
        return new UiReport(running ? Phase.WAITING : error != null ? Phase.FAILED : Phase.IDLE, error, null, -1, -1);
    }

    static UiReport parse(String raw, int appPid, int appUid) {
        try { return of(new JSONObject(raw), appPid, appUid); }
        catch (JSONException | RuntimeException error) {
            return new UiReport(Phase.MALFORMED, String.valueOf(error.getMessage()), null, appPid, appUid);
        }
    }

    static UiReport of(JSONObject json, int appPid, int appUid) {
        boolean starting = "STARTING".equals(json.optString("samplingState")) || !json.has("sampleIndex");
        return new UiReport(starting ? Phase.STARTING : Phase.SAMPLING, null, json, appPid, appUid);
    }

    private UiReport(Phase phase, String error, JSONObject json, int appPid, int appUid) {
        this.phase = phase;
        this.error = error;
        this.json = json;
        JSONObject source = json == null ? new JSONObject() : json;
        timestampMs = source.optLong("timestampEpochMs", 0);
        scanned = source.optInt("scannedProcesses", 0);
        denied = source.optInt("deniedProcesses", 0);
        collectorUid = source.optInt("collectorUid", -1);

        JSONObject guard = source.optJSONObject("guard");
        JSONArray rows = guard == null ? null : guard.optJSONArray("groups");
        List<Group> parsedGroups = new ArrayList<>();
        for (int i = 0; rows != null && i < rows.length(); i++) {
            JSONObject row = rows.optJSONObject(i);
            if (row != null) parsedGroups.add(new Group(row));
        }
        groups = Collections.unmodifiableList(parsedGroups);
        guardPresent = !groups.isEmpty();
        for (Group group : groups) guardCoverage.add(group.coverage);

        int collectorPid = source.optInt("collectorPid", -1);
        JSONArray processes = source.optJSONArray("processes");
        int count = 0, high = 0, roots = 0, anomalies = 0, gpu = 0;
        double peak = -1;
        List<JSONObject> onsets = new ArrayList<>(), clues = new ArrayList<>(), risky = new ArrayList<>(),
                watched = new ArrayList<>(), cgroup = new ArrayList<>();
        for (int i = 0; processes != null && i < processes.length(); i++) {
            JSONObject row = processes.optJSONObject(i);
            if (row == null || !visible(row, collectorPid, appPid, appUid)) continue;
            count++;
            boolean root = rootCandidate(row);
            String risk = row.optString("risk", "UNKNOWN");
            if (root) roots++;
            if (row.optBoolean("cgroupAnomaly")) { anomalies++; cgroup.add(row); }
            if (root && "HIGH".equals(risk)) { high++; risky.add(row); }
            else if ("SUSPECT".equals(risk)) clues.add(row);
            else if (root && !row.optBoolean("cgroupAnomaly") && ("WATCH".equals(risk) || "UNKNOWN".equals(risk))) watched.add(row);
            if (row.optBoolean("gpuDeviceOpen") || row.optBoolean("gpuActive")) gpu++;
            JSONObject lifecycle = row.optJSONObject("cpuGpuLifecycle");
            if (lifecycle != null && "ONSET_MATCH".equals(lifecycle.optString("state"))) onsets.add(row);
            peak = Math.max(peak, cpu(row));
        }
        monitored = count; highRisk = high; rootCandidates = roots; cgroupAnomalies = anomalies; gpuAttributed = gpu;
        maxCpu = peak;
        leaders = Collections.unmodifiableList(leaders(processes, collectorPid, appPid, appUid));

        List<String> notes = new ArrayList<>();
        JSONArray errors = source.optJSONArray("errors");
        for (int i = 0; errors != null && i < errors.length(); i++) {
            String note = errors.optString(i).trim();
            if (!note.isEmpty()) notes.add(note);
        }
        limits = Collections.unmodifiableList(notes);
        if (phase == Phase.SAMPLING) countChannels(source);

        List<Finding> found = new ArrayList<>();
        if (overlaySuspected()) found.add(new Finding(Signal.OVERLAY, Level.HIGH, null, null));
        if (source.optBoolean("environmentAnomaly")) found.add(new Finding(Signal.ENVIRONMENT, Level.HIGH, null, null));
        for (Group group : groups) for (Check check : group.checks) {
            if (check.state == State.HIT) found.add(new Finding(Signal.GUARD, check.level, check, null));
        }
        for (JSONObject row : risky) found.add(new Finding(Signal.PROCESS_RISK, Level.HIGH, null, Collections.singletonList(row)));
        List<JSONObject> exits = new ArrayList<>(), ambiguous = new ArrayList<>();
        JSONArray signals = source.optJSONArray("recentLifecycleSignals");
        for (int i = 0; signals != null && i < signals.length(); i++) {
            JSONObject signal = signals.optJSONObject(i);
            if (signal == null || !"EXIT".equals(signal.optString("kind"))) continue;
            if ("EXIT_MATCH".equals(signal.optString("state"))) exits.add(signal);
            else if ("AMBIGUOUS".equals(signal.optString("state"))) ambiguous.add(signal);
        }
        for (JSONObject row : onsets) found.add(new Finding(Signal.LIFECYCLE, Level.HIGH, null, Collections.singletonList(row)));
        for (JSONObject row : exits) found.add(new Finding(Signal.LIFECYCLE, Level.HIGH, null, Collections.singletonList(row)));
        // One line per kind: many processes can share these weaker clues.
        // Ordinary processes of the root cgroup have no path of their own either, so this alone is only a notice.
        if (!cgroup.isEmpty()) found.add(new Finding(Signal.CGROUP, Level.LOW, null, cgroup));
        if (!watched.isEmpty()) found.add(new Finding(Signal.ROOT_WATCH, Level.MEDIUM, null, watched));
        if (!clues.isEmpty()) found.add(new Finding(Signal.PROCESS_CLUE, Level.MEDIUM, null, clues));
        if (!ambiguous.isEmpty()) found.add(new Finding(Signal.LIFECYCLE_AMBIGUOUS, Level.LOW, null, ambiguous));
        found.sort(UiReport::compare);
        findings = Collections.unmodifiableList(found);
    }

    private static int compare(Finding a, Finding b) {
        int level = a.level.compareTo(b.level);
        return level != 0 ? level : a.signal.compareTo(b.signal); // Stable sort keeps group and CPU order.
    }

    /** All signals, most urgent first. The GPU frequency warning expires between reports, so the caller decides it. */
    List<Finding> findings(boolean frequencyWarning) {
        if (!frequencyWarning) return findings;
        List<Finding> merged = new ArrayList<>(findings);
        merged.add(new Finding(Signal.GPU_FREQUENCY, Level.HIGH, null, null));
        merged.sort(UiReport::compare);
        return merged;
    }

    boolean hasSample() { return phase == Phase.SAMPLING; }

    int groupsWith(Status status) {
        int count = 0;
        for (Group group : groups) if (group.status == status) count++;
        return count;
    }

    JSONObject section(String name) { return json == null ? null : json.optJSONObject(name); }

    JSONObject global(String name) {
        JSONObject global = section("globalGpu");
        return global == null ? null : global.optJSONObject(name);
    }

    boolean overlaySuspected() {
        JSONObject overlay = section("overlay");
        return overlay != null && overlay.optBoolean("suspected");
    }

    JSONObject cgroupScan() {
        JSONObject scan = section("cgroupScan");
        return scan != null && "stat_uid_pid_paths".equals(scan.optString("method")) ? scan : null;
    }

    /** null while the probe has not reported. */
    Boolean cgroupCalibrated() {
        JSONObject scan = hasSample() ? cgroupScan() : null;
        return scan == null ? null : scan.optBoolean("available") && scan.optBoolean("calibrationValid");
    }

    /** Some layouts can prove presence, but this sample's coverage cannot confirm a missing path. */
    boolean cgroupPartial() {
        if (!Boolean.TRUE.equals(cgroupCalibrated())) return false;
        JSONObject scan = cgroupScan();
        return !scan.optBoolean("missingDetectionAvailable", true) || !scan.optBoolean("freshCoverageThisSample", true);
    }

    /**
     * Freshness of the slot-frequency warning. The report is re-read between publications, so the age at receipt
     * plus the time since receipt has to stay inside the collector's own expiry.
     */
    boolean frequencyWarning(long receivedAtElapsed, long nowElapsed, long nowUptime) {
        JSONObject result = global("slotFrequency");
        if (result == null || !"complete".equals(result.optString("status")) || !result.optBoolean("alert")) return false;
        long age = result.optLong("ageMs", -1), expiry = result.optLong("expiryMs", 1500);
        long sinceReceipt = nowElapsed - receivedAtElapsed, sampledAt = result.optLong("sampledAtUptimeMs", 0);
        double fps = result.optDouble("peakFps", Double.NaN);
        return age >= 0 && expiry > 0 && sinceReceipt >= 0 && age <= expiry && sinceReceipt <= expiry - age
                && sampledAt <= nowUptime && (sampledAt <= 0 || nowUptime - sampledAt <= expiry)
                && Double.isFinite(fps) && fps > 0;
    }

    /** Collection channels outside the guard groups, reduced to the same coverage columns. */
    private void countChannels(JSONObject source) {
        channelCoverage.add(maxCpu < 0 ? State.CHECKING : denied > 0 || !source.optBoolean("scanComplete", true)
                ? State.LIMITED : State.CLEAR);
        Boolean cgroup = cgroupCalibrated();
        channelCoverage.add(cgroup == null ? State.UNSUPPORTED : cgroup && !cgroupPartial() ? State.CLEAR : State.LIMITED);
        JSONObject futex = source.optJSONObject("futexPi");
        channelCoverage.add(futex != null && futex.optBoolean("available") ? State.CLEAR : State.UNSUPPORTED);
        channelCoverage.add(source.optBoolean("avcReaderRunning") ? State.CLEAR : State.UNSUPPORTED);
        JSONObject global = source.optJSONObject("globalGpu");
        channelCoverage.add(global == null || !global.optBoolean("supported") ? State.UNSUPPORTED
                : global.optBoolean("sampled") ? State.CLEAR : State.CHECKING);
        JSONObject frequency = global("slotFrequency");
        channelCoverage.add(frequency == null ? State.UNSUPPORTED : "complete".equals(frequency.optString("status")) ? State.CLEAR
                : "sampling".equals(frequency.optString("reason")) ? State.CHECKING : State.LIMITED);
        for (String key : new String[]{"overlay", "oemProcesses"}) {
            JSONObject owner = source.optJSONObject(key);
            JSONArray routes = owner == null ? null : owner.optJSONArray("routes");
            for (int i = 0; routes != null && i < routes.length(); i++) {
                JSONObject route = routes.optJSONObject(i);
                if (route != null) channelCoverage.add(routeState(route));
            }
        }
    }

    static State routeState(JSONObject route) {
        switch (route.optString("status")) {
            case "AVAILABLE": case "OK": return route.optBoolean("coverageLimited") ? State.LIMITED : State.CLEAR;
            case "PARTIAL": case "NO_DATA": case "EMPTY": case "COOLDOWN": case "NO_CANDIDATES": return State.LIMITED;
            case "CHECKING": case "WAITING": return State.CHECKING;
            case "UNSUPPORTED": case "UNSUPPORTED_PROTOCOL": case "BLOCKED": case "DENIED": return State.UNSUPPORTED;
            default: return State.ERROR;
        }
    }

    // ---- Process selection rules -------------------------------------------------------------------------------

    /** CPU descending, equal CPU by ascending PID, unknown CPU last; own and confirmed kernel tasks never appear. */
    static List<JSONObject> leaders(JSONArray values, int collectorPid, int appPid, int appUid) {
        List<JSONObject> rows = new ArrayList<>();
        for (int i = 0; values != null && i < values.length(); i++) {
            JSONObject row = values.optJSONObject(i);
            if (row != null && visible(row, collectorPid, appPid, appUid)) rows.add(row);
        }
        Collections.sort(rows, (a, b) -> {
            int busy = Double.compare(cpu(b), cpu(a));
            return busy != 0 ? busy : Integer.compare(a.optInt("pid"), b.optInt("pid"));
        });
        if (rows.size() > MAX_PROCESSES) rows.subList(MAX_PROCESSES, rows.size()).clear();
        return rows;
    }

    static boolean visible(JSONObject row, int collectorPid, int appPid, int appUid) {
        int pid = row.optInt("pid", -1);
        boolean self = row.optBoolean("oemSelfProcess")
                || MonitoredProcessFilter.isSelf(pid, row.optInt("uid", -1), collectorPid, appPid, appUid);
        return MonitoredProcessFilter.acceptsCpu(pid, self) && !KernelThreadPolicy.KERNEL.equals(row.optString("threadType"));
    }

    static boolean rootCandidate(JSONObject row) {
        return RootProcessFilter.accepts(row.optInt("uid", -1), row.optBoolean("identityVerified"),
                row.optString("identityToken", ""), row.optBoolean("avcRootDomainHint"),
                row.optString("avcTargetContext", ""), row.optString("avcIdentityToken", ""));
    }

    /** -1 for an unknown value; unknown is never shown or sorted as zero. */
    static double cpu(JSONObject row) {
        double value = row.optDouble("cpuPercent", -1);
        return Double.isFinite(value) && value >= 0 ? value : -1;
    }
}
