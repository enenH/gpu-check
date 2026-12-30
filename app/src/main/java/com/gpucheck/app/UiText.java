package com.gpucheck.app;

import android.content.Context;
import android.content.res.Resources;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/** Turns the facts in {@link UiReport} into wording. Every honesty rule about phrasing is applied here, once. */
final class UiText {
    /** Fixed once per process, so the same observation never flips between two seconds on later renders. */
    private static final long BOOT_EPOCH_MS = System.currentTimeMillis() - SystemClock.elapsedRealtime();

    static final class Verdict {
        final String title, detail, coverage;
        final UiGlyph.Kind glyph;
        /** null when the headline is not about a finding. */
        final UiReport.Level level;
        Verdict(String title, String detail, String coverage, UiGlyph.Kind glyph, UiReport.Level level) {
            this.title = title; this.detail = detail; this.coverage = coverage; this.glyph = glyph; this.level = level;
        }
    }

    private final Resources resources;

    UiText(Context context) { resources = context.getResources(); }

    /** Without arguments the text is returned as is: a literal "%" is then not a format. */
    String get(int id, Object... values) { return values.length == 0 ? resources.getString(id) : resources.getString(id, values); }

    // ---- Headline ----------------------------------------------------------------------------------------------

    Verdict verdict(UiReport report, List<UiReport.Finding> findings) {
        int[] counts = new int[UiReport.Level.values().length];
        for (UiReport.Finding finding : findings) counts[finding.level.ordinal()]++;
        int high = counts[0], medium = counts[1], low = counts[2];
        switch (report.phase) {
            case IDLE: return new Verdict(get(R.string.verdict_idle), get(R.string.verdict_idle_detail), "", UiGlyph.Kind.IDLE, null);
            case FAILED: return new Verdict(get(R.string.verdict_failed), report.error, "", UiGlyph.Kind.ERROR, null);
            case MALFORMED: return new Verdict(get(R.string.verdict_malformed),
                    get(R.string.verdict_malformed_detail, report.error), "", UiGlyph.Kind.ERROR, null);
            case WAITING: return new Verdict(get(R.string.verdict_starting), get(R.string.verdict_starting_detail), "",
                    UiGlyph.Kind.CHECKING, null);
            case STARTING:
                String title = high > 0 ? get(R.string.verdict_starting_hits, high) : get(R.string.verdict_starting);
                return new Verdict(title, get(R.string.verdict_starting_detail), "",
                        high > 0 ? UiGlyph.Kind.HIGH : UiGlyph.Kind.CHECKING, high > 0 ? UiReport.Level.HIGH : null);
            default:
        }
        String coverage = coverageSentence(report);
        if (high + medium + low > 0) {
            UiReport.Level level = high > 0 ? UiReport.Level.HIGH : medium > 0 ? UiReport.Level.MEDIUM : UiReport.Level.LOW;
            String title = high > 0 ? get(R.string.verdict_high, high) : medium > 0 ? get(R.string.verdict_medium, medium)
                    : get(R.string.verdict_low, low);
            List<String> others = new ArrayList<>();
            if (high > 0 && medium > 0) others.add(get(R.string.verdict_also_medium, medium));
            if (high + medium > 0 && low > 0) others.add(get(R.string.verdict_also_low, low));
            String detail = (others.isEmpty() ? "" : get(R.string.verdict_also, String.join(get(R.string.list_and), others)))
                    + get(level == UiReport.Level.HIGH ? R.string.verdict_review_high : R.string.verdict_review);
            return new Verdict(title, detail, coverage, UiGlyph.of(level), level);
        }
        int checking = report.groupsWith(UiReport.Status.CHECKING), ready = report.groupsWith(UiReport.Status.READY);
        if (!report.guardPresent)
            return new Verdict(get(R.string.verdict_guard_missing), get(R.string.verdict_guard_missing_detail), coverage, UiGlyph.Kind.UNSUPPORTED, null);
        if (ready == 0 && checking > 0)
            return new Verdict(get(R.string.verdict_first_round), get(R.string.verdict_first_round_detail), coverage, UiGlyph.Kind.CHECKING, null);
        if (report.guardCoverage.completed == 0)
            return new Verdict(get(R.string.verdict_no_result), get(R.string.verdict_no_result_detail), coverage, UiGlyph.Kind.LIMITED, null);
        return new Verdict(get(checking > 0 ? R.string.verdict_partial_clear : R.string.verdict_clear),
                get(R.string.verdict_clear_detail), coverage, UiGlyph.Kind.CLEAR, null);
    }

    /** Printed under every headline of a running session, so a result is never read without its scope. */
    String coverageSentence(UiReport report) {
        if (!report.guardPresent) return get(R.string.coverage_guard_missing);
        String text = get(R.string.coverage_checks, coverage(report.guardCoverage));
        int checking = report.groupsWith(UiReport.Status.CHECKING);
        int lost = report.groups.size() - checking - report.groupsWith(UiReport.Status.READY);
        if (checking > 0) text += get(R.string.coverage_groups_checking, checking);
        if (lost > 0) text += get(R.string.coverage_groups_lost, lost);
        return text;
    }

    String coverage(UiReport.Coverage value) {
        String text = get(R.string.coverage_counts, value.completed, value.limited, value.unsupported, value.failed);
        return value.checking > 0 ? text + get(R.string.coverage_checking, value.checking) : text;
    }

    // ---- States ------------------------------------------------------------------------------------------------

    String state(UiReport.State state) {
        switch (state) {
            case HIT: return get(R.string.state_hit);
            case CLEAR: return get(R.string.state_clear);
            case OBSERVED: return get(R.string.state_observed);
            case LIMITED: return get(R.string.state_limited);
            case UNSUPPORTED: return get(R.string.state_unsupported);
            case CHECKING: return get(R.string.state_checking);
            default: return get(R.string.state_error);
        }
    }

    /** "命中 · 可疑" for hits, otherwise the state alone: severity means nothing without a hit. */
    String state(UiReport.Check check) {
        return check.state == UiReport.State.HIT ? get(R.string.pair_dot, state(check.state), level(check.level)) : state(check.state);
    }

    String stateMeaning(UiReport.State state) {
        switch (state) {
            case HIT: return get(R.string.state_hit_meaning);
            case CLEAR: return get(R.string.state_clear_meaning);
            case OBSERVED: return get(R.string.state_observed_meaning);
            case LIMITED: return get(R.string.state_limited_meaning);
            case UNSUPPORTED: return get(R.string.state_unsupported_meaning);
            default: return get(R.string.state_error_meaning);
        }
    }

    String level(UiReport.Level level) {
        return get(level == UiReport.Level.HIGH ? R.string.level_high : level == UiReport.Level.MEDIUM ? R.string.level_medium
                : level == UiReport.Level.LOW ? R.string.level_low : R.string.level_info);
    }

    /** null for a group with a current result. */
    String groupProblem(UiReport.Group group) {
        switch (group.status) {
            case READY: return null;
            case CHECKING: return get(R.string.group_checking);
            case STALE: return get(R.string.group_stale);
            case CANCELLED: return get(R.string.group_cancelled);
            default: return get(R.string.group_failed);
        }
    }

    String groupProblemDetail(UiReport.Group group) {
        switch (group.status) {
            case CHECKING: return get(R.string.group_checking_detail);
            case STALE: return get(R.string.group_stale_detail);
            case CANCELLED: return get(R.string.group_cancelled_detail);
            default: return group.failure.isEmpty() ? get(R.string.group_failed_detail) : get(R.string.group_failed_reason, group.failure);
        }
    }

    // ---- Findings ----------------------------------------------------------------------------------------------

    String findingTitle(UiReport report, UiReport.Finding finding) {
        switch (finding.signal) {
            case OVERLAY: return get(R.string.overlay_cheat);
            case ENVIRONMENT: return get(R.string.environment_anomaly);
            case GUARD: return finding.check.title;
            case PROCESS_RISK: return get(R.string.finding_process_risk, processName(finding.subjects.get(0)));
            case LIFECYCLE: return get(R.string.gpu_overlay_confirmed);
            case GPU_FREQUENCY:
                JSONObject result = report.global("slotFrequency");
                return get(R.string.gpu_frequency_warning, result == null ? 0 : result.optDouble("peakFps", 0));
            case CGROUP: return get(R.string.finding_cgroup, finding.subjects.size());
            case ROOT_WATCH: return get(R.string.finding_root_watch, finding.subjects.size());
            case PROCESS_CLUE: return get(R.string.finding_process_clue, finding.subjects.size());
            default: return get(R.string.finding_lifecycle_ambiguous);
        }
    }

    String findingBody(UiReport report, UiReport.Finding finding) {
        switch (finding.signal) {
            case OVERLAY: return overlayNames(report.section("overlay"), 3);
            case ENVIRONMENT: return environment(report.json);
            case GUARD: return finding.check.summary;
            case PROCESS_RISK: return reason(finding.subjects.get(0));
            case LIFECYCLE:
                JSONObject subject = finding.subjects.get(0);
                return "EXIT".equals(subject.optString("kind"))
                        ? get(R.string.lifecycle_exit_match, subject.optInt("pid"), slots(subject))
                        : get(R.string.lifecycle_onset_match, processName(subject), subject.optInt("pid"), slots(subject.optJSONObject("cpuGpuLifecycle")));
            case GPU_FREQUENCY: return get(R.string.finding_frequency_body);
            case CGROUP: return get(R.string.finding_cgroup_body, pids(finding.subjects));
            case ROOT_WATCH: return get(R.string.finding_root_watch_body, pids(finding.subjects));
            case PROCESS_CLUE: return get(R.string.finding_process_clue_body, pids(finding.subjects));
            default:
                List<String> lines = new ArrayList<>();
                for (JSONObject signal : finding.subjects) {
                    String line = get(R.string.lifecycle_exit_ambiguous, signal.optInt("pid"));
                    String reason = signal.optString("reason").trim();
                    lines.add(reason.isEmpty() ? line : get(R.string.pair_colon, line, reason));
                }
                return String.join("\n", lines);
        }
    }

    String findingSource(UiReport.Finding finding) {
        switch (finding.signal) {
            case OVERLAY: return get(R.string.source_layers);
            case ENVIRONMENT: return get(R.string.source_environment);
            case GUARD: return finding.check.group.title;
            case GPU_FREQUENCY: return get(R.string.source_gpu);
            case LIFECYCLE: case LIFECYCLE_AMBIGUOUS: return get(R.string.source_lifecycle);
            default: return get(R.string.source_process);
        }
    }

    private String pids(List<JSONObject> rows) {
        List<String> values = new ArrayList<>();
        for (int i = 0; i < Math.min(6, rows.size()); i++) values.add(Integer.toString(rows.get(i).optInt("pid")));
        String text = String.join(get(R.string.list_and), values);
        return rows.size() > 6 ? get(R.string.list_more, text, rows.size()) : text;
    }

    String environment(JSONObject report) {
        List<Integer> missing = new ArrayList<>(), kernel = new ArrayList<>();
        JSONArray checks = report == null ? null : report.optJSONArray("environmentChecks");
        for (int i = 0; checks != null && i < checks.length(); i++) {
            JSONObject check = checks.optJSONObject(i);
            if (check == null || !"ANOMALY".equals(check.optString("status"))) continue;
            List<Integer> target = "avc_kernel_userspace".equals(check.optString("type")) ? kernel : missing;
            int pid = check.optInt("pid", -1);
            if (pid > 0 && !target.contains(pid)) target.add(pid);
        }
        List<String> lines = new ArrayList<>();
        if (!kernel.isEmpty()) lines.add(get(R.string.environment_kernel_domain_summary, join(kernel)));
        if (!missing.isEmpty()) lines.add(get(R.string.environment_conflict_summary, join(missing)));
        return lines.isEmpty() ? get(R.string.environment_see_evidence) : String.join("\n", lines);
    }

    private String join(List<Integer> values) {
        Collections.sort(values);
        List<String> words = new ArrayList<>();
        for (int value : values) words.add(Integer.toString(value));
        return String.join(get(R.string.list_and), words);
    }

    // ---- Channels ----------------------------------------------------------------------------------------------

    String overlayNames(JSONObject overlay, int limit) {
        JSONArray suspects = overlay == null ? null : overlay.optJSONArray("suspects");
        List<String> names = new ArrayList<>();
        for (int i = 0; suspects != null && i < suspects.length() && names.size() < limit; i++) {
            JSONObject row = suspects.optJSONObject(i);
            if (row != null) names.add(layerName(row.optString("name")));
        }
        if (suspects != null && suspects.length() > names.size()) names.add(get(R.string.overlay_more, suspects.length() - names.size()));
        return names.isEmpty() ? get(R.string.overlay_no_name) : String.join("\n", names);
    }

    /** Names come from other software: control and invisible characters are made visible before display. */
    static String layerName(String name) {
        String safe = name.replaceAll("[\\p{Cntrl}\\p{Cf}]", "\uFFFD");
        return safe.length() > 180 ? safe.substring(0, 180) + "…" : safe;
    }

    /** State of the layer channel outside an alarm; the alarm itself is a finding. */
    String overlayState(UiReport report) {
        if (report.phase == UiReport.Phase.IDLE || report.phase == UiReport.Phase.FAILED) return get(R.string.channel_not_started);
        JSONObject overlay = report.section("overlay");
        if (overlay == null) return get(report.phase == UiReport.Phase.MALFORMED ? R.string.channel_no_data : R.string.channel_probing);
        if (overlay.optBoolean("suspected")) return get(R.string.overlay_suspected_count, Math.max(1, overlay.optInt("suspiciousCount",
                overlay.optJSONArray("suspects") == null ? 1 : overlay.optJSONArray("suspects").length())));
        if (overlay.optInt("availableRoutes") > 0) return get(R.string.overlay_none);
        return get(hasStatus(overlay.optJSONArray("routes"), "CHECKING") ? R.string.channel_probing : R.string.overlay_no_data);
    }

    static boolean hasStatus(JSONArray routes, String status) {
        for (int i = 0; routes != null && i < routes.length(); i++) {
            JSONObject route = routes.optJSONObject(i);
            if (route != null && status.equals(route.optString("status"))) return true;
        }
        return false;
    }

    /** Always says that the activity belongs to no PID. */
    String globalGpu(UiReport report) {
        if (report.phase == UiReport.Phase.IDLE || report.phase == UiReport.Phase.FAILED) return get(R.string.channel_not_started);
        if (!report.hasSample()) return get(R.string.global_gpu_waiting);
        JSONObject global = report.section("globalGpu");
        if (global == null || !global.optBoolean("supported")) return get(R.string.global_gpu_unknown);
        if (!global.optBoolean("sampled")) return get(R.string.global_gpu_baseline);
        return get(global.optBoolean("active") ? R.string.global_gpu_active : R.string.global_gpu_quiet);
    }

    String frequency(UiReport report, boolean warning) {
        if (!report.hasSample()) return get(report.phase == UiReport.Phase.IDLE || report.phase == UiReport.Phase.FAILED
                ? R.string.channel_not_started : R.string.channel_waiting);
        JSONObject result = report.global("slotFrequency");
        if (warning) return get(R.string.gpu_frequency_warning, result.optDouble("peakFps"));
        if (result == null) return get(R.string.frequency_unavailable);
        if ("complete".equals(result.optString("status")) && !result.optBoolean("alert")) return get(R.string.frequency_quiet);
        return get("sampling".equals(result.optString("reason")) ? R.string.channel_sampling : R.string.frequency_unavailable);
    }

    String execState(UiReport report) {
        if (!report.hasSample()) return get(report.phase == UiReport.Phase.IDLE || report.phase == UiReport.Phase.FAILED
                ? R.string.channel_not_started : R.string.channel_waiting);
        JSONObject result = report.global("execMulti");
        if (result == null) return get(R.string.channel_waiting);
        int observed = observedSlots(result);
        if (observed > 0) return get(R.string.exec_observed, observed, seconds(result.optLong("ageMs")));
        String reason = result.optString("reason");
        return get(result.optBoolean("sampling") ? R.string.channel_sampling
                : "no_active_external_slots".equals(reason) ? R.string.exec_no_slots
                : "waiting_self_filter".equals(reason) ? R.string.exec_waiting_filter
                : "complete".equals(result.optString("status")) ? R.string.exec_no_samples : R.string.channel_unavailable);
    }

    /** First slots with completed samples; empty without a usable result. */
    String execRows(UiReport report, int limit) {
        JSONObject result = report.global("execMulti");
        JSONArray rows = result == null ? null : result.optJSONArray("slots");
        List<String> lines = new ArrayList<>();
        for (int i = 0; rows != null && i < rows.length() && lines.size() < limit; i++) {
            JSONObject row = rows.optJSONObject(i);
            if (row != null && row.optBoolean("eligible") && row.optInt("measuredSamples") > 0) lines.add(execRow(row));
        }
        int rest = result == null ? 0 : observedSlots(result) - lines.size();
        if (rest > 0) lines.add(get(R.string.exec_more, rest));
        return String.join("\n", lines);
    }

    String execRow(JSONObject row) {
        String mean = row.isNull("meanWaitUs") ? "—" : String.format(Locale.US, "%.1f μs", row.optDouble("meanWaitUs"));
        return get(R.string.exec_row, row.optInt("slot"), row.optInt("measuredSamples"), mean);
    }

    private static int observedSlots(JSONObject result) {
        JSONArray rows = result.optJSONArray("slots");
        int count = 0;
        for (int i = 0; rows != null && i < rows.length(); i++) {
            JSONObject row = rows.optJSONObject(i);
            if (row != null && row.optBoolean("eligible") && row.optInt("measuredSamples") > 0) count++;
        }
        return count;
    }

    String oemState(UiReport report) {
        if (report.phase == UiReport.Phase.IDLE || report.phase == UiReport.Phase.FAILED) return get(R.string.channel_not_started);
        JSONObject oem = report.section("oemProcesses");
        JSONArray routes = oem == null ? null : oem.optJSONArray("routes");
        if (routes == null) return get(report.phase == UiReport.Phase.MALFORMED ? R.string.channel_no_data : R.string.channel_probing);
        int available = 0, checking = 0, known = 0, reported = 0, unknown = 0;
        for (int i = 0; i < routes.length(); i++) {
            JSONObject route = routes.optJSONObject(i);
            if (route == null) continue;
            if (route.optBoolean("available")) available++;
            if ("CHECKING".equals(route.optString("status"))) checking++;
        }
        JSONArray rows = report.json.optJSONArray("processes");
        for (int i = 0; rows != null && i < rows.length(); i++) {
            JSONObject row = rows.optJSONObject(i);
            if (row == null) continue;
            if (row.optInt("uid", -1) >= 0) known++;
            else if (row.optInt("reportedUid", -1) >= 0 && !row.optBoolean("reportedUidConflict")) reported++;
            else unknown++;
        }
        String text = get(R.string.oem_routes, available, routes.length());
        if (checking > 0) text += get(R.string.oem_checking, checking);
        return text + "\n" + get(R.string.oem_uids, known, reported, unknown);
    }

    String overlayRoute(String route) {
        return get("oplus".equals(route) ? R.string.route_oplus : "nubia".equals(route) ? R.string.route_nubia : R.string.route_zui);
    }

    String oemRoute(String route) {
        switch (route) {
            case "miui_cpu": return get(R.string.route_miui_cpu);
            case "miui_memory": return get(R.string.route_miui_memory);
            case "oplus_cpu": return get(R.string.route_oplus_cpu);
            case "mindsync": return get(R.string.route_mindsync);
            case "vivo_rms": return get(R.string.route_vivo);
            default: return route;
        }
    }

    String routeStatus(String status, boolean layers) {
        switch (status) {
            case "AVAILABLE": case "OK": return get(layers ? R.string.route_names_ready : R.string.route_ready);
            case "PARTIAL": return get(R.string.route_partial);
            case "NO_DATA": case "EMPTY": return get(layers ? R.string.route_no_names : R.string.route_empty);
            case "CHECKING": case "WAITING": return get(R.string.channel_probing);
            case "UNSUPPORTED": case "UNSUPPORTED_PROTOCOL": return get(R.string.route_unsupported);
            case "BLOCKED": case "DENIED": return get(R.string.route_blocked);
            case "TIMEOUT": return get(R.string.route_timeout);
            case "STALE": return get(R.string.route_stale);
            case "CANCELLED": return get(R.string.route_cancelled);
            case "COOLDOWN": return get(R.string.route_cooldown);
            case "NO_CANDIDATES": return get(R.string.route_no_candidates);
            default: return get(R.string.route_invalid, status);
        }
    }

    // ---- Processes ---------------------------------------------------------------------------------------------

    String processName(JSONObject row) {
        String name = row.optString("name", "").trim();
        return name.isEmpty() ? "PID " + row.optInt("pid") : name;
    }

    /** Native effective UID first; an OEM value is always labelled, and conflicting sources stay unknown. */
    static String uid(JSONObject row) {
        int uid = row.optInt("uid", -1);
        if (uid >= 0) return "UID " + uid;
        if (row.optBoolean("reportedUidConflict")) return "UID 未知（来源冲突）";
        int reported = row.optInt("reportedUid", -1);
        return reported >= 0 ? "UID " + reported + "（厂商）" : "UID 未知";
    }

    static String cpu(double value) {
        if (value < 0 || !Double.isFinite(value)) return "—";
        return value > 0 && value < 0.1 ? "<0.1%" : String.format(Locale.US, "%.1f%%", value);
    }

    String risk(String risk) {
        switch (risk) {
            case "MONITORING": return get(R.string.risk_monitoring);
            case "HIGH": return get(R.string.risk_high);
            case "SUSPECT": return get(R.string.risk_suspect);
            case "WATCH": return get(R.string.risk_watch);
            case "LOW": return get(R.string.risk_low);
            default: return get(R.string.risk_unknown);
        }
    }

    String background(JSONObject row) {
        String value = row.optString("background");
        return "background".equals(value) ? get(R.string.background_back) : "foreground".equals(value) ? get(R.string.background_front) : "";
    }

    String reason(JSONObject row) {
        if ("avc_root_domain_cpu_global_memstore".equals(row.optString("riskBasis"))) return get(R.string.reason_avc_root);
        if (row.optBoolean("cgroupAnomaly") && !UiReport.rootCandidate(row)) return get(R.string.cgroup_anomaly_description);
        String reason = row.optString("reason").replace("按进程 GPU 归属未确认。", "").trim();
        return reason.isEmpty() ? get(R.string.reason_waiting) : reason;
    }

    String lifecycle(JSONObject lifecycle) {
        switch (lifecycle == null ? "" : lifecycle.optString("state")) {
            case "ONSET_MATCH": return get(R.string.gpu_overlay_confirmed);
            case "AMBIGUOUS": return get(R.string.lifecycle_onset_ambiguous);
            case "PENDING": return get(R.string.lifecycle_pending);
            default: return get(R.string.lifecycle_no_evidence);
        }
    }

    String slots(JSONObject lifecycle) {
        JSONArray slots = lifecycle == null ? null : lifecycle.optJSONArray("slots");
        List<Integer> values = new ArrayList<>();
        for (int i = 0; slots != null && i < slots.length(); i++) {
            int slot = slots.optInt(i, -1);
            if (slot >= 0 && !values.contains(slot)) values.add(slot);
        }
        return values.isEmpty() ? get(R.string.slots_unknown) : join(values);
    }

    // ---- Values ------------------------------------------------------------------------------------------------

    static String epochClock(long epochMs) {
        return epochMs <= 0 ? "—" : new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date(epochMs));
    }

    /** Guard groups report SystemClock.elapsedRealtime(). */
    static String elapsedClock(long elapsedMs) { return elapsedMs <= 0 ? "—" : epochClock(BOOT_EPOCH_MS + elapsedMs); }

    String duration(long ms) { return ms < 1000 ? get(R.string.duration_ms, ms) : get(R.string.duration_s, seconds(ms)); }
    static String seconds(long ms) { return String.format(Locale.US, "%.1f", ms / 1000.0); }
    String uidNumber(int uid) { return uid < 0 ? get(R.string.unknown) : Integer.toString(uid); }

    /** Text of the measured limits of this session: the collector's own notes plus the calibration result. */
    String limits(UiReport report) {
        List<String> lines = new ArrayList<>(report.limits);
        Boolean calibrated = report.cgroupCalibrated();
        if (calibrated != null && !calibrated) lines.add(get(R.string.cgroup_check_unavailable));
        else if (report.cgroupPartial()) lines.add(get(R.string.cgroup_check_partial));
        return String.join("\n", lines);
    }
}
