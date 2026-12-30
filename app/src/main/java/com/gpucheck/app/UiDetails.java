package com.gpucheck.app;

import android.text.SpannableString;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Builds the evidence sheets. Each sheet is a snapshot of the report that was on screen when it was opened. */
final class UiDetails {
    private final UiText words;
    private final UiTheme theme;

    UiDetails(UiText words, UiTheme theme) { this.words = words; this.theme = theme; }

    private String s(int id, Object... values) { return words.get(id, values); }
    private String source(String value) { return value.isEmpty() || "unknown".equals(value) ? s(R.string.unknown) : value; }

    private String snapshot(UiReport report, String scope) {
        return report.timestampMs > 0 ? s(R.string.sheet_snapshot, scope, UiText.epochClock(report.timestampMs)) : scope;
    }

    EvidenceSheet.Content finding(UiReport report, UiReport.Finding finding) {
        switch (finding.signal) {
            case OVERLAY: return overlay(report);
            case ENVIRONMENT: return environment(report);
            case GUARD: return check(finding.check);
            case GPU_FREQUENCY: return frequency(report);
            case LIFECYCLE:
                JSONObject subject = finding.subjects.get(0);
                return "EXIT".equals(subject.optString("kind")) ? signals(report, finding) : process(report, subject);
            case LIFECYCLE_AMBIGUOUS: return signals(report, finding);
            default:
                return finding.subjects.size() == 1 ? process(report, finding.subjects.get(0)) : processes(report, finding);
        }
    }

    // ---- Guard -------------------------------------------------------------------------------------------------

    EvidenceSheet.Content check(UiReport.Check check) {
        UiReport.Group group = check.group;
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(check.title,
                s(R.string.check_subtitle, group.title, UiText.elapsedClock(group.observedAtMs)));
        EvidenceSheet.Section result = sheet.section(null)
                .pair(s(R.string.check_result), words.state(check), theme.stateColor(check.state, check.level));
        if (!check.summary.isEmpty()) result.pair(s(R.string.check_summary), check.summary);
        result.pair(s(R.string.check_meaning), words.stateMeaning(check.state));
        if (check.state == UiReport.State.HIT || !check.hits.isEmpty()) {
            EvidenceSheet.Section hits = sheet.section(s(R.string.check_hits, check.hitCount));
            for (UiReport.Hit hit : check.hits) hits.pair(hit.label, hit.detail.isEmpty() ? "—" : hit.detail);
            if (check.hitCount > check.hits.size()) hits.text(s(R.string.check_hits_more, check.hitCount - check.hits.size()));
            if (check.hits.isEmpty()) hits.text(s(R.string.check_hits_none));
        }
        if (!check.caveat.isEmpty()) sheet.section(s(R.string.check_caveat)).text(check.caveat);
        if (!check.ref.isEmpty()) sheet.section(s(R.string.check_ref)).text(check.ref);
        JSONObject evidence = check.json.optJSONObject("evidence");
        if (evidence != null && evidence.length() > 0) sheet.section(s(R.string.check_evidence)).mono(clip(evidence));
        return sheet.raw(check.json);
    }

    EvidenceSheet.Content guard(UiReport report) {
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(s(R.string.evidence_guard), snapshot(report, s(R.string.evidence_guard_scope)));
        if (!report.guardPresent) { sheet.section(null).text(s(R.string.coverage_guard_missing)); return sheet.raw(report.json); }
        for (UiReport.Group group : report.groups) {
            EvidenceSheet.Section section = sheet.section(group.title);
            String problem = words.groupProblem(group);
            if (problem != null) { section.pair(s(R.string.check_result), problem).text(words.groupProblemDetail(group)); continue; }
            section.pair(s(R.string.group_time), UiText.elapsedClock(group.observedAtMs))
                    .pair(s(R.string.group_duration), words.duration(group.durationMs))
                    .pair(s(R.string.group_coverage), words.coverage(group.coverage));
        }
        return sheet.raw(report.section("guard"));
    }

    // ---- Existing channels -------------------------------------------------------------------------------------

    EvidenceSheet.Content overlay(UiReport report) {
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(s(R.string.evidence_overlay), snapshot(report, s(R.string.evidence_overlay_scope)));
        JSONObject overlay = report.section("overlay");
        sheet.section(null).text(s(R.string.overlay_explanation));
        if (overlay == null) return sheet;
        JSONArray suspects = overlay.optJSONArray("suspects");
        for (int i = 0; suspects != null && i < suspects.length(); i++) {
            JSONObject row = suspects.optJSONObject(i);
            if (row == null) continue;
            EvidenceSheet.Section section = sheet.section(i == 0 ? s(R.string.overlay_suspects, suspects.length()) : null);
            section.pair(s(R.string.overlay_name), UiText.layerName(row.optString("name")), theme.danger)
                    .pair(s(R.string.overlay_reason), row.optString("reason"));
            section.pair(s(R.string.overlay_owner), row.isNull("ownerPid") ? s(R.string.overlay_owner_unknown)
                    : s(R.string.overlay_owner_value, row.optInt("ownerPid"), row.optInt("ownerUid")));
        }
        EvidenceSheet.Section routes = sheet.section(s(R.string.overlay_routes));
        JSONArray rows = overlay.optJSONArray("routes");
        for (int i = 0; rows != null && i < rows.length(); i++) {
            JSONObject route = rows.optJSONObject(i);
            if (route == null) continue;
            String error = route.optString("error").trim();
            String status = words.routeStatus(route.optString("status"), true);
            routes.pair(words.overlayRoute(route.optString("route")), error.isEmpty() ? status : status + "\n" + error);
        }
        return sheet.raw(overlay);
    }

    EvidenceSheet.Content environment(UiReport report) {
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(s(R.string.evidence_environment), snapshot(report, s(R.string.evidence_environment_scope)));
        boolean anomaly = report.json != null && report.json.optBoolean("environmentAnomaly");
        EvidenceSheet.Section result = sheet.section(null);
        if (anomaly) result.text(s(R.string.environment_anomaly), theme.danger).text(words.environment(report.json));
        else result.text(s(R.string.environment_none));
        result.text(s(R.string.environment_explanation));
        if (report.json == null) return sheet;
        JSONObject raw = new JSONObject();
        try {
            for (String key : new String[]{"environmentAnomaly", "environmentCheckCoverage", "environmentCheckCondition",
                    "environmentChecks", "futexPi", "kernelThreadExcludedCount", "kernelDomainMismatchCount"})
                if (report.json.has(key)) raw.put(key, report.json.get(key));
        } catch (JSONException impossible) { throw new IllegalStateException(impossible); }
        return sheet.raw(raw);
    }

    EvidenceSheet.Content global(UiReport report) {
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(s(R.string.evidence_global), snapshot(report, s(R.string.evidence_global_scope)));
        JSONObject global = report.section("globalGpu");
        EvidenceSheet.Section result = sheet.section(null).text(words.globalGpu(report)).text(s(R.string.global_gpu_explanation));
        if (global == null) return sheet;
        if (global.has("observedSlots")) result.pair(s(R.string.global_gpu_observed), Integer.toString(global.optInt("observedSlots")));
        if (global.has("advancedSlots")) result.pair(s(R.string.global_gpu_advanced), Integer.toString(global.optInt("advancedSlots")));
        sheet.section(s(R.string.high_frequency_title)).text(s(R.string.high_frequency_explanation,
                (int) GpuHighFrequency.MIN_RATE_PER_SECOND, GpuHighFrequency.MIN_DURATION_MS / 1000));
        return sheet.raw(global);
    }

    EvidenceSheet.Content frequency(UiReport report) {
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(s(R.string.gpu_frequency_title), snapshot(report, s(R.string.gpu_frequency_scope)));
        JSONObject result = report.global("slotFrequency");
        sheet.section(null).text(s(R.string.gpu_frequency_explanation));
        JSONArray rows = result == null ? null : result.optJSONArray("slots");
        EvidenceSheet.Section slots = sheet.section(s(R.string.gpu_frequency_slots));
        for (int i = 0; rows != null && i < rows.length(); i++) {
            JSONObject row = rows.optJSONObject(i);
            if (row == null || !row.optBoolean("eligible") || !row.optBoolean("alert")) continue;
            double fps = row.optDouble("observationsPerSecond", Double.NaN);
            if (Double.isFinite(fps)) slots.pair(s(R.string.slot, row.optInt("slot")),
                    s(R.string.gpu_frequency_slot, fps, UiText.seconds(row.optLong("stableForMs"))), theme.danger);
        }
        if (slots.items.isEmpty()) slots.text(s(R.string.gpu_frequency_no_slots));
        return result == null ? sheet : sheet.raw(result);
    }

    EvidenceSheet.Content exec(UiReport report) {
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(s(R.string.evidence_exec), snapshot(report, s(R.string.evidence_exec_scope)));
        JSONObject result = report.global("execMulti");
        EvidenceSheet.Section head = sheet.section(null).text(words.execState(report)).text(s(R.string.exec_explanation));
        if (result == null) return sheet;
        head.pair(s(R.string.exec_candidates), result.optInt("candidateCount")
                + (result.optBoolean("selectionTruncated") ? s(R.string.exec_rotating) : ""));
        if (result.optInt("activeOutsideRange") > 0) head.pair(s(R.string.exec_outside), Integer.toString(result.optInt("activeOutsideRange")));
        JSONArray rows = result.optJSONArray("slots");
        for (int i = 0; rows != null && i < rows.length(); i++) {
            JSONObject row = rows.optJSONObject(i);
            if (row == null) continue;
            EvidenceSheet.Section slot = sheet.section(s(R.string.slot, row.optInt("slot")));
            if (!row.optBoolean("eligible")) { slot.text(s(R.string.exec_excluded)); continue; }
            slot.text(words.execRow(row))
                    .pair(s(R.string.exec_samples), s(R.string.exec_samples_value, row.optInt("completedSamples"),
                            row.optInt("timedOutSamples"), row.optInt("unfinishedSamples")));
            if (!row.isNull("minWaitUs")) slot.pair(s(R.string.exec_range), row.optInt("minWaitUs") + "–" + row.optInt("maxWaitUs") + " μs");
            slot.pair(s(R.string.exec_rate), s(R.string.exec_rate_value, row.optDouble("observationsPerSecond", 0)));
        }
        return sheet.raw(result);
    }

    EvidenceSheet.Content oem(UiReport report) {
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(s(R.string.evidence_oem), snapshot(report, s(R.string.evidence_oem_scope)));
        JSONObject oem = report.section("oemProcesses");
        sheet.section(null).text(words.oemState(report)).text(s(R.string.oem_explanation));
        JSONArray routes = oem == null ? null : oem.optJSONArray("routes");
        for (int i = 0; routes != null && i < routes.length(); i++) {
            JSONObject route = routes.optJSONObject(i);
            if (route == null) continue;
            JSONArray rows = route.optJSONArray("rows");
            EvidenceSheet.Section section = sheet.section(words.oemRoute(route.optString("route")))
                    .pair(s(R.string.check_result), words.routeStatus(route.optString("status"), false))
                    .pair(s(R.string.oem_rows), Integer.toString(rows == null ? 0 : rows.length()));
            if (route.has("candidateCount")) section.pair(s(R.string.oem_candidates), Integer.toString(route.optInt("candidateCount")));
            if (route.has("candidateBatchCount")) section.pair(s(R.string.oem_batch), Integer.toString(route.optInt("candidateBatchCount")));
            int queried = route.optInt("candidatesQueried", route.optInt("queriedCandidates", -1));
            if (queried >= 0) section.pair(s(R.string.oem_queried), Integer.toString(queried));
            String detail = route.optString("detail").trim();
            if (!detail.isEmpty()) section.pair(s(R.string.oem_detail), detail);
        }
        sheet.section(s(R.string.oem_rules_title)).text(s(R.string.oem_rules));
        return oem == null ? sheet : sheet.raw(oem);
    }

    EvidenceSheet.Content session(UiReport report) {
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(s(R.string.evidence_session), snapshot(report, s(R.string.evidence_session_scope)));
        sheet.section(null).text(s(R.string.session_explanation));
        JSONObject json = report.json;
        if (json == null) return sheet;
        EvidenceSheet.Section facts = sheet.section(s(R.string.session_facts));
        fact(facts, R.string.session_app, json, "appVersion");
        fact(facts, R.string.session_device, json, "deviceModel");
        fact(facts, R.string.session_android, json, "androidVersion");
        fact(facts, R.string.session_sample, json, "sampleIndex");
        fact(facts, R.string.session_collection, json, "collectionMs");
        fact(facts, R.string.session_collector, json, "collectorPid");
        fact(facts, R.string.session_avc, json, "avcStatus");
        fact(facts, R.string.session_rule, json, "rule");
        String limits = words.limits(report);
        if (!limits.isEmpty()) sheet.section(s(R.string.session_limits)).text(limits);
        return sheet.raw(json);
    }

    private void fact(EvidenceSheet.Section section, int label, JSONObject json, String key) {
        if (!json.isNull(key) && !json.optString(key).isEmpty()) section.pair(s(label), json.optString(key));
    }

    private EvidenceSheet.Content signals(UiReport report, UiReport.Finding finding) {
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(s(R.string.evidence_lifecycle), snapshot(report, s(R.string.evidence_lifecycle_scope)));
        sheet.section(null).text(highlight(words.findingBody(report, finding))).text(s(R.string.lifecycle_indirect));
        for (JSONObject signal : finding.subjects) lifecycle(sheet.section("PID " + signal.optInt("pid")), signal, signal.optInt("pid"));
        return sheet.raw(new JSONArray(finding.subjects));
    }

    private EvidenceSheet.Content processes(UiReport report, UiReport.Finding finding) {
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(words.findingTitle(report, finding), snapshot(report, s(R.string.source_process)));
        sheet.section(null).text(words.findingBody(report, finding));
        for (JSONObject row : finding.subjects) {
            EvidenceSheet.Section section = sheet.section(words.processName(row))
                    .pair("PID", Integer.toString(row.optInt("pid"))).pair("UID", UiText.uid(row))
                    .pair("CPU", UiText.cpu(UiReport.cpu(row))).pair(s(R.string.process_risk), words.risk(row.optString("risk")));
            section.pair(s(R.string.process_reason), words.reason(row));
        }
        return sheet.raw(new JSONArray(finding.subjects));
    }

    // ---- One process -------------------------------------------------------------------------------------------

    EvidenceSheet.Content process(UiReport report, JSONObject p) {
        EvidenceSheet.Content sheet = new EvidenceSheet.Content(words.processName(p), snapshot(report, s(R.string.process_subtitle, p.optInt("pid"))));
        String risk = p.optString("risk");
        EvidenceSheet.Section result = sheet.section(null).pair(s(R.string.process_risk), words.risk(risk),
                "HIGH".equals(risk) ? theme.danger : "WATCH".equals(risk) || "SUSPECT".equals(risk) ? theme.warning : theme.ink);
        if (!p.optString("reason").trim().isEmpty()) result.pair(s(R.string.process_reason), p.optString("reason").trim());
        if (p.has("riskBasis")) result.pair(s(R.string.process_basis), p.optString("riskBasis"));
        if (p.has("riskConfidence")) result.pair(s(R.string.process_confidence),
                "heuristic".equals(p.optString("riskConfidence")) ? s(R.string.process_heuristic) : p.optString("riskConfidence"));
        if (p.optBoolean("kernelDomainMismatch")) result.text(s(R.string.process_kernel_mismatch), theme.danger);

        EvidenceSheet.Section identity = sheet.section(s(R.string.process_identity)).pair("PID", Integer.toString(p.optInt("pid")));
        int uid = p.optInt("uid", -1), reportedUid = p.optInt("reportedUid", -1);
        identity.pair(s(R.string.process_uid), s(R.string.value_source, words.uidNumber(uid), source(p.optString("uidSource"))));
        if (reportedUid >= 0) identity.pair(s(R.string.process_oem_uid),
                s(R.string.value_source, Integer.toString(reportedUid), source(p.optString("reportedUidSource"))));
        if (p.optBoolean("reportedUidConflict")) identity.text(s(R.string.process_uid_conflict));
        if (p.optInt("reportedPpid", -1) >= 0) identity.pair(s(R.string.process_oem_ppid), Integer.toString(p.optInt("reportedPpid")));
        if (p.optBoolean("reportedPpidConflict")) identity.text(s(R.string.process_ppid_conflict));
        if (uid == 0) identity.pair(s(R.string.process_root_basis), s(R.string.process_uid_zero));
        else if (uid < 0 && UiReport.rootCandidate(p)) identity.pair(s(R.string.process_root_basis), s(R.string.process_avc_root, avcDomain(p)));
        if (p.has("identityVerified")) identity.pair(s(R.string.process_continuity), s(R.string.value_source,
                s(p.optBoolean("identityVerified") ? R.string.verified : R.string.not_verified), source(p.optString("identitySource"))));
        String threadType = p.optString("threadType", KernelThreadPolicy.UNKNOWN);
        identity.pair(s(R.string.process_thread), s(KernelThreadPolicy.USER.equals(threadType) ? R.string.thread_user
                : KernelThreadPolicy.KERNEL.equals(threadType) ? R.string.thread_kernel : R.string.unknown));
        identity.pair(s(R.string.process_exe), unreadable(p.optString("exe")));
        identity.pair(s(R.string.process_cmdline), unreadable(p.optString("cmdline")));
        identity.pair(s(R.string.process_start), p.optLong("startTimeTicks", 0) <= 0 ? s(R.string.unreadable) : p.optLong("startTimeTicks") + " ticks");

        boolean metadata = p.optBoolean("metadataAccessible", true);
        EvidenceSheet.Section load = sheet.section(s(R.string.process_load))
                .pair(s(R.string.process_cpu), UiText.cpu(UiReport.cpu(p)))
                .pair(s(R.string.process_consecutive), s(R.string.times, p.optInt("consecutiveHigh")))
                .pair(s(R.string.process_cpu_source), p.optString("cpuSource", s(R.string.unknown)))
                .pair(s(R.string.process_rss), !metadata || p.optLong("rssKb", -1) < 0 ? s(R.string.unknown)
                        : String.format(Locale.US, "%.1f MiB", p.optLong("rssKb") / 1024.0))
                .pair(s(R.string.process_threads), !metadata || p.optInt("threads", -1) < 0 ? s(R.string.unknown) : Integer.toString(p.optInt("threads")));
        String background = words.background(p);
        if (!background.isEmpty()) load.pair(s(R.string.process_background), background + suffix(p.optString("backgroundReason")));

        EvidenceSheet.Section avc = sheet.section(s(R.string.process_avc)).pair(s(R.string.process_avc_context),
                p.optString("avcTargetContext").isEmpty() ? s(R.string.unknown) : p.optString("avcTargetContext"),
                p.optBoolean("kernelDomainMismatch") ? theme.danger : theme.ink);
        JSONArray denials = p.optJSONArray("avcEvidence");
        if (denials != null) for (int i = 0; i < denials.length(); i++) avc.mono(denials.optString(i));
        else if (!p.optString("avcEvidence").isEmpty()) avc.mono(p.optString("avcEvidence"));

        EvidenceSheet.Section gpu = sheet.section(s(R.string.process_gpu))
                .pair(s(R.string.process_gpu_scope), "global_unattributed".equals(p.optString("gpuAttribution"))
                        ? s(R.string.process_gpu_unattributed) : p.optString("gpuAttribution", s(R.string.unknown)))
                .pair(s(R.string.process_gpu_handle), s(p.optBoolean("gpuDeviceOpen") ? R.string.found : R.string.not_confirmed))
                .pair(s(R.string.process_gpu_activity), s(p.optBoolean("gpuActive") ? R.string.gpu_counter_moved
                        : p.optBoolean("gpuCountersAvailable") ? R.string.gpu_counter_quiet : R.string.gpu_counter_unknown))
                .pair(s(R.string.process_gpu_scan), s(!p.has("gpuScanComplete") ? R.string.unknown
                        : p.optBoolean("gpuScanComplete") ? R.string.scan_complete : R.string.scan_incomplete));
        JSONArray evidence = p.optJSONArray("gpuEvidence");
        for (int i = 0; evidence != null && i < evidence.length(); i++) gpu.mono(evidence.optString(i));

        JSONObject lifecycle = p.optJSONObject("cpuGpuLifecycle");
        EvidenceSheet.Section timing = sheet.section(s(R.string.evidence_lifecycle)).text(highlight(words.lifecycle(lifecycle)));
        if (lifecycle != null) lifecycle(timing, lifecycle, p.optInt("pid"));
        timing.text(s(R.string.lifecycle_indirect));

        cgroup(sheet, report, p);
        if (p.has("oemEvidence")) sheet.section(s(R.string.process_oem)).mono(String.valueOf(p.opt("oemEvidence")));
        JSONObject threadCheck = p.optJSONObject("threadTypeCheck");
        if (threadCheck != null) sheet.section(s(R.string.process_thread_check)).mono(threadCheck.toString());
        JSONArray errors = p.optJSONArray("errors");
        if (errors != null && errors.length() > 0) {
            EvidenceSheet.Section limits = sheet.section(s(R.string.process_limits));
            for (int i = 0; i < errors.length(); i++) limits.text(errors.optString(i));
        }
        return sheet.raw(p);
    }

    private void lifecycle(EvidenceSheet.Section section, JSONObject value, int pid) {
        section.pair("PID", Integer.toString(value.optInt("pid", pid)))
                .pair(s(R.string.lifecycle_slots), words.slots(value));
        if (!value.optString("identityToken").isEmpty()) section.pair(s(R.string.lifecycle_identity), value.optString("identityToken"));
        if (value.has("observedMonotonicNs")) section.pair(s(R.string.lifecycle_observed), Long.toString(value.optLong("observedMonotonicNs")));
        if (!value.optString("reason").isEmpty()) section.pair(s(R.string.lifecycle_reason), value.optString("reason"));
    }

    private void cgroup(EvidenceSheet.Content sheet, UiReport report, JSONObject p) {
        JSONObject check = p.optJSONObject("cgroupCheck"), watch = p.optJSONObject("cgroupWatch");
        if (check == null && watch == null) return;
        String state = check == null ? "" : check.optString("state");
        EvidenceSheet.Section section = sheet.section(s(R.string.cgroup_title)).pair(s(R.string.check_result), s(
                p.optBoolean("cgroupAnomaly") ? R.string.cgroup_anomaly_monitoring : "PRESENT".equals(state) ? R.string.cgroup_present
                        : "EXITED".equals(state) ? R.string.cgroup_exited
                        : watch != null && "PENDING".equals(watch.optString("status")) ? R.string.cgroup_pending : R.string.cgroup_no_evidence),
                p.optBoolean("cgroupAnomaly") ? theme.warning : theme.ink);
        if (watch != null) {
            section.pair(s(R.string.cgroup_consecutive), s(R.string.cgroup_consecutive_value, watch.optInt("consecutive"), watch.optInt("required", 3)));
            if (!watch.optString("reason").isEmpty()) section.pair(s(R.string.cgroup_watch_reason), watch.optString("reason"));
        }
        if (check != null) {
            flag(section, R.string.cgroup_proc_present, check, "procPresent");
            flag(section, R.string.cgroup_identity, check, "stableIdentity");
            flag(section, R.string.cgroup_non_zombie, check, "nonZombie");
            flag(section, R.string.cgroup_calibrated, check, "pathCalibrationValid");
            flag(section, R.string.cgroup_paths_complete, check, "pathCoverageComplete");
            flag(section, R.string.cgroup_uids_complete, check, "uidCoverageComplete");
            flag(section, R.string.cgroup_found, check, "pathFound");
            section.pair(s(R.string.cgroup_probed), s(R.string.cgroup_probed_value, check.optInt("testedUidCount"),
                    check.optInt("testedPathCount"), check.optInt("missingPathCount")));
            JSONObject proc = check.optJSONObject("procEvidence");
            if (proc != null) section.pair(s(R.string.cgroup_proc_evidence), s(R.string.cgroup_proc_value, "/proc/" + p.optInt("pid"),
                    proc.optString("method", s(R.string.unknown)), proc.optString("beforeErrno", s(R.string.unknown)), proc.optString("afterErrno", s(R.string.unknown)),
                    yesNo(proc, "pidfdLiveBefore"), yesNo(proc, "pidfdLiveAfter")));
            JSONArray paths = check.optJSONArray("paths");
            for (int i = 0; paths != null && i < paths.length(); i++) if (paths.optJSONObject(i) != null) section.mono(probe(paths.optJSONObject(i)));
            if (check.optBoolean("pathsTruncated")) section.text(s(R.string.cgroup_truncated));
            if (!check.optString("reason").isEmpty()) section.pair(s(R.string.cgroup_reason), check.optString("reason"));
        }
        JSONObject scan = report.cgroupScan();
        if (scan != null) {
            EvidenceSheet.Section controls = sheet.section(s(R.string.cgroup_controls));
            flag(controls, R.string.cgroup_calibrated, scan, "calibrationValid");
            if (scan.has("missingDetectionAvailable")) {
                flag(controls, R.string.cgroup_missing_detectable, scan, "missingDetectionAvailable");
                flag(controls, R.string.cgroup_fresh_coverage, scan, "freshCoverageThisSample");
            }
            JSONArray proc = scan.optJSONArray("procControls");
            for (int i = 0; proc != null && i < proc.length(); i++) if (proc.optJSONObject(i) != null) controls.mono(probe(proc.optJSONObject(i)));
            JSONArray layouts = scan.optJSONArray("layouts");
            for (int i = 0; layouts != null && i < layouts.length(); i++) {
                JSONObject layout = layouts.optJSONObject(i);
                if (layout == null) continue;
                controls.pair(layout.optString("root"), s(R.string.cgroup_layout, yesNo(layout, "active"), yesNo(layout, "calibrated"))
                        + (layout.has("usableUidCount") ? "\n" + s(R.string.cgroup_layout_coverage, layout.optInt("usableUidCount"),
                        yesNo(layout, "freshCoverageThisSample")) : ""));
                JSONArray rows = layout.optJSONArray("controls");
                for (int n = 0; rows != null && n < rows.length(); n++) if (rows.optJSONObject(n) != null) controls.mono(probe(rows.optJSONObject(n)));
            }
            JSONObject catalog = scan.optJSONObject("uidCatalog");
            if (catalog != null) {
                controls.pair(s(R.string.cgroup_catalog), s(R.string.cgroup_catalog_value, catalog.optInt("uidCount"), yesNo(catalog, "complete")));
                if (catalog.has("scanTotal")) {
                    controls.pair(s(R.string.cgroup_progress), s(R.string.cgroup_progress_value,
                            catalog.optLong("scanCompleted"), catalog.optLong("scanTotal")));
                    flag(controls, R.string.cgroup_revalidated, catalog, "validatedThisSample");
                    flag(controls, R.string.cgroup_refreshing, catalog, "refreshing");
                }
                controls.pair(s(R.string.cgroup_ranges), ranges(catalog.optJSONArray("ranges")));
                if (catalog.has("generation")) controls.pair(s(R.string.cgroup_generation), Long.toString(catalog.optLong("generation")));
                if (catalog.optLong("ageMs", -1) >= 0) controls.pair(s(R.string.cgroup_catalog_age), s(R.string.duration_ms, catalog.optLong("ageMs")));
            }
        }
        sheet.section(null).text(s(R.string.cgroup_explanation));
    }

    // ---- Formatting --------------------------------------------------------------------------------------------

    private void flag(EvidenceSheet.Section section, int label, JSONObject owner, String key) { section.pair(s(label), yesNo(owner, key)); }

    private String yesNo(JSONObject owner, String key) {
        return s(!owner.has(key) || owner.isNull(key) ? R.string.unknown : owner.optBoolean(key) ? R.string.yes : R.string.no);
    }

    private String probe(JSONObject probe) {
        List<String> parts = new ArrayList<>();
        parts.add(probe.optString("path", "—"));
        if (probe.has("returnCode")) parts.add("ret=" + probe.optInt("returnCode"));
        if (probe.has("errno")) parts.add("errno=" + probe.optInt("errno"));
        if (probe.has("result")) parts.add(probe.optString("result"));
        return String.join("  ", parts);
    }

    private String ranges(JSONArray ranges) {
        List<String> values = new ArrayList<>();
        for (int i = 0; ranges != null && i < ranges.length(); i++) {
            JSONObject range = ranges.optJSONObject(i);
            if (range == null) continue;
            String first = range.has("start") ? "start" : "first", last = range.has("end") ? "end" : "last";
            if (range.has(first) && range.has(last)) values.add(range.optLong(first) + "–" + range.optLong(last));
        }
        return values.isEmpty() ? s(R.string.unknown) : String.join(s(R.string.list_and), values);
    }

    private String avcDomain(JSONObject p) {
        String domain = p.optString("avcTargetDomain");
        if (!domain.isEmpty()) return domain;
        String[] context = p.optString("avcTargetContext").split(":");
        return context.length > 2 && !context[2].isEmpty() ? context[2] : s(R.string.unknown);
    }

    private String unreadable(String value) { return value.isEmpty() ? s(R.string.unreadable) : value; }
    private static String suffix(String value) { return value.trim().isEmpty() ? "" : "\n" + value.trim(); }

    /** The formatted sheet stays short; "raw record" always has the full object. */
    private String clip(JSONObject json) {
        String text;
        try { text = json.toString(2).replace("\\/", "/"); } catch (JSONException error) { text = json.toString(); }
        return text.length() <= 4000 ? text : text.substring(0, 4000) + "\n" + s(R.string.sheet_clipped);
    }

    CharSequence highlight(String value) {
        SpannableString result = new SpannableString(value);
        String confirmation = s(R.string.gpu_overlay_confirmed);
        for (int at = value.indexOf(confirmation); at >= 0; at = value.indexOf(confirmation, at + confirmation.length()))
            result.setSpan(new ForegroundColorSpan(theme.danger), at, at + confirmation.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        return result;
    }
}
