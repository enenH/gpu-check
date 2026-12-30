package com.gpucheck.app;

import android.view.Gravity;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.function.Function;

/** Raw channels of the current session: what was read, how, and where reading stopped. */
final class UiEvidencePage extends UiPage {
    final TextView sessionState, updated, identity, sampling, calibration;
    final TextView limits;
    private final TextView limitsTitle;
    private final LinearLayout limitsPanel;
    final UiKit.Entry overlay, global, frequency, exec, oem, environment, guard, session;

    UiEvidencePage(UiKit kit, UiText words, Host host) {
        super(kit, words, host, R.string.page_evidence);
        UiDetails details = new UiDetails(words, theme);
        LinearLayout facts = kit.panel();
        facts.setPadding(kit.dp(UiTheme.L), kit.dp(6), kit.dp(UiTheme.L), kit.dp(14));
        sessionState = fact(facts, R.string.fact_state);
        updated = fact(facts, R.string.fact_updated);
        identity = fact(facts, R.string.fact_identity);
        sampling = fact(facts, R.string.fact_sampling);
        calibration = fact(facts, R.string.fact_cgroup);
        content.addView(facts);

        limitsTitle = kit.sectionTitle(R.string.session_limits);
        UiKit.add(content, limitsTitle, kit.dp(26));
        limitsPanel = kit.panel();
        limitsPanel.setPadding(kit.dp(UiTheme.L), kit.dp(14), kit.dp(UiTheme.L), kit.dp(14));
        limits = kit.text("", UiTheme.DETAIL, theme.warning);
        limits.setTextIsSelectable(true);
        limitsPanel.addView(limits);
        UiKit.add(content, limitsPanel, kit.dp(10));

        UiKit.add(content, kit.sectionTitle(R.string.section_channels), kit.dp(26));
        LinearLayout channels = kit.list();
        overlay = channel(channels, R.string.evidence_overlay, details::overlay);
        global = channel(channels, R.string.evidence_global, details::global);
        frequency = channel(channels, R.string.evidence_frequency, details::frequency);
        exec = channel(channels, R.string.evidence_exec, details::exec);
        oem = channel(channels, R.string.evidence_oem, details::oem);
        environment = channel(channels, R.string.evidence_environment, details::environment);
        UiKit.add(content, channels, kit.dp(10));

        UiKit.add(content, kit.sectionTitle(R.string.section_raw), kit.dp(26));
        LinearLayout raw = kit.list();
        guard = channel(raw, R.string.evidence_guard, details::guard);
        session = channel(raw, R.string.evidence_session, details::session);
        UiKit.bindOptional(session.body, string(R.string.session_row));
        UiKit.add(content, raw, kit.dp(10));
        UiKit.add(content, kit.text(string(R.string.evidence_note), UiTheme.DETAIL, theme.inkSecondary), kit.dp(14));
    }

    private UiKit.Entry channel(LinearLayout parent, int title, Function<UiReport, EvidenceSheet.Content> sheet) {
        UiKit.Entry entry = kit.new Entry(() -> host.openEvidence(sheet.apply(host.report())));
        entry.title.setText(title);
        entry.noGlyph();
        parent.addView(entry.root, new LinearLayout.LayoutParams(-1, -2));
        return entry;
    }

    private TextView fact(LinearLayout parent, int label) {
        LinearLayout row = theme.stacked ? kit.column() : kit.row();
        row.setGravity(Gravity.TOP);
        TextView name = kit.text(string(label), UiTheme.DETAIL, theme.inkSecondary);
        TextView value = kit.text("—", UiTheme.DETAIL, theme.ink);
        if (theme.stacked) { row.addView(name); UiKit.add(row, value, kit.dp(2)); }
        else {
            row.addView(name, new LinearLayout.LayoutParams(kit.dp(104), -2));
            row.addView(value, new LinearLayout.LayoutParams(0, -2, 1));
        }
        UiKit.add(parent, row, kit.dp(8));
        return value;
    }

    @Override void bind(UiReport report) {
        boolean sample = report.hasSample();
        int state;
        switch (report.phase) {
            case IDLE: state = R.string.session_idle; break;
            case FAILED: state = R.string.verdict_failed; break;
            case MALFORMED: state = R.string.verdict_malformed; break;
            case SAMPLING: state = R.string.session_live; break;
            default: state = R.string.verdict_starting;
        }
        UiKit.bind(sessionState, string(state));
        UiKit.bind(updated, sample ? UiText.epochClock(report.timestampMs) : "—");
        int uid = report.collectorUid >= 0 ? report.collectorUid : android.os.Process.myUid();
        UiKit.bind(identity, string(R.string.ordinary_mode, words.uidNumber(uid)));
        UiKit.bind(sampling, sample ? string(R.string.sampling_status, report.scanned, report.monitored, report.denied) : "—");
        Boolean calibrated = report.cgroupCalibrated();
        UiKit.bind(calibration, !sample ? "—" : string(calibrated == null ? R.string.channel_unavailable
                : !calibrated ? R.string.cgroup_check_unavailable
                : report.cgroupPartial() ? R.string.cgroup_check_partial : R.string.cgroup_check_available));
        String notes = report.phase == UiReport.Phase.FAILED ? report.error
                : report.phase == UiReport.Phase.MALFORMED ? string(R.string.parse_failed, report.error) : words.limits(report);
        UiKit.bindOptional(limits, notes);
        UiKit.show(limitsPanel, !notes.isEmpty());
        UiKit.show(limitsTitle, !notes.isEmpty());

        UiKit.bindOptional(overlay.body, words.overlayState(report));
        UiKit.color(overlay.body, report.overlaySuspected() ? theme.danger : theme.inkSecondary);
        UiKit.bindOptional(global.body, words.globalGpu(report));
        UiKit.bindOptional(exec.body, words.execState(report));
        UiKit.bindOptional(exec.meta, words.execRows(report, 3));
        UiKit.bindOptional(oem.body, words.oemState(report));
        boolean anomaly = report.json != null && report.json.optBoolean("environmentAnomaly");
        UiKit.bindOptional(environment.body, anomaly ? string(R.string.environment_anomaly)
                : sample ? string(R.string.environment_none) : string(report.phase == UiReport.Phase.IDLE || report.phase == UiReport.Phase.FAILED
                ? R.string.channel_not_started : R.string.channel_waiting));
        UiKit.color(environment.body, anomaly ? theme.danger : theme.inkSecondary);
        UiKit.bindOptional(guard.body, report.phase == UiReport.Phase.IDLE || report.phase == UiReport.Phase.FAILED
                ? string(R.string.channel_not_started) : report.phase == UiReport.Phase.WAITING || report.phase == UiReport.Phase.MALFORMED
                ? string(R.string.channel_no_data) : words.coverageSentence(report));
        bindFrequency(report);
    }

    void bindFrequency(UiReport report) {
        boolean warning = host.frequencyWarning();
        UiKit.bindOptional(frequency.body, words.frequency(report, warning));
        UiKit.color(frequency.body, warning ? theme.danger : theme.inkSecondary);
    }
}
