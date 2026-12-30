package com.gpucheck.app;

import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

/** The ten busiest external processes. Rows are reused in place; each one holds only its current binding. */
final class UiProcessesPage extends UiPage {
    final LinearLayout list;
    private final UiDetails details;
    private final TextView listTitle;
    private final List<Row> rows = new ArrayList<>();
    private final LinearLayout empty;
    private final TextView emptyTitle, emptyDetail;

    UiProcessesPage(UiKit kit, UiText words, Host host) {
        super(kit, words, host, R.string.page_processes);
        details = new UiDetails(words, theme);
        listTitle = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        UiKit.add(header, listTitle, kit.dp(6));
        list = kit.list();
        content.addView(list);
        empty = kit.column();
        empty.setPadding(kit.dp(UiTheme.L), kit.dp(UiTheme.L), kit.dp(UiTheme.L), kit.dp(UiTheme.L));
        emptyTitle = kit.strong("", UiTheme.BODY, theme.ink);
        emptyDetail = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        empty.addView(emptyTitle);
        UiKit.add(empty, emptyDetail, kit.dp(6));
        UiKit.add(content, kit.text(string(R.string.processes_note), UiTheme.DETAIL, theme.inkSecondary), kit.dp(14));
    }

    @Override void bind(UiReport report) {
        List<JSONObject> leaders = report.leaders;
        UiKit.bind(listTitle, report.hasSample() ? string(R.string.processes_count, leaders.size(), report.monitored)
                : string(R.string.processes_subtitle));
        while (rows.size() > leaders.size()) {
            Row removed = rows.remove(rows.size() - 1);
            removed.process = null;
            list.removeView(removed.root);
        }
        if (leaders.isEmpty()) {
            boolean idle = report.phase == UiReport.Phase.IDLE || report.phase == UiReport.Phase.FAILED;
            UiKit.bind(emptyTitle, string(idle ? R.string.processes_idle : report.phase == UiReport.Phase.MALFORMED ? R.string.channel_no_data
                    : report.hasSample() ? R.string.no_monitored_candidates : R.string.verdict_starting));
            UiKit.bind(emptyDetail, string(R.string.monitored_candidates_description));
            if (empty.getParent() == null) list.addView(empty);
            return;
        }
        if (empty.getParent() == list) list.removeView(empty);
        for (int i = 0; i < leaders.size(); i++) {
            if (i == rows.size()) {
                Row added = new Row();
                rows.add(added);
                list.addView(added.root, new LinearLayout.LayoutParams(-1, -2));
            }
            rows.get(i).bind(leaders.get(i), i + 1);
        }
    }

    private final class Row {
        final LinearLayout root = kit.column();
        private final TextView rank = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        private final TextView name = kit.strong("", UiTheme.BODY, theme.ink);
        private final TextView cpu = kit.strong("", 18, theme.ink);
        private final UiMeter meter = new UiMeter(kit);
        private final TextView identity = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        private final TextView risk = kit.strong("", UiTheme.DETAIL, theme.inkSecondary);
        private final TextView avc = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        private final TextView gpu = kit.text("", UiTheme.DETAIL, theme.ink);
        private final TextView lifecycle = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        private final TextView reason = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        private final UiGlyph glyph = new UiGlyph(theme.symbol(14), theme.surface);
        JSONObject process;

        Row() {
            root.setPadding(kit.dp(UiTheme.L), kit.dp(14), kit.dp(UiTheme.L), kit.dp(14));
            root.setBackground(kit.ripple(null));
            LinearLayout first = kit.row();
            first.setGravity(Gravity.TOP);
            rank.setMinWidth(kit.dp(26));
            LinearLayout.LayoutParams rankParams = new LinearLayout.LayoutParams(-2, -2);
            rankParams.topMargin = kit.dp(2);
            first.addView(rank, rankParams);
            name.setMaxLines(theme.stacked ? 6 : 3);
            name.setEllipsize(TextUtils.TruncateAt.END);
            LinearLayout.LayoutParams nameParams = new LinearLayout.LayoutParams(0, -2, 1);
            nameParams.setMarginEnd(kit.dp(UiTheme.M));
            first.addView(name, nameParams);
            first.addView(cpu);
            root.addView(first);
            LinearLayout below = kit.column();
            LinearLayout.LayoutParams belowParams = new LinearLayout.LayoutParams(-1, -2);
            belowParams.setMarginStart(kit.dp(26));
            below.addView(identity);
            LinearLayout.LayoutParams meterParams = new LinearLayout.LayoutParams(-1, kit.dp(4));
            meterParams.topMargin = kit.dp(9);
            meterParams.bottomMargin = kit.dp(2);
            below.addView(meter, meterParams);
            risk.setCompoundDrawablePadding(kit.dp(6));
            risk.setCompoundDrawablesRelativeWithIntrinsicBounds(glyph, null, null, null);
            UiKit.add(below, risk, kit.dp(7));
            for (TextView line : new TextView[]{avc, gpu, lifecycle, reason}) UiKit.add(below, line, kit.dp(6));
            reason.setMaxLines(theme.stacked ? 8 : 4);
            reason.setEllipsize(TextUtils.TruncateAt.END);
            belowParams.topMargin = kit.dp(4);
            root.addView(below, belowParams);
            UiKit.clickable(root, () -> { if (process != null) host.openEvidence(details.process(host.report(), process)); });
        }

        void bind(JSONObject p, int position) {
            process = p;
            String level = p.optString("risk", "UNKNOWN");
            boolean mismatch = p.optBoolean("kernelDomainMismatch"), cgroup = p.optBoolean("cgroupAnomaly");
            boolean high = "HIGH".equals(level), notable = "SUSPECT".equals(level) || "WATCH".equals(level) || cgroup;
            int color = mismatch || high ? theme.danger : notable ? theme.warning : theme.inkSecondary;
            UiKit.bind(rank, Integer.toString(position));
            String pid = "PID " + p.optInt("pid"), title = words.processName(p);
            UiKit.bind(name, title);
            UiKit.bind(cpu, UiText.cpu(UiReport.cpu(p)));
            UiKit.color(cpu, high ? theme.danger : theme.ink);
            meter.set(UiReport.cpu(p), high ? theme.danger : theme.accent);
            String who = title.equals(pid) ? UiText.uid(p) : string(R.string.pair_dot, pid, UiText.uid(p));
            String background = words.background(p);
            UiKit.bind(identity, background.isEmpty() ? who : string(R.string.pair_dot, who, background));
            glyph.set(mismatch || high ? UiGlyph.Kind.HIGH : notable ? UiGlyph.Kind.MEDIUM : UiGlyph.Kind.INFO, color);
            UiKit.bind(risk, mismatch ? string(R.string.environment_anomaly) : words.risk(level));
            UiKit.color(risk, color);
            // The mark is only for rows that need attention; ordinary monitoring stays quiet.
            boolean marked = mismatch || high || notable;
            if ((risk.getCompoundDrawablesRelative()[0] != null) != marked)
                risk.setCompoundDrawablesRelativeWithIntrinsicBounds(marked ? glyph : null, null, null, null);
            String domain = p.optString("avcTargetContext");
            UiKit.bindOptional(avc, domain.isEmpty() ? "" : string(R.string.process_avc_line, domain) + (mismatch ? "\n" + string(R.string.process_kernel_line) : ""));
            UiKit.color(avc, mismatch ? theme.danger : theme.inkSecondary);
            UiKit.bindOptional(gpu, p.optBoolean("gpuActive") ? string(R.string.process_gpu_active)
                    : p.optBoolean("gpuDeviceOpen") ? string(R.string.process_gpu_open) : "");
            boolean observed = UiReport.rootCandidate(p) || cgroup;
            JSONObject timing = p.optJSONObject("cpuGpuLifecycle");
            UiKit.bindOptional(lifecycle, observed ? string(R.string.lifecycle_association_line, words.lifecycle(timing)) : "");
            UiKit.color(lifecycle, timing != null && "ONSET_MATCH".equals(timing.optString("state")) ? theme.danger : theme.inkSecondary);
            UiKit.bindOptional(reason, explanation(p, level, mismatch, cgroup));
            UiKit.color(reason, mismatch ? theme.danger : cgroup ? theme.warning : theme.inkSecondary);
        }

        /** The generic "keeps sampling" sentence says nothing about a row, so plain rows omit it. */
        private String explanation(JSONObject p, String level, boolean mismatch, boolean cgroup) {
            List<String> lines = new ArrayList<>();
            if (mismatch) lines.add(string(R.string.process_kernel_mismatch));
            if (cgroup) {
                JSONObject watch = p.optJSONObject("cgroupWatch");
                String line = string(R.string.cgroup_anomaly_monitoring);
                lines.add(watch == null ? line : string(R.string.pair_dot, line, string(R.string.cgroup_anomaly_stable, watch.optInt("consecutive"))));
            }
            if (!"MONITORING".equals(level) || UiReport.cpu(p) < 0) lines.add(words.reason(p));
            return TextUtils.join("\n", lines);
        }
    }

    /** Test helper: views of the rows, without the empty-state view. */
    List<View> rowViews() {
        List<View> views = new ArrayList<>();
        for (Row row : rows) views.add(row.root);
        return views;
    }
}
