package com.gpucheck.app;

import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

/** Answers, in this order: is something wrong now, what exactly, and what the result does not cover. */
final class UiOverviewPage extends UiPage {
    private static final int MAX_FINDINGS = 12;
    private static final int[][] SCOPE = {{R.string.scope_kernel, R.string.scope_kernel_detail}, {R.string.scope_process, R.string.scope_process_detail},
            {R.string.scope_self, R.string.scope_self_detail}, {R.string.scope_environment, R.string.scope_environment_detail}};

    private final UiDetails details;
    // Verdict.
    private final LinearLayout verdictPanel;
    private final UiGlyph verdictGlyph;
    final TextView verdictTitle, verdictDetail, verdictCoverage;
    private final View verdictRule;
    // Findings: the four signals that existed before the guard groups own fixed rows, the rest share a pool.
    private final TextView findingsTitle;
    private final LinearLayout findingsList;
    final FindingRow overlayRow = new FindingRow(), environmentRow = new FindingRow(), frequencyRow = new FindingRow();
    private final List<FindingRow> pool = new ArrayList<>();
    private final UiKit.Entry moreFindings;
    // Coverage and live metrics.
    private final List<CoverageRow> coverageRows = new ArrayList<>();
    private final LinearLayout coverageList;
    private final View coverageHeader;
    private final CoverageRow channelRow;
    final TextView monitoredMetric, highRiskMetric, cpuMetric, gpuMetric;
    final UiKit.Entry globalGpu, overlayState;

    UiOverviewPage(UiKit kit, UiText words, Host host) {
        super(kit, words, host, R.string.page_overview);
        details = new UiDetails(words, theme);
        overlayRow.entry.body.setMaxLines(theme.stacked ? 14 : 8); // Three names and the count of the others.
        LinearLayout left = kit.column(), right = kit.column();
        if (theme.wide) {
            LinearLayout columns = kit.row();
            columns.setGravity(Gravity.TOP);
            columns.addView(left, new LinearLayout.LayoutParams(0, -2, 1));
            LinearLayout.LayoutParams rightParams = new LinearLayout.LayoutParams(0, -2, 1);
            rightParams.setMarginStart(kit.dp(UiTheme.L));
            columns.addView(right, rightParams);
            content.addView(columns);
        } else {
            content.addView(left);
            content.addView(right);
        }

        verdictPanel = kit.panel();
        verdictPanel.setPadding(kit.dp(UiTheme.L), kit.dp(18), kit.dp(UiTheme.L), kit.dp(UiTheme.L));
        LinearLayout headline = kit.row();
        headline.setGravity(Gravity.TOP);
        verdictGlyph = new UiGlyph(theme.symbol(26), theme.surface);
        ImageView mark = new ImageView(kit.context);
        mark.setImageDrawable(verdictGlyph);
        mark.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams markParams = new LinearLayout.LayoutParams(theme.symbol(26), theme.symbol(26));
        markParams.setMarginEnd(kit.dp(UiTheme.M));
        markParams.topMargin = kit.dp(1);
        headline.addView(mark, markParams);
        verdictTitle = kit.heading("", UiTheme.DISPLAY);
        verdictTitle.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        headline.addView(verdictTitle, new LinearLayout.LayoutParams(0, -2, 1));
        verdictPanel.addView(headline);
        verdictDetail = kit.text("", UiTheme.BODY, theme.ink);
        UiKit.add(verdictPanel, verdictDetail, kit.dp(10));
        verdictRule = kit.hairline();
        LinearLayout.LayoutParams ruleParams = new LinearLayout.LayoutParams(-1, Math.max(1, kit.dp(1)));
        ruleParams.topMargin = kit.dp(14);
        verdictPanel.addView(verdictRule, ruleParams);
        verdictCoverage = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        UiKit.add(verdictPanel, verdictCoverage, kit.dp(12));
        left.addView(verdictPanel);

        findingsTitle = kit.sectionTitle(R.string.section_findings);
        section(left, findingsTitle);
        findingsList = kit.list();
        UiKit.add(left, findingsList, kit.dp(10));
        moreFindings = kit.new Entry(() -> host.openChecks(UiChecksPage.Filter.HITS, null));
        moreFindings.noGlyph();

        TextView coverageTitle = kit.sectionTitle(R.string.section_coverage);
        if (theme.wide) right.addView(coverageTitle); else section(right, coverageTitle);
        coverageList = kit.list();
        coverageHeader = coverageHeader();
        if (!theme.stacked) coverageList.addView(coverageHeader);
        for (int[] scope : SCOPE) {
            CoverageRow row = new CoverageRow();
            row.name.setText(scope[0]);
            coverageRows.add(row);
            coverageList.addView(row.root);
        }
        channelRow = new CoverageRow();
        channelRow.name.setText(R.string.scope_channels);
        UiKit.clickable(channelRow.root, () -> host.openPage(EVIDENCE));
        coverageList.addView(channelRow.root);
        UiKit.add(right, coverageList, kit.dp(10));

        section(right, kit.sectionTitle(R.string.section_metrics));
        LinearLayout metrics = kit.panel();
        LinearLayout first = theme.stacked ? kit.column() : kit.row(), second = theme.stacked ? kit.column() : kit.row();
        monitoredMetric = metric(first, R.string.metric_monitored);
        highRiskMetric = metric(first, R.string.metric_high_risk);
        cpuMetric = metric(second, R.string.metric_cpu);
        gpuMetric = metric(second, R.string.metric_gpu);
        metrics.addView(first);
        metrics.addView(kit.hairline());
        metrics.addView(second);
        UiKit.add(right, metrics, kit.dp(10));
        LinearLayout channels = kit.list();
        globalGpu = kit.new Entry(() -> host.openEvidence(details.global(host.report())));
        globalGpu.title.setText(R.string.evidence_global);
        globalGpu.noGlyph();
        overlayState = kit.new Entry(() -> host.openEvidence(details.overlay(host.report())));
        overlayState.title.setText(R.string.evidence_overlay);
        overlayState.noGlyph();
        channels.addView(globalGpu.root);
        channels.addView(overlayState.root);
        UiKit.add(right, channels, kit.dp(10));
    }

    @Override boolean fullWidth() { return kit.theme.wide; }

    private void section(LinearLayout parent, TextView title) { UiKit.add(parent, title, kit.dp(26)); }

    private TextView metric(LinearLayout parent, int label) {
        boolean stacked = theme.stacked;
        LinearLayout cell = stacked ? kit.row() : kit.column();
        cell.setPadding(kit.dp(UiTheme.L), kit.dp(12), kit.dp(UiTheme.M), kit.dp(12));
        TextView caption = kit.text(kit.context.getString(label), UiTheme.CAPTION, theme.inkSecondary);
        TextView value = kit.strong("—", 20, theme.ink);
        if (stacked) {
            cell.addView(caption, new LinearLayout.LayoutParams(0, -2, 1));
            cell.addView(value);
            if (parent.getChildCount() > 0) parent.addView(kit.hairline());
            parent.addView(cell);
        } else {
            cell.addView(caption);
            UiKit.add(cell, value, kit.dp(5));
            if (parent.getChildCount() > 0) {
                View line = new View(kit.context);
                line.setBackgroundColor(theme.line);
                parent.addView(line, new LinearLayout.LayoutParams(Math.max(1, kit.dp(1)), -1));
            }
            parent.addView(cell, new LinearLayout.LayoutParams(0, -2, 1));
        }
        return value;
    }

    // ---- Binding -----------------------------------------------------------------------------------------------

    @Override void bind(UiReport report) {
        bindFindings(report);
        bindCoverage(report);
        boolean sample = report.hasSample();
        UiKit.bind(monitoredMetric, sample ? Integer.toString(report.monitored) : "—");
        UiKit.bind(highRiskMetric, sample ? Integer.toString(report.highRisk) : "—");
        UiKit.color(highRiskMetric, sample && report.highRisk > 0 ? theme.danger : theme.ink);
        UiKit.bind(cpuMetric, sample ? UiText.cpu(report.maxCpu) : "—");
        UiKit.bind(gpuMetric, sample ? Integer.toString(report.gpuAttributed) : "—");
        UiKit.bindOptional(globalGpu.body, words.globalGpu(report));
        UiKit.bindOptional(overlayState.body, words.overlayState(report));
        UiKit.color(overlayState.body, report.overlaySuspected() ? theme.danger : theme.inkSecondary);
    }

    /** Also called on its own when the GPU frequency warning expires between two reports. */
    void bindFindings(UiReport report) {
        boolean active = report.phase == UiReport.Phase.SAMPLING || report.phase == UiReport.Phase.STARTING;
        List<UiReport.Finding> findings = active ? report.findings(host.frequencyWarning()) : new ArrayList<>();
        UiText.Verdict verdict = words.verdict(report, findings);
        UiKit.bind(verdictTitle, verdict.title);
        UiKit.bindOptional(verdictDetail, verdict.detail);
        UiKit.bindOptional(verdictCoverage, verdict.coverage);
        UiKit.show(verdictRule, !verdict.coverage.isEmpty());
        boolean high = verdict.level == UiReport.Level.HIGH;
        boolean notice = verdict.level == UiReport.Level.MEDIUM || verdict.glyph == UiGlyph.Kind.ERROR;
        int color = high ? theme.danger : notice ? theme.warning : theme.ink;
        UiKit.color(verdictTitle, color);
        verdictGlyph.set(verdict.glyph, color);
        GradientDrawable paper = (GradientDrawable) verdictPanel.getBackground();
        paper.setColor(high ? theme.dangerSurface : notice ? theme.warningSurface : theme.surface);
        paper.setStroke(Math.max(1, kit.dp(1)), high || notice ? color : theme.line);

        int pooled = 0;
        List<View> order = new ArrayList<>();
        boolean overlay = false, environment = false, frequency = false;
        for (UiReport.Finding finding : findings) {
            FindingRow row;
            switch (finding.signal) {
                case OVERLAY: row = overlayRow; overlay = true; break;
                case ENVIRONMENT: row = environmentRow; environment = true; break;
                case GPU_FREQUENCY: row = frequencyRow; frequency = true; break;
                default:
                    if (pooled == MAX_FINDINGS) continue; // Counted below; the fixed signals are never cut off.
                    if (pooled == pool.size()) pool.add(new FindingRow());
                    row = pool.get(pooled++);
            }
            row.bind(report, finding);
            order.add(row.entry.root);
        }
        if (!overlay) overlayRow.clear();
        if (!environment) environmentRow.clear();
        if (!frequency) frequencyRow.clear();
        for (int i = pooled; i < pool.size(); i++) pool.get(i).clear();
        int hidden = findings.size() - order.size();
        if (hidden > 0) {
            UiKit.bind(moreFindings.title, string(R.string.findings_more, hidden));
            order.add(moreFindings.root);
        }
        arrange(findingsList, order);
        UiKit.show(findingsTitle, !order.isEmpty());
        UiKit.show(findingsList, !order.isEmpty());
        if (!findings.isEmpty()) UiKit.bind(findingsTitle, string(R.string.section_findings_count, findings.size()));
    }

    /** Reorders children only when the order really changed, so ordinary updates cause no relayout. */
    private static void arrange(LinearLayout parent, List<View> order) {
        boolean same = parent.getChildCount() == order.size();
        for (int i = 0; same && i < order.size(); i++) same = parent.getChildAt(i) == order.get(i);
        if (same) return;
        parent.removeAllViews();
        for (View view : order) parent.addView(view, new LinearLayout.LayoutParams(-1, -2));
    }

    private void bindCoverage(UiReport report) {
        UiKit.show(coverageHeader, report.hasSample() || report.phase == UiReport.Phase.STARTING);
        for (int i = 0; i < Math.max(coverageRows.size(), report.groups.size()); i++) {
            if (i == coverageRows.size()) {
                CoverageRow added = new CoverageRow();
                coverageRows.add(added);
                coverageList.addView(added.root, coverageList.getChildCount() - 1);
            }
            CoverageRow row = coverageRows.get(i);
            if (i < report.groups.size()) { row.bind(report.groups.get(i)); continue; }
            boolean known = i < SCOPE.length;
            UiKit.show(row.root, known);
            if (!known) continue;
            row.group = null;
            UiKit.bind(row.name, string(SCOPE[i][0]));
            boolean idle = report.phase == UiReport.Phase.IDLE || report.phase == UiReport.Phase.FAILED;
            row.text(string(idle ? R.string.channel_not_started : R.string.channel_missing), idle ? string(SCOPE[i][1]) : "", theme.inkSecondary);
        }
        if (report.hasSample()) channelRow.counts(report.channelCoverage, "");
        else {
            boolean idle = report.phase == UiReport.Phase.IDLE || report.phase == UiReport.Phase.FAILED;
            channelRow.text(string(idle ? R.string.channel_not_started : report.phase == UiReport.Phase.MALFORMED
                    ? R.string.channel_missing : R.string.group_checking), idle ? string(R.string.scope_channels_detail) : "", theme.inkSecondary);
        }
    }

    final class FindingRow {
        final UiKit.Entry entry = kit.new Entry(this::open);
        final TextView title = entry.title, body = entry.body;
        private UiReport report;
        private UiReport.Finding finding;

        FindingRow() { entry.body.setMaxLines(theme.stacked ? 8 : 4); entry.body.setEllipsize(android.text.TextUtils.TruncateAt.END); }

        void bind(UiReport report, UiReport.Finding finding) {
            this.report = report; this.finding = finding;
            int color = theme.levelColor(finding.level);
            entry.glyph(UiGlyph.of(finding.level), color);
            UiKit.bind(title, words.findingTitle(report, finding));
            UiKit.color(title, color);
            UiKit.show(title, true);
            UiKit.bindOptional(body, words.findingBody(report, finding));
            UiKit.bindOptional(entry.meta, string(R.string.pair_dot, words.level(finding.level), words.findingSource(finding)));
            UiKit.show(entry.root, true);
        }

        /** A retired row keeps neither text nor data of the finding it showed. */
        void clear() {
            report = null; finding = null;
            UiKit.bindOptional(title, "");
            UiKit.bindOptional(body, "");
            UiKit.show(entry.root, false);
        }

        private void open() { if (finding != null) host.openEvidence(details.finding(report, finding)); }
    }

    // ---- Coverage table ----------------------------------------------------------------------------------------

    private static final int COLUMN_DP = 42;

    private View coverageHeader() {
        LinearLayout row = kit.row();
        row.setPadding(kit.dp(UiTheme.L), kit.dp(10), kit.dp(UiTheme.S), kit.dp(8));
        row.addView(kit.text(string(R.string.coverage_item), UiTheme.CAPTION, theme.inkSecondary), new LinearLayout.LayoutParams(0, -2, 1));
        for (int label : new int[]{R.string.column_completed, R.string.column_limited, R.string.column_unsupported, R.string.column_failed}) {
            TextView cell = kit.text(string(label), UiTheme.CAPTION, theme.inkSecondary);
            cell.setGravity(Gravity.CENTER_HORIZONTAL);
            row.addView(cell, new LinearLayout.LayoutParams(kit.dp(COLUMN_DP), -2));
        }
        row.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS); // Each row reads its own column names.
        return row;
    }

    final class CoverageRow {
        final LinearLayout root = kit.row();
        final TextView name = kit.text("", UiTheme.BODY, theme.ink);
        final TextView status = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        private final TextView note = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        private final TextView[] cells = new TextView[4];
        private UiReport.Group group;

        CoverageRow() {
            root.setMinimumHeight(kit.dp(UiTheme.TOUCH));
            root.setPadding(kit.dp(UiTheme.L), kit.dp(11), kit.dp(UiTheme.S), kit.dp(11));
            root.setBackground(kit.ripple(null));
            LinearLayout words = kit.column();
            words.addView(name);
            UiKit.add(words, note, kit.dp(4));
            if (theme.stacked) UiKit.add(words, status, kit.dp(4));
            root.addView(words, new LinearLayout.LayoutParams(0, -2, 1));
            if (!theme.stacked) {
                status.setPadding(kit.dp(UiTheme.S), 0, kit.dp(UiTheme.S), 0);
                root.addView(status);
                for (int i = 0; i < cells.length; i++) {
                    cells[i] = kit.strong("", UiTheme.BODY, theme.ink);
                    cells[i].setGravity(Gravity.CENTER_HORIZONTAL);
                    root.addView(cells[i], new LinearLayout.LayoutParams(kit.dp(COLUMN_DP), -2));
                }
            }
            UiKit.clickable(root, () -> host.openChecks(UiChecksPage.Filter.ALL, group == null ? null : group.id));
        }

        void bind(UiReport.Group group) {
            this.group = group;
            UiKit.show(root, true);
            UiKit.bind(name, group.title);
            String problem = words.groupProblem(group);
            if (problem == null) counts(group.coverage, "");
            else text(problem, group.status == UiReport.Status.CHECKING ? "" : words.groupProblemDetail(group),
                    group.status == UiReport.Status.CHECKING ? theme.inkSecondary : theme.warning);
        }

        void counts(UiReport.Coverage value, String extra) {
            UiKit.bindOptional(note, value.checking > 0 && !theme.stacked ? string(R.string.coverage_checking_note, value.checking) : extra);
            if (theme.stacked) {
                UiKit.bindOptional(status, words.coverage(value));
                UiKit.color(status, theme.inkSecondary);
                return;
            }
            UiKit.bindOptional(status, "");
            int[] numbers = {value.completed, value.limited, value.unsupported, value.failed};
            for (int i = 0; i < cells.length; i++) {
                UiKit.show(cells[i], true);
                UiKit.bind(cells[i], Integer.toString(numbers[i]));
                UiKit.color(cells[i], numbers[i] == 0 ? theme.inkSecondary : i == 1 || i == 3 ? theme.warning : theme.ink);
                cells[i].setTypeface(numbers[i] == 0 ? android.graphics.Typeface.DEFAULT : UiKit.MEDIUM);
            }
            describe(root, name.getText() + "，" + words.coverage(value));
        }

        void text(String state, String detail, int color) {
            UiKit.bindOptional(status, state);
            UiKit.color(status, color);
            UiKit.bindOptional(note, detail);
            if (!theme.stacked) for (TextView cell : cells) { UiKit.bind(cell, ""); UiKit.show(cell, false); }
            describe(root, null);
        }
    }

    private static void describe(View view, CharSequence text) {
        CharSequence old = view.getContentDescription();
        if (text == null ? old != null : old == null || !text.toString().contentEquals(old)) view.setContentDescription(text);
    }
}
