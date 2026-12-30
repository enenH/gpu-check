package com.gpucheck.app;

import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

/** Every guard check of every group. Groups without a current result stay visible under every filter. */
final class UiChecksPage extends UiPage {
    enum Filter {
        HITS, INCOMPLETE, ALL;
        boolean accepts(UiReport.Check check) {
            return this == ALL || (this == HITS ? check.state == UiReport.State.HIT : check.incomplete());
        }
    }

    final Button[] filters = new Button[Filter.values().length];
    final List<Section> sections = new ArrayList<>();
    private final UiDetails details;
    private final TextView note;
    private final TextView message;
    private final LinearLayout messagePanel;
    private Filter filter = Filter.ALL;
    private String pendingGroup;

    UiChecksPage(UiKit kit, UiText words, Host host) {
        super(kit, words, host, R.string.page_checks);
        details = new UiDetails(words, theme);
        LinearLayout bar = kit.row();
        bar.setPadding(kit.dp(3), kit.dp(3), kit.dp(3), kit.dp(3));
        bar.setBackground(kit.shape(theme.sunken, theme.sunken));
        for (Filter value : Filter.values()) {
            Button button = kit.button("");
            button.setTextSize(UiTheme.DETAIL + 1);
            button.setPadding(kit.dp(4), kit.dp(4), kit.dp(4), kit.dp(4));
            button.setOnClickListener(ignored -> {
                if (value != filter) scroll.toTop();
                select(value);
                bind(host.report());
            });
            filters[value.ordinal()] = button;
            bar.addView(button, new LinearLayout.LayoutParams(0, -1, 1));
        }
        UiKit.add(header, bar, kit.dp(14));
        note = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        UiKit.add(header, note, kit.dp(10));
        messagePanel = kit.panel();
        messagePanel.setPadding(kit.dp(UiTheme.L), kit.dp(UiTheme.L), kit.dp(UiTheme.L), kit.dp(UiTheme.L));
        message = kit.text("", UiTheme.BODY, theme.ink);
        messagePanel.addView(message);
        content.addView(messagePanel);
        select(filter);
    }

    Filter filter() { return filter; }

    void select(Filter value) {
        filter = value;
        for (Filter each : Filter.values()) {
            Button button = filters[each.ordinal()];
            boolean selected = each == value;
            button.setSelected(selected);
            button.setTextColor(selected ? theme.ink : theme.inkSecondary);
            button.setBackground(kit.ripple(selected ? kit.shape(theme.surface, theme.lineStrong) : kit.shape(theme.sunken, theme.sunken)));
        }
    }

    /** Scrolls to one group after the next layout. */
    void reveal(String groupId) { pendingGroup = groupId; }

    @Override void bind(UiReport report) {
        boolean live = report.hasSample() || report.phase == UiReport.Phase.STARTING;
        int hits = 0, incomplete = 0, all = 0;
        for (UiReport.Group group : report.groups) for (UiReport.Check check : group.checks) {
            all++;
            if (Filter.HITS.accepts(check)) hits++;
            if (Filter.INCOMPLETE.accepts(check)) incomplete++;
        }
        int[] counts = {hits, incomplete, all};
        int[] labels = {R.string.filter_hits, R.string.filter_incomplete, R.string.filter_all};
        for (int i = 0; i < filters.length; i++)
            UiKit.bind(filters[i], live && report.guardPresent ? string(R.string.filter_count, string(labels[i]), counts[i]) : string(labels[i]));
        UiKit.bindOptional(note, filter == Filter.INCOMPLETE ? string(R.string.filter_incomplete_note) : filter == Filter.HITS
                ? string(R.string.filter_hits_note) : string(R.string.filter_all_note));

        String text = "";
        if (!report.guardPresent) {
            switch (report.phase) {
                case IDLE: case FAILED: text = string(R.string.checks_idle); break;
                case WAITING: text = string(R.string.verdict_starting); break;
                case MALFORMED: text = string(R.string.checks_malformed); break;
                default: text = string(R.string.coverage_guard_missing);
            }
        } else if (filter == Filter.HITS && hits == 0 && report.groupsWith(UiReport.Status.READY) > 0)
            text = string(R.string.checks_no_hits, words.coverageSentence(report));
        else if (filter == Filter.INCOMPLETE && incomplete == 0 && report.groupsWith(UiReport.Status.READY) > 0)
            text = string(R.string.checks_no_incomplete);
        UiKit.bind(message, text);
        UiKit.show(messagePanel, !text.isEmpty());

        while (sections.size() < report.groups.size()) {
            Section section = new Section();
            sections.add(section);
            UiKit.add(content, section.root, kit.dp(sections.size() == 1 ? 0 : 22));
        }
        for (int i = 0; i < sections.size(); i++) sections.get(i).bind(i < report.groups.size() ? report.groups.get(i) : null);
        if (pendingGroup != null) scroll.post(this::revealPending);
    }

    private void revealPending() {
        if (pendingGroup == null) return;
        for (Section section : sections) if (section.group != null && section.group.id.equals(pendingGroup)) {
            int top = section.root.getTop() + content.getTop() - kit.dp(UiTheme.S);
            scroll.scrollTo(0, Math.max(0, top));
        }
        pendingGroup = null;
    }

    final class Section {
        final LinearLayout root = kit.column();
        final TextView title = kit.heading("", UiTheme.HEADING);
        final TextView status = kit.text("", UiTheme.DETAIL, theme.inkSecondary);
        final TextView time = kit.text("", UiTheme.CAPTION, theme.inkSecondary);
        final LinearLayout list = kit.list();
        final List<CheckRow> rows = new ArrayList<>();
        UiReport.Group group;

        Section() {
            LinearLayout first = theme.stacked ? kit.column() : kit.row();
            first.addView(title, theme.stacked ? new LinearLayout.LayoutParams(-1, -2) : new LinearLayout.LayoutParams(0, -2, 1));
            first.addView(time);
            root.addView(first);
            UiKit.add(root, status, kit.dp(5));
            UiKit.add(root, list, kit.dp(10));
        }

        void bind(UiReport.Group group) {
            this.group = group;
            boolean hiddenByFilter = group != null && group.status == UiReport.Status.READY && filter != Filter.ALL && matching(group) == 0;
            UiKit.show(root, group != null && !hiddenByFilter);
            if (group == null || hiddenByFilter) { trim(0); return; }
            UiKit.bind(title, group.title);
            String problem = words.groupProblem(group);
            boolean ready = problem == null;
            UiKit.bindOptional(time, ready ? string(R.string.group_observed, UiText.elapsedClock(group.observedAtMs), words.duration(group.durationMs)) : "");
            UiKit.bindOptional(status, !ready ? string(R.string.pair_dot, problem, words.groupProblemDetail(group))
                    : group.checks.isEmpty() ? string(R.string.group_no_checks)
                    : words.coverage(group.coverage) + (group.inFlight ? string(R.string.group_rechecking) : ""));
            UiKit.color(status, ready || group.status == UiReport.Status.CHECKING ? theme.inkSecondary : theme.warning);
            int used = 0;
            for (UiReport.Check check : group.checks) {
                if (!filter.accepts(check)) continue;
                if (used == rows.size()) {
                    CheckRow added = new CheckRow();
                    rows.add(added);
                    list.addView(added.entry.root, new LinearLayout.LayoutParams(-1, -2));
                }
                rows.get(used++).bind(check);
            }
            trim(used);
            UiKit.show(list, used > 0);
        }

        private int matching(UiReport.Group group) {
            int count = 0;
            for (UiReport.Check check : group.checks) if (filter.accepts(check)) count++;
            return count;
        }

        private void trim(int used) { for (int i = used; i < rows.size(); i++) rows.get(i).clear(); }
    }

    final class CheckRow {
        final UiKit.Entry entry = kit.new Entry(this::open);
        UiReport.Check check;

        CheckRow() { entry.body.setMaxLines(theme.stacked ? 6 : 3); entry.body.setEllipsize(android.text.TextUtils.TruncateAt.END); }

        void bind(UiReport.Check check) {
            this.check = check;
            int color = theme.stateColor(check.state, check.level);
            entry.glyph(UiGlyph.of(check.state, check.level), color);
            UiKit.bind(entry.title, check.title);
            UiKit.bindOptional(entry.body, check.summary);
            String state = words.state(check);
            if (check.state == UiReport.State.HIT && check.hitCount > 0) state += string(R.string.check_hit_count, check.hitCount);
            UiKit.bindOptional(entry.meta, string(R.string.pair_dot, state, UiText.elapsedClock(check.group.observedAtMs)));
            UiKit.color(entry.meta, check.state == UiReport.State.CLEAR ? theme.inkSecondary : color);
            UiKit.show(entry.root, true);
        }

        void clear() {
            check = null;
            UiKit.bind(entry.title, "");
            UiKit.bindOptional(entry.body, "");
            UiKit.bindOptional(entry.meta, "");
            UiKit.show(entry.root, false);
        }

        private void open() { if (check != null) host.openEvidence(details.check(check)); }
    }

    /** Rows currently on screen, in display order. */
    List<UiReport.Check> visibleChecks() {
        List<UiReport.Check> checks = new ArrayList<>();
        for (Section section : sections) if (section.root.getVisibility() == View.VISIBLE)
            for (CheckRow row : section.rows) if (row.check != null) checks.add(row.check);
        return checks;
    }
}
