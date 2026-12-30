package com.gpucheck.app;

import android.content.res.ColorStateList;
import android.graphics.Insets;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Window frame: page area, the always-present start/stop control and the navigation (bottom bar or side rail). */
final class UiShell {
    private static final int[] TITLES = {R.string.page_overview, R.string.page_checks, R.string.page_processes, R.string.page_evidence};
    private static final int[] ICONS = {R.drawable.ic_nav_overview, R.drawable.ic_nav_checks, R.drawable.ic_nav_processes, R.drawable.ic_nav_evidence};

    interface Navigation { void open(int page); }

    final LinearLayout root;
    final FrameLayout pages;
    final Button[] tabs = new Button[UiPage.COUNT];
    final Button control;
    private final UiKit kit;
    private final UiTheme theme;
    private final TextView state, note;
    private final UiGlyph glyph;
    private Boolean controlRunning;

    UiShell(UiKit kit, Navigation navigation, Runnable toggle) {
        this.kit = kit;
        theme = kit.theme;
        root = theme.rail ? kit.row() : kit.column();
        root.setBackgroundColor(theme.background);
        pages = new FrameLayout(kit.context);

        LinearLayout bar = theme.rail ? kit.column() : kit.row();
        for (int i = 0; i < tabs.length; i++) {
            final int page = i;
            Button tab = kit.button(kit.context.getString(TITLES[i]));
            tab.setTextSize(UiTheme.CAPTION);
            tab.setPadding(kit.dp(4), kit.dp(9), kit.dp(4), kit.dp(7));
            tab.setCompoundDrawablePadding(kit.dp(3));
            tab.setOnClickListener(ignored -> navigation.open(page));
            tabs[i] = tab;
            bar.addView(tab, theme.rail ? new LinearLayout.LayoutParams(-1, -2) : new LinearLayout.LayoutParams(0, -1, 1));
        }

        LinearLayout status = kit.column();
        LinearLayout stateRow = kit.row();
        glyph = new UiGlyph(theme.symbol(14), theme.surface);
        ImageView mark = new ImageView(kit.context);
        mark.setImageDrawable(glyph);
        mark.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams markParams = new LinearLayout.LayoutParams(kit.dp(14), kit.dp(14));
        markParams.setMarginEnd(kit.dp(6));
        stateRow.addView(mark, markParams);
        state = kit.strong("", UiTheme.DETAIL, theme.ink);
        stateRow.addView(state, new LinearLayout.LayoutParams(0, -2, 1));
        status.addView(stateRow);
        note = kit.text("", UiTheme.CAPTION, theme.inkSecondary);
        UiKit.add(status, note, kit.dp(3));
        control = kit.button("");
        control.setCompoundDrawablePadding(kit.dp(8));
        control.setOnClickListener(ignored -> toggle.run());

        if (theme.rail) {
            LinearLayout rail = kit.column();
            rail.addView(bar);
            rail.addView(new View(kit.context), new LinearLayout.LayoutParams(1, 0, 1));
            LinearLayout controls = kit.column();
            controls.setPadding(kit.dp(10), kit.dp(8), kit.dp(10), kit.dp(10));
            control.setTextSize(UiTheme.DETAIL + 1);
            control.setPadding(kit.dp(8), kit.dp(8), kit.dp(8), kit.dp(8));
            control.setCompoundDrawablePadding(kit.dp(4));
            // A low window keeps the control itself and drops the status copy, which the pages repeat.
            if (kit.context.getResources().getConfiguration().screenHeightDp >= 480) controls.addView(status);
            UiKit.add(controls, control, kit.dp(8));
            rail.addView(controls);
            ScrollView railScroll = new ScrollView(kit.context);
            railScroll.setFillViewport(true);
            railScroll.setVerticalScrollBarEnabled(false);
            railScroll.addView(rail, new ScrollView.LayoutParams(-1, -1));
            LinearLayout side = kit.row();
            side.setBackgroundColor(theme.surface);
            float scale = Math.min(1.5f, Math.max(1, kit.context.getResources().getConfiguration().fontScale));
            side.addView(railScroll, new LinearLayout.LayoutParams(kit.dp(124 * scale), -1));
            root.addView(side, new LinearLayout.LayoutParams(-2, -1));
            root.addView(vertical(), new LinearLayout.LayoutParams(Math.max(1, kit.dp(1)), -1));
            root.addView(pages, new LinearLayout.LayoutParams(0, -1, 1));
            insets((left, top, right, bottom) -> {
                side.setPadding(left, top, 0, bottom);
                pages.setPadding(0, top, right, bottom);
            });
        } else {
            LinearLayout bottomBar = kit.column();
            bottomBar.setBackgroundColor(theme.surface);
            bottomBar.addView(kit.hairline());
            LinearLayout controls = kit.row();
            controls.setPadding(kit.dp(UiTheme.L), kit.dp(8), kit.dp(UiTheme.L), kit.dp(8));
            LinearLayout.LayoutParams statusParams = new LinearLayout.LayoutParams(0, -2, 1);
            statusParams.setMarginEnd(kit.dp(UiTheme.M));
            controls.addView(status, statusParams);
            controls.addView(control);
            bottomBar.addView(controls);
            bottomBar.addView(kit.hairline());
            bottomBar.addView(bar);
            root.addView(pages, new LinearLayout.LayoutParams(-1, 0, 1));
            root.addView(bottomBar, new LinearLayout.LayoutParams(-1, -2));
            insets((left, top, right, bottom) -> {
                root.setPadding(left, top, right, 0);
                bottomBar.setPadding(0, 0, 0, bottom);
            });
        }
    }

    private View vertical() { View line = new View(kit.context); line.setBackgroundColor(theme.line); return line; }

    private interface Edges { void apply(int left, int top, int right, int bottom); }

    /** targetSdk 35 draws edge to edge: bar colours extend under the system bars, content does not. */
    private void insets(Edges edges) {
        root.setOnApplyWindowInsetsListener((view, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                edges.apply(bars.left, bars.top, bars.right, bars.bottom);
            } else edges.apply(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
    }

    void select(int page) {
        for (int i = 0; i < tabs.length; i++) {
            boolean selected = i == page;
            tabs[i].setSelected(selected);
            tabs[i].setTextColor(selected ? theme.accent : theme.inkSecondary);
            tabs[i].setBackground(kit.navigationBackground(selected, theme.rail));
            kit.icon(tabs[i], ICONS[i], selected ? theme.accent : theme.inkSecondary, true);
        }
    }

    void bind(UiReport report, boolean running, boolean stopping) {
        int label;
        UiGlyph.Kind kind = UiGlyph.Kind.CHECKING;
        int color = theme.ink;
        if (stopping && running) label = R.string.session_stopping;
        else switch (report.phase) {
            case IDLE: label = R.string.session_idle; kind = UiGlyph.Kind.IDLE; color = theme.inkSecondary; break;
            case FAILED: label = R.string.verdict_failed; kind = UiGlyph.Kind.ERROR; color = theme.warning; break;
            case MALFORMED: label = R.string.verdict_malformed; kind = UiGlyph.Kind.ERROR; color = theme.warning; break;
            case SAMPLING: label = R.string.session_live; kind = UiGlyph.Kind.LIVE; color = theme.accent; break;
            default: label = R.string.session_starting;
        }
        glyph.set(kind, color);
        UiKit.bind(state, kit.context.getString(label));
        UiKit.bind(note, report.hasSample() ? kit.context.getString(R.string.session_updated, UiText.epochClock(report.timestampMs))
                : kit.context.getString(R.string.session_note));
        if (controlRunning != null && controlRunning == running) return;
        controlRunning = running;
        control.setText(running ? R.string.control_stop : R.string.control_start);
        control.setContentDescription(kit.context.getString(running ? R.string.control_stop_description : R.string.control_start_description));
        kit.styleButton(control, !running);
        kit.icon(control, running ? R.drawable.ic_stop : R.drawable.ic_start, running ? theme.ink : theme.onAccent, false);
        control.setCompoundDrawableTintList(ColorStateList.valueOf(running ? theme.ink : theme.onAccent));
    }
}
