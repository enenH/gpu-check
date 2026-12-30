package com.gpucheck.app;

import android.view.Gravity;
import android.view.View;
import android.widget.FrameLayout;
import android.widget.LinearLayout;

/** One destination: an optional fixed header above its own scroll position. Hidden pages keep their state. */
abstract class UiPage {
    /** What pages may ask of the Activity. */
    interface Host {
        void openPage(int page);
        /** Opens the check list, optionally on one group. */
        void openChecks(UiChecksPage.Filter filter, String groupId);
        void openEvidence(EvidenceSheet.Content content);
        UiReport report();
        /** True while the slot-frequency warning is inside its own expiry. */
        boolean frequencyWarning();
    }

    static final int OVERVIEW = 0, CHECKS = 1, PROCESSES = 2, EVIDENCE = 3, COUNT = 4;
    private static final int MAX_CONTENT_DP = 760;

    final UiKit kit;
    final UiTheme theme;
    final UiText words;
    final Host host;
    final LinearLayout root;
    final LinearLayout header;
    final LinearLayout content;
    final UiKit.Scroll scroll;

    UiPage(UiKit kit, UiText words, Host host, int title) {
        this.kit = kit; this.words = words; this.host = host;
        theme = kit.theme;
        root = kit.column();
        header = kit.column();
        header.setPadding(kit.dp(UiTheme.L), kit.dp(18), kit.dp(UiTheme.L), kit.dp(14));
        header.addView(kit.heading(kit.context.getString(title), UiTheme.TITLE));
        content = kit.column();
        LinearLayout body = kit.column();
        scroll = new UiKit.Scroll(kit.context);
        if (theme.scrollHeaders) body.addView(header);
        else root.addView(centered(header), new LinearLayout.LayoutParams(-1, -2));
        content.setPadding(kit.dp(UiTheme.L), 0, kit.dp(UiTheme.L), kit.dp(UiTheme.XL));
        body.addView(content);
        scroll.addView(centered(body), new FrameLayout.LayoutParams(-1, -2));
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
    }

    /** Long lines are hard to read on tablets: content is capped and centred. */
    private View centered(View child) {
        boolean cap = kit.context.getResources().getConfiguration().screenWidthDp > MAX_CONTENT_DP + 120 && !fullWidth();
        FrameLayout frame = new FrameLayout(kit.context);
        frame.addView(child, new FrameLayout.LayoutParams(cap ? kit.dp(MAX_CONTENT_DP) : -1, -2, Gravity.CENTER_HORIZONTAL));
        return frame;
    }

    boolean fullWidth() { return false; }

    String string(int id, Object... values) { return words.get(id, values); }

    abstract void bind(UiReport report);
}
