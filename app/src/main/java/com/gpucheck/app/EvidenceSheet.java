package com.gpucheck.app;

import android.app.Activity;
import android.app.Application;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Rect;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.text.Layout;
import android.util.DisplayMetrics;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.view.WindowMetrics;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Bottom panel with the evidence behind one line of the report. It never outlives its Activity's session. */
final class EvidenceSheet {
    /** Text up to this size is one selectable view; longer JSON is a recycled list of line blocks. */
    private static final int SELECTABLE_CHARS = 24_000;
    /** A clipboard transfer is one Binder transaction of about 1 MB, two bytes per character. */
    private static final int COPY_CHARS = 380_000;
    private static final int LINES_PER_BLOCK = 24;
    private static final ExecutorService FORMATTER = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "ui-evidence"); thread.setDaemon(true); return thread;
    });

    private EvidenceSheet() { }

    /** What a sheet shows, built by {@link UiDetails} from one report. */
    static final class Content {
        final String title, subtitle;
        final List<Section> sections = new ArrayList<>();
        Object raw;

        Content(String title, String subtitle) { this.title = title; this.subtitle = subtitle; }

        Section section(String heading) {
            Section section = new Section(heading);
            sections.add(section);
            return section;
        }
        /** JSONObject or JSONArray offered in full behind the "raw record" button. */
        Content raw(Object json) { raw = json; return this; }
    }

    static final class Section {
        final String heading;
        final List<Item> items = new ArrayList<>();

        Section(String heading) { this.heading = heading; }
        Section text(CharSequence value) { items.add(new Item(null, value, 0, false)); return this; }
        Section text(CharSequence value, int color) { items.add(new Item(null, value, color, false)); return this; }
        Section mono(CharSequence value) { items.add(new Item(null, value, 0, true)); return this; }
        Section pair(String label, CharSequence value) { items.add(new Item(label, value, 0, false)); return this; }
        Section pair(String label, CharSequence value, int color) { items.add(new Item(label, value, color, false)); return this; }
    }

    private static final class Item {
        final String label;
        final CharSequence value;
        final int color;
        final boolean mono;
        Item(String label, CharSequence value, int color, boolean mono) {
            this.label = label; this.value = value; this.color = color; this.mono = mono;
        }
    }

    static Dialog show(Activity activity, Content content) {
        if (!canShow(activity)) return null;
        UiKit kit = new UiKit(activity);
        Panel panel = new Panel(activity, kit, content.title);
        ScrollView scroll = new ScrollView(activity);
        scroll.addView(body(kit, content), new ScrollView.LayoutParams(-1, -2));
        panel.sheet.addView(scroll, new LinearLayout.LayoutParams(-1, -2, 1));
        if (content.raw != null) panel.action(activity.getString(R.string.sheet_raw), false, () -> {
            dismiss(panel.dialog);
            showRaw(activity, content);
        });
        panel.action(activity.getString(R.string.sheet_close), true, () -> dismiss(panel.dialog));
        return panel.show();
    }

    private static void showRaw(Activity activity, Content content) {
        if (!canShow(activity)) return;
        UiKit kit = new UiKit(activity);
        Panel panel = new Panel(activity, kit, content.title);
        LinearLayout heading = kit.column();
        heading.setPadding(kit.dp(20), kit.dp(4), kit.dp(20), kit.dp(12));
        TextView title = kit.heading(content.title, UiTheme.HEADING);
        title.setMaxLines(2);
        title.setEllipsize(android.text.TextUtils.TruncateAt.END);
        heading.addView(title);
        TextView note = kit.text(activity.getString(R.string.sheet_raw_loading), UiTheme.CAPTION, kit.theme.inkSecondary);
        UiKit.add(heading, note, kit.dp(5));
        panel.sheet.addView(heading);
        panel.sheet.addView(kit.hairline());
        android.widget.FrameLayout holder = new android.widget.FrameLayout(activity);
        panel.sheet.addView(holder, new LinearLayout.LayoutParams(-1, -2, 1));
        Button copy = panel.action(activity.getString(R.string.sheet_copy), false, null);
        copy.setEnabled(false);
        panel.action(activity.getString(R.string.sheet_close), true, () -> dismiss(panel.dialog));
        if (panel.show() == null) return;
        FORMATTER.execute(() -> {
            String text = pretty(content.raw);
            List<String> blocks = text.length() > SELECTABLE_CHARS ? blocks(text) : null;
            holder.post(() -> {
                if (!panel.dialog.isShowing()) return;
                note.setText(activity.getString(blocks == null ? R.string.sheet_raw_note : R.string.sheet_raw_note_long, text.length()));
                holder.addView(blocks == null ? selectable(kit, text) : list(kit, blocks));
                if (text.length() > COPY_CHARS) copy.setVisibility(View.GONE);
                else {
                    copy.setEnabled(true);
                    copy.setOnClickListener(view -> copy(activity, content.title, text));
                }
            });
        });
    }

    private static View body(UiKit kit, Content content) {
        UiTheme theme = kit.theme;
        LinearLayout body = kit.column();
        body.setPadding(kit.dp(20), kit.dp(4), kit.dp(20), kit.dp(20));
        body.addView(kit.heading(content.title, 20));
        if (content.subtitle != null && !content.subtitle.isEmpty())
            UiKit.add(body, kit.text(content.subtitle, UiTheme.DETAIL, theme.inkSecondary), kit.dp(7));
        for (Section section : content.sections) {
            if (section.items.isEmpty()) continue;
            LinearLayout.LayoutParams rule = new LinearLayout.LayoutParams(-1, Math.max(1, kit.dp(1)));
            rule.topMargin = kit.dp(18);
            body.addView(kit.hairline(), rule);
            if (section.heading != null) {
                TextView heading = kit.heading(section.heading, UiTheme.DETAIL);
                heading.setTextColor(theme.inkSecondary);
                UiKit.add(body, heading, kit.dp(14));
            }
            boolean first = section.heading == null;
            for (Item item : section.items) {
                int gap = kit.dp(first ? 14 : item.label == null ? 10 : 8);
                first = false;
                if (item.label == null) UiKit.add(body, value(kit, item), gap);
                else UiKit.add(body, pair(kit, item), gap);
            }
        }
        return body;
    }

    private static View pair(UiKit kit, Item item) {
        TextView label = kit.text(item.label, UiTheme.DETAIL, kit.theme.inkSecondary);
        TextView value = value(kit, item);
        LinearLayout row = kit.theme.stacked ? kit.column() : kit.row();
        row.setGravity(Gravity.TOP);
        if (kit.theme.stacked) {
            row.addView(label);
            UiKit.add(row, value, kit.dp(2));
        } else {
            LinearLayout.LayoutParams labelParams = new LinearLayout.LayoutParams(0, -2, 38);
            labelParams.setMarginEnd(kit.dp(UiTheme.M));
            row.addView(label, labelParams);
            row.addView(value, new LinearLayout.LayoutParams(0, -2, 62));
        }
        return row;
    }

    private static TextView value(UiKit kit, Item item) {
        TextView view = kit.text(item.value, item.mono ? UiTheme.CAPTION : UiTheme.DETAIL + (item.label == null ? 1 : 0),
                item.color == 0 ? kit.theme.ink : item.color);
        view.setTextIsSelectable(true);
        if (item.mono) mono(view);
        return view;
    }

    @android.annotation.SuppressLint("WrongConstant") // Layout and LineBreaker define the same value; LineBreaker needs API 29.
    private static void mono(TextView view) {
        view.setTypeface(Typeface.MONOSPACE);
        view.setHyphenationFrequency(Layout.HYPHENATION_FREQUENCY_NONE);
        view.setBreakStrategy(Layout.BREAK_STRATEGY_SIMPLE);
    }

    private static View selectable(UiKit kit, String text) {
        ScrollView scroll = new ScrollView(kit.context);
        TextView view = kit.text(text, UiTheme.CAPTION, kit.theme.ink);
        mono(view);
        view.setTextIsSelectable(true);
        view.setPadding(kit.dp(20), kit.dp(14), kit.dp(20), kit.dp(20));
        scroll.addView(view, new ScrollView.LayoutParams(-1, -2));
        return scroll;
    }

    private static View list(UiKit kit, List<String> blocks) {
        ListView list = new ListView(kit.context);
        list.setDivider(null);
        list.setSelector(new ColorDrawable(0));
        list.setClipToPadding(false);
        list.setPadding(0, kit.dp(14), 0, kit.dp(20));
        list.setFastScrollEnabled(true);
        list.setAdapter(new BaseAdapter() {
            @Override public int getCount() { return blocks.size(); }
            @Override public Object getItem(int position) { return blocks.get(position); }
            @Override public long getItemId(int position) { return position; }
            @Override public boolean areAllItemsEnabled() { return false; }
            @Override public boolean isEnabled(int position) { return false; }
            @Override public View getView(int position, View reuse, ViewGroup parent) {
                TextView view = (TextView) reuse;
                if (view == null) {
                    view = kit.text("", UiTheme.CAPTION, kit.theme.ink);
                    mono(view);
                    view.setPadding(kit.dp(20), 0, kit.dp(20), 0);
                }
                view.setText(blocks.get(position));
                return view;
            }
        });
        return list;
    }

    private static String pretty(Object json) {
        try {
            String text = json instanceof JSONObject ? ((JSONObject) json).toString(2)
                    : json instanceof JSONArray ? ((JSONArray) json).toString(2) : String.valueOf(json);
            return text.replace("\\/", "/");
        } catch (JSONException error) { return String.valueOf(json); }
    }

    private static List<String> blocks(String text) {
        List<String> blocks = new ArrayList<>();
        int start = 0, lines = 0;
        for (int i = 0; i < text.length(); i++) {
            // Very long single values are split too, so one row never measures an unbounded paragraph.
            if (text.charAt(i) == '\n') lines++;
            if (lines == LINES_PER_BLOCK || i - start > 4000 && text.charAt(i) == '\n') {
                blocks.add(text.substring(start, i));
                start = i + 1; lines = 0;
            }
        }
        if (start < text.length()) blocks.add(text.substring(start));
        return blocks;
    }

    private static void copy(Activity activity, String title, String text) {
        int message = R.string.sheet_copied;
        try {
            activity.getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText(title, text));
        } catch (RuntimeException error) {
            Log.w("GpuCheck", "Cannot copy evidence", error);
            message = R.string.sheet_copy_failed;
        }
        // Android 13 and later confirm a successful copy themselves.
        if (Build.VERSION.SDK_INT < 33 || message != R.string.sheet_copied)
            Toast.makeText(activity, message, Toast.LENGTH_SHORT).show();
    }

    private static boolean canShow(Activity activity) {
        return activity != null && !activity.isFinishing() && !activity.isDestroyed();
    }

    static void dismiss(Dialog dialog) {
        try { dialog.dismiss(); }
        catch (IllegalArgumentException error) { Log.w("GpuCheck", "Evidence window already removed", error); }
    }

    /** Dialog window, sizing and lifecycle shared by the formatted and the raw view. */
    private static final class Panel {
        final Activity activity;
        final UiKit kit;
        final Dialog dialog;
        final BoundedColumn sheet;
        private final LinearLayout actions;

        Panel(Activity activity, UiKit kit, String title) {
            this.activity = activity;
            this.kit = kit;
            dialog = new Dialog(activity, R.style.EvidenceSheet);
            dialog.setOwnerActivity(activity);
            dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
            dialog.setCanceledOnTouchOutside(true);
            sheet = new BoundedColumn(activity);
            sheet.setOrientation(LinearLayout.VERTICAL);
            GradientDrawable paper = new GradientDrawable();
            paper.setColor(kit.theme.surface);
            float radius = kit.dp(12);
            paper.setCornerRadii(new float[]{radius, radius, radius, radius, 0, 0, 0, 0});
            paper.setStroke(Math.max(1, kit.dp(1)), kit.theme.line);
            sheet.setBackground(paper);
            sheet.setPadding(0, kit.dp(18), 0, 0);
            if (Build.VERSION.SDK_INT >= 28) sheet.setAccessibilityPaneTitle(title);
            actions = kit.row();
            actions.setPadding(kit.dp(20), kit.dp(10), kit.dp(20), kit.dp(12));
        }

        Button action(String label, boolean filled, Runnable work) {
            Button button = kit.button(label);
            kit.styleButton(button, filled);
            if (work != null) button.setOnClickListener(ignored -> work.run());
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, -2, 1);
            if (actions.getChildCount() > 0) params.setMarginStart(kit.dp(10));
            actions.addView(button, params);
            return button;
        }

        Dialog show() {
            sheet.addView(kit.hairline());
            sheet.addView(actions, new LinearLayout.LayoutParams(-1, -2));
            dialog.setContentView(sheet);
            Window window = dialog.getWindow();
            if (window == null) return null;
            window.setBackgroundDrawable(new ColorDrawable(0));
            window.setGravity(Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
            window.setDimAmount(0.5f);
            window.addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);
            window.setWindowAnimations(0);
            window.setNavigationBarColor(kit.theme.surface);
            if (Build.VERSION.SDK_INT >= 30) window.setDecorFitsSystemWindows(true);
            if (Build.VERSION.SDK_INT >= 28) {
                WindowManager.LayoutParams attributes = window.getAttributes();
                attributes.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_NEVER;
                window.setAttributes(attributes);
            }
            sheet.setOnApplyWindowInsetsListener((view, insets) -> { fit(window); return insets; });
            Application application = activity.getApplication();
            Application.ActivityLifecycleCallbacks lifecycle = new Application.ActivityLifecycleCallbacks() {
                @Override public void onActivityCreated(Activity owner, Bundle state) { }
                @Override public void onActivityStarted(Activity owner) { }
                @Override public void onActivityResumed(Activity owner) { }
                @Override public void onActivityPaused(Activity owner) { }
                // Leaving the screen clears the session; a sheet must not return as if it were current.
                @Override public void onActivityStopped(Activity owner) { if (owner == activity) dismiss(dialog); }
                @Override public void onActivitySaveInstanceState(Activity owner, Bundle state) { }
                @Override public void onActivityDestroyed(Activity owner) {
                    if (owner != activity) return;
                    application.unregisterActivityLifecycleCallbacks(this);
                    dismiss(dialog);
                }
            };
            dialog.setOnDismissListener(ignored -> application.unregisterActivityLifecycleCallbacks(lifecycle));
            application.registerActivityLifecycleCallbacks(lifecycle);
            try {
                fit(window);
                dialog.show();
                window.getDecorView().setPadding(0, 0, 0, 0);
                fit(window);
                return dialog;
            } catch (RuntimeException error) {
                application.unregisterActivityLifecycleCallbacks(lifecycle);
                dismiss(dialog);
                Log.w("GpuCheck", "Cannot display evidence panel", error);
                return null;
            }
        }

        /** The floating window already avoids the bars; only its size has to respect the safe area. */
        private void fit(Window window) {
            DisplayMetrics display = activity.getResources().getDisplayMetrics();
            int width = display.widthPixels, height = display.heightPixels;
            if (Build.VERSION.SDK_INT >= 30) {
                WindowMetrics metrics = activity.getWindowManager().getCurrentWindowMetrics();
                Rect bounds = metrics.getBounds();
                android.graphics.Insets bars = metrics.getWindowInsets().getInsetsIgnoringVisibility(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                width = bounds.width() - bars.left - bars.right;
                height = bounds.height() - bars.top - bars.bottom;
            } else {
                Rect visible = new Rect();
                activity.getWindow().getDecorView().getWindowVisibleDisplayFrame(visible);
                if (!visible.isEmpty()) { width = visible.width(); height = visible.height(); }
            }
            sheet.limit(Math.max(1, Math.round(height * 0.88f)));
            int panelWidth = Math.max(1, Math.min(kit.dp(680), width));
            WindowManager.LayoutParams attributes = window.getAttributes();
            if (attributes.width != panelWidth || attributes.height != WindowManager.LayoutParams.WRAP_CONTENT)
                window.setLayout(panelWidth, WindowManager.LayoutParams.WRAP_CONTENT);
        }
    }

    private static final class BoundedColumn extends LinearLayout {
        private int limit = Integer.MAX_VALUE;
        BoundedColumn(Context context) { super(context); }
        void limit(int height) { if (height != limit) { limit = height; requestLayout(); } }
        @Override protected void onMeasure(int width, int height) {
            int available = MeasureSpec.getMode(height) == MeasureSpec.UNSPECIFIED ? limit : Math.min(limit, MeasureSpec.getSize(height));
            super.onMeasure(width, MeasureSpec.makeMeasureSpec(available, MeasureSpec.AT_MOST));
        }
    }
}
