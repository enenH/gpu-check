package com.gpucheck.app;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.graphics.drawable.LayerDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** View factories. All sizes and colours come from {@link UiTheme}; pages never create raw styled views. */
final class UiKit {
    static final Typeface MEDIUM = Typeface.create("sans-serif-medium", Typeface.NORMAL);
    final Context context;
    final UiTheme theme;

    UiKit(Context context) { this.context = context; theme = new UiTheme(context); }

    int dp(float value) { return theme.dp(value); }

    // ---- Containers --------------------------------------------------------------------------------------------

    LinearLayout column() {
        LinearLayout layout = new LinearLayout(context);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    LinearLayout row() {
        LinearLayout layout = new LinearLayout(context);
        layout.setGravity(Gravity.CENTER_VERTICAL);
        layout.setBaselineAligned(false);
        return layout;
    }

    /** A plain sheet of paper: rows inside are separated by hairlines, not by nested cards. */
    LinearLayout panel() {
        LinearLayout panel = column();
        panel.setBackground(shape(theme.surface, theme.line));
        panel.setClipToOutline(true);
        panel.setPadding(dp(1), dp(1), dp(1), dp(1));
        return panel;
    }

    /** Panel whose direct children are separated by hairlines, including children added later. */
    LinearLayout list() {
        LinearLayout list = panel();
        GradientDrawable hairline = new GradientDrawable();
        hairline.setColor(theme.line);
        hairline.setSize(1, Math.max(1, dp(1)));
        list.setDividerDrawable(new InsetDrawable(hairline, dp(UiTheme.L), 0, 0, 0) {
            @Override public int getIntrinsicHeight() { return Math.max(1, dp(1)); }
        });
        list.setShowDividers(LinearLayout.SHOW_DIVIDER_MIDDLE);
        return list;
    }

    View hairline() {
        View line = new View(context);
        line.setBackgroundColor(theme.line);
        line.setLayoutParams(new LinearLayout.LayoutParams(-1, Math.max(1, dp(1))));
        return line;
    }

    static void add(LinearLayout parent, View child, int topMargin) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = topMargin;
        parent.addView(child, params);
    }

    // ---- Text --------------------------------------------------------------------------------------------------

    TextView text(CharSequence value, int size, int color) {
        TextView view = new TextView(context);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setIncludeFontPadding(false);
        view.setFontFeatureSettings("tnum");
        view.setLineSpacing(0, 1.22f);
        return view;
    }

    TextView strong(CharSequence value, int size, int color) {
        TextView view = text(value, size, color);
        view.setTypeface(MEDIUM);
        return view;
    }

    TextView heading(CharSequence value, int size) {
        TextView view = strong(value, size, theme.ink);
        if (Build.VERSION.SDK_INT >= 28) view.setAccessibilityHeading(true);
        return view;
    }

    TextView sectionTitle(int text) { return heading(context.getString(text), UiTheme.HEADING); }

    // ---- Controls ----------------------------------------------------------------------------------------------

    Button button(CharSequence label) {
        Button button = new Button(context);
        button.setText(label);
        button.setAllCaps(false);
        button.setTypeface(MEDIUM);
        button.setTextSize(UiTheme.BODY);
        button.setIncludeFontPadding(false);
        button.setMinWidth(0); button.setMinimumWidth(0);
        button.setMinHeight(dp(UiTheme.TOUCH)); button.setMinimumHeight(dp(UiTheme.TOUCH));
        button.setPadding(dp(UiTheme.L), dp(UiTheme.S), dp(UiTheme.L), dp(UiTheme.S));
        button.setStateListAnimator(null);
        button.setElevation(0);
        return button;
    }

    /** Filled for the one main action, outlined for everything else. */
    void styleButton(Button button, boolean filled) {
        button.setTextColor(filled ? theme.onAccent : theme.ink);
        button.setBackground(ripple(shape(filled ? theme.accent : theme.surface, filled ? theme.accent : theme.lineStrong)));
    }

    void icon(Button button, int drawable, int color, boolean top) {
        Drawable image = context.getDrawable(drawable);
        if (image != null) { image = image.mutate(); image.setTint(color); }
        button.setCompoundDrawablesRelativeWithIntrinsicBounds(top ? null : image, top ? image : null, null, null);
    }

    // ---- Backgrounds -------------------------------------------------------------------------------------------

    GradientDrawable shape(int fill, int stroke) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(fill);
        shape.setCornerRadius(dp(UiTheme.RADIUS));
        shape.setStroke(Math.max(1, dp(1)), stroke);
        return shape;
    }

    RippleDrawable ripple(Drawable content) {
        return new RippleDrawable(ColorStateList.valueOf(theme.ripple), content,
                content == null ? new ColorDrawable(Color.WHITE) : content);
    }

    /** Navigation item: the selected one carries an accent bar on the edge that touches the content. */
    Drawable navigationBackground(boolean selected, boolean rail) {
        if (!selected) return ripple(null);
        LayerDrawable marked = new LayerDrawable(new Drawable[]{new ColorDrawable(theme.accent)});
        marked.setLayerGravity(0, rail ? Gravity.END | Gravity.FILL_VERTICAL : Gravity.TOP | Gravity.FILL_HORIZONTAL);
        if (rail) marked.setLayerWidth(0, dp(3)); else marked.setLayerHeight(0, dp(3));
        return new RippleDrawable(ColorStateList.valueOf(theme.ripple), marked, new ColorDrawable(Color.WHITE));
    }

    // ---- Diffing setters: nothing is laid out again when the value is unchanged --------------------------------

    static void bind(TextView view, CharSequence value) {
        CharSequence next = value == null ? "" : value;
        if (!next.toString().contentEquals(view.getText())) view.setText(next);
    }
    /** Hidden text views never keep old words. */
    static void bindOptional(TextView view, CharSequence value) {
        bind(view, value);
        show(view, value != null && value.length() > 0);
    }
    static void color(TextView view, int color) { if (view.getCurrentTextColor() != color) view.setTextColor(color); }
    static void show(View view, boolean visible) {
        int next = visible ? View.VISIBLE : View.GONE;
        if (view.getVisibility() != next) view.setVisibility(next);
    }

    /** Announces a clickable container as a button; its children supply the words. */
    static void clickable(View view, Runnable action) {
        view.setOnClickListener(ignored -> action.run());
        view.setFocusable(true);
        view.setAccessibilityDelegate(new View.AccessibilityDelegate() {
            @Override public void onInitializeAccessibilityNodeInfo(View host, AccessibilityNodeInfo info) {
                super.onInitializeAccessibilityNodeInfo(host, info);
                info.setClassName(Button.class.getName());
            }
        });
    }

    /** Status mark, title, up to two supporting texts and an optional chevron. Used by every list in the app. */
    final class Entry {
        final LinearLayout root = row();
        final TextView title = strong("", UiTheme.BODY, theme.ink);
        final TextView body = text("", UiTheme.DETAIL, theme.inkSecondary);
        final TextView meta = text("", UiTheme.CAPTION, theme.inkSecondary);
        final TextView trailing = text("", UiTheme.CAPTION, theme.inkSecondary);
        final ImageView chevron = new ImageView(context);
        private final UiGlyph glyph = new UiGlyph(theme.symbol(UiTheme.GLYPH), theme.surface);
        private final ImageView mark = new ImageView(context);

        Entry(Runnable action) {
            root.setGravity(Gravity.TOP);
            root.setMinimumHeight(dp(56));
            root.setPadding(dp(UiTheme.L), dp(14), dp(UiTheme.M), dp(14));
            mark.setImageDrawable(glyph);
            mark.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            LinearLayout.LayoutParams markParams = new LinearLayout.LayoutParams(theme.symbol(UiTheme.GLYPH), theme.symbol(UiTheme.GLYPH));
            markParams.setMarginEnd(dp(UiTheme.M));
            markParams.topMargin = theme.symbol(1);
            root.addView(mark, markParams);
            LinearLayout words = column();
            LinearLayout first = row();
            first.setGravity(Gravity.TOP);
            first.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
            LinearLayout.LayoutParams trailingParams = new LinearLayout.LayoutParams(-2, -2);
            trailingParams.setMarginStart(dp(UiTheme.S));
            trailingParams.topMargin = dp(2);
            first.addView(trailing, trailingParams);
            words.addView(first);
            add(words, body, dp(5));
            add(words, meta, dp(6));
            body.setVisibility(View.GONE); meta.setVisibility(View.GONE); trailing.setVisibility(View.GONE);
            root.addView(words, new LinearLayout.LayoutParams(0, -2, 1));
            chevron.setImageResource(R.drawable.ic_chevron);
            chevron.setImageTintList(ColorStateList.valueOf(theme.lineStrong));
            chevron.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            LinearLayout.LayoutParams chevronParams = new LinearLayout.LayoutParams(theme.symbol(16), theme.symbol(16));
            chevronParams.setMarginStart(dp(UiTheme.S));
            chevronParams.topMargin = theme.symbol(2);
            root.addView(chevron, chevronParams);
            if (action != null) {
                root.setBackground(ripple(null));
                clickable(root, action);
            } else chevron.setVisibility(View.GONE);
        }

        void glyph(UiGlyph.Kind kind, int color) { if (glyph.set(kind, color)) mark.invalidate(); }

        /** For rows whose title already says everything about the state. */
        void noGlyph() { mark.setVisibility(View.GONE); }
    }

    /** ScrollView that can restore a position before its content has been measured. */
    static final class Scroll extends ScrollView {
        private int pending = -1;

        Scroll(Context context) {
            super(context);
            setFillViewport(true);
            setClipToPadding(false);
        }

        /** Shows the beginning, for content that is new to the reader. */
        void toTop() { pending = -1; scrollTo(0, 0); }

        void restore(int position) { pending = position; requestLayout(); }

        /** The position to save: a page that was never shown still owns its restored value. */
        int position() { return pending >= 0 ? pending : getScrollY(); }

        @Override protected void onLayout(boolean changed, int left, int top, int right, int bottom) {
            super.onLayout(changed, left, top, right, bottom);
            if (pending < 0 || getChildCount() == 0 || getHeight() == 0) return;
            int range = getChildAt(0).getHeight() + getPaddingTop() + getPaddingBottom() - getHeight();
            if (range >= pending) { scrollTo(0, pending); pending = -1; }
        }

        @android.annotation.SuppressLint("ClickableViewAccessibility") // Only observes; the scroll view handles the gesture.
        @Override public boolean onTouchEvent(android.view.MotionEvent event) {
            pending = -1; // The reader has taken over.
            return super.onTouchEvent(event);
        }
    }
}
