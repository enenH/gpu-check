package com.gpucheck.app;

import android.content.Context;
import android.content.res.Configuration;

/** Resolved design tokens for one Context. Colours come from values/ and values-night/, so they follow the system. */
final class UiTheme {
    // Type scale in sp. Nothing user-visible is set below CAPTION.
    static final int DISPLAY = 24, TITLE = 22, HEADING = 16, BODY = 15, DETAIL = 13, CAPTION = 12;
    // Spacing scale in dp.
    static final int XS = 4, S = 8, M = 12, L = 16, XL = 24;
    static final int TOUCH = 48, RADIUS = 6, GLYPH = 18;

    final int background, surface, sunken, line, lineStrong, ink, inkSecondary, accent, onAccent;
    final int danger, dangerSurface, warning, warningSurface, ripple;
    final boolean night;
    /** Navigation moves to the side when the window is wide or too low for two stacked bars. */
    final boolean rail;
    /** Two columns on the overview. */
    final boolean wide;
    /** Large text or a very narrow window: side-by-side cells become rows. */
    final boolean stacked;
    /** Fixed page headers would leave too little room for the content, so they scroll with it. */
    final boolean scrollHeaders;
    private final float density, symbolScale;

    UiTheme(Context context) {
        background = context.getColor(R.color.ui_background);
        surface = context.getColor(R.color.ui_surface);
        sunken = context.getColor(R.color.ui_sunken);
        line = context.getColor(R.color.ui_line);
        lineStrong = context.getColor(R.color.ui_line_strong);
        ink = context.getColor(R.color.ui_ink);
        inkSecondary = context.getColor(R.color.ui_ink_secondary);
        accent = context.getColor(R.color.ui_accent);
        onAccent = context.getColor(R.color.ui_on_accent);
        danger = context.getColor(R.color.ui_danger);
        dangerSurface = context.getColor(R.color.ui_danger_surface);
        warning = context.getColor(R.color.ui_warning);
        warningSurface = context.getColor(R.color.ui_warning_surface);
        ripple = context.getColor(R.color.ui_ripple);
        Configuration configuration = context.getResources().getConfiguration();
        night = (configuration.uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        density = context.getResources().getDisplayMetrics().density;
        rail = configuration.screenWidthDp >= 600 || configuration.screenHeightDp < 480;
        wide = configuration.screenWidthDp >= 720 && configuration.fontScale < 1.5f;
        symbolScale = Math.max(1f, Math.min(1.6f, configuration.fontScale));
        stacked = configuration.fontScale >= 1.3f || configuration.screenWidthDp < 330;
        scrollHeaders = configuration.screenHeightDp < 560 || configuration.fontScale >= 1.5f;
    }

    int dp(float value) { return Math.round(value * density); }

    /** Size of a symbol that stands next to text and grows with it. */
    int symbol(float value) { return Math.round(value * density * symbolScale); }

    int levelColor(UiReport.Level level) {
        return level == UiReport.Level.HIGH ? danger : level == UiReport.Level.MEDIUM ? warning : ink;
    }

    int stateColor(UiReport.State state, UiReport.Level level) {
        switch (state) {
            case HIT: return levelColor(level);
            case LIMITED: case ERROR: return warning;
            case CLEAR: return ink;
            default: return inkSecondary;
        }
    }
}
