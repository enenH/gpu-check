package com.gpucheck.app;

import android.graphics.Canvas;
import android.graphics.Paint;
import android.view.View;

/** Single-core CPU scale: the track ends at 100%. A larger load fills it, an unknown load leaves it dashed. */
@android.annotation.SuppressLint("ViewConstructor") // Created in code only.
final class UiMeter extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final UiTheme theme;
    private double value = Double.NaN;
    private int color;

    UiMeter(UiKit kit) {
        super(kit.context);
        theme = kit.theme;
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
    }

    void set(double value, int color) {
        if (Double.compare(this.value, value) == 0 && this.color == color) return;
        this.value = value; this.color = color;
        invalidate();
    }

    @Override protected void onDraw(Canvas canvas) {
        float width = getWidth(), height = getHeight();
        paint.setColor(theme.line);
        if (!(value >= 0)) {
            for (float x = 0; x < width; x += theme.dp(8)) canvas.drawRect(x, 0, Math.min(width, x + theme.dp(4)), height, paint);
            return;
        }
        canvas.drawRect(0, 0, width, height, paint);
        paint.setColor(color);
        float end = (float) (width * Math.min(100, value) / 100);
        if (value > 0) canvas.drawRect(0, 0, Math.max(end, theme.dp(2)), height, paint);
    }
}
