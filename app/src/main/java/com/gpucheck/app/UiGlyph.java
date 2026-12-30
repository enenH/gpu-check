package com.gpucheck.app;

import android.graphics.Canvas;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PixelFormat;
import android.graphics.RectF;
import android.graphics.drawable.Drawable;

/**
 * Status marks. Every state has its own silhouette, so the meaning never depends on colour alone; each mark is also
 * always printed next to its state name.
 */
final class UiGlyph extends Drawable {
    enum Kind { HIGH, MEDIUM, LOW, INFO, CLEAR, OBSERVED, LIMITED, UNSUPPORTED, ERROR, CHECKING, IDLE, LIVE }

    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path path = new Path();
    private final RectF oval = new RectF();
    private final int size, paper;
    private Kind kind = Kind.IDLE;
    private int color;

    /** @param paper colour of the surface below, used for the mark inside a filled shape. */
    UiGlyph(int size, int paper) { this.size = size; this.paper = paper; }

    boolean set(Kind kind, int color) {
        if (this.kind == kind && this.color == color) return false;
        this.kind = kind; this.color = color;
        invalidateSelf();
        return true;
    }

    static Kind of(UiReport.Level level) {
        switch (level) {
            case HIGH: return Kind.HIGH;
            case MEDIUM: return Kind.MEDIUM;
            case LOW: return Kind.LOW;
            default: return Kind.INFO;
        }
    }

    static Kind of(UiReport.State state, UiReport.Level level) {
        switch (state) {
            case HIT: return of(level);
            case CLEAR: return Kind.CLEAR;
            case OBSERVED: return Kind.OBSERVED;
            case LIMITED: return Kind.LIMITED;
            case UNSUPPORTED: return Kind.UNSUPPORTED;
            case CHECKING: return Kind.CHECKING;
            default: return Kind.ERROR;
        }
    }

    @Override public void draw(Canvas canvas) {
        float unit = Math.min(getBounds().width(), getBounds().height()) / 18f;
        canvas.save();
        canvas.translate(getBounds().left, getBounds().top);
        canvas.scale(unit, unit);
        paint.setStrokeCap(Paint.Cap.ROUND);
        paint.setStrokeJoin(Paint.Join.ROUND);
        fill(color);
        switch (kind) {
            case HIGH: // Solid diamond with an exclamation mark.
                polygon(canvas, 9, 0.6f, 17.4f, 9, 9, 17.4f, 0.6f, 9);
                fill(paper);
                canvas.drawRoundRect(8.1f, 4.4f, 9.9f, 10.2f, 0.9f, 0.9f, paint);
                canvas.drawCircle(9, 12.7f, 1.1f, paint);
                break;
            case MEDIUM: // Solid triangle.
                polygon(canvas, 9, 1.4f, 17.2f, 16, 0.8f, 16);
                fill(paper);
                canvas.drawRoundRect(8.15f, 6.2f, 9.85f, 11.2f, 0.85f, 0.85f, paint);
                canvas.drawCircle(9, 13.4f, 1f, paint);
                break;
            case LOW: // Outlined square with an exclamation mark.
                stroke(1.7f);
                canvas.drawRoundRect(2, 2, 16, 16, 1.5f, 1.5f, paint);
                fill(color);
                canvas.drawRoundRect(8.15f, 4.9f, 9.85f, 10, 0.85f, 0.85f, paint);
                canvas.drawCircle(9, 12.6f, 1.05f, paint);
                break;
            case INFO: // Small solid square.
                canvas.drawRoundRect(5.5f, 5.5f, 12.5f, 12.5f, 1, 1, paint);
                break;
            case CLEAR: // Empty ring: queried, nothing matched. Deliberately not a tick.
                stroke(1.7f);
                canvas.drawCircle(9, 9, 6.6f, paint);
                break;
            case OBSERVED:
                stroke(1.7f);
                canvas.drawCircle(9, 9, 6.6f, paint);
                fill(color);
                canvas.drawCircle(9, 9, 2.4f, paint);
                break;
            case LIMITED: // Half-filled ring.
                stroke(1.7f);
                canvas.drawCircle(9, 9, 6.6f, paint);
                fill(color);
                oval.set(2.4f, 2.4f, 15.6f, 15.6f);
                canvas.drawArc(oval, 90, 180, true, paint);
                break;
            case UNSUPPORTED:
                stroke(1.7f);
                canvas.drawCircle(9, 9, 6.6f, paint);
                canvas.drawLine(4.5f, 13.5f, 13.5f, 4.5f, paint);
                break;
            case ERROR:
                stroke(2.2f);
                canvas.drawLine(4, 4, 14, 14, paint);
                canvas.drawLine(14, 4, 4, 14, paint);
                break;
            case CHECKING:
                for (int i = 0; i < 3; i++) canvas.drawCircle(3.6f + i * 5.4f, 9, 1.7f, paint);
                break;
            case LIVE:
                canvas.drawCircle(9, 9, 5, paint);
                break;
            default:
                stroke(1.7f);
                canvas.drawCircle(9, 9, 4.2f, paint);
        }
        canvas.restore();
    }

    private void fill(int value) { paint.setStyle(Paint.Style.FILL); paint.setColor(value); }
    private void stroke(float width) { paint.setStyle(Paint.Style.STROKE); paint.setStrokeWidth(width); paint.setColor(color); }
    private void polygon(Canvas canvas, float... points) {
        path.rewind();
        path.moveTo(points[0], points[1]);
        for (int i = 2; i < points.length; i += 2) path.lineTo(points[i], points[i + 1]);
        path.close();
        canvas.drawPath(path, paint);
    }

    @Override public int getIntrinsicWidth() { return size; }
    @Override public int getIntrinsicHeight() { return size; }
    @Override public void setAlpha(int alpha) { }
    @Override public void setColorFilter(ColorFilter filter) { }
    @Override public int getOpacity() { return PixelFormat.TRANSLUCENT; }
}
