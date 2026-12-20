package in.linkcheck.app;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RadialGradient;
import android.graphics.Shader;
import android.graphics.SweepGradient;
import android.os.Build;
import android.os.SystemClock;
import android.view.View;

/** A small, resolution-independent radar illustration for the landing screen. */
public final class AuroraArt extends View {
    private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path shield = new Path();
    private final Path inset = new Path();
    private final long start = SystemClock.uptimeMillis();
    private boolean active = true;
    private boolean scanning;
    public AuroraArt(Context context) {
        super(context);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
        shield.moveTo(0, -37); shield.lineTo(29, -25); shield.lineTo(27, 2);
        shield.cubicTo(25, 19, 13, 31, 0, 39);
        shield.cubicTo(-13, 31, -25, 19, -27, 2);
        shield.lineTo(-29, -25); shield.close();
        inset.moveTo(0, -30); inset.lineTo(23, -21); inset.lineTo(21, 1);
        inset.cubicTo(19, 15, 9, 26, 0, 31);
        inset.cubicTo(-9, 26, -19, 15, -21, 1);
        inset.lineTo(-23, -21); inset.close();
    }
    public void setActive(boolean value) { active = value; invalidate(); }
    public void setScanning(boolean value) { scanning = value; invalidate(); }
    private void stroke(int color, float width) {
        p.setShader(null); p.setColor(color); p.setStyle(Paint.Style.STROKE);
        p.setStrokeWidth(width); p.setStrokeCap(Paint.Cap.ROUND); p.setStrokeJoin(Paint.Join.ROUND);
    }
    @Override protected void onDraw(Canvas c) {
        super.onDraw(c);
        float density = getResources().getDisplayMetrics().density;
        float w = getWidth()/density, h = getHeight()/density;
        c.save(); c.scale(density, density);
        float cx = w/2, cy = h/2;
        c.translate(cx, cy);
        boolean animate = active && (Build.VERSION.SDK_INT < 26 || ValueAnimator.areAnimatorsEnabled());
        float phase = animate ? (SystemClock.uptimeMillis()-start)%7000 / 7000f : .2f;
        p.setStyle(Paint.Style.FILL); p.setColor(Color.WHITE);
        p.setShader(new RadialGradient(-12, 0, Math.min(w*.46f, 132), 0x6652e9ef, 0x0052e9ef, Shader.TileMode.CLAMP));
        c.drawCircle(-12, 0, Math.min(w*.46f, 132), p);
        p.setShader(new RadialGradient(45, -8, 84, 0x556d5fff, 0x006d5fff, Shader.TileMode.CLAMP));
        c.drawCircle(45, -8, 84, p); p.setShader(null);
        // Fine field marks and orbital contours.
        for (int x = -((int)w/2)+12; x < w/2-8; x+=12) {
            for (int y = -((int)h/2)+8; y < h/2-5; y+=12) {
                p.setColor(0x345c8a9c); c.drawCircle(x, y, .7f, p);
            }
        }
        if (scanning) {
            c.save();
            float sweep = animate ? (SystemClock.uptimeMillis()-start)%2600 / 2600f : .2f;
            c.rotate(sweep * 360);
            p.setStyle(Paint.Style.FILL);
            p.setColor(Color.WHITE);
            p.setShader(new SweepGradient(0, 0,
                    new int[]{0x555fffe8, 0x005fffe8, 0x005fffe8, 0x225fffe8, 0x555fffe8},
                    new float[]{0f, .04f, .72f, .96f, 1f}));
            c.drawCircle(0, 0, 64, p);
            p.setShader(null);
            stroke(0x997cfff0, 1f);
            c.drawLine(32, 0, 64, 0, p);
            c.restore();
        }
        stroke(0x4466b5c8, .8f);
        c.drawCircle(0, 0, 47, p); c.drawCircle(0, 0, 64, p);
        c.drawOval(-w*.42f, -24, w*.42f, 24, p);
        c.drawLine(-w*.43f, 0, -43, 0, p); c.drawLine(43, 0, w*.43f, 0, p);
        stroke(0x8856d9e2, 1.25f);
        c.drawArc(-64,-64,64,64,205,47,false,p);
        c.drawArc(-64,-64,64,64,24,42,false,p);
        c.drawArc(-47,-47,47,47,285,52,false,p);
        float angle = phase*360;
        c.save(); c.rotate(angle);
        stroke(0x765bf3eb, 1.5f); c.drawArc(-64,-64,64,64,0,18,false,p);
        p.setStyle(Paint.Style.FILL); p.setColor(0xff89fff0); c.drawCircle(64,0,2.4f,p);
        c.restore();
        p.setStyle(Paint.Style.FILL); p.setColor(0xff72e8e4);
        c.drawCircle(-w*.34f, 0, 2.2f,p);
        p.setColor(0xffa49aff); c.drawCircle(w*.34f, 0, 2.2f,p);
        // Layered shield with a crisp illuminated edge.
        p.setStyle(Paint.Style.FILL); p.setColor(0x3345e6e4); c.drawPath(shield,p);
        p.setColor(Color.WHITE);
        p.setShader(new LinearGradient(-25,-30,28,35,0xff214e62,0xff132a45,Shader.TileMode.CLAMP));
        c.drawPath(shield,p); p.setShader(null);
        stroke(0xff75f2ed, 2.2f); c.drawPath(shield,p);
        stroke(0x8887c7e0, .85f); c.drawPath(inset,p);
        stroke(0xffa1fff2, 3.3f);
        Path check = new Path(); check.moveTo(-12,1); check.lineTo(-4,9); check.lineTo(13,-9);
        c.drawPath(check,p);
        c.restore();
        if (animate && isShown() && getWindowVisibility() == VISIBLE) postInvalidateDelayed(32);
    }
}
