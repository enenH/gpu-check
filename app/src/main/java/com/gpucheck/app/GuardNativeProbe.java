package com.gpucheck.app;

import android.content.Context;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.function.BooleanSupplier;

/** Runs one bundled collector as a separate ordinary-UID process, so a crash cannot take the App down. */
final class GuardNativeProbe implements GuardProbe {
    private static final int MAX_OUTPUT = 512 * 1024;
    private final File binary;
    private final String group;
    private final long timeoutMs;

    GuardNativeProbe(Context context, String library, String group, long timeoutMs) {
        binary = new File(context.getApplicationInfo().nativeLibraryDir, library);
        this.group = group;
        this.timeoutMs = timeoutMs;
    }

    @Override public JSONObject collect(BooleanSupplier cancelled) throws Exception {
        if (!binary.isFile()) throw new IllegalStateException("缺少原生采集器：" + binary.getName());
        Process child = new ProcessBuilder(binary.getAbsolutePath()).redirectErrorStream(false)
                .redirectError(new File("/dev/null")).start();
        try {
            child.getOutputStream().close();
            InputStream input = child.getInputStream();
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[16384];
            long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
            while (true) {
                if (cancelled.getAsBoolean()) throw new java.util.concurrent.CancellationException();
                if (System.nanoTime() > deadline) throw new java.util.concurrent.TimeoutException("采集器超时：" + group);
                // A pipe read cannot be interrupted, so only read bytes already queued.
                if (input.available() > 0) {
                    int count = input.read(buffer, 0, Math.min(buffer.length, input.available()));
                    if (count > 0) output.write(buffer, 0, count);
                    if (output.size() > MAX_OUTPUT) throw new IllegalStateException("采集结果超出上限：" + group);
                } else if (exited(child)) {
                    if (input.available() <= 0) break;
                } else Thread.sleep(20);
            }
            int exit = child.exitValue();
            if (exit != 0) throw new IllegalStateException("采集器异常退出（" + exit + "）：" + group);
            JSONObject result = new JSONObject(new String(output.toByteArray(), StandardCharsets.UTF_8));
            if (result.optInt("schema") != 1 || !group.equals(result.optString("group")) || result.optJSONArray("checks") == null)
                throw new IllegalStateException("采集结果格式不符：" + group);
            return result;
        } finally { child.destroy(); }
    }

    private static boolean exited(Process child) {
        try { child.exitValue(); return true; } catch (IllegalThreadStateException running) { return false; }
    }
}
