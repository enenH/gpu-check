package com.gpucheck.app;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Random;

/** Runs with the JDK only. Extra arguments are real property-area files to parse. */
public final class EnvPropertyAreaTest {
    private static int passed;

    public static void main(String[] args) throws Exception {
        run("values, counters and last entry", EnvPropertyAreaTest::values);
        run("long value", EnvPropertyAreaTest::longValue);
        run("old layout without backup slot", EnvPropertyAreaTest::oldLayout);
        run("unlinked property leaves a hole", EnvPropertyAreaTest::hole);
        run("trailing hole", EnvPropertyAreaTest::trailingHole);
        run("in-place update raises the counter", EnvPropertyAreaTest::counter);
        run("bad header is rejected", EnvPropertyAreaTest::badHeader);
        run("cycle and wild offsets are rejected", EnvPropertyAreaTest::badOffsets);
        run("random damage never escapes", EnvPropertyAreaTest::fuzz);
        for (String file : args) {
            EnvPropertyArea area = EnvPropertyArea.parse(Files.readAllBytes(Paths.get(file)));
            int changed = 0;
            for (EnvPropertyArea.Entry entry : area.entries) if (entry.name.startsWith("ro.") && entry.counter != 0) changed++;
            System.out.println(Paths.get(file).getFileName() + ": entries=" + area.entries.size() + " holes=" + area.holes
                    + " changedReadOnly=" + changed + " backup=" + area.dirtyBackup + " last="
                    + (area.last == null ? "-" : area.last.name));
            check(area.holes == 0 && changed == 0);
        }
        System.out.println("EnvPropertyArea: " + passed + " tests passed.");
    }

    /** Minimal writer that follows bionic's append-only allocation. */
    private static final class Area {
        final ByteBuffer data = ByteBuffer.allocate(8192).order(ByteOrder.LITTLE_ENDIAN);
        int used;
        Area(boolean backup) { used = backup ? 20 + 92 : 20; }
        int node(String name, int parentField) {
            int at = alloc(20 + name.length() + 1);
            data.putInt(at, name.length());
            text(at + 20, name);
            data.putInt(parentField, at);
            return at;
        }
        int property(int node, String name, String value, int counter) {
            int at = alloc(96 + name.length() + 1);
            if (value.length() >= 92) {
                int place = alloc(value.length() + 1);
                data.putInt(at, 1 << 16 | 55 << 24 | counter);
                data.putInt(at + 60, place - at);
                text(place, value);
            } else { data.putInt(at, value.length() << 24 | counter); text(at + 4, value); }
            text(at + 96, name);
            data.putInt(node + 4, at);
            return at;
        }
        int alloc(int size) { int at = used; used += size + 3 & ~3; return at; }
        void text(int at, String value) {
            byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < bytes.length; i++) data.put(at + i, bytes[i]);
        }
        byte[] file() {
            ByteBuffer out = ByteBuffer.allocate(128 + 8192).order(ByteOrder.LITTLE_ENDIAN);
            out.putInt(0, used).putInt(8, 0x504F5250).putInt(12, 0xFC6ED0AB);
            System.arraycopy(data.array(), 0, out.array(), 128, 8192);
            return out.array();
        }
    }
    private static int secure, debuggable;
    private static Area sample(boolean backup) {
        Area area = new Area(backup);
        int ro = area.node("ro", 16);
        secure = area.node("secure", ro + 16);
        area.property(secure, "ro.secure", "1", 0);
        debuggable = area.node("debuggable", secure + 8);
        area.property(debuggable, "ro.debuggable", "0", 0);
        return area;
    }

    private static void values() {
        EnvPropertyArea area = EnvPropertyArea.parse(sample(true).file());
        check(area.entries.size() == 2 && area.dirtyBackup && area.holes == 0);
        check(area.find("ro.secure").value.equals("1") && area.find("ro.debuggable").value.equals("0"));
        check(area.last.name.equals("ro.debuggable") && area.last.counter == 0 && area.find("ro.none") == null);
    }
    private static void longValue() {
        Area area = sample(true);
        char[] text = new char[200];
        Arrays.fill(text, 'x');
        area.property(area.node("long", debuggable + 12), "ro.long", new String(text), 0);
        EnvPropertyArea parsed = EnvPropertyArea.parse(area.file());
        check(parsed.find("ro.long").isLong && parsed.find("ro.long").value.length() == 200 && parsed.holes == 0);
    }
    private static void oldLayout() {
        EnvPropertyArea area = EnvPropertyArea.parse(sample(false).file());
        check(!area.dirtyBackup && area.holes == 0 && area.entries.size() == 2);
    }
    private static void hole() {
        Area area = sample(true);
        area.property(secure, "ro.secure", "1", 0);  // resetprop style: the first record is abandoned
        EnvPropertyArea parsed = EnvPropertyArea.parse(area.file());
        check(parsed.holes == 1 && parsed.holeBytes == 108 && parsed.last.name.equals("ro.secure"));
    }
    private static void trailingHole() {
        Area area = sample(true);
        area.alloc(40);
        check(EnvPropertyArea.parse(area.file()).holes == 1);
    }
    private static void counter() {
        Area area = sample(true);
        area.data.putInt(area.data.getInt(secure + 4), 1 << 24 | 2);
        check(EnvPropertyArea.parse(area.file()).find("ro.secure").counter == 2);
    }
    private static void badHeader() {
        byte[] file = sample(true).file();
        for (int at : new int[] {8, 12}) { byte[] copy = file.clone(); copy[at] ^= 1; rejected(copy); }
        byte[] huge = file.clone(); huge[3] = 0x7F; rejected(huge);
        rejected(null); rejected(new byte[10]);
    }
    private static void badOffsets() {
        Area cycle = sample(true);
        cycle.data.putInt(debuggable + 8, secure);
        rejected(cycle.file());
        Area wild = sample(true);
        wild.data.putInt(debuggable + 16, 0x7FFFFFF0);
        rejected(wild.file());
        Area negative = sample(true);
        negative.data.putInt(debuggable + 4, -4);
        rejected(negative.file());
    }
    private static void fuzz() {
        Random random = new Random(7);
        byte[] file = sample(true).file();
        for (int i = 0; i < 20000; i++) {
            byte[] copy = file.clone();
            for (int j = 0; j < 4; j++) copy[128 + random.nextInt(480)] = (byte) random.nextInt();
            try { EnvPropertyArea.parse(copy); } catch (IllegalArgumentException expected) { /* any other type fails */ }
        }
    }

    private static void rejected(byte[] file) {
        try { EnvPropertyArea.parse(file); } catch (IllegalArgumentException expected) { return; }
        throw new AssertionError("accepted malformed area");
    }
    private static void check(boolean condition) { if (!condition) throw new AssertionError(); }
    private static void run(String name, Runnable test) {
        try { test.run(); passed++; } catch (Throwable error) { throw new AssertionError(name, error); }
    }
}
