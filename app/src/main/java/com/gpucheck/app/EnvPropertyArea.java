package com.gpucheck.app;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;

/**
 * Bounded reader for one bionic property area (/dev/__properties__/u:object_r:*_prop:s0). Pure JDK code.
 *
 * Layout (bionic prop_area.h / prop_info.h): 128-byte header {bytes_used, serial, magic, version, reserved[28]}, then
 * data[]. Offsets are relative to data[]. trie node = {namelen, prop, left, right, children, name[]}; prop_info =
 * {serial, value[92], name[]}; a long value sets bit 16 of serial and stores its offset, relative to the prop_info, at +60.
 * The allocator only ever appends 4-byte aligned objects, so on an untouched area the reachable objects tile
 * [0, bytes_used) exactly. Newer bionic reserves a 92-byte dirty-backup slot directly after the root node.
 */
final class EnvPropertyArea {
    static final int MAGIC = 0x504F5250, VERSION = 0xFC6ED0AB;
    static final int HEADER = 128, NODE = 20, VALUE_MAX = 92, INFO = 4 + VALUE_MAX, LONG_FLAG = 1 << 16, LONG_OFFSET_AT = 60;
    static final int MAX_FILE = 2 * 1024 * 1024, MAX_STEPS = 20000, MAX_NAME = 1024, MAX_VALUE = 64 * 1024;

    static final class Entry {
        final String name, value;
        /** Modification counter from the serial. Always zero for ro.* on AOSP: init refuses a second write. */
        final int counter;
        final int offset;
        final boolean isLong, ascii;
        Entry(String name, String value, int counter, int offset, boolean isLong, boolean ascii) {
            this.name = name; this.value = value; this.counter = counter;
            this.offset = offset; this.isLong = isLong; this.ascii = ascii;
        }
    }

    final List<Entry> entries = new ArrayList<>();
    int bytesUsed, nodes, holes, holeBytes;
    boolean dirtyBackup;
    /** Property created last, i.e. at the highest offset. */
    Entry last;

    private final ByteBuffer data;
    private final List<int[]> objects = new ArrayList<>();

    private EnvPropertyArea(ByteBuffer data) { this.data = data; }

    /** Throws IllegalArgumentException for anything that is not a well-formed area; never loops or overreads. */
    static EnvPropertyArea parse(byte[] file) {
        if (file == null || file.length < HEADER + NODE || file.length > MAX_FILE) throw bad("size");
        ByteBuffer raw = ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN);
        if (raw.getInt(8) != MAGIC) throw bad("magic");
        if (raw.getInt(12) != VERSION) throw bad("version");
        int used = raw.getInt(0);
        if (used < NODE || used > file.length - HEADER || (used & 3) != 0) throw bad("bytes_used");
        raw.position(HEADER); raw.limit(HEADER + used);
        EnvPropertyArea area = new EnvPropertyArea(raw.slice().order(ByteOrder.LITTLE_ENDIAN));
        area.bytesUsed = used;
        area.walk();
        area.measureHoles();
        return area;
    }

    Entry find(String name) {
        for (Entry entry : entries) if (entry.name.equals(name)) return entry;
        return null;
    }

    private static final class Step {
        final int offset; final String prefix;
        Step(int offset, String prefix) { this.offset = offset; this.prefix = prefix; }
    }

    private void walk() {
        BitSet seen = new BitSet();
        ArrayDeque<Step> pending = new ArrayDeque<>();
        objects.add(new int[] {0, NODE});  // The root node has an empty name and no properties.
        if (data.getInt(0) != 0) throw bad("root");
        push(pending, data.getInt(16), "");
        while (!pending.isEmpty()) {
            if (++nodes > MAX_STEPS) throw bad("step limit");
            Step step = pending.pop();
            int at = step.offset;
            range(at, NODE);
            if (seen.get(at >> 2)) throw bad("cycle");
            seen.set(at >> 2);
            int nameLength = data.getInt(at);
            if (nameLength <= 0 || nameLength > MAX_NAME) throw bad("node name");
            range(at + NODE, nameLength + 1);
            if (data.get(at + NODE + nameLength) != 0) throw bad("node name end");
            String full = step.prefix + text(at + NODE, nameLength);
            object(at, NODE + nameLength + 1);
            int info = data.getInt(at + 4);
            if (info != 0) property(info, full);
            push(pending, data.getInt(at + 8), step.prefix);
            push(pending, data.getInt(at + 12), step.prefix);
            push(pending, data.getInt(at + 16), full + ".");
        }
    }

    private void property(int at, String path) {
        range(at, INFO + 1);
        int serial = data.getInt(at), nameEnd = end(at + INFO, MAX_NAME);
        // The stored full name must equal the trie path: a built-in check that offsets are interpreted correctly.
        if (!path.equals(text(at + INFO, nameEnd - at - INFO))) throw bad("name mismatch");
        object(at, nameEnd - at + 1);
        boolean isLong = (serial & LONG_FLAG) != 0;
        int from, length;
        if (isLong) {
            int relative = data.getInt(at + LONG_OFFSET_AT);
            if (relative <= 0 || relative > bytesUsed) throw bad("long offset");
            from = at + relative;
            length = end(from, MAX_VALUE) - from;
            object(from, length + 1);
        } else {
            from = at + 4;
            length = serial >>> 24;
            if (length >= VALUE_MAX || data.get(from + length) != 0) throw bad("value length");
        }
        boolean ascii = true;
        for (int i = 0; i < length && ascii; i++) ascii = data.get(from + i) > 0;
        Entry entry = new Entry(path, text(from, length), serial & (isLong ? 0xFFFF : 0xFFFFFF), at, isLong, ascii);
        entries.add(entry);
        if (last == null || entry.offset > last.offset) last = entry;
    }

    /** Unreachable bytes between allocated objects: left behind when a property is unlinked and written again. */
    private void measureHoles() {
        objects.sort((a, b) -> Integer.compare(a[0], b[0]));
        int position = 0;
        for (int[] object : objects) {
            if (object[0] < position) throw bad("overlap");
            gap(position, object[0]);
            position = object[0] + object[1];
        }
        if (position > bytesUsed) throw bad("end");
        gap(position, bytesUsed);
    }

    private void gap(int from, int to) {
        if (to == from) return;
        if (from == NODE && to - from >= VALUE_MAX) { dirtyBackup = true; from += VALUE_MAX; }
        if (to > from) { holes++; holeBytes += to - from; }
    }

    private void push(ArrayDeque<Step> pending, int offset, String prefix) {
        if (offset != 0) pending.push(new Step(offset, prefix));
    }
    private void object(int at, int size) { objects.add(new int[] {at, (size + 3) & ~3}); }
    private void range(int at, int size) {
        if (at < 0 || (at & 3) != 0 && size == NODE || size < 0 || at > bytesUsed - size) throw bad("range");
    }
    private int end(int from, int limit) {
        for (int i = from; i >= 0 && i < bytesUsed && i - from <= limit; i++) if (data.get(i) == 0) return i;
        throw bad("unterminated");
    }
    private String text(int from, int length) {
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) out[i] = data.get(from + i);
        return new String(out, StandardCharsets.UTF_8);
    }
    private static IllegalArgumentException bad(String what) { return new IllegalArgumentException("property area: " + what); }
}
