package com.gpucheck.app;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Bounded DER reader for the Android key attestation extension. Pure JDK code; it does not judge trust. */
final class EnvAttestation {
    static final String OID = "1.3.6.1.4.1.11129.2.1.17";
    static final int TAG_ROOT_OF_TRUST = 704, TAG_OS_PATCH = 706, TAG_APPLICATION_ID = 709;
    /**
     * SHA-256 of the SubjectPublicKeyInfo of every root served by https://android.googleapis.com/attestation/root,
     * fetched 2026-12-30: RSA f92009e853b6b045, ECDSA "Key Attestation CA1", ML-DSA "PQC Key Attestation CA1".
     */
    static final List<String> GOOGLE_ROOTS = Arrays.asList(
            "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
            "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
            "448683040b314116a2de8d318812da1d14ee2102a661859d8a8750ab1e4234c1");
    private static final int MAX_BYTES = 64 * 1024, MAX_CHILDREN = 256;

    int version, securityLevel, keymasterLevel, bootState = -1, osPatch = -1;
    byte[] challenge = {}, bootKey, bootHash;
    boolean hasRootOfTrust, rootOfTrustInHardware, deviceLocked;
    final List<String> packages = new ArrayList<>();
    final List<byte[]> signatureDigests = new ArrayList<>();

    /** @param extension the value of X509Certificate.getExtensionValue, i.e. an OCTET STRING around KeyDescription */
    static EnvAttestation parse(byte[] extension) {
        if (extension == null || extension.length > MAX_BYTES) throw bad("size");
        byte[] body = whole(extension).expect(0, 4).bytes();
        List<Der> items = whole(body).expect(0, 16).children();
        if (items.size() < 8) throw bad("KeyDescription");
        EnvAttestation out = new EnvAttestation();
        out.version = items.get(0).expect(0, 2).number();
        out.securityLevel = items.get(1).expect(0, 10).number();
        out.keymasterLevel = items.get(3).expect(0, 10).number();
        out.challenge = items.get(4).expect(0, 4).bytes();
        out.list(items.get(6).expect(0, 16), false);
        out.list(items.get(7).expect(0, 16), true);
        return out;
    }

    private void list(Der list, boolean hardware) {
        for (Der item : list.children()) {
            if (item.tagClass != 2) continue;
            // A hardware-enforced value always wins over a software-enforced one.
            if (item.tag == TAG_ROOT_OF_TRUST && (hardware || !hasRootOfTrust)) {
                List<Der> root = item.only().expect(0, 16).children();
                if (root.size() < 3) throw bad("RootOfTrust");
                bootKey = root.get(0).expect(0, 4).bytes();
                deviceLocked = root.get(1).expect(0, 1).bool();
                bootState = root.get(2).expect(0, 10).number();
                bootHash = root.size() > 3 ? root.get(3).expect(0, 4).bytes() : null;
                hasRootOfTrust = true; rootOfTrustInHardware = hardware;
            } else if (item.tag == TAG_OS_PATCH) osPatch = item.only().expect(0, 2).number();
            else if (item.tag == TAG_APPLICATION_ID) applicationId(item.only().expect(0, 4).bytes());
        }
    }

    private void applicationId(byte[] der) {
        List<Der> parts = whole(der).expect(0, 16).children();
        if (parts.size() < 2) throw bad("AttestationApplicationId");
        packages.clear(); signatureDigests.clear();
        for (Der info : parts.get(0).expect(0, 17).children())
            packages.add(new String(info.expect(0, 16).children().get(0).expect(0, 4).bytes(), StandardCharsets.UTF_8));
        for (Der digest : parts.get(1).expect(0, 17).children()) signatureDigests.add(digest.expect(0, 4).bytes());
    }

    private static Der whole(byte[] bytes) {
        Der der = Der.read(bytes, 0, bytes.length);
        if (der.end != bytes.length) throw bad("trailing data");
        return der;
    }
    private static IllegalArgumentException bad(String what) { return new IllegalArgumentException("DER: " + what); }

    static final class Der {
        final byte[] buffer; final int tagClass, tag, start, end;
        private Der(byte[] buffer, int tagClass, int tag, int start, int end) {
            this.buffer = buffer; this.tagClass = tagClass; this.tag = tag; this.start = start; this.end = end;
        }

        static Der read(byte[] b, int at, int limit) {
            if (at >= limit) throw bad("truncated tag");
            int first = b[at++] & 0xFF, tag = first & 31;
            if (tag == 31) {  // High-tag-number form, needed for context tags such as [704].
                tag = 0;
                for (int i = 0; ; i++) {
                    if (at >= limit || i == 4) throw bad("tag");
                    int next = b[at++] & 0xFF;
                    tag = tag << 7 | next & 127;
                    if ((next & 128) == 0) break;
                }
            }
            if (at >= limit) throw bad("truncated length");
            int length = b[at++] & 0xFF;
            if (length > 127) {
                int count = length & 127;
                if (count == 0 || count > 3 || count > limit - at) throw bad("length");
                length = 0;
                while (count-- > 0) length = length << 8 | b[at++] & 0xFF;
            }
            if (length > limit - at) throw bad("overrun");
            return new Der(b, first >> 6, tag, at, at + length);
        }

        Der expect(int wantedClass, int wantedTag) {
            if (tagClass != wantedClass || tag != wantedTag) throw bad("tag " + tagClass + ":" + tag);
            return this;
        }
        List<Der> children() {
            List<Der> out = new ArrayList<>();
            for (int at = start; at < end; ) {
                if (out.size() == MAX_CHILDREN) throw bad("too many children");
                Der child = read(buffer, at, end);
                out.add(child);
                at = child.end;
            }
            return out;
        }
        Der only() {
            Der child = read(buffer, start, end);
            if (child.end != end) throw bad("explicit tag");
            return child;
        }
        byte[] bytes() { return Arrays.copyOfRange(buffer, start, end); }
        boolean bool() {
            if (end - start != 1) throw bad("boolean");
            return buffer[start] != 0;
        }
        int number() {
            if (end == start || end - start > 4 || buffer[start] < 0) throw bad("integer");
            int value = 0;
            for (int i = start; i < end; i++) value = value << 8 | buffer[i] & 0xFF;
            return value;
        }
    }
}
