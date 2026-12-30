package com.gpucheck.app;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Random;

/** Runs with the JDK only. Builds synthetic KeyDescription values and checks parsing and the verdict rules. */
public final class EnvAttestationTest {
    private static int passed;
    private static final byte[] CHALLENGE = {1, 2, 3, 4};

    public static void main(String[] args) {
        run("locked device", EnvAttestationTest::locked);
        run("software root of trust is not hardware", EnvAttestationTest::software);
        run("hardware list wins over software list", EnvAttestationTest::precedence);
        run("application id", EnvAttestationTest::identity);
        run("truncation and damage are rejected", EnvAttestationTest::damage);
        run("verdict: property locked, hardware unlocked", EnvAttestationTest::contradiction);
        run("verdict: unverified chain never raises a hit", EnvAttestationTest::unverified);
        run("verdict: remaining cases", EnvAttestationTest::others);
        System.out.println("EnvAttestation: " + passed + " tests passed.");
    }

    private static byte[] der(int tag, byte[]... parts) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (byte[] part : parts) body.write(part, 0, part.length);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (tag > 0xFFFF) { out.write(tag >> 16); out.write(tag >> 8); }
        out.write(tag);
        int length = body.size();
        if (length > 127) { out.write(0x82); out.write(length >> 8); }
        out.write(length);
        out.write(body.toByteArray(), 0, length);
        return out.toByteArray();
    }
    private static byte[] number(int tag, int value) { return der(tag, new byte[] {(byte) value}); }
    private static byte[] text(String value) { return der(4, value.getBytes(StandardCharsets.UTF_8)); }
    private static byte[] root(boolean locked, int state) {  // [704] = BF 85 40
        return der(0xBF8540, der(0x30, der(4, new byte[32]), der(1, new byte[] {(byte) (locked ? 0xFF : 0)}),
                number(10, state), der(4, new byte[32])));
    }
    private static byte[] application() {  // [709] = BF 85 45
        return der(0xBF8545, der(4, der(0x30, der(0x31, der(0x30, text("com.gpucheck.app"), number(2, 1))),
                der(0x31, der(4, new byte[] {9, 9})))));
    }
    private static byte[] extension(int level, byte[] software, byte[] hardware) {
        return der(4, der(0x30, number(2, 4), number(10, level), number(2, 41), number(10, level), der(4, CHALLENGE), der(4),
                der(0x30, software), der(0x30, hardware)));
    }
    private static EnvAttestation parsed(boolean locked, int state) {
        return EnvAttestation.parse(extension(1, application(), root(locked, state)));
    }

    private static void locked() {
        EnvAttestation a = parsed(true, 0);
        check(a.version == 4 && a.securityLevel == 1 && a.hasRootOfTrust && a.rootOfTrustInHardware);
        check(a.deviceLocked && a.bootState == 0 && a.bootHash.length == 32 && a.challenge.length == 4);
        check(!parsed(false, 2).deviceLocked && parsed(false, 2).bootState == 2);
    }
    private static void software() {
        EnvAttestation a = EnvAttestation.parse(extension(1, root(true, 0), new byte[0]));
        check(a.hasRootOfTrust && !a.rootOfTrustInHardware);
        check(verdict(facts(a, true)).state.equals("LIMITED"));
    }
    private static void precedence() {
        check(!EnvAttestation.parse(extension(1, root(true, 0), root(false, 2))).deviceLocked);
    }
    private static void identity() {
        EnvAttestation a = parsed(true, 0);
        check(a.packages.size() == 1 && a.packages.get(0).equals("com.gpucheck.app") && a.signatureDigests.get(0)[0] == 9);
    }
    private static void damage() {
        byte[] good = extension(1, application(), root(true, 0));
        for (int length = 0; length < good.length; length++) {
            try { EnvAttestation.parse(java.util.Arrays.copyOf(good, length)); throw new AssertionError("accepted " + length); }
            catch (IllegalArgumentException expected) { /* rejected */ }
        }
        Random random = new Random(3);
        for (int i = 0; i < 50000; i++) {
            byte[] copy = good.clone();
            copy[random.nextInt(copy.length)] = (byte) random.nextInt();
            try { EnvAttestation.parse(copy); } catch (IllegalArgumentException | IndexOutOfBoundsException expected) {
                check(expected instanceof IllegalArgumentException || expected.getMessage() != null);
            }
        }
    }

    private static EnvPolicy.AttestationFacts facts(EnvAttestation parsed, boolean trusted) {
        EnvPolicy.AttestationFacts f = new EnvPolicy.AttestationFacts();
        f.parsed = parsed; f.challengeMatches = true; f.chainSigned = trusted; f.googleRoot = trusted;
        f.applicationMatches = true; f.claimsLocked = true;
        return f;
    }
    private static EnvPolicy.Verdict verdict(EnvPolicy.AttestationFacts f) { return EnvPolicy.attestation(f); }
    private static void expect(EnvPolicy.Verdict v, String state, String severity) {
        if (!v.state.equals(state) || !v.severity.equals(severity)) throw new AssertionError(v.state + " " + v.severity);
        if (state.equals("HIT") == v.hits.isEmpty()) throw new AssertionError("hit rows");
    }
    private static void contradiction() {
        EnvPolicy.AttestationFacts f = facts(parsed(false, 2), true);
        expect(verdict(f), "HIT", "HIGH");
        f.claimsLocked = false; f.claimsUnlocked = true;
        expect(verdict(f), "HIT", "MEDIUM");
    }
    private static void unverified() {
        expect(verdict(facts(parsed(false, 2), false)), "LIMITED", "INFO");
        expect(verdict(facts(parsed(true, 0), false)), "LIMITED", "INFO");
        expect(verdict(facts(EnvAttestation.parse(extension(0, new byte[0], root(false, 2))), true)), "LIMITED", "INFO");
    }
    private static void others() {
        expect(verdict(facts(parsed(true, 0), true)), "CLEAR", "INFO");
        expect(verdict(facts(parsed(true, 1), true)), "HIT", "LOW");
        EnvPolicy.AttestationFacts f = facts(parsed(true, 0), true);
        f.applicationMatches = null;
        expect(verdict(f), "CLEAR", "INFO");
        f.applicationMatches = false;
        expect(verdict(f), "HIT", "MEDIUM");
        f.challengeMatches = false;
        expect(verdict(f), "HIT", "MEDIUM");
    }

    private static void check(boolean condition) { if (!condition) throw new AssertionError(); }
    private static void run(String name, Runnable test) {
        try { test.run(); passed++; } catch (Throwable error) { throw new AssertionError(name, error); }
    }
}
