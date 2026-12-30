package com.gpucheck.app;

public final class GuardVerdictTest {
    public static void main(String[] args) {
        expect(GuardVerdict.PENDING);
        expect(GuardVerdict.NO_HIT, "CLEAR", "INFO");
        // A HIT-only severity on another state must never raise the verdict.
        expect(GuardVerdict.NO_HIT, "LIMITED", "HIGH", "UNSUPPORTED", "HIGH", "ERROR", "HIGH", "OBSERVED", "MEDIUM");
        expect(GuardVerdict.NO_HIT, "HIT", "INFO");
        expect(GuardVerdict.NOTICE, "HIT", "LOW", "CLEAR", "INFO");
        expect(GuardVerdict.SUSPICIOUS, "HIT", "LOW", "HIT", "MEDIUM");
        expect(GuardVerdict.HIGH, "HIT", "MEDIUM", "HIT", "HIGH", "HIT", "LOW");
        GuardVerdict v = new GuardVerdict();
        for (String state : new String[]{"HIT", "CLEAR", "OBSERVED", "LIMITED", "UNSUPPORTED", "ERROR", "garbage"}) v.add(state, "LOW");
        check(v.total == 7 && v.hits() == 1 && v.clear == 1 && v.observed == 1 && v.limited == 1 && v.unsupported == 1 && v.error == 2, "counts");
        System.out.println("GuardVerdictTest passed");
    }

    private static void expect(String verdict, String... stateAndSeverity) {
        GuardVerdict v = new GuardVerdict();
        for (int i = 0; i < stateAndSeverity.length; i += 2) v.add(stateAndSeverity[i], stateAndSeverity[i + 1]);
        check(verdict.equals(v.verdict()), "expected " + verdict + " got " + v.verdict());
    }

    private static void check(boolean condition, String message) { if (!condition) throw new AssertionError(message); }
}
