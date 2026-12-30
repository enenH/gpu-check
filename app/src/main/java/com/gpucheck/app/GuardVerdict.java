package com.gpucheck.app;

/** Pure aggregation rules, kept free of Android types so they run on the host JVM. */
final class GuardVerdict {
    static final String PENDING = "PENDING", NO_HIT = "NO_HIT", NOTICE = "NOTICE", SUSPICIOUS = "SUSPICIOUS", HIGH = "HIGH";
    int total, high, medium, low, info, clear, observed, limited, unsupported, error;

    void add(String state, String severity) {
        total++;
        switch (state) {
            case "HIT":
                switch (severity) {
                    case "HIGH": high++; break;
                    case "MEDIUM": medium++; break;
                    case "LOW": low++; break;
                    default: info++;
                }
                break;
            case "CLEAR": clear++; break;
            case "OBSERVED": observed++; break;
            case "LIMITED": limited++; break;
            case "UNSUPPORTED": unsupported++; break;
            default: error++;
        }
    }

    int hits() { return high + medium + low + info; }

    /** NO_HIT only means the completed checks did not match; it is never presented as "safe". */
    String verdict() {
        if (high > 0) return HIGH;
        if (medium > 0) return SUSPICIOUS;
        if (low > 0) return NOTICE;
        return total == 0 ? PENDING : NO_HIT;
    }
}
