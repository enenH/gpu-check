package com.gpucheck.app;

import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.util.List;

/** Java-side builder for the same check model that native/guard_common.h emits. */
final class GuardCheck {
    static final String HIT = "HIT", CLEAR = "CLEAR", OBSERVED = "OBSERVED", LIMITED = "LIMITED",
            UNSUPPORTED = "UNSUPPORTED", ERROR = "ERROR";
    static final String HIGH = "HIGH", MEDIUM = "MEDIUM", LOW = "LOW", INFO = "INFO";
    static final int MAX_HITS = 24;

    private final JSONArray hits = new JSONArray();
    private final JSONObject evidence = new JSONObject();
    private final String id, title, ref;
    private String state = ERROR, severity = INFO, summary = "", caveat = "";
    private int hitCount;

    GuardCheck(String id, String title, String ref) { this.id = id; this.title = title; this.ref = ref; }

    GuardCheck result(String state, String severity, String summary) {
        this.state = state; this.severity = severity; this.summary = summary; return this;
    }
    GuardCheck caveat(String text) { caveat = text; return this; }
    GuardCheck hit(String label, String detail) throws JSONException {
        if (hitCount++ < MAX_HITS) hits.put(new JSONObject().put("label", label).put("detail", detail == null ? "" : detail));
        return this;
    }
    GuardCheck evidence(String key, Object value) throws JSONException {
        evidence.put(key, value == null ? JSONObject.NULL : value); return this;
    }
    int hitCount() { return hitCount; }

    JSONObject json() throws JSONException {
        return new JSONObject().put("id", id).put("title", title).put("state", state).put("severity", severity)
                .put("summary", summary).put("hits", hits).put("hitCount", hitCount).put("evidence", evidence)
                .put("caveat", caveat).put("ref", ref);
    }

    static JSONObject group(String id, long startedElapsedMs, List<GuardCheck> checks) throws JSONException {
        JSONArray rows = new JSONArray();
        for (GuardCheck check : checks) rows.put(check.json());
        long now = SystemClock.elapsedRealtime();
        return new JSONObject().put("schema", 1).put("group", id).put("observedAtMs", now)
                .put("durationMs", now - startedElapsedMs).put("checks", rows);
    }
}
