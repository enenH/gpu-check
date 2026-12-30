package com.gpucheck.app;

import org.json.JSONObject;
import java.util.function.BooleanSupplier;

/** One independently scheduled group of checks. Runs on its own worker; may block up to the group timeout. */
interface GuardProbe {
    /** Returns the group object described in docs/GUARD.md. Poll {@code cancelled} between slow steps. */
    JSONObject collect(BooleanSupplier cancelled) throws Exception;
}
