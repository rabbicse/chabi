package com.example.chabi.fullstack.chabi;

import java.util.Map;

/**
 * A failure in the contract's terms (CONTRACT.md section 8): a code and the HTTP status the
 * backend answers it with, the same whatever the transport.
 *
 * <p>{@code details} holds Chabi's details, all strings. They can be secret ({@code mfa_required}
 * carries the MFA token), so the backend never copies them into a response except for {@code
 * validation_failed}. The message of the exception itself never contains them.
 */
public final class ChabiError extends RuntimeException {

    public static final String UNAVAILABLE = "chabi_unavailable";
    public static final String UPSTREAM = "upstream_error";
    public static final String MFA_REQUIRED = "mfa_required";

    /** Section 8.3: Chabi's codes that pass through, with their status whatever the transport. */
    public static final Map<String, Integer> PASSED_THROUGH = Map.ofEntries(
            Map.entry("validation_failed", 400), Map.entry("invalid_json", 400),
            Map.entry("invalid_input", 400), Map.entry("invalid_request", 400),
            Map.entry("invalid_client", 401), Map.entry("invalid_credentials", 401),
            Map.entry("invalid_token", 401), Map.entry("unauthenticated", 401),
            Map.entry("invalid_refresh_token", 401), Map.entry("refresh_token_reused", 401),
            Map.entry("invalid_mfa_token", 401), Map.entry("invalid_mfa_code", 401),
            Map.entry("recent_sign_in_required", 401),
            Map.entry("forbidden", 403), Map.entry("account_disabled", 403),
            Map.entry("email_not_verified", 403), Map.entry("mfa_unavailable", 403),
            Map.entry("origin_not_allowed", 403),
            Map.entry("not_found", 404),
            Map.entry("email_taken", 409), Map.entry("conflict", 409), Map.entry("mfa_already_enabled", 409),
            Map.entry("mfa_not_enabled", 409), Map.entry("mfa_not_started", 409), Map.entry("mfa_busy", 409),
            Map.entry("payload_too_large", 413),
            Map.entry("account_locked", 423),
            Map.entry("rate_limited", 429));

    private final int status;
    private final String code;
    private final Map<String, String> details;

    public ChabiError(int status, String code, String message, Map<String, String> details) {
        super(message == null || message.isEmpty() ? code : message, null, false, false);
        this.status = status;
        this.code = code;
        this.details = details == null ? Map.of() : Map.copyOf(details);
    }

    public ChabiError(int status, String code, String message) {
        this(status, code, message, Map.of());
    }

    /**
     * Turns an error code Chabi sent (on any transport) into an error. Codes of section 8.3 keep
     * their code and get its status; {@code mfa_required} is kept for sign-in to turn into a
     * status; anything else is {@code upstream_error}.
     */
    public static ChabiError fromChabi(String code, String message, Map<String, String> details) {
        Integer status = PASSED_THROUGH.get(code);
        if (status != null) {
            return new ChabiError(status, code, message, details);
        }
        if (MFA_REQUIRED.equals(code)) {
            return new ChabiError(401, code, message, details);
        }
        return upstream("Chabi answered with an unexpected error");
    }

    public static ChabiError unavailable(String message) {
        return new ChabiError(503, UNAVAILABLE, message);
    }

    public static ChabiError upstream(String message) {
        return new ChabiError(502, UPSTREAM, message);
    }

    public int status() {
        return status;
    }

    public String code() {
        return code;
    }

    public Map<String, String> details() {
        return details;
    }

    /** Whether this is one of Chabi's own codes of section 8.3 (not one the backend made up). */
    public boolean fromTable() {
        return PASSED_THROUGH.containsKey(code);
    }
}
