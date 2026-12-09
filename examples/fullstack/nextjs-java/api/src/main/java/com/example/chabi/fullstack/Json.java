package com.example.chabi.fullstack;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** JSON in and out, strict: one value per document, nothing after it. */
public final class Json {

    public static final JsonMapper MAPPER = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private Json() {}

    /** The document as a JSON object, or empty when it is not valid JSON or not an object. */
    public static Optional<JsonNode> object(byte[] body) {
        try {
            JsonNode n = MAPPER.readTree(body);
            return n != null && n.isObject() ? Optional.of(n) : Optional.empty();
        } catch (JacksonException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    public static byte[] write(Object value) {
        return MAPPER.writeValueAsBytes(value);
    }

    /** A string member, or null when it is missing or not a string. */
    public static String string(JsonNode n, String name) {
        JsonNode v = n.get(name);
        return v != null && v.isString() ? v.stringValue() : null;
    }

    /** An integer member that fits a long, or null. */
    public static Long integer(JsonNode n, String name) {
        JsonNode v = n.get(name);
        return v != null && v.isIntegralNumber() && v.canConvertToLong() ? v.longValue() : null;
    }

    /** An array of strings (non-strings skipped); empty when missing. */
    public static List<String> strings(JsonNode n, String name) {
        JsonNode v = n == null ? null : n.get(name);
        List<String> out = new ArrayList<>();
        if (v != null && v.isArray()) {
            for (int i = 0; i < v.size(); i++) {
                if (v.get(i).isString()) {
                    out.add(v.get(i).stringValue());
                }
            }
        }
        return List.copyOf(out);
    }
}
