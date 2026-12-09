package com.example.chabi.fullstack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * Sealing (CONTRACT.md section 3.2), including the cross-language vectors that the Go tool
 * examples/fullstack/contract/tools/seal_vector.go prints: the Java sealer opens cookies the Go
 * sealer made, and seals byte-for-byte the same values with the same nonce, so the Go sealer
 * opens what Java makes.
 */
class SealerTest {

    // CONTRACT.md section 3.2, copied from the output of seal_vector.go.
    static final String VECTOR_SECRET = "0123456789abcdef0123456789abcdef";
    static final byte[] VECTOR_NONCE = HexFormat.of().parseHex("000102030405060708090a0b");
    static final String SESSION_KEY = "24d39f60f708e88e737e43929fa57625dd7273a99d5bb5e2f003483104a6a223";
    static final String MFA_KEY = "efc7666b2ca36e27ba1927631ce7a7c3ca3a1a02031b5b2c7e94df38d02114e6";
    static final String SESSION_PAYLOAD =
            "{\"access_token\":\"a\",\"refresh_token\":\"r\",\"expires_at\":1700000000,\"session_id\":\"s\"}";
    static final String SESSION_VECTOR = "AAECAwQFBgcICQoLTIA6TaaDoBQylQb0C-HkQ21XtL0YyDgF8h8DayDZnDNcPFmjGmVV_o7AUOlmJTtCS47iHgHg3DW7Q5ArXdL00MukAbjNFOOYRYmz83Ih-IWBTeJgHSU4A63KGXBEPOd4Dg";
    static final String MFA_PAYLOAD = "{\"mfa_token\":\"m\",\"expires_at\":1700000300}";
    static final String MFA_VECTOR = "AAECAwQFBgcICQoLsilGDERInaRxr7CB1_cK6wKG5BJAXHFmR_XNnPjRkq4NfXFK1f-i9aYBQeNElGHUvx6JvUxXv4Ur";

    static Sealer session() {
        return new Sealer(VECTOR_SECRET, Sealer.SESSION_INFO);
    }

    static Sealer mfa() {
        return new Sealer(VECTOR_SECRET, Sealer.MFA_INFO);
    }

    static String text(Optional<byte[]> b) {
        return new String(b.orElseThrow(), StandardCharsets.UTF_8);
    }

    @Test
    void derivesTheVectorKeys() {
        assertThat(HexFormat.of().formatHex(session().key())).isEqualTo(SESSION_KEY);
        assertThat(HexFormat.of().formatHex(mfa().key())).isEqualTo(MFA_KEY);
    }

    @Test
    void opensCookiesTheGoSealerMade() {
        assertThat(text(session().open("chabi-vite-go", SESSION_VECTOR))).isEqualTo(SESSION_PAYLOAD);
        assertThat(text(mfa().open("chabi-vite-go-mfa", MFA_VECTOR))).isEqualTo(MFA_PAYLOAD);
    }

    @Test
    void goVectorsDoNotOpenUnderTheOtherName() {
        assertThat(session().open("chabi-vite-go-mfa", SESSION_VECTOR)).isEmpty();
        assertThat(mfa().open("chabi-vite-go", MFA_VECTOR)).isEmpty();
        // Nor with the other cookie's key.
        assertThat(mfa().open("chabi-vite-go", SESSION_VECTOR)).isEmpty();
    }

    @Test
    void sealsTheSameBytesAsTheGoSealer() {
        Sealer s = new Sealer(VECTOR_SECRET, Sealer.SESSION_INFO, VECTOR_NONCE::clone);
        Sealer m = new Sealer(VECTOR_SECRET, Sealer.MFA_INFO, VECTOR_NONCE::clone);
        assertThat(s.seal("chabi-vite-go", SESSION_PAYLOAD.getBytes(StandardCharsets.UTF_8))).isEqualTo(SESSION_VECTOR);
        assertThat(m.seal("chabi-vite-go-mfa", MFA_PAYLOAD.getBytes(StandardCharsets.UTF_8))).isEqualTo(MFA_VECTOR);
    }

    @Test
    void roundTripsWithAFreshNonceEachTime() {
        Sealer s = new Sealer(Stack.random(), Sealer.SESSION_INFO);
        byte[] plain = "{\"x\":1}".getBytes(StandardCharsets.UTF_8);
        String a = s.seal("chabi-nextjs-java", plain);
        String b = s.seal("chabi-nextjs-java", plain);
        assertThat(a).isNotEqualTo(b);
        assertThat(a).matches("[A-Za-z0-9_-]+");
        assertThat(s.open("chabi-nextjs-java", a)).contains(plain);
        assertThat(s.open("chabi-nextjs-java", b)).contains(plain);
    }

    @Test
    void tamperedValuesDoNotOpen() {
        byte[] raw = Base64.getUrlDecoder().decode(SESSION_VECTOR);
        for (int i = 0; i < raw.length; i++) {
            byte[] t = raw.clone();
            t[i] ^= 1;
            String v = Base64.getUrlEncoder().withoutPadding().encodeToString(t);
            assertThat(session().open("chabi-vite-go", v)).as("byte %d flipped", i).isEmpty();
        }
    }

    @Test
    void anotherSecretDoesNotOpen() {
        assertThat(new Sealer("0123456789abcdef0123456789abcdeX", Sealer.SESSION_INFO)
                .open("chabi-vite-go", SESSION_VECTOR)).isEmpty();
    }

    @Test
    void malformedValuesDoNotOpen() {
        Sealer s = session();
        assertThat(s.open("chabi-vite-go", "")).isEmpty();
        assertThat(s.open("chabi-vite-go", SESSION_VECTOR + "=")).isEmpty();
        assertThat(s.open("chabi-vite-go", SESSION_VECTOR.replace('-', '+'))).isEmpty();
        assertThat(s.open("chabi-vite-go", SESSION_VECTOR + " ")).isEmpty();
        // 28 bytes: shorter than a nonce plus a tag plus one byte.
        assertThat(s.open("chabi-vite-go", Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[28]))).isEmpty();
        assertThat(s.open("chabi-vite-go", null)).isEmpty();
        // A valid seal written with padding: 31 bytes encode to a value ending in "==".
        String unpadded = s.seal("chabi-vite-go", "{ }".getBytes(StandardCharsets.UTF_8));
        assertThat(s.open("chabi-vite-go", unpadded)).isPresent();
        String padded = Base64.getUrlEncoder().encodeToString(Base64.getUrlDecoder().decode(unpadded));
        assertThat(padded).endsWith("==");
        assertThat(s.open("chabi-vite-go", padded)).isEmpty();
    }

    @Test
    void refusesAShortSecret() {
        assertThatThrownBy(() -> new Sealer("0123456789abcdef0123456789abcde", Sealer.SESSION_INFO))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageNotContaining("0123456789");
        // Counted as UTF-8 bytes: sixteen two-byte characters are enough.
        new Sealer("é".repeat(16), Sealer.SESSION_INFO);
    }
}
