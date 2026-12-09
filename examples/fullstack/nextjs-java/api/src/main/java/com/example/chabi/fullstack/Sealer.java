package com.example.chabi.fullstack;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Seals cookie values (CONTRACT.md section 3.2): AES-256-GCM under a key HKDF-SHA256 derives
 * from SESSION_SECRET, with the full cookie name as additional data, so a value sealed for one
 * name does not open under another. The value is base64url(nonce ‖ ciphertext ‖ tag).
 */
public final class Sealer {

    public static final String SESSION_INFO = "chabi-example session v1";
    public static final String MFA_INFO = "chabi-example mfa v1";

    private static final int NONCE = 12;
    private static final int TAG = 16;
    private static final Pattern VALUE = Pattern.compile("[A-Za-z0-9_-]+");
    private static final SecureRandom RANDOM = new SecureRandom();

    private final SecretKeySpec key;
    private final Supplier<byte[]> nonces;

    public Sealer(String secret, String info) {
        this(secret, info, () -> {
            byte[] n = new byte[NONCE];
            RANDOM.nextBytes(n);
            return n;
        });
    }

    /** With a nonce source; only tests pass a fixed one. */
    Sealer(String secret, String info, Supplier<byte[]> nonces) {
        byte[] ikm = secret.getBytes(StandardCharsets.UTF_8);
        if (ikm.length < 32) {
            throw new IllegalArgumentException("SESSION_SECRET must be at least 32 bytes");
        }
        this.key = new SecretKeySpec(hkdf(ikm, info.getBytes(StandardCharsets.US_ASCII)), "AES");
        this.nonces = nonces;
    }

    /**
     * HKDF-SHA256 (RFC 5869) with a salt of 32 zero bytes and an output of 32 bytes: one
     * extract and one expand block. The salt is written out because SecretKeySpec refuses an
     * empty key; RFC 5869 makes the two equal.
     */
    static byte[] hkdf(byte[] ikm, byte[] info) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
            byte[] prk = mac.doFinal(ikm);
            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            mac.update(info);
            mac.update((byte) 1);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The derived key, for the test vectors. */
    byte[] key() {
        return key.getEncoded();
    }

    public String seal(String name, byte[] plaintext) {
        byte[] nonce = nonces.get();
        if (nonce.length != NONCE) {
            throw new IllegalStateException("nonce must be 12 bytes");
        }
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG * 8, nonce));
            c.updateAAD(name.getBytes(StandardCharsets.US_ASCII));
            byte[] sealed = c.doFinal(plaintext);
            byte[] out = new byte[NONCE + sealed.length];
            System.arraycopy(nonce, 0, out, 0, NONCE);
            System.arraycopy(sealed, 0, out, NONCE, sealed.length);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The plaintext, or empty when the value is malformed, too short or does not verify. */
    public Optional<byte[]> open(String name, String value) {
        if (value == null || !VALUE.matcher(value).matches()) {
            return Optional.empty();
        }
        byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        if (raw.length < NONCE + TAG + 1) {
            return Optional.empty();
        }
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG * 8, raw, 0, NONCE));
            c.updateAAD(name.getBytes(StandardCharsets.US_ASCII));
            return Optional.of(c.doFinal(raw, NONCE, raw.length - NONCE));
        } catch (GeneralSecurityException e) {
            return Optional.empty();
        }
    }
}
