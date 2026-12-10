package com.securevault.crypto;

import com.securevault.config.AppConfig;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;
import java.util.Objects;
import java.util.function.LongConsumer;

/**
 * Computes and verifies SHA-256 digests in constant memory via 64 KB streaming.
 */
public final class HashService {

    /**
     * Computes the lowercase hex SHA-256 checksum of a file on disk.
     */
    public String computeSha256(Path file) throws IOException {
        return computeSha256(file, null);
    }

    /**
     * Computes the lowercase hex SHA-256 checksum of a file on disk, reporting bytes processed.
     */
    public String computeSha256(Path file, LongConsumer bytesReadCallback) throws IOException {
        Objects.requireNonNull(file, "file must not be null");
        try (InputStream in = Files.newInputStream(file)) {
            return computeSha256(in, bytesReadCallback);
        }
    }

    /**
     * Computes the lowercase hex SHA-256 checksum from an InputStream.
     */
    public String computeSha256(InputStream in, LongConsumer bytesReadCallback) throws IOException {
        Objects.requireNonNull(in, "InputStream must not be null");
        MessageDigest digest = createDigest();
        byte[] buffer = new byte[AppConfig.CHUNK_SIZE];
        long totalRead = 0L;
        int read;
        while ((read = in.read(buffer)) != -1) {
            digest.update(buffer, 0, read);
            totalRead += read;
            if (bytesReadCallback != null) {
                bytesReadCallback.accept(totalRead);
            }
        }
        return toHex(digest.digest());
    }

    /**
     * Computes the lowercase hex SHA-256 checksum of an in-memory byte array.
     */
    public String computeSha256(byte[] data) {
        Objects.requireNonNull(data, "data must not be null");
        MessageDigest digest = createDigest();
        return toHex(digest.digest(data));
    }

    /**
     * Constant-time comparison of two SHA-256 hex strings.
     */
    public boolean verifySha256(String expectedHex, String actualHex) {
        if (expectedHex == null || actualHex == null) {
            return false;
        }
        byte[] expected = expectedHex.trim().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        byte[] actual = actualHex.trim().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(expected, actual);
    }

    private static MessageDigest createDigest() {
        try {
            return MessageDigest.getInstance(AppConfig.HASH_ALGORITHM);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable in JVM", ex);
        }
    }

    private static String toHex(byte[] bytes) {
        char[] hexDigits = "0123456789abcdef".toCharArray();
        char[] chars = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            chars[i * 2] = hexDigits[v >>> 4];
            chars[i * 2 + 1] = hexDigits[v & 0x0F];
        }
        return new String(chars);
    }
}
