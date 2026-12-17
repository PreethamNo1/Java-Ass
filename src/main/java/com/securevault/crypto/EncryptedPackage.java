package com.securevault.crypto;

import java.util.Arrays;
import java.util.Objects;

/**
 * Immutable container representing a signed and encrypted file package.
 *
 * <p>The ciphertext itself encrypts {@code [32-byte SHA-256 of plaintext || plaintext bytes]},
 * so the original file hash is never exposed in plaintext.</p>
 */
public record EncryptedPackage(
        String sender,
        String recipient,
        String filename,
        long originalSize,
        byte[] wrappedAesKey,
        byte[] iv,
        byte[] ciphertext,
        byte[] signature
) {
    public EncryptedPackage {
        Objects.requireNonNull(sender, "sender must not be null");
        Objects.requireNonNull(recipient, "recipient must not be null");
        Objects.requireNonNull(filename, "filename must not be null");
        Objects.requireNonNull(wrappedAesKey, "wrappedAesKey must not be null");
        Objects.requireNonNull(iv, "iv must not be null");
        Objects.requireNonNull(ciphertext, "ciphertext must not be null");
        Objects.requireNonNull(signature, "signature must not be null");
        wrappedAesKey = Arrays.copyOf(wrappedAesKey, wrappedAesKey.length);
        iv = Arrays.copyOf(iv, iv.length);
        ciphertext = Arrays.copyOf(ciphertext, ciphertext.length);
        signature = Arrays.copyOf(signature, signature.length);
    }

    @Override
    public byte[] wrappedAesKey() {
        return Arrays.copyOf(wrappedAesKey, wrappedAesKey.length);
    }

    @Override
    public byte[] iv() {
        return Arrays.copyOf(iv, iv.length);
    }

    @Override
    public byte[] ciphertext() {
        return Arrays.copyOf(ciphertext, ciphertext.length);
    }

    @Override
    public byte[] signature() {
        return Arrays.copyOf(signature, signature.length);
    }
}
