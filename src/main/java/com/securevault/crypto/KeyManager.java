package com.securevault.crypto;

import com.securevault.config.AppConfig;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Objects;

/**
 * Handles cryptographic randomness (salt, IV) and PBKDF2-HMAC-SHA256 key derivation.
 */
public final class KeyManager {

    private final SecureRandom secureRandom;

    public KeyManager() {
        this.secureRandom = new SecureRandom();
    }

    /**
     * Generates a cryptographically strong 16-byte random salt for PBKDF2.
     */
    public byte[] generateSalt() {
        byte[] salt = new byte[AppConfig.PBKDF2_SALT_BYTES];
        secureRandom.nextBytes(salt);
        return salt;
    }

    /**
     * Generates a cryptographically strong 12-byte (96-bit) random IV for AES-GCM.
     */
    public byte[] generateIv() {
        byte[] iv = new byte[AppConfig.GCM_IV_BYTES];
        secureRandom.nextBytes(iv);
        return iv;
    }

    /**
     * Derives a 256-bit AES key from a user passphrase and 16-byte salt using PBKDF2WithHmacSHA256.
     */
    public SecretKey deriveKey(char[] passphrase, byte[] salt) throws GeneralSecurityException {
        if (passphrase == null || passphrase.length == 0) {
            throw new IllegalArgumentException("Passphrase must not be empty");
        }
        Objects.requireNonNull(salt, "Salt must not be null");
        if (salt.length != AppConfig.PBKDF2_SALT_BYTES) {
            throw new IllegalArgumentException("Salt must be " + AppConfig.PBKDF2_SALT_BYTES + " bytes");
        }

        PBEKeySpec spec = new PBEKeySpec(
                passphrase,
                salt,
                AppConfig.PBKDF2_ITERATIONS,
                AppConfig.AES_KEY_BITS
        );
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(AppConfig.KEY_DERIVATION_ALGORITHM);
            byte[] keyBytes = factory.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, AppConfig.CIPHER_ALGORITHM);
        } finally {
            spec.clearPassword();
        }
    }

    /**
     * Convenience overload accepting a String passphrase.
     */
    public SecretKey deriveKey(String passphrase, byte[] salt) throws GeneralSecurityException {
        if (passphrase == null || passphrase.isEmpty()) {
            throw new IllegalArgumentException("Passphrase must not be empty");
        }
        char[] chars = passphrase.toCharArray();
        try {
            return deriveKey(chars, salt);
        } finally {
            java.util.Arrays.fill(chars, '\0');
        }
    }
}
