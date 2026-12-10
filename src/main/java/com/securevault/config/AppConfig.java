package com.securevault.config;

import java.nio.file.Path;

/**
 * Central application configuration and cryptographic/protocol constants for SecureVault.
 */
public final class AppConfig {

    public static final String APP_NAME = "SecureVault";
    public static final String APP_VERSION = "1.0.0";

    // Networking & I/O
    public static final int DEFAULT_PORT = 9000;
    public static final int MIN_PORT = 1024;
    public static final int MAX_PORT = 65535;
    public static final int CHUNK_SIZE = 64 * 1024; // 64 KB streaming buffer
    public static final int SOCKET_CONNECT_TIMEOUT_MS = 10_000;
    public static final int SOCKET_READ_TIMEOUT_MS = 30_000;
    public static final int SERVER_THREAD_POOL_SIZE = 4;

    // Cryptography
    public static final String CIPHER_ALGORITHM = "AES";
    public static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";
    public static final String KEY_DERIVATION_ALGORITHM = "PBKDF2WithHmacSHA256";
    public static final String HASH_ALGORITHM = "SHA-256";
    public static final int AES_KEY_BITS = 256;
    public static final int GCM_TAG_BITS = 128;
    public static final int GCM_TAG_BYTES = GCM_TAG_BITS / 8; // 16 bytes
    public static final int GCM_IV_BYTES = 12;                // 96-bit nonce
    public static final int PBKDF2_SALT_BYTES = 16;           // 128-bit salt
    public static final int PBKDF2_ITERATIONS = 65_536;

    // Wire framing & validation bounds
    public static final int MAX_FILENAME_LENGTH = 255;
    public static final int MAX_PIN_LENGTH = 64;
    public static final byte AUTH_DENIED = 0x00;
    public static final byte AUTH_OK = 0x01;
    public static final byte TRANSFER_FAILED = 0x00;
    public static final byte TRANSFER_OK = 0x01;

    // Default directories
    public static final Path DEFAULT_DOWNLOAD_DIR =
            Path.of(System.getProperty("user.home"), "SecureVaultReceived");
    public static final Path DEFAULT_LOG_DIR =
            Path.of(System.getProperty("user.home"), ".securevault", "logs");

    private AppConfig() {
        // Utility class
    }
}
