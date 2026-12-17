package com.securevault.config;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

/**
 * Central configuration and cryptographic/protocol constants for SecureVault.
 * All algorithms use standard Java 17+ JCA providers with no third-party libraries.
 */
public final class VaultConfig {

    public static final String APP_NAME = "SecureVault";
    public static final int DEFAULT_PORT = 9090;

    // Networking & Timeouts
    public static final int SOCKET_CONNECT_TIMEOUT_MS = 10_000;
    public static final int SOCKET_READ_TIMEOUT_MS = 30_000;
    public static final int SERVER_THREAD_POOL_SIZE = 8;
    public static final long CHALLENGE_TTL_MS = 60_000L; // Login challenge expires after 60 seconds

    // Size Limits (DoS & Memory Protection)
    public static final long MAX_FILE_SIZE_BYTES = 100L * 1024L * 1024L; // 100 MB limit
    public static final int MAX_USERNAME_LENGTH = 32;
    public static final int MAX_FILENAME_LENGTH = 255;
    public static final int MAX_PUBLIC_KEY_BYTES = 4096;
    public static final int MAX_WRAPPED_KEY_BYTES = 1024;
    public static final int MAX_SIGNATURE_BYTES = 1024;
    public static final int MAX_CHALLENGE_BYTES = 64;
    public static final int MAX_MESSAGE_BYTES = 4096;
    public static final int MAX_INBOX_ENTRIES = 10_000;

    // Cryptography Parameters
    public static final int RSA_KEY_BITS = 3072;
    public static final int AES_KEY_BITS = 256;
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;
    public static final int PBKDF2_SALT_BYTES = 16;
    public static final int PBKDF2_ITERATIONS = 600_000;
    public static final int CHALLENGE_NONCE_BYTES = 32;
    public static final int SHA256_BYTES = 32;

    // Domain-separation prefixes so signed login challenges can never be confused with signed files
    public static final byte[] LOGIN_SIGN_PREFIX = "SECUREVAULT-LOGIN-V1:".getBytes(StandardCharsets.UTF_8);
    public static final byte[] FILE_SIGN_PREFIX = "SECUREVAULT-FILE-V1:".getBytes(StandardCharsets.UTF_8);

    // Local Storage Paths
    public static final Path CLIENT_HOME_DIR =
            Path.of(System.getProperty("user.home"), ".securevault");
    public static final Path SERVER_STORAGE_DIR =
            Path.of("vault_server_data");

    private VaultConfig() {
    }
}
