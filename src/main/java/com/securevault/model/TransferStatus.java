package com.securevault.model;

/**
 * Lifecycle states of a SecureVault file transfer.
 */
public enum TransferStatus {
    IDLE("Idle", false),
    HASHING("Computing SHA-256 checksum", false),
    DERIVING_KEY("Deriving AES-256 key (PBKDF2)", false),
    CONNECTING("Connecting to peer", false),
    AUTHENTICATING("Validating session PIN", false),
    AUTH_FAILED("Access denied: Invalid session PIN", true),
    TRANSFERRING("Transferring encrypted stream", false),
    VERIFYING("Verifying SHA-256 integrity", false),
    COMPLETED("Transfer completed & SHA-256 verified", true),
    TAMPER_DETECTED("Security alert: Integrity / GCM check failed", true),
    DECRYPTION_FAILED("Decryption failed: Wrong passphrase or corrupted data", true),
    CANCELLED("Transfer cancelled", true),
    FAILED("Transfer failed", true);

    private final String description;
    private final boolean terminal;

    TransferStatus(String description, boolean terminal) {
        this.description = description;
        this.terminal = terminal;
    }

    public String getDescription() {
        return description;
    }

    public boolean isTerminal() {
        return terminal;
    }
}
