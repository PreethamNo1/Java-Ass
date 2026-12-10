package com.securevault.model;

import com.securevault.config.AppConfig;

import java.util.Arrays;
import java.util.Objects;

/**
 * Structured metadata frame transmitted over the SecureVault wire protocol.
 */
public final class FileMetadata {

    private final String fileName;
    private final long fileSize;
    private final byte[] salt;
    private final byte[] iv;
    private final String sha256Hash;
    private final long encryptedPayloadLength;

    public FileMetadata(
            String fileName,
            long fileSize,
            byte[] salt,
            byte[] iv,
            String sha256Hash,
            long encryptedPayloadLength) {
        if (fileName == null || fileName.isBlank()) {
            throw new IllegalArgumentException("fileName must not be blank");
        }
        if (fileName.length() > AppConfig.MAX_FILENAME_LENGTH) {
            throw new IllegalArgumentException("fileName exceeds max length of " + AppConfig.MAX_FILENAME_LENGTH);
        }
        if (fileSize < 0) {
            throw new IllegalArgumentException("fileSize must not be negative");
        }
        Objects.requireNonNull(salt, "salt must not be null");
        if (salt.length != AppConfig.PBKDF2_SALT_BYTES) {
            throw new IllegalArgumentException("salt must be " + AppConfig.PBKDF2_SALT_BYTES + " bytes");
        }
        Objects.requireNonNull(iv, "iv must not be null");
        if (iv.length != AppConfig.GCM_IV_BYTES) {
            throw new IllegalArgumentException("iv must be " + AppConfig.GCM_IV_BYTES + " bytes");
        }
        if (sha256Hash == null || !sha256Hash.matches("^[0-9a-fA-F]{64}$")) {
            throw new IllegalArgumentException("sha256Hash must be a 64-character hex digest");
        }
        if (encryptedPayloadLength < AppConfig.GCM_TAG_BYTES) {
            throw new IllegalArgumentException("encryptedPayloadLength is smaller than GCM auth tag");
        }

        this.fileName = fileName;
        this.fileSize = fileSize;
        this.salt = Arrays.copyOf(salt, salt.length);
        this.iv = Arrays.copyOf(iv, iv.length);
        this.sha256Hash = sha256Hash.toLowerCase();
        this.encryptedPayloadLength = encryptedPayloadLength;
    }

    public String getFileName() {
        return fileName;
    }

    public long getFileSize() {
        return fileSize;
    }

    public byte[] getSalt() {
        return Arrays.copyOf(salt, salt.length);
    }

    public byte[] getIv() {
        return Arrays.copyOf(iv, iv.length);
    }

    public String getSha256Hash() {
        return sha256Hash;
    }

    public long getEncryptedPayloadLength() {
        return encryptedPayloadLength;
    }

    @Override
    public String toString() {
        return "FileMetadata{"
                + "fileName='" + fileName + '\''
                + ", fileSize=" + fileSize
                + ", sha256Hash='" + sha256Hash + '\''
                + ", encryptedPayloadLength=" + encryptedPayloadLength
                + '}';
    }
}
