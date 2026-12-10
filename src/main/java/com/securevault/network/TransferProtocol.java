package com.securevault.network;

import com.securevault.config.AppConfig;
import com.securevault.model.FileMetadata;
import com.securevault.util.FileUtils;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Objects;

/**
 * Implements the SecureVault wire framing protocol over TCP DataInputStream/DataOutputStream.
 *
 * <p>Framing Order:
 * 1. UTF String: Session PIN / Auth Token (followed by server 1-byte auth response)
 * 2. UTF String: Original Filename
 * 3. Long: Original File Size (bytes)
 * 4. Byte[16]: PBKDF2 Salt
 * 5. Byte[12]: AES-GCM IV
 * 6. UTF String: Original SHA-256 Hex Digest
 * 7. Long: Encrypted Payload Length
 * 8. Byte Stream: Encrypted File Chunks (64 KB buffer)</p>
 */
public final class TransferProtocol {

    public record AuthResponse(boolean accepted, String message) {
    }

    public record TransferAck(boolean success, String message) {
    }

    private TransferProtocol() {
    }

    public static void sendAuthToken(DataOutputStream out, String sessionPin) throws IOException {
        Objects.requireNonNull(out, "DataOutputStream must not be null");
        out.writeUTF(sessionPin == null ? "" : sessionPin.trim());
        out.flush();
    }

    public static String readAuthToken(DataInputStream in) throws IOException {
        Objects.requireNonNull(in, "DataInputStream must not be null");
        String pin = in.readUTF();
        if (pin.length() > AppConfig.MAX_PIN_LENGTH) {
            throw new IOException("Session PIN exceeds maximum allowed length");
        }
        return pin;
    }

    public static void sendAuthResponse(DataOutputStream out, boolean accepted, String message) throws IOException {
        out.writeByte(accepted ? AppConfig.AUTH_OK : AppConfig.AUTH_DENIED);
        out.writeUTF(message == null ? "" : message);
        out.flush();
    }

    public static AuthResponse readAuthResponse(DataInputStream in) throws IOException {
        byte status = in.readByte();
        String message = in.readUTF();
        return new AuthResponse(status == AppConfig.AUTH_OK, message);
    }

    public static void writeMetadata(DataOutputStream out, FileMetadata metadata) throws IOException {
        Objects.requireNonNull(out, "DataOutputStream must not be null");
        Objects.requireNonNull(metadata, "FileMetadata must not be null");

        out.writeUTF(metadata.getFileName());
        out.writeLong(metadata.getFileSize());
        out.write(metadata.getSalt());
        out.write(metadata.getIv());
        out.writeUTF(metadata.getSha256Hash());
        out.writeLong(metadata.getEncryptedPayloadLength());
        out.flush();
    }

    public static FileMetadata readMetadata(DataInputStream in) throws IOException {
        Objects.requireNonNull(in, "DataInputStream must not be null");

        String rawFileName = in.readUTF();
        String safeFileName = FileUtils.sanitizeFileName(rawFileName);
        long fileSize = in.readLong();
        if (fileSize < 0) {
            throw new IOException("Invalid negative fileSize received: " + fileSize);
        }

        byte[] salt = new byte[AppConfig.PBKDF2_SALT_BYTES];
        in.readFully(salt);

        byte[] iv = new byte[AppConfig.GCM_IV_BYTES];
        in.readFully(iv);

        String sha256Hash = in.readUTF();
        long encryptedPayloadLength = in.readLong();

        try {
            return new FileMetadata(safeFileName, fileSize, salt, iv, sha256Hash, encryptedPayloadLength);
        } catch (IllegalArgumentException ex) {
            throw new IOException("Malformed file metadata received: " + ex.getMessage(), ex);
        }
    }

    public static void sendTransferAck(DataOutputStream out, boolean success, String message) throws IOException {
        out.writeByte(success ? AppConfig.TRANSFER_OK : AppConfig.TRANSFER_FAILED);
        out.writeUTF(message == null ? "" : message);
        out.flush();
    }

    public static TransferAck readTransferAck(DataInputStream in) throws IOException {
        byte status = in.readByte();
        String message = in.readUTF();
        return new TransferAck(status == AppConfig.TRANSFER_OK, message);
    }
}
