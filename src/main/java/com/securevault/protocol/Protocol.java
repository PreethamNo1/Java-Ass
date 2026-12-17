package com.securevault.protocol;

import com.securevault.config.VaultConfig;
import com.securevault.crypto.EncryptedPackage;
import com.securevault.util.FileUtils;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Length-prefixed binary wire protocol over DataInputStream / DataOutputStream.
 * Every incoming length is validated against strict upper bounds BEFORE allocating memory.
 * Java object serialization is never used.
 */
public final class Protocol {

    private static final int MAX_ENCRYPTED_PAYLOAD_BYTES =
            (int) (VaultConfig.MAX_FILE_SIZE_BYTES + VaultConfig.SHA256_BYTES + 64);

    private Protocol() {
    }

    public static void writeString(DataOutputStream out, String value, int maxBytes) throws IOException {
        Objects.requireNonNull(value, "String value must not be null");
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        writeBytes(out, bytes, maxBytes);
    }

    public static String readString(DataInputStream in, int maxBytes) throws IOException {
        byte[] bytes = readBytes(in, maxBytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    public static void writeBytes(DataOutputStream out, byte[] data, int maxBytes) throws IOException {
        Objects.requireNonNull(data, "Byte array must not be null");
        if (data.length > maxBytes) {
            throw new IOException("Outgoing field exceeds max length (" + data.length + " > " + maxBytes + ")");
        }
        out.writeInt(data.length);
        out.write(data);
    }

    /**
     * Reads a length-prefixed byte array, checking bounds BEFORE allocating memory.
     */
    public static byte[] readBytes(DataInputStream in, int maxBytes) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > maxBytes) {
            throw new IOException("Invalid field length: " + len + " (max allowed: " + maxBytes + ")");
        }
        byte[] buf = new byte[len];
        in.readFully(buf);
        return buf;
    }

    public static void writeStatusOk(DataOutputStream out, String message) throws IOException {
        out.writeByte(Command.STATUS_OK);
        writeString(out, message == null ? "OK" : message, VaultConfig.MAX_MESSAGE_BYTES);
        out.flush();
    }

    public static void writeStatusError(DataOutputStream out, String errorMessage) throws IOException {
        out.writeByte(Command.STATUS_ERROR);
        writeString(out, errorMessage == null ? "Error" : errorMessage, VaultConfig.MAX_MESSAGE_BYTES);
        out.flush();
    }

    /**
     * Reads a status byte + message; throws IOException if the server returned STATUS_ERROR.
     */
    public static String readStatusOrThrow(DataInputStream in) throws IOException {
        byte status = in.readByte();
        String msg = readString(in, VaultConfig.MAX_MESSAGE_BYTES);
        if (status != Command.STATUS_OK) {
            throw new IOException(msg);
        }
        return msg;
    }

    public static void writeEncryptedPackage(DataOutputStream out, EncryptedPackage pkg) throws IOException {
        FileUtils.validateUsername(pkg.sender());
        FileUtils.validateUsername(pkg.recipient());
        FileUtils.validateFilename(pkg.filename());
        FileUtils.validateFileSize(pkg.originalSize());

        writeString(out, pkg.sender(), VaultConfig.MAX_USERNAME_LENGTH * 4);
        writeString(out, pkg.recipient(), VaultConfig.MAX_USERNAME_LENGTH * 4);
        writeString(out, pkg.filename(), VaultConfig.MAX_FILENAME_LENGTH * 4);
        out.writeLong(pkg.originalSize());
        writeBytes(out, pkg.wrappedAesKey(), VaultConfig.MAX_WRAPPED_KEY_BYTES);
        writeBytes(out, pkg.iv(), VaultConfig.GCM_IV_BYTES);
        writeBytes(out, pkg.ciphertext(), MAX_ENCRYPTED_PAYLOAD_BYTES);
        writeBytes(out, pkg.signature(), VaultConfig.MAX_SIGNATURE_BYTES);
        out.flush();
    }

    public static EncryptedPackage readEncryptedPackage(DataInputStream in) throws IOException {
        String sender = FileUtils.validateUsername(readString(in, VaultConfig.MAX_USERNAME_LENGTH * 4));
        String recipient = FileUtils.validateUsername(readString(in, VaultConfig.MAX_USERNAME_LENGTH * 4));
        String filename = FileUtils.validateFilename(readString(in, VaultConfig.MAX_FILENAME_LENGTH * 4));
        long originalSize = in.readLong();
        FileUtils.validateFileSize(originalSize);

        byte[] wrappedAesKey = readBytes(in, VaultConfig.MAX_WRAPPED_KEY_BYTES);
        byte[] iv = readBytes(in, VaultConfig.GCM_IV_BYTES);
        if (iv.length != VaultConfig.GCM_IV_BYTES) {
            throw new IOException("Invalid IV length: " + iv.length);
        }
        byte[] ciphertext = readBytes(in, MAX_ENCRYPTED_PAYLOAD_BYTES);
        byte[] signature = readBytes(in, VaultConfig.MAX_SIGNATURE_BYTES);

        return new EncryptedPackage(
                sender,
                recipient,
                filename,
                originalSize,
                wrappedAesKey,
                iv,
                ciphertext,
                signature
        );
    }
}
