package com.securevault.crypto;

import com.securevault.config.AppConfig;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Chunked AES-256-GCM encryption and decryption service with O(1) memory footprint.
 *
 * <p>Each 64 KB plaintext chunk is authenticated independently with a 128-bit GCM tag using a
 * deterministic per-chunk IV ({@code baseIv XOR chunkIndex}) and 9-byte AAD
 * ({@code chunkIndex || isLastChunk}). This prevents reordering/truncation while keeping heap
 * usage flat for 500 MB+ files.</p>
 */
public final class AESCipherService {

    @FunctionalInterface
    public interface ProgressCallback {
        void onProgress(long bytesProcessed, long totalBytes);
    }

    /**
     * Computes the exact encrypted payload byte length for a plaintext of {@code plaintextSize}.
     */
    public long calculateEncryptedPayloadLength(long plaintextSize) {
        if (plaintextSize < 0) {
            throw new IllegalArgumentException("plaintextSize must not be negative");
        }
        if (plaintextSize == 0) {
            return AppConfig.GCM_TAG_BYTES;
        }
        long chunkCount = (plaintextSize + AppConfig.CHUNK_SIZE - 1L) / AppConfig.CHUNK_SIZE;
        return plaintextSize + (chunkCount * AppConfig.GCM_TAG_BYTES);
    }

    /**
     * Encrypts {@code plaintextLength} bytes from {@code in} into {@code out} in 64 KB AES-256-GCM chunks.
     *
     * @return total encrypted bytes written to {@code out}
     */
    public long encryptStream(
            InputStream in,
            OutputStream out,
            SecretKey key,
            byte[] baseIv,
            long plaintextLength,
            ProgressCallback callback) throws IOException, GeneralSecurityException {

        Objects.requireNonNull(in, "InputStream must not be null");
        Objects.requireNonNull(out, "OutputStream must not be null");
        Objects.requireNonNull(key, "SecretKey must not be null");
        validateIv(baseIv);
        if (plaintextLength < 0) {
            throw new IllegalArgumentException("plaintextLength must not be negative");
        }

        byte[] plainBuffer = new byte[AppConfig.CHUNK_SIZE];
        long remainingPlain = plaintextLength;
        long totalEncryptedWritten = 0L;
        long chunkIndex = 0L;

        if (plaintextLength == 0) {
            byte[] encrypted = encryptChunk(plainBuffer, 0, 0, key, baseIv, 0L, true);
            out.write(encrypted);
            out.flush();
            if (callback != null) {
                callback.onProgress(0L, 0L);
            }
            return encrypted.length;
        }

        long processedPlain = 0L;
        while (remainingPlain > 0) {
            int toRead = (int) Math.min(AppConfig.CHUNK_SIZE, remainingPlain);
            int read = readFullyUpTo(in, plainBuffer, toRead);
            if (read != toRead) {
                throw new EOFException("Unexpected end of plaintext stream at byte " + processedPlain);
            }

            boolean isLast = (remainingPlain - read) == 0L;
            byte[] encryptedChunk = encryptChunk(plainBuffer, 0, read, key, baseIv, chunkIndex, isLast);
            out.write(encryptedChunk);

            totalEncryptedWritten += encryptedChunk.length;
            processedPlain += read;
            remainingPlain -= read;
            chunkIndex++;

            if (callback != null) {
                callback.onProgress(processedPlain, plaintextLength);
            }
        }
        out.flush();
        Arrays.fill(plainBuffer, (byte) 0);
        return totalEncryptedWritten;
    }

    /**
     * Decrypts a chunked AES-256-GCM stream of {@code encryptedPayloadLength} bytes into {@code out}.
     *
     * @return total plaintext bytes written to {@code out}
     */
    public long decryptStream(
            InputStream in,
            OutputStream out,
            SecretKey key,
            byte[] baseIv,
            long expectedPlaintextLength,
            long encryptedPayloadLength,
            ProgressCallback callback) throws IOException, GeneralSecurityException {

        Objects.requireNonNull(in, "InputStream must not be null");
        Objects.requireNonNull(out, "OutputStream must not be null");
        Objects.requireNonNull(key, "SecretKey must not be null");
        validateIv(baseIv);

        long expectedEncrypted = calculateEncryptedPayloadLength(expectedPlaintextLength);
        if (encryptedPayloadLength != expectedEncrypted) {
            throw new IllegalArgumentException(
                    "Encrypted payload length mismatch: expected " + expectedEncrypted + ", got " + encryptedPayloadLength);
        }

        byte[] cipherBuffer = new byte[AppConfig.CHUNK_SIZE + AppConfig.GCM_TAG_BYTES];
        long remainingPlain = expectedPlaintextLength;
        long chunkIndex = 0L;
        long totalPlainWritten = 0L;

        if (expectedPlaintextLength == 0) {
            int read = readFullyUpTo(in, cipherBuffer, AppConfig.GCM_TAG_BYTES);
            if (read != AppConfig.GCM_TAG_BYTES) {
                throw new EOFException("Truncated encrypted payload for empty file");
            }
            byte[] plain = decryptChunk(cipherBuffer, 0, read, key, baseIv, 0L, true);
            out.write(plain);
            out.flush();
            if (callback != null) {
                callback.onProgress(0L, 0L);
            }
            return 0L;
        }

        while (remainingPlain > 0) {
            int expectedPlainChunk = (int) Math.min(AppConfig.CHUNK_SIZE, remainingPlain);
            int expectedCipherChunk = expectedPlainChunk + AppConfig.GCM_TAG_BYTES;
            int read = readFullyUpTo(in, cipherBuffer, expectedCipherChunk);
            if (read != expectedCipherChunk) {
                throw new EOFException("Unexpected EOF during encrypted transfer at byte " + totalPlainWritten);
            }

            boolean isLast = (remainingPlain - expectedPlainChunk) == 0L;
            byte[] plainChunk = decryptChunk(cipherBuffer, 0, read, key, baseIv, chunkIndex, isLast);
            out.write(plainChunk);

            totalPlainWritten += plainChunk.length;
            remainingPlain -= expectedPlainChunk;
            chunkIndex++;

            if (callback != null) {
                callback.onProgress(totalPlainWritten, expectedPlaintextLength);
            }
        }
        out.flush();
        Arrays.fill(cipherBuffer, (byte) 0);
        return totalPlainWritten;
    }

    private byte[] encryptChunk(
            byte[] plain,
            int offset,
            int length,
            SecretKey key,
            byte[] baseIv,
            long chunkIndex,
            boolean isLast) throws GeneralSecurityException {

        Cipher cipher = Cipher.getInstance(AppConfig.CIPHER_TRANSFORMATION);
        byte[] chunkIv = deriveChunkIv(baseIv, chunkIndex);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(AppConfig.GCM_TAG_BITS, chunkIv));
        cipher.updateAAD(buildChunkAad(chunkIndex, isLast));
        return cipher.doFinal(plain, offset, length);
    }

    private byte[] decryptChunk(
            byte[] cipherBytes,
            int offset,
            int length,
            SecretKey key,
            byte[] baseIv,
            long chunkIndex,
            boolean isLast) throws GeneralSecurityException {

        Cipher cipher = Cipher.getInstance(AppConfig.CIPHER_TRANSFORMATION);
        byte[] chunkIv = deriveChunkIv(baseIv, chunkIndex);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(AppConfig.GCM_TAG_BITS, chunkIv));
        cipher.updateAAD(buildChunkAad(chunkIndex, isLast));
        return cipher.doFinal(cipherBytes, offset, length);
    }

    static byte[] deriveChunkIv(byte[] baseIv, long chunkIndex) {
        byte[] iv = Arrays.copyOf(baseIv, AppConfig.GCM_IV_BYTES);
        // XOR 64-bit big-endian chunkIndex into the trailing 8 bytes of the 12-byte IV
        for (int i = 0; i < 8; i++) {
            int shift = (7 - i) * 8;
            iv[4 + i] ^= (byte) ((chunkIndex >>> shift) & 0xFFL);
        }
        return iv;
    }

    private static byte[] buildChunkAad(long chunkIndex, boolean isLast) {
        return ByteBuffer.allocate(9)
                .putLong(chunkIndex)
                .put((byte) (isLast ? 1 : 0))
                .array();
    }

    private static int readFullyUpTo(InputStream in, byte[] buffer, int length) throws IOException {
        int totalRead = 0;
        while (totalRead < length) {
            int read = in.read(buffer, totalRead, length - totalRead);
            if (read == -1) {
                break;
            }
            totalRead += read;
        }
        return totalRead;
    }

    private static void validateIv(byte[] baseIv) {
        Objects.requireNonNull(baseIv, "IV must not be null");
        if (baseIv.length != AppConfig.GCM_IV_BYTES) {
            throw new IllegalArgumentException("IV must be " + AppConfig.GCM_IV_BYTES + " bytes");
        }
    }
}
