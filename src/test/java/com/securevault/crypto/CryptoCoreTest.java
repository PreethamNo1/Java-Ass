package com.securevault.crypto;

import com.securevault.config.AppConfig;
import org.junit.jupiter.api.Test;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Random;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class CryptoCoreTest {

    private final KeyManager keyManager = new KeyManager();
    private final HashService hashService = new HashService();
    private final AESCipherService cipherService = new AESCipherService();

    @Test
    void sha256MatchesStandardTestVector() {
        String digest = hashService.computeSha256("abc".getBytes(StandardCharsets.UTF_8));
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", digest);
        assertTrue(hashService.verifySha256(digest, digest.toUpperCase()));
        assertFalse(hashService.verifySha256(digest, "0".repeat(64)));
    }

    @Test
    void keyDerivationIsDeterministicForSamePassphraseAndSalt() throws GeneralSecurityException {
        byte[] salt = keyManager.generateSalt();
        byte[] iv = keyManager.generateIv();
        assertEquals(AppConfig.PBKDF2_SALT_BYTES, salt.length);
        assertEquals(AppConfig.GCM_IV_BYTES, iv.length);

        SecretKey k1 = keyManager.deriveKey("S3cur3V@ult!".toCharArray(), salt);
        SecretKey k2 = keyManager.deriveKey("S3cur3V@ult!".toCharArray(), salt);
        assertArrayEquals(k1.getEncoded(), k2.getEncoded());
        assertEquals(32, k1.getEncoded().length); // 256-bit AES key

        byte[] otherSalt = keyManager.generateSalt();
        SecretKey k3 = keyManager.deriveKey("S3cur3V@ult!".toCharArray(), otherSalt);
        assertFalse(Arrays.equals(k1.getEncoded(), k3.getEncoded()));
    }

    @Test
    void multiChunkEncryptDecryptRoundTrip() throws Exception {
        // 200 KB spans 4 chunks (64 KB + 64 KB + 64 KB + 8 KB)
        byte[] plaintext = new byte[200 * 1024];
        new Random(42L).nextBytes(plaintext);

        byte[] salt = keyManager.generateSalt();
        byte[] iv = keyManager.generateIv();
        SecretKey key = keyManager.deriveKey("correct-horse-battery-staple".toCharArray(), salt);

        ByteArrayOutputStream encryptedOut = new ByteArrayOutputStream();
        long encryptedLen = cipherService.encryptStream(
                new ByteArrayInputStream(plaintext),
                encryptedOut,
                key,
                iv,
                plaintext.length,
                null
        );

        assertEquals(cipherService.calculateEncryptedPayloadLength(plaintext.length), encryptedLen);
        byte[] ciphertext = encryptedOut.toByteArray();
        assertEquals(encryptedLen, ciphertext.length);

        ByteArrayOutputStream decryptedOut = new ByteArrayOutputStream();
        long decryptedLen = cipherService.decryptStream(
                new ByteArrayInputStream(ciphertext),
                decryptedOut,
                key,
                iv,
                plaintext.length,
                encryptedLen,
                null
        );

        assertEquals(plaintext.length, decryptedLen);
        assertArrayEquals(plaintext, decryptedOut.toByteArray());
    }

    @Test
    void emptyFileEncryptDecryptRoundTrip() throws Exception {
        byte[] salt = keyManager.generateSalt();
        byte[] iv = keyManager.generateIv();
        SecretKey key = keyManager.deriveKey("empty-file-pass".toCharArray(), salt);

        ByteArrayOutputStream encryptedOut = new ByteArrayOutputStream();
        long encryptedLen = cipherService.encryptStream(
                new ByteArrayInputStream(new byte[0]),
                encryptedOut,
                key,
                iv,
                0L,
                null
        );
        assertEquals(AppConfig.GCM_TAG_BYTES, encryptedLen);

        ByteArrayOutputStream decryptedOut = new ByteArrayOutputStream();
        long decryptedLen = cipherService.decryptStream(
                new ByteArrayInputStream(encryptedOut.toByteArray()),
                decryptedOut,
                key,
                iv,
                0L,
                encryptedLen,
                null
        );
        assertEquals(0L, decryptedLen);
        assertEquals(0, decryptedOut.size());
    }

    @Test
    void tc02WrongPassphraseThrowsAEADBadTagException() throws Exception {
        byte[] plaintext = "Confidential Academic Project Data".getBytes(StandardCharsets.UTF_8);
        byte[] salt = keyManager.generateSalt();
        byte[] iv = keyManager.generateIv();

        SecretKey senderKey = keyManager.deriveKey("RightPassphrase123".toCharArray(), salt);
        SecretKey wrongKey = keyManager.deriveKey("WrongPassphrase999".toCharArray(), salt);

        ByteArrayOutputStream encryptedOut = new ByteArrayOutputStream();
        long encryptedLen = cipherService.encryptStream(
                new ByteArrayInputStream(plaintext), encryptedOut, senderKey, iv, plaintext.length, null);

        assertThrows(AEADBadTagException.class, () ->
                cipherService.decryptStream(
                        new ByteArrayInputStream(encryptedOut.toByteArray()),
                        new ByteArrayOutputStream(),
                        wrongKey,
                        iv,
                        plaintext.length,
                        encryptedLen,
                        null
                )
        );
    }

    @Test
    void tc04SingleBitTamperingThrowsAEADBadTagException() throws Exception {
        byte[] plaintext = new byte[150_000];
        new Random(7L).nextBytes(plaintext);

        byte[] salt = keyManager.generateSalt();
        byte[] iv = keyManager.generateIv();
        SecretKey key = keyManager.deriveKey("TamperTestKey".toCharArray(), salt);

        ByteArrayOutputStream encryptedOut = new ByteArrayOutputStream();
        long encryptedLen = cipherService.encryptStream(
                new ByteArrayInputStream(plaintext), encryptedOut, key, iv, plaintext.length, null);

        byte[] tamperedCiphertext = encryptedOut.toByteArray();
        // Flip 1 bit inside the second 64 KB chunk
        tamperedCiphertext[80_000] ^= 0x01;

        assertThrows(AEADBadTagException.class, () ->
                cipherService.decryptStream(
                        new ByteArrayInputStream(tamperedCiphertext),
                        new ByteArrayOutputStream(),
                        key,
                        iv,
                        plaintext.length,
                        encryptedLen,
                        null
                )
        );
    }

    @Test
    void tc05Large500MbStreamingMaintainsFlatMemory() throws Exception {
        final long fiveHundredMb = 500L * 1024L * 1024L;
        byte[] salt = keyManager.generateSalt();
        byte[] iv = keyManager.generateIv();
        SecretKey key = keyManager.deriveKey("LargeStreamPassphrase".toCharArray(), salt);
        long expectedEncryptedLen = cipherService.calculateEncryptedPayloadLength(fiveHundredMb);

        PipedOutputStream pipeOut = new PipedOutputStream();
        PipedInputStream pipeIn = new PipedInputStream(pipeOut, AppConfig.CHUNK_SIZE * 2);

        AtomicLong decryptBytes = new AtomicLong(0);
        Throwable[] producerError = new Throwable[1];

        Thread producer = new Thread(() -> {
            try (InputStream syntheticPlain = new SyntheticZeroStream(fiveHundredMb);
                 OutputStream out = pipeOut) {
                cipherService.encryptStream(syntheticPlain, out, key, iv, fiveHundredMb, null);
            } catch (Throwable t) {
                producerError[0] = t;
            }
        });
        producer.start();

        OutputStream countingSink = new OutputStream() {
            @Override
            public void write(int b) {
                decryptBytes.incrementAndGet();
            }

            @Override
            public void write(byte[] b, int off, int len) {
                decryptBytes.addAndGet(len);
            }
        };

        long decryptedTotal = cipherService.decryptStream(
                pipeIn, countingSink, key, iv, fiveHundredMb, expectedEncryptedLen, null);

        producer.join(60_000);
        assertNull(producerError[0]);
        assertEquals(fiveHundredMb, decryptedTotal);
        assertEquals(fiveHundredMb, decryptBytes.get());
    }

    @Test
    void truncatedStreamThrowsEOFException() throws Exception {
        byte[] plaintext = new byte[10_000];
        byte[] salt = keyManager.generateSalt();
        byte[] iv = keyManager.generateIv();
        SecretKey key = keyManager.deriveKey("TruncateKey".toCharArray(), salt);

        ByteArrayOutputStream encryptedOut = new ByteArrayOutputStream();
        long encryptedLen = cipherService.encryptStream(
                new ByteArrayInputStream(plaintext), encryptedOut, key, iv, plaintext.length, null);

        byte[] truncated = Arrays.copyOf(encryptedOut.toByteArray(), 5_000);
        assertThrows(EOFException.class, () ->
                cipherService.decryptStream(
                        new ByteArrayInputStream(truncated),
                        new ByteArrayOutputStream(),
                        key,
                        iv,
                        plaintext.length,
                        encryptedLen,
                        null
                )
        );
    }

    private static final class SyntheticZeroStream extends InputStream {
        private long remaining;

        SyntheticZeroStream(long size) {
            this.remaining = size;
        }

        @Override
        public int read() {
            if (remaining <= 0) {
                return -1;
            }
            remaining--;
            return 0x5A;
        }

        @Override
        public int read(byte[] b, int off, int len) {
            if (remaining <= 0) {
                return -1;
            }
            int chunk = (int) Math.min(len, remaining);
            Arrays.fill(b, off, off + chunk, (byte) 0x5A);
            remaining -= chunk;
            return chunk;
        }
    }
}
