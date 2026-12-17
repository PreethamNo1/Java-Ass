package com.securevault.crypto;

import com.securevault.config.VaultConfig;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Objects;

/**
 * Core JCA cryptographic operations for SecureVault:
 * - RSA-3072 key generation and X.509/PKCS#8 encoding
 * - PBKDF2WithHmacSHA256 (600,000 iterations) password-based key derivation
 * - AES-256-GCM encryption/decryption (12-byte IV, 128-bit auth tag)
 * - RSA-OAEP (SHA-256 + MGF1-SHA256) AES key wrapping/unwrapping
 * - RSASSA-PSS (SHA-256 + MGF1-SHA256, 32-byte salt) signing/verification
 * - SHA-256 hashing and public-key fingerprint formatting
 */
public final class CryptoService {

    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final String PBKDF2_ALG = "PBKDF2WithHmacSHA256";
    private static final String RSA_OAEP = "RSA/ECB/OAEPPadding";
    private static final String RSA_PSS = "RSASSA-PSS";

    private static final OAEPParameterSpec OAEP_SHA256_SPEC = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    private static final PSSParameterSpec PSS_SHA256_SPEC = new PSSParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);

    private final SecureRandom secureRandom = new SecureRandom();

    public KeyPair generateRsaKeyPair() throws GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(VaultConfig.RSA_KEY_BITS, secureRandom);
        return gen.generateKeyPair();
    }

    public SecretKey generateAesKey() throws GeneralSecurityException {
        KeyGenerator gen = KeyGenerator.getInstance("AES");
        gen.init(VaultConfig.AES_KEY_BITS, secureRandom);
        return gen.generateKey();
    }

    public byte[] generateIv() {
        byte[] iv = new byte[VaultConfig.GCM_IV_BYTES];
        secureRandom.nextBytes(iv);
        return iv;
    }

    public byte[] generateSalt() {
        byte[] salt = new byte[VaultConfig.PBKDF2_SALT_BYTES];
        secureRandom.nextBytes(salt);
        return salt;
    }

    public byte[] generateChallenge() {
        byte[] nonce = new byte[VaultConfig.CHALLENGE_NONCE_BYTES];
        secureRandom.nextBytes(nonce);
        return nonce;
    }

    /**
     * Derives a 256-bit AES key from a password and 16-byte salt using 600,000 PBKDF2-HMAC-SHA256 rounds.
     */
    public SecretKey deriveKeyFromPassword(char[] password, byte[] salt) throws GeneralSecurityException {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Password must not be empty");
        }
        Objects.requireNonNull(salt, "Salt must not be null");
        if (salt.length != VaultConfig.PBKDF2_SALT_BYTES) {
            throw new IllegalArgumentException("Salt must be " + VaultConfig.PBKDF2_SALT_BYTES + " bytes");
        }

        PBEKeySpec spec = new PBEKeySpec(password, salt, VaultConfig.PBKDF2_ITERATIONS, VaultConfig.AES_KEY_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(PBKDF2_ALG);
            byte[] keyBytes = factory.generateSecret(spec).getEncoded();
            try {
                return new SecretKeySpec(keyBytes, "AES");
            } finally {
                Arrays.fill(keyBytes, (byte) 0);
            }
        } finally {
            spec.clearPassword();
        }
    }

    public byte[] encryptAesGcm(byte[] plaintext, SecretKey key, byte[] iv) throws GeneralSecurityException {
        Objects.requireNonNull(plaintext, "plaintext must not be null");
        Objects.requireNonNull(key, "key must not be null");
        validateIv(iv);

        Cipher cipher = Cipher.getInstance(AES_GCM);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(VaultConfig.GCM_TAG_BITS, iv));
        return cipher.doFinal(plaintext);
    }

    public byte[] decryptAesGcm(byte[] ciphertext, SecretKey key, byte[] iv) throws GeneralSecurityException {
        Objects.requireNonNull(ciphertext, "ciphertext must not be null");
        Objects.requireNonNull(key, "key must not be null");
        validateIv(iv);

        Cipher cipher = Cipher.getInstance(AES_GCM);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(VaultConfig.GCM_TAG_BITS, iv));
        return cipher.doFinal(ciphertext);
    }

    public byte[] wrapAesKey(SecretKey aesKey, PublicKey recipientPublicKey) throws GeneralSecurityException {
        Objects.requireNonNull(aesKey, "aesKey must not be null");
        Objects.requireNonNull(recipientPublicKey, "recipientPublicKey must not be null");

        Cipher cipher = Cipher.getInstance(RSA_OAEP);
        cipher.init(Cipher.WRAP_MODE, recipientPublicKey, OAEP_SHA256_SPEC);
        return cipher.wrap(aesKey);
    }

    public SecretKey unwrapAesKey(byte[] wrappedKey, PrivateKey recipientPrivateKey) throws GeneralSecurityException {
        Objects.requireNonNull(wrappedKey, "wrappedKey must not be null");
        Objects.requireNonNull(recipientPrivateKey, "recipientPrivateKey must not be null");

        Cipher cipher = Cipher.getInstance(RSA_OAEP);
        cipher.init(Cipher.UNWRAP_MODE, recipientPrivateKey, OAEP_SHA256_SPEC);
        return (SecretKey) cipher.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY);
    }

    /**
     * Builds the canonical length-prefixed byte string signed during challenge-response login.
     * Uses a distinct prefix from file signatures to prevent cross-protocol signature reuse.
     */
    public byte[] buildLoginSignData(String username, byte[] nonce) {
        Objects.requireNonNull(username, "username must not be null");
        Objects.requireNonNull(nonce, "nonce must not be null");
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream dos = new DataOutputStream(baos);
            dos.write(VaultConfig.LOGIN_SIGN_PREFIX);
            writeLengthPrefixedString(dos, username);
            writeLengthPrefixedBytes(dos, nonce);
            dos.flush();
            return baos.toByteArray();
        } catch (IOException ex) {
            throw new IllegalStateException("Unexpected ByteArrayOutputStream error", ex);
        }
    }

    /**
     * Builds the canonical length-prefixed byte string signed for an encrypted file package.
     * Covers every field used during verification and decryption.
     */
    public byte[] buildFileSignData(
            String sender,
            String recipient,
            String filename,
            byte[] wrappedAesKey,
            byte[] iv,
            byte[] ciphertext) {
        Objects.requireNonNull(sender, "sender must not be null");
        Objects.requireNonNull(recipient, "recipient must not be null");
        Objects.requireNonNull(filename, "filename must not be null");
        Objects.requireNonNull(wrappedAesKey, "wrappedAesKey must not be null");
        Objects.requireNonNull(iv, "iv must not be null");
        Objects.requireNonNull(ciphertext, "ciphertext must not be null");

        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream dos = new DataOutputStream(baos);
            dos.write(VaultConfig.FILE_SIGN_PREFIX);
            writeLengthPrefixedString(dos, sender);
            writeLengthPrefixedString(dos, recipient);
            writeLengthPrefixedString(dos, filename);
            writeLengthPrefixedBytes(dos, wrappedAesKey);
            writeLengthPrefixedBytes(dos, iv);
            writeLengthPrefixedBytes(dos, ciphertext);
            dos.flush();
            return baos.toByteArray();
        } catch (IOException ex) {
            throw new IllegalStateException("Unexpected ByteArrayOutputStream error", ex);
        }
    }

    public byte[] sign(byte[] data, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data must not be null");
        Objects.requireNonNull(privateKey, "privateKey must not be null");

        Signature sig = Signature.getInstance(RSA_PSS);
        sig.setParameter(PSS_SHA256_SPEC);
        sig.initSign(privateKey, secureRandom);
        sig.update(data);
        return sig.sign();
    }

    public boolean verify(byte[] data, byte[] signatureBytes, PublicKey publicKey) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data must not be null");
        Objects.requireNonNull(signatureBytes, "signatureBytes must not be null");
        Objects.requireNonNull(publicKey, "publicKey must not be null");

        Signature sig = Signature.getInstance(RSA_PSS);
        sig.setParameter(PSS_SHA256_SPEC);
        sig.initVerify(publicKey);
        sig.update(data);
        return sig.verify(signatureBytes);
    }

    /**
     * Encrypts plaintext with a fresh AES-256-GCM key, embeds the plaintext SHA-256 inside the
     * encrypted payload, wraps the AES key with the recipient's RSA-OAEP public key, and signs
     * the entire package with the sender's RSASSA-PSS private key.
     */
    public EncryptedPackage encryptAndSignPackage(
            String sender,
            String recipient,
            String filename,
            byte[] plaintext,
            PrivateKey senderPrivateKey,
            PublicKey recipientPublicKey) throws GeneralSecurityException {

        Objects.requireNonNull(plaintext, "plaintext must not be null");
        if (plaintext.length > VaultConfig.MAX_FILE_SIZE_BYTES) {
            throw new IllegalArgumentException("File exceeds maximum allowed size of 100 MB");
        }

        // 1. Put the original SHA-256 hash INSIDE the encrypted payload so it is never leaked on the wire
        byte[] hash = sha256(plaintext);
        byte[] innerPayload = new byte[VaultConfig.SHA256_BYTES + plaintext.length];
        System.arraycopy(hash, 0, innerPayload, 0, VaultConfig.SHA256_BYTES);
        System.arraycopy(plaintext, 0, innerPayload, VaultConfig.SHA256_BYTES, plaintext.length);

        // 2. Fresh per-file AES-256 key and 12-byte IV
        SecretKey aesKey = generateAesKey();
        byte[] iv = generateIv();

        // 3. Encrypt innerPayload with AES-256-GCM
        byte[] ciphertext = encryptAesGcm(innerPayload, aesKey, iv);
        Arrays.fill(innerPayload, (byte) 0);

        // 4. Wrap AES key with recipient's RSA public key (RSA-OAEP SHA-256)
        byte[] wrappedAesKey = wrapAesKey(aesKey, recipientPublicKey);

        // 5. Sign all fields used in verification & decryption with RSASSA-PSS
        byte[] toSign = buildFileSignData(sender, recipient, filename, wrappedAesKey, iv, ciphertext);
        byte[] signature = sign(toSign, senderPrivateKey);

        return new EncryptedPackage(
                sender,
                recipient,
                filename,
                plaintext.length,
                wrappedAesKey,
                iv,
                ciphertext,
                signature
        );
    }

    /**
     * Verifies the RSASSA-PSS signature FIRST, then unwraps the AES key, decrypts the payload,
     * and verifies the embedded SHA-256 hash against the decrypted plaintext.
     */
    public byte[] verifyAndDecryptPackage(
            EncryptedPackage pkg,
            PublicKey senderPublicKey,
            PrivateKey recipientPrivateKey) throws GeneralSecurityException {

        Objects.requireNonNull(pkg, "EncryptedPackage must not be null");
        Objects.requireNonNull(senderPublicKey, "senderPublicKey must not be null");
        Objects.requireNonNull(recipientPrivateKey, "recipientPrivateKey must not be null");

        // 1. Verify signature BEFORE decrypting anything
        byte[] signedData = buildFileSignData(
                pkg.sender(),
                pkg.recipient(),
                pkg.filename(),
                pkg.wrappedAesKey(),
                pkg.iv(),
                pkg.ciphertext()
        );
        if (!verify(signedData, pkg.signature(), senderPublicKey)) {
            throw new SecurityException("RSASSA-PSS signature verification failed (forged sender or tampered package)");
        }

        // 2. Unwrap AES key with recipient's private key
        SecretKey aesKey = unwrapAesKey(pkg.wrappedAesKey(), recipientPrivateKey);

        // 3. Decrypt AES-256-GCM ciphertext
        byte[] innerPayload = decryptAesGcm(pkg.ciphertext(), aesKey, pkg.iv());
        if (innerPayload.length < VaultConfig.SHA256_BYTES) {
            throw new SecurityException("Decrypted payload is malformed (missing embedded SHA-256)");
        }

        // 4. Extract embedded SHA-256 and plaintext, then compare in constant time
        byte[] expectedHash = Arrays.copyOfRange(innerPayload, 0, VaultConfig.SHA256_BYTES);
        byte[] plaintext = Arrays.copyOfRange(innerPayload, VaultConfig.SHA256_BYTES, innerPayload.length);
        Arrays.fill(innerPayload, (byte) 0);

        byte[] actualHash = sha256(plaintext);
        if (!MessageDigest.isEqual(expectedHash, actualHash)) {
            Arrays.fill(plaintext, (byte) 0);
            throw new SecurityException("SHA-256 integrity check failed after decryption");
        }

        return plaintext;
    }

    public byte[] sha256(byte[] data) {
        Objects.requireNonNull(data, "data must not be null");
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable in JVM", ex);
        }
    }

    /**
     * Computes a human-readable colon-separated SHA-256 fingerprint of an RSA public key.
     */
    public String fingerprint(PublicKey publicKey) {
        Objects.requireNonNull(publicKey, "publicKey must not be null");
        byte[] digest = sha256(publicKey.getEncoded());
        StringBuilder sb = new StringBuilder(digest.length * 3);
        for (int i = 0; i < digest.length; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(String.format("%02X", digest[i] & 0xFF));
        }
        return sb.toString();
    }

    public PublicKey decodePublicKey(byte[] x509Bytes) throws GeneralSecurityException {
        Objects.requireNonNull(x509Bytes, "x509Bytes must not be null");
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(x509Bytes));
    }

    public PrivateKey decodePrivateKey(byte[] pkcs8Bytes) throws GeneralSecurityException {
        Objects.requireNonNull(pkcs8Bytes, "pkcs8Bytes must not be null");
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8Bytes));
    }

    private static void validateIv(byte[] iv) {
        Objects.requireNonNull(iv, "IV must not be null");
        if (iv.length != VaultConfig.GCM_IV_BYTES) {
            throw new IllegalArgumentException("IV must be " + VaultConfig.GCM_IV_BYTES + " bytes");
        }
    }

    private static void writeLengthPrefixedString(DataOutputStream dos, String value) throws IOException {
        writeLengthPrefixedBytes(dos, value.getBytes(StandardCharsets.UTF_8));
    }

    private static void writeLengthPrefixedBytes(DataOutputStream dos, byte[] bytes) throws IOException {
        dos.writeInt(bytes.length);
        dos.write(bytes);
    }
}
