package com.securevault.crypto;

import com.securevault.config.VaultConfig;

import javax.crypto.SecretKey;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Objects;
import java.util.Properties;

/**
 * Manages client-side encrypted key storage and Trust-On-First-Use (TOFU) public key
 * fingerprint pinning on disk.
 *
 * <p>The private key is never stored in plaintext and never sent to the server. It is encrypted
 * with AES-256-GCM using a key derived from the user's password via PBKDF2WithHmacSHA256
 * (600,000 iterations).</p>
 */
public final class KeyStoreManager {

    private static final byte[] KEYFILE_MAGIC = "SVKEY1".getBytes(StandardCharsets.US_ASCII);

    private final Path baseDir;
    private final CryptoService crypto;

    public KeyStoreManager(CryptoService crypto) {
        this(VaultConfig.CLIENT_HOME_DIR, crypto);
    }

    public KeyStoreManager(Path baseDir, CryptoService crypto) {
        this.baseDir = Objects.requireNonNull(baseDir, "baseDir must not be null");
        this.crypto = Objects.requireNonNull(crypto, "crypto must not be null");
    }

    public Path getKeyFilePath(String username) {
        return baseDir.resolve("keys").resolve(username + ".svkey");
    }

    public boolean hasLocalKeys(String username) {
        return Files.isRegularFile(getKeyFilePath(username));
    }

    /**
     * Encrypts and saves the user's RSA-3072 key pair locally using a password-derived AES-256-GCM key.
     */
    public void saveKeyPair(String username, char[] password, KeyPair keyPair)
            throws IOException, GeneralSecurityException {
        Objects.requireNonNull(username, "username must not be null");
        Objects.requireNonNull(keyPair, "keyPair must not be null");

        byte[] salt = crypto.generateSalt();
        byte[] iv = crypto.generateIv();
        SecretKey wrappingKey = crypto.deriveKeyFromPassword(password, salt);

        byte[] pkcs8Private = keyPair.getPrivate().getEncoded();
        byte[] encryptedPrivate;
        try {
            encryptedPrivate = crypto.encryptAesGcm(pkcs8Private, wrappingKey, iv);
        } finally {
            Arrays.fill(pkcs8Private, (byte) 0);
        }
        byte[] x509Public = keyPair.getPublic().getEncoded();

        Path keyFile = getKeyFilePath(username);
        Files.createDirectories(keyFile.getParent());

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.write(KEYFILE_MAGIC);
            dos.write(salt);
            dos.write(iv);
            dos.writeInt(x509Public.length);
            dos.write(x509Public);
            dos.writeInt(encryptedPrivate.length);
            dos.write(encryptedPrivate);
        }
        Files.write(keyFile, baos.toByteArray());
    }

    /**
     * Loads and decrypts the user's RSA-3072 key pair using their password.
     * Throws GeneralSecurityException (AEADBadTagException) if the password is wrong.
     */
    public KeyPair loadKeyPair(String username, char[] password)
            throws IOException, GeneralSecurityException {
        Path keyFile = getKeyFilePath(username);
        if (!Files.isRegularFile(keyFile)) {
            throw new IOException("No local key file found for user '" + username + "'");
        }

        byte[] fileBytes = Files.readAllBytes(keyFile);
        try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(fileBytes))) {
            byte[] magic = new byte[KEYFILE_MAGIC.length];
            dis.readFully(magic);
            if (!Arrays.equals(KEYFILE_MAGIC, magic)) {
                throw new IOException("Invalid key file format");
            }

            byte[] salt = new byte[VaultConfig.PBKDF2_SALT_BYTES];
            dis.readFully(salt);

            byte[] iv = new byte[VaultConfig.GCM_IV_BYTES];
            dis.readFully(iv);

            int pubLen = dis.readInt();
            if (pubLen <= 0 || pubLen > VaultConfig.MAX_PUBLIC_KEY_BYTES) {
                throw new IOException("Invalid public key length in key file");
            }
            byte[] x509Public = new byte[pubLen];
            dis.readFully(x509Public);

            int encPrivLen = dis.readInt();
            if (encPrivLen <= 0 || encPrivLen > 8192) {
                throw new IOException("Invalid encrypted private key length in key file");
            }
            byte[] encryptedPrivate = new byte[encPrivLen];
            dis.readFully(encryptedPrivate);

            SecretKey wrappingKey = crypto.deriveKeyFromPassword(password, salt);
            byte[] pkcs8Private = crypto.decryptAesGcm(encryptedPrivate, wrappingKey, iv);
            try {
                PublicKey publicKey = crypto.decodePublicKey(x509Public);
                PrivateKey privateKey = crypto.decodePrivateKey(pkcs8Private);
                return new KeyPair(publicKey, privateKey);
            } finally {
                Arrays.fill(pkcs8Private, (byte) 0);
            }
        }
    }

    /**
     * Trust-On-First-Use (TOFU) fingerprint check.
     * Remembers a contact's public key fingerprint the first time it is seen.
     * If the fingerprint later changes, throws SecurityException to warn and block sending.
     *
     * @return true if this was the first time the contact was seen (newly pinned), false if matched existing
     */
    public synchronized boolean verifyOrPinFingerprint(String ownerUsername, String contactUsername, PublicKey contactKey)
            throws IOException {
        Objects.requireNonNull(ownerUsername, "ownerUsername must not be null");
        Objects.requireNonNull(contactUsername, "contactUsername must not be null");
        Objects.requireNonNull(contactKey, "contactKey must not be null");

        String currentFp = crypto.fingerprint(contactKey);
        Path fpFile = baseDir.resolve("fingerprints").resolve(ownerUsername + ".properties");
        Files.createDirectories(fpFile.getParent());

        Properties props = new Properties();
        if (Files.isRegularFile(fpFile)) {
            try (var in = Files.newInputStream(fpFile)) {
                props.load(in);
            }
        }

        String pinnedFp = props.getProperty(contactUsername);
        if (pinnedFp == null) {
            props.setProperty(contactUsername, currentFp);
            try (var out = Files.newOutputStream(fpFile)) {
                props.store(out, "SecureVault TOFU Public Key Fingerprints for " + ownerUsername);
            }
            return true;
        }

        if (!pinnedFp.equalsIgnoreCase(currentFp)) {
            throw new SecurityException(
                    "SECURITY WARNING: Public key fingerprint for '" + contactUsername + "' has CHANGED!\n"
                    + "Expected: " + pinnedFp + "\n"
                    + "Received: " + currentFp + "\n"
                    + "Transfer blocked to prevent potential MITM or key-replacement attack.");
        }
        return false;
    }
}
