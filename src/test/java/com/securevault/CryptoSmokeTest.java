package com.securevault;

import com.securevault.crypto.CryptoService;
import com.securevault.crypto.EncryptedPackage;
import com.securevault.crypto.KeyStoreManager;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.Arrays;

/**
 * Quick smoke test for Step 1 (Crypto layer).
 */
public final class CryptoSmokeTest {

    public static void main(String[] args) throws Exception {
        CryptoService crypto = new CryptoService();
        Path tempDir = Files.createTempDirectory("sv-crypto-smoke-");
        KeyStoreManager keyStore = new KeyStoreManager(tempDir, crypto);

        System.out.println("[1] Generating RSA-3072 keys for alice and bob...");
        KeyPair alice = crypto.generateRsaKeyPair();
        KeyPair bob = crypto.generateRsaKeyPair();
        System.out.println("    Alice FP: " + crypto.fingerprint(alice.getPublic()).substring(0, 23) + "...");
        System.out.println("    Bob   FP: " + crypto.fingerprint(bob.getPublic()).substring(0, 23) + "...");

        System.out.println("[2] Saving & loading Alice's encrypted private key (PBKDF2 600k + AES-256-GCM)...");
        keyStore.saveKeyPair("alice", "StrongPass123!".toCharArray(), alice);
        KeyPair loadedAlice = keyStore.loadKeyPair("alice", "StrongPass123!".toCharArray());
        if (!Arrays.equals(alice.getPrivate().getEncoded(), loadedAlice.getPrivate().getEncoded())) {
            throw new AssertionError("Loaded private key mismatch");
        }

        try {
            keyStore.loadKeyPair("alice", "WrongPass!".toCharArray());
            throw new AssertionError("Expected wrong password to fail");
        } catch (GeneralSecurityException expected) {
            System.out.println("    Wrong password rejected: " + expected.getClass().getSimpleName());
        }

        System.out.println("[3] Encrypting, wrapping (RSA-OAEP), signing (RSASSA-PSS), verifying & decrypting...");
        byte[] original = "Hello SecureVault! Secret payload.".getBytes(StandardCharsets.UTF_8);
        EncryptedPackage pkg = crypto.encryptAndSignPackage(
                "alice", "bob", "secret.txt", original, alice.getPrivate(), bob.getPublic());
        byte[] decrypted = crypto.verifyAndDecryptPackage(pkg, alice.getPublic(), bob.getPrivate());
        if (!Arrays.equals(original, decrypted)) {
            throw new AssertionError("Decrypted plaintext mismatch");
        }
        System.out.println("    Round-trip verified: " + new String(decrypted, StandardCharsets.UTF_8));

        System.out.println("[4] Checking TOFU fingerprint pinning...");
        boolean firstSeen = keyStore.verifyOrPinFingerprint("alice", "bob", bob.getPublic());
        boolean secondSeen = keyStore.verifyOrPinFingerprint("alice", "bob", bob.getPublic());
        if (!firstSeen || secondSeen) {
            throw new AssertionError("Unexpected TOFU pin state");
        }
        try {
            KeyPair imposter = crypto.generateRsaKeyPair();
            keyStore.verifyOrPinFingerprint("alice", "bob", imposter.getPublic());
            throw new AssertionError("Expected changed fingerprint to be blocked");
        } catch (SecurityException expected) {
            System.out.println("    Changed fingerprint blocked: OK");
        }

        System.out.println("ALL CRYPTO SMOKE TESTS PASSED.");
    }
}
