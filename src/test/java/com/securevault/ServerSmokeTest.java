package com.securevault;

import com.securevault.crypto.CryptoService;
import com.securevault.crypto.EncryptedPackage;
import com.securevault.server.VaultServer;
import com.securevault.server.VaultStorage;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;

/**
 * Smoke test for Step 3 (VaultServer & VaultStorage).
 */
public final class ServerSmokeTest {

    public static void main(String[] args) throws Exception {
        Path tempStorage = Files.createTempDirectory("sv-server-smoke-");
        CryptoService crypto = new CryptoService();

        try (VaultServer server = new VaultServer(tempStorage)) {
            int port = server.start(0);
            System.out.println("[1] VaultServer started on ephemeral port " + port);

            VaultStorage storage = server.getStorage();
            KeyPair alice = crypto.generateRsaKeyPair();
            KeyPair bob = crypto.generateRsaKeyPair();

            storage.registerUser("alice", alice.getPublic().getEncoded());
            storage.registerUser("bob", bob.getPublic().getEncoded());

            // Duplicate registration must fail
            try {
                storage.registerUser("alice", alice.getPublic().getEncoded());
                throw new AssertionError("Expected duplicate registration to fail");
            } catch (IllegalStateException expected) {
                System.out.println("[2] Duplicate registration rejected: OK");
            }

            // Challenge-response single-use check
            byte[] nonce = storage.createChallenge("alice");
            byte[] loginSig = crypto.sign(crypto.buildLoginSignData("alice", nonce), alice.getPrivate());
            if (!storage.verifyChallengeAndConsume("alice", loginSig)) {
                throw new AssertionError("Expected valid challenge login to succeed");
            }
            if (storage.verifyChallengeAndConsume("alice", loginSig)) {
                throw new AssertionError("Expected replayed challenge login to fail");
            }
            System.out.println("[3] Single-use challenge-response verified: OK");

            // Store encrypted file and test recipient-only access + tamper command
            EncryptedPackage pkg = crypto.encryptAndSignPackage(
                    "alice", "bob", "secret.txt",
                    "Top Secret".getBytes(StandardCharsets.UTF_8),
                    alice.getPrivate(), bob.getPublic());
            String fileId = storage.storeEncryptedFile(pkg);

            try {
                storage.getEncryptedFileFor(fileId, "alice");
                throw new AssertionError("Expected non-recipient download to fail");
            } catch (SecurityException expected) {
                System.out.println("[4] Non-recipient download blocked: OK");
            }

            String tamperMsg = storage.tamperFileByte(fileId);
            System.out.println("[5] Tamper command output: " + tamperMsg);
        }

        System.out.println("ALL SERVER SMOKE TESTS PASSED.");
    }
}
