package com.securevault;

import com.securevault.client.SecurityLog;
import com.securevault.client.VaultClient;
import com.securevault.crypto.CryptoService;
import com.securevault.crypto.EncryptedPackage;
import com.securevault.protocol.VaultModels.InboxEntry;
import com.securevault.server.VaultServer;
import com.securevault.util.FileUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.List;

/**
 * Plain-Java end-to-end security test suite (no JUnit).
 * Tests:
 * 1. Round trip (register, challenge-response login, encrypt/sign, upload, inbox, download/verify/decrypt)
 * 2. Wrong password
 * 3. Wrong recipient (cryptographic unwrap failure)
 * 4. Tampered file (server byte-flip detected; nothing saved)
 * 5. Forged sender (RSASSA-PSS verification fails; nothing saved)
 * 6. Path traversal in usernames and filenames
 * 7. Downloading another user's file (server access control)
 * 8. TOFU fingerprint change detection
 */
public final class SecureVaultTests {

    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        Path tempRoot = Files.createTempDirectory("securevault-tests-");
        Path serverDir = tempRoot.resolve("server");
        Path preethamHome = tempRoot.resolve("preetham_home");
        Path anishHome = tempRoot.resolve("anish_home");
        Path chaithraHome = tempRoot.resolve("chaithra_home");

        SecurityLog silentLog = new SecurityLog();

        try (VaultServer server = new VaultServer(serverDir)) {
            int port = server.start(0);
            String host = "127.0.0.1";

            // Test 1: Round Trip
            try (VaultClient preetham = new VaultClient(preethamHome, silentLog);
                 VaultClient anish = new VaultClient(anishHome, silentLog);
                 VaultClient chaithra = new VaultClient(chaithraHome, silentLog)) {

                preetham.register(host, port, "preetham", "PreethamPass#1".toCharArray());
                anish.register(host, port, "anish", "AnishPass#2".toCharArray());
                chaithra.register(host, port, "chaithra", "ChaithraPass#3".toCharArray());

                preetham.login(host, port, "preetham", "PreethamPass#1".toCharArray());
                anish.login(host, port, "anish", "AnishPass#2".toCharArray());
                chaithra.login(host, port, "chaithra", "ChaithraPass#3".toCharArray());

                Path srcFile = tempRoot.resolve("viva_notes.txt");
                String content = "Confidential viva report 2026 — SecureVault (preetham, anish, chaithra, vrinda)!";
                Files.writeString(srcFile, content, StandardCharsets.UTF_8);

                String fileId = preetham.sendFile("anish", srcFile, null);
                List<InboxEntry> anishInbox = anish.listInbox();
                assertTrue(anishInbox.size() == 1 && anishInbox.get(0).fileId().equals(fileId),
                        "Anish's inbox should contain the uploaded file");
                assertTrue(chaithra.listInbox().isEmpty(), "Chaithra's inbox should be empty");

                Path anishOut = tempRoot.resolve("anish_decrypted.txt");
                anish.downloadAndDecrypt(fileId, anishOut);
                assertTrue(Files.readString(anishOut, StandardCharsets.UTF_8).equals(content),
                        "Decrypted content must match original");
                pass("1. Round trip (register, challenge-response, encrypt, sign, inbox, verify, decrypt)");

                // Test 2: Wrong password
                try (VaultClient badPreetham = new VaultClient(preethamHome, silentLog)) {
                    boolean failed = false;
                    try {
                        badPreetham.login(host, port, "preetham", "WrongPassword!".toCharArray());
                    } catch (GeneralSecurityException expected) {
                        failed = true;
                    }
                    assertTrue(failed, "Wrong password must fail decryption of local private key");
                }
                pass("2. Wrong password rejected");

                // Test 3: Wrong recipient (cryptographic)
                CryptoService crypto = new CryptoService();
                KeyPair preethamKp = preetham.getKeyStore().loadKeyPair("preetham", "PreethamPass#1".toCharArray());
                KeyPair anishKp = anish.getKeyStore().loadKeyPair("anish", "AnishPass#2".toCharArray());
                KeyPair chaithraKp = chaithra.getKeyStore().loadKeyPair("chaithra", "ChaithraPass#3".toCharArray());

                EncryptedPackage forAnish = crypto.encryptAndSignPackage(
                        "preetham", "anish", "only_for_anish.txt",
                        "Secret".getBytes(StandardCharsets.UTF_8),
                        preethamKp.getPrivate(), anishKp.getPublic());
                boolean unwrapFailed = false;
                try {
                    crypto.verifyAndDecryptPackage(forAnish, preethamKp.getPublic(), chaithraKp.getPrivate());
                } catch (GeneralSecurityException expected) {
                    unwrapFailed = true;
                }
                assertTrue(unwrapFailed, "Chaithra's private key must not unwrap Anish's AES key");
                pass("3. Wrong recipient rejected cryptographically");

                // Test 4: Tampered file (server flips 1 byte; nothing saved)
                server.getStorage().tamperFileByte(fileId);
                Path tamperedOut = tempRoot.resolve("should_not_exist_tampered.txt");
                boolean tamperDetected = false;
                try {
                    anish.downloadAndDecrypt(fileId, tamperedOut);
                } catch (SecurityException expected) {
                    tamperDetected = true;
                }
                assertTrue(tamperDetected, "Tampered file must be rejected by signature check");
                assertTrue(!Files.exists(tamperedOut), "Nothing may be saved on tamper failure");
                pass("4. Tampered file detected before decryption & nothing saved");

                // Test 5: Forged sender (signed by Chaithra claiming to be Preetham)
                EncryptedPackage forged = crypto.encryptAndSignPackage(
                        "preetham", "anish", "forged.txt",
                        "Fake message".getBytes(StandardCharsets.UTF_8),
                        chaithraKp.getPrivate(), anishKp.getPublic());
                boolean forgeDetected = false;
                try {
                    crypto.verifyAndDecryptPackage(forged, preethamKp.getPublic(), anishKp.getPrivate());
                } catch (SecurityException expected) {
                    forgeDetected = true;
                }
                assertTrue(forgeDetected, "Forged sender signature must be rejected");
                pass("5. Forged sender detected & rejected");

                // Test 6: Path traversal in usernames and filenames
                boolean badUserRejected = false;
                try {
                    FileUtils.validateUsername("../vrinda");
                } catch (IllegalArgumentException expected) {
                    badUserRejected = true;
                }
                assertTrue(badUserRejected, "Path traversal username must be rejected");

                boolean badFileRejected = false;
                try {
                    FileUtils.validateFilename("../../etc/passwd");
                } catch (IllegalArgumentException expected) {
                    badFileRejected = true;
                }
                assertTrue(badFileRejected, "Path traversal filename must be rejected");
                pass("6. Path traversal in usernames and filenames rejected");

                // Test 7: Downloading another user's file
                Path chaithraOut = tempRoot.resolve("chaithra_steal.txt");
                boolean accessDenied = false;
                try {
                    chaithra.downloadAndDecrypt(fileId, chaithraOut);
                } catch (Exception expected) {
                    accessDenied = expected.getMessage() != null && expected.getMessage().contains("Access denied");
                }
                assertTrue(accessDenied, "Server must block Chaithra from downloading Anish's file");
                assertTrue(!Files.exists(chaithraOut), "Nothing may be saved on access denied");
                pass("7. Downloading another user's file blocked by server");

                // Test 8: TOFU fingerprint change detection
                boolean fpChangeBlocked = false;
                try {
                    KeyPair vrindaImposter = crypto.generateRsaKeyPair();
                    preetham.getKeyStore().verifyOrPinFingerprint("preetham", "anish", vrindaImposter.getPublic());
                } catch (SecurityException expected) {
                    fpChangeBlocked = true;
                }
                assertTrue(fpChangeBlocked, "Changed recipient fingerprint must be blocked");
                pass("8. TOFU public key fingerprint change blocked");
            }
        }

        System.out.println("\nALL " + passed + " SECURITY TESTS PASSED.");
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("ASSERTION FAILED: " + message);
        }
    }

    private static void pass(String name) {
        passed++;
        System.out.println("[PASS] " + name);
    }
}
