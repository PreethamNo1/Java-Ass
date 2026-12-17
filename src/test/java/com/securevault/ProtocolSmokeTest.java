package com.securevault;

import com.securevault.crypto.CryptoService;
import com.securevault.crypto.EncryptedPackage;
import com.securevault.protocol.Protocol;
import com.securevault.util.FileUtils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Arrays;

/**
 * Smoke test for Step 2 (Protocol & Validation layer).
 */
public final class ProtocolSmokeTest {

    public static void main(String[] args) throws Exception {
        System.out.println("[1] Testing username & filename validation...");
        FileUtils.validateUsername("alice_01");
        FileUtils.validateFilename("report_2026.pdf");

        try {
            FileUtils.validateUsername("../evil");
            throw new AssertionError("Expected bad username to be rejected");
        } catch (IllegalArgumentException expected) {
            System.out.println("    Bad username rejected: OK");
        }

        try {
            FileUtils.validateFilename("../../etc/passwd");
            throw new AssertionError("Expected path traversal filename to be rejected");
        } catch (IllegalArgumentException expected) {
            System.out.println("    Path traversal filename rejected: OK");
        }

        System.out.println("[2] Testing Protocol EncryptedPackage round-trip framing...");
        CryptoService crypto = new CryptoService();
        KeyPair alice = crypto.generateRsaKeyPair();
        KeyPair bob = crypto.generateRsaKeyPair();
        byte[] plain = "Protocol framing check".getBytes(StandardCharsets.UTF_8);
        EncryptedPackage pkg = crypto.encryptAndSignPackage(
                "alice", "bob", "notes.txt", plain, alice.getPrivate(), bob.getPublic());

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        Protocol.writeEncryptedPackage(new DataOutputStream(baos), pkg);
        EncryptedPackage readPkg = Protocol.readEncryptedPackage(
                new DataInputStream(new ByteArrayInputStream(baos.toByteArray())));

        if (!readPkg.sender().equals("alice") || !readPkg.filename().equals("notes.txt")
                || !Arrays.equals(pkg.ciphertext(), readPkg.ciphertext())) {
            throw new AssertionError("Protocol round-trip mismatch");
        }
        System.out.println("    Protocol round-trip: OK (" + baos.size() + " bytes)");

        System.out.println("[3] Testing oversized length rejection before allocation...");
        ByteArrayOutputStream badStream = new ByteArrayOutputStream();
        new DataOutputStream(badStream).writeInt(999_999_999);
        try {
            Protocol.readBytes(new DataInputStream(new ByteArrayInputStream(badStream.toByteArray())), 1024);
            throw new AssertionError("Expected oversized length to be rejected");
        } catch (IOException expected) {
            System.out.println("    Oversized length rejected: " + expected.getMessage());
        }

        System.out.println("ALL PROTOCOL SMOKE TESTS PASSED.");
    }
}
