package com.securevault.network;

import com.securevault.auth.AccessControlService;
import com.securevault.crypto.HashService;
import com.securevault.model.FileMetadata;
import com.securevault.model.TransferProgress;
import com.securevault.model.TransferStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end TCP integration tests covering test matrix TC-01 through TC-06.
 */
class TransferIntegrationTest {

    @TempDir
    Path tempDir;

    @Test
    void tc01StandardEncryptedTransferOverLoopback() throws Exception {
        Path senderFile = tempDir.resolve("sample_5mb.bin");
        byte[] content = new byte[5 * 1024 * 1024];
        new Random(101L).nextBytes(content);
        Files.write(senderFile, content);

        Path downloadDir = tempDir.resolve("received");
        AccessControlService auth = new AccessControlService("778899");
        List<TransferProgress> serverEvents = new CopyOnWriteArrayList<>();
        CountDownLatch completedLatch = new CountDownLatch(1);

        try (FileServer server = new FileServer(
                auth,
                downloadDir,
                (meta, peer) -> "SharedSecretPassphrase!".toCharArray(),
                progress -> {
                    serverEvents.add(progress);
                    if (progress.status() == TransferStatus.COMPLETED) {
                        completedLatch.countDown();
                    }
                })) {

            server.start(0);
            FileClient client = new FileClient();
            List<TransferProgress> clientEvents = new CopyOnWriteArrayList<>();

            FileMetadata sentMeta = client.sendFile(
                    senderFile,
                    "127.0.0.1",
                    server.getPort(),
                    "778899",
                    "SharedSecretPassphrase!".toCharArray(),
                    clientEvents::add
            );

            assertTrue(completedLatch.await(10, TimeUnit.SECONDS));
            Path receivedFile = downloadDir.resolve("sample_5mb.bin");
            assertTrue(Files.exists(receivedFile));
            assertArrayEquals(content, Files.readAllBytes(receivedFile));

            String receivedHash = new HashService().computeSha256(receivedFile);
            assertEquals(sentMeta.getSha256Hash(), receivedHash);
            assertTrue(clientEvents.stream().anyMatch(e -> e.status() == TransferStatus.COMPLETED));
            assertTrue(serverEvents.stream().anyMatch(e -> e.status() == TransferStatus.COMPLETED));
        }
    }

    @Test
    void tc02WrongDecryptionPassphraseDeletesOutputAndReportsError() throws Exception {
        Path senderFile = tempDir.resolve("secret_doc.txt");
        Files.writeString(senderFile, "Top secret document payload for TC-02.");

        Path downloadDir = tempDir.resolve("received");
        AccessControlService auth = new AccessControlService("1234");
        CountDownLatch failedLatch = new CountDownLatch(1);
        List<TransferProgress> serverEvents = new CopyOnWriteArrayList<>();

        try (FileServer server = new FileServer(
                auth,
                downloadDir,
                (meta, peer) -> "WrongReceiverPassphrase".toCharArray(),
                progress -> {
                    serverEvents.add(progress);
                    if (progress.status() == TransferStatus.DECRYPTION_FAILED) {
                        failedLatch.countDown();
                    }
                })) {

            server.start(0);
            FileClient client = new FileClient();

            IOException thrown = assertThrows(IOException.class, () ->
                    client.sendFile(
                            senderFile,
                            "127.0.0.1",
                            server.getPort(),
                            "1234",
                            "CorrectSenderPassphrase".toCharArray(),
                            null
                    )
            );
            assertTrue(thrown.getMessage().contains("AEADBadTagException"));
            assertTrue(failedLatch.await(5, TimeUnit.SECONDS));
            assertTrue(serverEvents.stream().anyMatch(e -> e.status() == TransferStatus.DECRYPTION_FAILED));

            // Ensure no corrupted or temporary files remain on disk
            try (var files = Files.list(downloadDir)) {
                assertEquals(0, files.count());
            }
        }
    }

    @Test
    void tc03WrongSessionPinRejectsBeforeTransferBegins() throws Exception {
        Path senderFile = tempDir.resolve("blocked.txt");
        Files.writeString(senderFile, "This data must never be accepted.");

        Path downloadDir = tempDir.resolve("received");
        AccessControlService auth = new AccessControlService("VALID-PIN-99");
        CountDownLatch authFailedLatch = new CountDownLatch(1);

        try (FileServer server = new FileServer(
                auth,
                downloadDir,
                (meta, peer) -> {
                    fail("PassphraseProvider must NOT be invoked when PIN fails");
                    return null;
                },
                progress -> {
                    if (progress.status() == TransferStatus.AUTH_FAILED) {
                        authFailedLatch.countDown();
                    }
                })) {

            server.start(0);
            FileClient client = new FileClient();

            assertThrows(SecurityException.class, () ->
                    client.sendFile(
                            senderFile,
                            "127.0.0.1",
                            server.getPort(),
                            "WRONG-PIN",
                            "Passphrase".toCharArray(),
                            null
                    )
            );

            assertTrue(authFailedLatch.await(5, TimeUnit.SECONDS));
            assertEquals(1, auth.getFailedAttempts());
            try (var files = Files.list(downloadDir)) {
                assertEquals(0, files.count());
            }
        }
    }

    @Test
    void tc04InTransitTamperingIsDetectedAndFileDiscarded() throws Exception {
        Path senderFile = tempDir.resolve("integrity_test.bin");
        byte[] content = new byte[160 * 1024]; // 160 KB (3 chunks)
        new Random(555L).nextBytes(content);
        Files.write(senderFile, content);

        Path downloadDir = tempDir.resolve("received");
        AccessControlService auth = new AccessControlService("5555");
        CountDownLatch serverFailedLatch = new CountDownLatch(1);

        try (FileServer server = new FileServer(
                auth,
                downloadDir,
                (meta, peer) -> "SharedIntegrityKey".toCharArray(),
                progress -> {
                    if (progress.status() == TransferStatus.DECRYPTION_FAILED
                            || progress.status() == TransferStatus.TAMPER_DETECTED) {
                        serverFailedLatch.countDown();
                    }
                })) {

            server.start(0);

            // Spin up a lightweight MITM proxy that flips 1 byte near the end of the encrypted stream
            try (ServerSocket mitmProxy = new ServerSocket(0)) {
                Thread proxyThread = new Thread(() -> {
                    try (Socket clientConn = mitmProxy.accept();
                         Socket serverConn = new Socket("127.0.0.1", server.getPort())) {
                        Thread c2s = new Thread(() -> forwardWithSingleByteFlip(clientConn, serverConn, 120_000));
                        Thread s2c = new Thread(() -> forwardRaw(serverConn, clientConn));
                        c2s.start();
                        s2c.start();
                        c2s.join();
                        s2c.join();
                    } catch (Exception ignored) {
                    }
                });
                proxyThread.setDaemon(true);
                proxyThread.start();

                FileClient client = new FileClient();
                assertThrows(IOException.class, () ->
                        client.sendFile(
                                senderFile,
                                "127.0.0.1",
                                mitmProxy.getLocalPort(),
                                "5555",
                                "SharedIntegrityKey".toCharArray(),
                                null
                        )
                );

                assertTrue(serverFailedLatch.await(5, TimeUnit.SECONDS));
                try (var files = Files.list(downloadDir)) {
                    assertEquals(0, files.count());
                }
            }
        }
    }

    @Test
    void tc06NetworkInterruptionCleansUpPartialTempFile() throws Exception {
        Path senderFile = tempDir.resolve("disconnect_test.bin");
        byte[] content = new byte[256 * 1024];
        new Random(999L).nextBytes(content);
        Files.write(senderFile, content);

        Path downloadDir = tempDir.resolve("received");
        AccessControlService auth = new AccessControlService("1111");
        CountDownLatch failedLatch = new CountDownLatch(1);

        try (FileServer server = new FileServer(
                auth,
                downloadDir,
                (meta, peer) -> "DisconnectKey".toCharArray(),
                progress -> {
                    if (progress.status() == TransferStatus.FAILED) {
                        failedLatch.countDown();
                    }
                })) {

            server.start(0);

            // Proxy drops the TCP connection after forwarding 30 KB of the encrypted stream
            try (ServerSocket dropProxy = new ServerSocket(0)) {
                Thread proxyThread = new Thread(() -> {
                    try (Socket clientConn = dropProxy.accept();
                         Socket serverConn = new Socket("127.0.0.1", server.getPort())) {
                        AtomicBoolean dropped = new AtomicBoolean(false);
                        Thread s2c = new Thread(() -> forwardRaw(serverConn, clientConn));
                        s2c.start();

                        InputStream in = clientConn.getInputStream();
                        OutputStream out = serverConn.getOutputStream();
                        byte[] buf = new byte[4096];
                        long total = 0;
                        int read;
                        while ((read = in.read(buf)) != -1) {
                            total += read;
                            out.write(buf, 0, read);
                            out.flush();
                            if (total > 30_000) {
                                dropped.set(true);
                                break;
                            }
                        }
                        if (dropped.get()) {
                            serverConn.close();
                            clientConn.close();
                        }
                    } catch (Exception ignored) {
                    }
                });
                proxyThread.setDaemon(true);
                proxyThread.start();

                FileClient client = new FileClient();
                assertThrows(IOException.class, () ->
                        client.sendFile(
                                senderFile,
                                "127.0.0.1",
                                dropProxy.getLocalPort(),
                                "1111",
                                "DisconnectKey".toCharArray(),
                                null
                        )
                );

                assertTrue(failedLatch.await(5, TimeUnit.SECONDS));
                // Verify partial .part file was deleted cleanly
                try (var files = Files.list(downloadDir)) {
                    assertEquals(0, files.count());
                }
            }
        }
    }

    private static void forwardWithSingleByteFlip(Socket src, Socket dst, long flipAtByteOffset) {
        try {
            InputStream in = src.getInputStream();
            OutputStream out = dst.getOutputStream();
            byte[] buf = new byte[4096];
            long total = 0;
            boolean flipped = false;
            int read;
            while ((read = in.read(buf)) != -1) {
                if (!flipped && total + read > flipAtByteOffset) {
                    int idx = (int) (flipAtByteOffset - total);
                    buf[idx] ^= 0x01;
                    flipped = true;
                }
                total += read;
                out.write(buf, 0, read);
                out.flush();
            }
        } catch (IOException ignored) {
        }
    }

    private static void forwardRaw(Socket src, Socket dst) {
        try {
            InputStream in = src.getInputStream();
            OutputStream out = dst.getOutputStream();
            byte[] buf = new byte[4096];
            int read;
            while ((read = in.read(buf)) != -1) {
                out.write(buf, 0, read);
                out.flush();
            }
        } catch (IOException ignored) {
        }
    }
}
