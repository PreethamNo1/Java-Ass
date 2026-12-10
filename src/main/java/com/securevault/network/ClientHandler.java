package com.securevault.network;

import com.securevault.auth.AccessControlService;
import com.securevault.config.AppConfig;
import com.securevault.crypto.AESCipherService;
import com.securevault.crypto.HashService;
import com.securevault.crypto.KeyManager;
import com.securevault.model.FileMetadata;
import com.securevault.model.TransferProgress;
import com.securevault.model.TransferStatus;
import com.securevault.util.FileUtils;
import com.securevault.util.LoggerUtil;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Handles a single incoming peer TCP transfer on the receiver side:
 * PIN validation -> metadata read -> passphrase prompt -> chunked AES-GCM decryption -> SHA-256 verification.
 */
public final class ClientHandler implements Runnable {

    private final Socket socket;
    private final AccessControlService accessControlService;
    private final Path downloadDir;
    private final PassphraseProvider passphraseProvider;
    private final TransferListener listener;
    private final KeyManager keyManager;
    private final HashService hashService;
    private final AESCipherService cipherService;

    public ClientHandler(
            Socket socket,
            AccessControlService accessControlService,
            Path downloadDir,
            PassphraseProvider passphraseProvider,
            TransferListener listener) {
        this.socket = Objects.requireNonNull(socket);
        this.accessControlService = Objects.requireNonNull(accessControlService);
        this.downloadDir = Objects.requireNonNull(downloadDir);
        this.passphraseProvider = Objects.requireNonNull(passphraseProvider);
        this.listener = listener;
        this.keyManager = new KeyManager();
        this.hashService = new HashService();
        this.cipherService = new AESCipherService();
    }

    @Override
    public void run() {
        String peerAddress = socket.getRemoteSocketAddress() != null
                ? socket.getRemoteSocketAddress().toString()
                : "unknown-peer";
        Path tempPartFile = null;
        boolean transferSucceeded = false;

        try {
            socket.setSoTimeout(AppConfig.SOCKET_READ_TIMEOUT_MS);
            DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream(), AppConfig.CHUNK_SIZE));
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));

            // 1. Access control handshake
            notifyListener(TransferStatus.AUTHENTICATING, 0, 0, "Validating peer " + peerAddress + "...");
            String providedPin = TransferProtocol.readAuthToken(in);
            if (!accessControlService.authenticate(providedPin, peerAddress)) {
                TransferProtocol.sendAuthResponse(out, false, "Invalid session PIN");
                notifyListener(TransferStatus.AUTH_FAILED, 0, 0,
                        "Blocked unauthorized connection from " + peerAddress);
                return;
            }
            TransferProtocol.sendAuthResponse(out, true, "Authenticated");

            // 2. Read FileMetadata frame
            FileMetadata metadata = TransferProtocol.readMetadata(in);
            long totalBytes = metadata.getFileSize();
            LoggerUtil.info("Incoming authenticated transfer from " + peerAddress + ": "
                    + metadata.getFileName() + " (" + FileUtils.formatByteSize(totalBytes) + ")");

            // 3. Prompt recipient for passphrase without timing out socket during user input
            socket.setSoTimeout(0);
            char[] passphrase = passphraseProvider.requestPassphrase(metadata, peerAddress);
            socket.setSoTimeout(AppConfig.SOCKET_READ_TIMEOUT_MS);

            if (passphrase == null || passphrase.length == 0) {
                LoggerUtil.warn("Receiver declined or cancelled transfer for " + metadata.getFileName());
                TransferProtocol.sendTransferAck(out, false, "Receiver cancelled transfer");
                notifyListener(TransferStatus.CANCELLED, 0, totalBytes, "Transfer declined by receiver");
                return;
            }

            // 4. Derive identical 256-bit AES key
            notifyListener(TransferStatus.DERIVING_KEY, 0, totalBytes,
                    "Deriving decryption key for " + metadata.getFileName() + "...");
            SecretKey aesKey;
            try {
                aesKey = keyManager.deriveKey(passphrase, metadata.getSalt());
            } finally {
                Arrays.fill(passphrase, '\0');
            }

            // 5. Stream-decrypt directly into temporary .part file
            tempPartFile = FileUtils.createTempPartFile(downloadDir, metadata.getFileName());
            notifyListener(TransferStatus.TRANSFERRING, 0, totalBytes,
                    "Receiving & decrypting " + metadata.getFileName() + "...");

            try (OutputStream fileOut = new BufferedOutputStream(Files.newOutputStream(tempPartFile), AppConfig.CHUNK_SIZE)) {
                cipherService.decryptStream(
                        in,
                        fileOut,
                        aesKey,
                        metadata.getIv(),
                        totalBytes,
                        metadata.getEncryptedPayloadLength(),
                        (processed, total) -> notifyListener(
                                TransferStatus.TRANSFERRING,
                                processed,
                                total,
                                "Decrypted " + FileUtils.formatByteSize(processed) + " / " + FileUtils.formatByteSize(total)
                        )
                );
            } catch (AEADBadTagException tagEx) {
                FileUtils.deleteQuietly(tempPartFile);
                String msg = "Decryption failed (wrong passphrase or ciphertext tampered)";
                LoggerUtil.securityAlert(msg + " for " + metadata.getFileName() + " from " + peerAddress);
                safeSendAck(out, false, "AEADBadTagException: " + msg);
                notifyListener(TransferStatus.DECRYPTION_FAILED, 0, totalBytes, msg);
                return;
            }

            // 6. Post-transfer SHA-256 integrity verification
            notifyListener(TransferStatus.VERIFYING, totalBytes, totalBytes, "Verifying SHA-256 integrity...");
            String actualHash = hashService.computeSha256(tempPartFile);
            if (!hashService.verifySha256(metadata.getSha256Hash(), actualHash)) {
                FileUtils.deleteQuietly(tempPartFile);
                String msg = "SHA-256 mismatch! File deleted due to integrity failure.";
                LoggerUtil.securityAlert(msg + " Expected=" + metadata.getSha256Hash() + ", Actual=" + actualHash);
                safeSendAck(out, false, msg);
                notifyListener(TransferStatus.TAMPER_DETECTED, totalBytes, totalBytes, msg);
                return;
            }

            // 7. Promote verified file to final destination
            Path savedPath = FileUtils.promoteTempFile(tempPartFile, downloadDir, metadata.getFileName());
            transferSucceeded = true;
            safeSendAck(out, true, "SHA-256 verified and saved");
            LoggerUtil.info("Saved verified file to " + savedPath + " [SHA-256=" + actualHash + "]");
            notifyListener(TransferStatus.COMPLETED, totalBytes, totalBytes,
                    "Saved & SHA-256 verified: " + savedPath.getFileName());

        } catch (GeneralSecurityException secEx) {
            FileUtils.deleteQuietly(tempPartFile);
            LoggerUtil.securityAlert("Cryptographic error receiving from " + peerAddress + ": " + secEx.getMessage());
            notifyListener(TransferStatus.TAMPER_DETECTED, 0, 0, "Security error: " + secEx.getMessage());
        } catch (IOException ioEx) {
            FileUtils.deleteQuietly(tempPartFile);
            LoggerUtil.error("Network/IO error during transfer from " + peerAddress, ioEx);
            notifyListener(TransferStatus.FAILED, 0, 0, "Transfer interrupted: " + ioEx.getMessage());
        } catch (RuntimeException rtEx) {
            FileUtils.deleteQuietly(tempPartFile);
            LoggerUtil.error("Unexpected error handling peer " + peerAddress, rtEx);
            notifyListener(TransferStatus.FAILED, 0, 0, "Error: " + rtEx.getMessage());
        } finally {
            if (!transferSucceeded) {
                FileUtils.deleteQuietly(tempPartFile);
            }
            try {
                socket.close();
            } catch (IOException ignored) {
                // Socket close cleanup
            }
        }
    }

    private static void safeSendAck(DataOutputStream out, boolean success, String message) {
        try {
            TransferProtocol.sendTransferAck(out, success, message);
        } catch (IOException ignored) {
            // Peer may have already disconnected
        }
    }

    private void notifyListener(TransferStatus status, long processed, long total, String message) {
        if (listener != null) {
            listener.onProgress(new TransferProgress(status, processed, total, message));
        }
    }
}
