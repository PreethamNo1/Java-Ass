package com.securevault.network;

import com.securevault.config.AppConfig;
import com.securevault.crypto.AESCipherService;
import com.securevault.crypto.HashService;
import com.securevault.crypto.KeyManager;
import com.securevault.model.FileMetadata;
import com.securevault.model.TransferProgress;
import com.securevault.model.TransferStatus;
import com.securevault.util.FileUtils;
import com.securevault.util.LoggerUtil;

import javax.crypto.SecretKey;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Objects;

/**
 * Sender-side TCP client that hashes, derives an AES-256 key, authenticates via session PIN,
 * frames FileMetadata, and streams AES-256-GCM encrypted chunks to a remote FileServer.
 */
public final class FileClient {

    private final KeyManager keyManager;
    private final HashService hashService;
    private final AESCipherService cipherService;

    public FileClient() {
        this(new KeyManager(), new HashService(), new AESCipherService());
    }

    public FileClient(KeyManager keyManager, HashService hashService, AESCipherService cipherService) {
        this.keyManager = Objects.requireNonNull(keyManager);
        this.hashService = Objects.requireNonNull(hashService);
        this.cipherService = Objects.requireNonNull(cipherService);
    }

    /**
     * Encrypts and sends {@code sourceFile} to {@code host:port}.
     */
    public FileMetadata sendFile(
            Path sourceFile,
            String host,
            int port,
            String sessionPin,
            char[] passphrase,
            TransferListener listener) throws IOException, GeneralSecurityException {

        Objects.requireNonNull(sourceFile, "sourceFile must not be null");
        if (!Files.isRegularFile(sourceFile)) {
            throw new IOException("Selected path is not a readable regular file: " + sourceFile);
        }
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Recipient host/IP must not be empty");
        }
        if (port < 1 || port > AppConfig.MAX_PORT) {
            throw new IllegalArgumentException("Port must be between 1 and " + AppConfig.MAX_PORT);
        }
        if (passphrase == null || passphrase.length == 0) {
            throw new IllegalArgumentException("Passphrase must not be empty");
        }

        long fileSize = Files.size(sourceFile);
        String fileName = FileUtils.sanitizeFileName(sourceFile.getFileName().toString());
        LoggerUtil.info("Preparing outbound transfer: " + fileName + " (" + FileUtils.formatByteSize(fileSize) + ") -> " + host + ":" + port);

        // 1. Compute SHA-256 digest of original plaintext
        notifyListener(listener, TransferStatus.HASHING, 0, fileSize, "Computing SHA-256 checksum...");
        String sha256Hash = hashService.computeSha256(sourceFile,
                read -> notifyListener(listener, TransferStatus.HASHING, read, fileSize, "Computing SHA-256 checksum..."));

        // 2. Generate salt/IV and derive 256-bit AES key
        notifyListener(listener, TransferStatus.DERIVING_KEY, 0, fileSize, "Deriving 256-bit AES key...");
        byte[] salt = keyManager.generateSalt();
        byte[] iv = keyManager.generateIv();
        SecretKey aesKey = keyManager.deriveKey(passphrase, salt);
        long encryptedLength = cipherService.calculateEncryptedPayloadLength(fileSize);

        FileMetadata metadata = new FileMetadata(fileName, fileSize, salt, iv, sha256Hash, encryptedLength);

        // 3. Connect and perform Access Control handshake
        notifyListener(listener, TransferStatus.CONNECTING, 0, fileSize, "Connecting to " + host + ":" + port + "...");
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host.trim(), port), AppConfig.SOCKET_CONNECT_TIMEOUT_MS);
            socket.setSoTimeout(120_000);

            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream(), AppConfig.CHUNK_SIZE));
            DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));

            notifyListener(listener, TransferStatus.AUTHENTICATING, 0, fileSize, "Authenticating session PIN...");
            TransferProtocol.sendAuthToken(out, sessionPin);
            TransferProtocol.AuthResponse authResponse = TransferProtocol.readAuthResponse(in);
            if (!authResponse.accepted()) {
                String msg = "Access denied by peer: " + authResponse.message();
                LoggerUtil.securityAlert(msg);
                notifyListener(listener, TransferStatus.AUTH_FAILED, 0, fileSize, msg);
                throw new SecurityException(msg);
            }

            // 4. Write FileMetadata and stream AES-256-GCM encrypted chunks
            notifyListener(listener, TransferStatus.TRANSFERRING, 0, fileSize, "Encrypting and streaming " + fileName + "...");
            TransferProtocol.writeMetadata(out, metadata);

            try (InputStream fileIn = new BufferedInputStream(Files.newInputStream(sourceFile), AppConfig.CHUNK_SIZE)) {
                cipherService.encryptStream(
                        fileIn,
                        out,
                        aesKey,
                        iv,
                        fileSize,
                        (processed, total) -> notifyListener(
                                listener,
                                TransferStatus.TRANSFERRING,
                                processed,
                                total,
                                "Sent " + FileUtils.formatByteSize(processed) + " / " + FileUtils.formatByteSize(total)
                        )
                );
            }

            // 5. Await receiver decryption and SHA-256 confirmation
            notifyListener(listener, TransferStatus.VERIFYING, fileSize, fileSize, "Waiting for receiver integrity verification...");
            TransferProtocol.TransferAck ack = TransferProtocol.readTransferAck(in);
            if (!ack.success()) {
                String reason = ack.message().isBlank() ? "Receiver rejected transfer" : ack.message();
                LoggerUtil.warn("Receiver reported transfer failure: " + reason);
                notifyListener(listener, TransferStatus.FAILED, fileSize, fileSize, reason);
                throw new IOException(reason);
            }

            LoggerUtil.info("Transfer completed & verified by peer: " + fileName + " [SHA-256=" + sha256Hash + "]");
            notifyListener(listener, TransferStatus.COMPLETED, fileSize, fileSize,
                    "Transfer complete! SHA-256 verified: " + sha256Hash.substring(0, 12) + "...");
            return metadata;
        }
    }

    private static void notifyListener(
            TransferListener listener,
            TransferStatus status,
            long processed,
            long total,
            String message) {
        if (listener != null) {
            listener.onProgress(new TransferProgress(status, processed, total, message));
        }
    }
}
