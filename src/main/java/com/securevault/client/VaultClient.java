package com.securevault.client;

import com.securevault.config.VaultConfig;
import com.securevault.crypto.CryptoService;
import com.securevault.crypto.EncryptedPackage;
import com.securevault.crypto.KeyStoreManager;
import com.securevault.protocol.Command;
import com.securevault.protocol.Protocol;
import com.securevault.protocol.VaultModels.InboxEntry;
import com.securevault.protocol.VaultModels.UserInfo;
import com.securevault.util.FileUtils;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.IntConsumer;

/**
 * Client-side network and cryptographic controller.
 * All encryption, decryption, key generation, and signing happen strictly on the client.
 */
public final class VaultClient implements Closeable {

    private final CryptoService crypto;
    private final KeyStoreManager keyStore;
    private final SecurityLog log;

    private Socket socket;
    private DataInputStream in;
    private DataOutputStream out;
    private String currentUser;
    private KeyPair currentKeyPair;

    public VaultClient(SecurityLog log) {
        this(VaultConfig.CLIENT_HOME_DIR, log);
    }

    public VaultClient(Path clientHomeDir, SecurityLog log) {
        this.crypto = new CryptoService();
        this.keyStore = new KeyStoreManager(clientHomeDir, crypto);
        this.log = Objects.requireNonNull(log, "log must not be null");
    }

    public CryptoService getCrypto() {
        return crypto;
    }

    public KeyStoreManager getKeyStore() {
        return keyStore;
    }

    public synchronized boolean isLoggedIn() {
        return socket != null && !socket.isClosed() && currentUser != null && currentKeyPair != null;
    }

    public synchronized String getCurrentUser() {
        return currentUser;
    }

    public synchronized String getMyFingerprint() {
        if (currentKeyPair == null) {
            return "";
        }
        return crypto.fingerprint(currentKeyPair.getPublic());
    }

    /**
     * Registers a new user:
     * 1. Generates RSA-3072 key pair locally.
     * 2. Encrypts private key with AES-256-GCM (PBKDF2 600,000 iterations) and saves locally.
     * 3. Sends only username + public key to server.
     */
    public synchronized void register(String host, int port, String username, char[] password)
            throws IOException, GeneralSecurityException {
        FileUtils.validateUsername(username);
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Password must not be empty");
        }
        if (keyStore.hasLocalKeys(username)) {
            throw new IllegalStateException("Local key file already exists for '" + username + "'");
        }

        log.log("Generating RSA-3072 key pair on client for '" + username + "'...");
        KeyPair kp = crypto.generateRsaKeyPair();
        log.log("Public key fingerprint: " + crypto.fingerprint(kp.getPublic()));

        log.log("Encrypting private key with AES-256-GCM (PBKDF2WithHmacSHA256, 600,000 iterations)...");
        keyStore.saveKeyPair(username, password, kp);

        try (Socket regSocket = openSocket(host, port)) {
            DataOutputStream regOut = new DataOutputStream(new BufferedOutputStream(regSocket.getOutputStream()));
            DataInputStream regIn = new DataInputStream(new BufferedInputStream(regSocket.getInputStream()));

            log.log("Sending REGISTER request (username + public key only) to " + host + ":" + port + "...");
            regOut.writeByte(Command.REGISTER.code());
            Protocol.writeString(regOut, username, VaultConfig.MAX_USERNAME_LENGTH * 4);
            Protocol.writeBytes(regOut, kp.getPublic().getEncoded(), VaultConfig.MAX_PUBLIC_KEY_BYTES);
            regOut.flush();

            Protocol.readStatusOrThrow(regIn);
            log.log("Registration successful for '" + username + "'.");
        } catch (IOException ex) {
            // Roll back local key file if server rejected registration (e.g. duplicate username)
            Files.deleteIfExists(keyStore.getKeyFilePath(username));
            throw ex;
        }
    }

    /**
     * Logs in using challenge-response:
     * 1. Decrypts local private key using password (password never leaves client).
     * 2. Requests single-use nonce from server.
     * 3. Signs LOGIN-prefixed nonce with RSASSA-PSS and sends signature to server.
     */
    public synchronized void login(String host, int port, String username, char[] password)
            throws IOException, GeneralSecurityException {
        FileUtils.validateUsername(username);
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Password must not be empty");
        }
        close();

        log.log("Deriving key (PBKDF2 600k) and decrypting local private key for '" + username + "'...");
        KeyPair kp = keyStore.loadKeyPair(username, password);

        Socket s = openSocket(host, port);
        try {
            DataOutputStream dos = new DataOutputStream(new BufferedOutputStream(s.getOutputStream()));
            DataInputStream dis = new DataInputStream(new BufferedInputStream(s.getInputStream()));

            log.log("Requesting single-use login challenge from " + host + ":" + port + "...");
            dos.writeByte(Command.GET_CHALLENGE.code());
            Protocol.writeString(dos, username, VaultConfig.MAX_USERNAME_LENGTH * 4);
            dos.flush();
            Protocol.readStatusOrThrow(dis);
            byte[] nonce = Protocol.readBytes(dis, VaultConfig.MAX_CHALLENGE_BYTES);

            log.log("Signing login challenge with RSASSA-PSS (password never leaves client)...");
            byte[] loginData = crypto.buildLoginSignData(username, nonce);
            byte[] signature = crypto.sign(loginData, kp.getPrivate());

            dos.writeByte(Command.LOGIN.code());
            Protocol.writeString(dos, username, VaultConfig.MAX_USERNAME_LENGTH * 4);
            Protocol.writeBytes(dos, signature, VaultConfig.MAX_SIGNATURE_BYTES);
            dos.flush();
            Protocol.readStatusOrThrow(dis);

            this.socket = s;
            this.out = dos;
            this.in = dis;
            this.currentUser = username;
            this.currentKeyPair = kp;
            log.log("Logged in as '" + username + "'.");
        } catch (IOException | GeneralSecurityException ex) {
            s.close();
            throw ex;
        }
    }

    public synchronized List<UserInfo> listUsers() throws IOException {
        ensureLoggedIn();
        out.writeByte(Command.LIST_USERS.code());
        out.flush();
        Protocol.readStatusOrThrow(in);

        int count = in.readInt();
        if (count < 0 || count > VaultConfig.MAX_INBOX_ENTRIES) {
            throw new IOException("Invalid user count: " + count);
        }
        List<UserInfo> list = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            String u = FileUtils.validateUsername(Protocol.readString(in, VaultConfig.MAX_USERNAME_LENGTH * 4));
            byte[] pub = Protocol.readBytes(in, VaultConfig.MAX_PUBLIC_KEY_BYTES);
            list.add(new UserInfo(u, pub));
        }
        return list;
    }

    public synchronized PublicKey fetchAndVerifyRecipientKey(String recipient)
            throws IOException, GeneralSecurityException {
        ensureLoggedIn();
        FileUtils.validateUsername(recipient);

        out.writeByte(Command.GET_PUBLIC_KEY.code());
        Protocol.writeString(out, recipient, VaultConfig.MAX_USERNAME_LENGTH * 4);
        out.flush();
        Protocol.readStatusOrThrow(in);

        byte[] pubBytes = Protocol.readBytes(in, VaultConfig.MAX_PUBLIC_KEY_BYTES);
        PublicKey recipientKey = crypto.decodePublicKey(pubBytes);

        boolean newlyPinned = keyStore.verifyOrPinFingerprint(currentUser, recipient, recipientKey);
        String fp = crypto.fingerprint(recipientKey);
        if (newlyPinned) {
            log.log("Pinned first-seen public key fingerprint for '" + recipient + "': " + fp);
        } else {
            log.log("Verified pinned fingerprint for '" + recipient + "': OK");
        }
        return recipientKey;
    }

    /**
     * Encrypts and signs a file on the client, then uploads the encrypted package to the server.
     */
    public synchronized String sendFile(String recipient, Path sourceFile, IntConsumer progressPercent)
            throws IOException, GeneralSecurityException {
        ensureLoggedIn();
        FileUtils.validateUsername(recipient);
        if (!Files.isRegularFile(sourceFile)) {
            throw new IOException("Not a readable file: " + sourceFile);
        }

        String filename = FileUtils.validateFilename(sourceFile.getFileName().toString());
        long fileSize = Files.size(sourceFile);
        FileUtils.validateFileSize(fileSize);

        if (progressPercent != null) {
            progressPercent.accept(10);
        }

        PublicKey recipientPub = fetchAndVerifyRecipientKey(recipient);
        if (progressPercent != null) {
            progressPercent.accept(25);
        }

        log.log("Reading file '" + filename + "' (" + FileUtils.formatSize(fileSize) + ")...");
        byte[] plaintext = Files.readAllBytes(sourceFile);
        if (progressPercent != null) {
            progressPercent.accept(40);
        }

        log.log("Embedding SHA-256 inside payload, encrypting with fresh AES-256-GCM key & 12-byte IV...");
        log.log("Wrapping AES key with " + recipient + "'s RSA-OAEP public key & signing with RSASSA-PSS...");
        EncryptedPackage pkg = crypto.encryptAndSignPackage(
                currentUser,
                recipient,
                filename,
                plaintext,
                currentKeyPair.getPrivate(),
                recipientPub
        );
        if (progressPercent != null) {
            progressPercent.accept(70);
        }

        log.log("Uploading encrypted package to server...");
        out.writeByte(Command.UPLOAD_FILE.code());
        Protocol.writeEncryptedPackage(out, pkg);
        out.flush();

        String fileId = Protocol.readStatusOrThrow(in);
        if (progressPercent != null) {
            progressPercent.accept(100);
        }
        log.log("Upload complete. Server assigned File ID: " + fileId);
        return fileId;
    }

    public synchronized List<InboxEntry> listInbox() throws IOException {
        ensureLoggedIn();
        out.writeByte(Command.LIST_INBOX.code());
        out.flush();
        Protocol.readStatusOrThrow(in);

        int count = in.readInt();
        if (count < 0 || count > VaultConfig.MAX_INBOX_ENTRIES) {
            throw new IOException("Invalid inbox count: " + count);
        }
        List<InboxEntry> entries = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            String fileId = Protocol.readString(in, 64);
            String sender = FileUtils.validateUsername(Protocol.readString(in, VaultConfig.MAX_USERNAME_LENGTH * 4));
            String filename = FileUtils.validateFilename(Protocol.readString(in, VaultConfig.MAX_FILENAME_LENGTH * 4));
            long size = in.readLong();
            long ts = in.readLong();
            entries.add(new InboxEntry(fileId, sender, filename, size, ts));
        }
        return entries;
    }

    /**
     * Downloads an encrypted package, verifies sender fingerprint & RSASSA-PSS signature BEFORE
     * decrypting, checks the embedded SHA-256 hash, and only then writes {@code destinationFile}.
     * On any failure, nothing is saved to disk.
     */
    public synchronized Path downloadAndDecrypt(String fileId, Path destinationFile)
            throws IOException, GeneralSecurityException {
        ensureLoggedIn();
        log.log("Downloading encrypted package " + fileId + "...");
        out.writeByte(Command.DOWNLOAD_FILE.code());
        Protocol.writeString(out, fileId, 64);
        out.flush();
        Protocol.readStatusOrThrow(in);

        EncryptedPackage pkg = Protocol.readEncryptedPackage(in);
        byte[] senderPubBytes = Protocol.readBytes(in, VaultConfig.MAX_PUBLIC_KEY_BYTES);
        PublicKey senderPub = crypto.decodePublicKey(senderPubBytes);

        boolean newlyPinned = keyStore.verifyOrPinFingerprint(currentUser, pkg.sender(), senderPub);
        if (newlyPinned) {
            log.log("Pinned first-seen public key fingerprint for sender '" + pkg.sender() + "': "
                    + crypto.fingerprint(senderPub));
        }

        log.log("Verifying RSASSA-PSS signature before decrypting...");
        log.log("Unwrapping AES key (RSA-OAEP), decrypting AES-256-GCM, and checking embedded SHA-256...");
        byte[] plaintext = crypto.verifyAndDecryptPackage(pkg, senderPub, currentKeyPair.getPrivate());

        Files.createDirectories(destinationFile.toAbsolutePath().getParent());
        Files.write(destinationFile, plaintext);
        log.log("Verified & decrypted '" + pkg.filename() + "' -> " + destinationFile.toAbsolutePath());
        return destinationFile;
    }

    @Override
    public synchronized void close() throws IOException {
        if (socket != null) {
            try {
                if (!socket.isClosed() && out != null) {
                    out.writeByte(Command.LOGOUT.code());
                    out.flush();
                }
            } catch (IOException ignored) {
            } finally {
                try {
                    socket.close();
                } catch (IOException ignored) {
                }
                socket = null;
                in = null;
                out = null;
                currentUser = null;
                currentKeyPair = null;
            }
        }
    }

    private void ensureLoggedIn() {
        if (!isLoggedIn()) {
            throw new IllegalStateException("Please log in first");
        }
    }

    private static Socket openSocket(String host, int port) throws IOException {
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Server IP/host must not be empty");
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port must be between 1 and 65535");
        }
        Socket s = new Socket();
        s.connect(new InetSocketAddress(host.trim(), port), VaultConfig.SOCKET_CONNECT_TIMEOUT_MS);
        s.setSoTimeout(VaultConfig.SOCKET_READ_TIMEOUT_MS);
        return s;
    }
}
