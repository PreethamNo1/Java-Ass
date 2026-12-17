package com.securevault.server;

import com.securevault.config.VaultConfig;
import com.securevault.crypto.EncryptedPackage;
import com.securevault.protocol.Command;
import com.securevault.protocol.Protocol;
import com.securevault.protocol.VaultModels.InboxEntry;
import com.securevault.protocol.VaultModels.UserInfo;
import com.securevault.util.FileUtils;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Objects;

/**
 * Handles a single client TCP session on a server worker thread.
 */
public final class ClientSessionHandler implements Runnable {

    private final Socket socket;
    private final VaultStorage storage;
    private String authenticatedUser;

    public ClientSessionHandler(Socket socket, VaultStorage storage) {
        this.socket = Objects.requireNonNull(socket, "socket must not be null");
        this.storage = Objects.requireNonNull(storage, "storage must not be null");
    }

    @Override
    public void run() {
        String remote = String.valueOf(socket.getRemoteSocketAddress());
        try (socket) {
            DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));

            while (true) {
                // Allow idle time while the user interacts with the GUI (e.g. choosing a file)
                socket.setSoTimeout(0);
                byte cmdCode;
                try {
                    cmdCode = in.readByte();
                } catch (EOFException eof) {
                    break;
                }

                // Enforce strict read timeout while reading command payload
                socket.setSoTimeout(VaultConfig.SOCKET_READ_TIMEOUT_MS);
                Command cmd = Command.fromCode(cmdCode);
                if (cmd == Command.LOGOUT) {
                    Protocol.writeStatusOk(out, "Goodbye");
                    break;
                }
                handleCommand(cmd, in, out, remote);
            }
        } catch (IOException ex) {
            System.out.println("[SERVER] Session closed (" + remote + "): " + ex.getMessage());
        }
    }

    private void handleCommand(Command cmd, DataInputStream in, DataOutputStream out, String remote)
            throws IOException {
        try {
            switch (cmd) {
                case REGISTER -> {
                    String username = FileUtils.validateUsername(
                            Protocol.readString(in, VaultConfig.MAX_USERNAME_LENGTH * 4));
                    byte[] pubKey = Protocol.readBytes(in, VaultConfig.MAX_PUBLIC_KEY_BYTES);
                    storage.registerUser(username, pubKey);
                    System.out.println("[SERVER] Registered user '" + username + "' from " + remote);
                    Protocol.writeStatusOk(out, "Registered user " + username);
                }
                case GET_CHALLENGE -> {
                    String username = FileUtils.validateUsername(
                            Protocol.readString(in, VaultConfig.MAX_USERNAME_LENGTH * 4));
                    byte[] nonce = storage.createChallenge(username);
                    Protocol.writeStatusOk(out, "Challenge issued");
                    Protocol.writeBytes(out, nonce, VaultConfig.MAX_CHALLENGE_BYTES);
                    out.flush();
                }
                case LOGIN -> {
                    String username = FileUtils.validateUsername(
                            Protocol.readString(in, VaultConfig.MAX_USERNAME_LENGTH * 4));
                    byte[] signature = Protocol.readBytes(in, VaultConfig.MAX_SIGNATURE_BYTES);
                    if (storage.verifyChallengeAndConsume(username, signature)) {
                        this.authenticatedUser = username;
                        System.out.println("[SERVER] Authenticated '" + username + "' from " + remote);
                        Protocol.writeStatusOk(out, "Login successful");
                    } else {
                        System.out.println("[SERVER] Failed login for '" + username + "' from " + remote);
                        Protocol.writeStatusError(out, "Invalid or expired login signature");
                    }
                }
                case LIST_USERS -> {
                    requireAuth();
                    List<UserInfo> users = storage.listUsers();
                    Protocol.writeStatusOk(out, "OK");
                    out.writeInt(users.size());
                    for (UserInfo u : users) {
                        Protocol.writeString(out, u.username(), VaultConfig.MAX_USERNAME_LENGTH * 4);
                        Protocol.writeBytes(out, u.publicKeyBytes(), VaultConfig.MAX_PUBLIC_KEY_BYTES);
                    }
                    out.flush();
                }
                case GET_PUBLIC_KEY -> {
                    requireAuth();
                    String target = FileUtils.validateUsername(
                            Protocol.readString(in, VaultConfig.MAX_USERNAME_LENGTH * 4));
                    byte[] pub = storage.getPublicKeyBytes(target);
                    Protocol.writeStatusOk(out, "OK");
                    Protocol.writeBytes(out, pub, VaultConfig.MAX_PUBLIC_KEY_BYTES);
                    out.flush();
                }
                case UPLOAD_FILE -> {
                    String user = requireAuth();
                    EncryptedPackage pkg = Protocol.readEncryptedPackage(in);
                    if (!pkg.sender().equals(user)) {
                        throw new SecurityException("Sender mismatch: authenticated as '" + user + "'");
                    }
                    String fileId = storage.storeEncryptedFile(pkg);
                    System.out.println("[SERVER] Stored encrypted file " + fileId + " ("
                            + pkg.sender() + " -> " + pkg.recipient() + ", " + pkg.filename() + ")");
                    Protocol.writeStatusOk(out, fileId);
                }
                case LIST_INBOX -> {
                    String user = requireAuth();
                    List<InboxEntry> entries = storage.listInboxFor(user);
                    Protocol.writeStatusOk(out, "OK");
                    out.writeInt(entries.size());
                    for (InboxEntry e : entries) {
                        Protocol.writeString(out, e.fileId(), 64);
                        Protocol.writeString(out, e.sender(), VaultConfig.MAX_USERNAME_LENGTH * 4);
                        Protocol.writeString(out, e.filename(), VaultConfig.MAX_FILENAME_LENGTH * 4);
                        out.writeLong(e.originalSize());
                        out.writeLong(e.timestampMillis());
                    }
                    out.flush();
                }
                case DOWNLOAD_FILE -> {
                    String user = requireAuth();
                    String fileId = Protocol.readString(in, 64);
                    EncryptedPackage pkg = storage.getEncryptedFileFor(fileId, user);
                    byte[] senderPub = storage.getPublicKeyBytes(pkg.sender());
                    Protocol.writeStatusOk(out, "OK");
                    Protocol.writeEncryptedPackage(out, pkg);
                    Protocol.writeBytes(out, senderPub, VaultConfig.MAX_PUBLIC_KEY_BYTES);
                    out.flush();
                }
                case LOGOUT -> {
                    // Handled in main loop
                }
            }
        } catch (IllegalArgumentException | IllegalStateException | SecurityException | GeneralSecurityException ex) {
            Protocol.writeStatusError(out, ex.getMessage());
        }
    }

    private String requireAuth() {
        if (authenticatedUser == null) {
            throw new SecurityException("Authentication required");
        }
        return authenticatedUser;
    }
}
