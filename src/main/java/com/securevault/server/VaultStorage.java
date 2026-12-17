package com.securevault.server;

import com.securevault.config.VaultConfig;
import com.securevault.crypto.CryptoService;
import com.securevault.crypto.EncryptedPackage;
import com.securevault.protocol.Protocol;
import com.securevault.protocol.VaultModels.InboxEntry;
import com.securevault.protocol.VaultModels.UserInfo;
import com.securevault.util.FileUtils;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.regex.Pattern;

/**
 * Thread-safe server-side storage for user public keys, single-use login challenges,
 * and encrypted file packages. Never stores passwords, private keys, or plaintext.
 */
public final class VaultStorage {

    private static final Pattern FILE_ID_PATTERN = Pattern.compile("^[A-Za-z0-9-]{1,64}$");

    private record ChallengeRecord(byte[] nonce, long expiresAtMillis) {
    }

    private record StoredPackage(String fileId, long timestampMillis, EncryptedPackage pkg) {
    }

    private final Path usersDir;
    private final Path filesDir;
    private final CryptoService crypto;
    private final ReadWriteLock lock = new ReentrantReadWriteLock();

    private final Map<String, byte[]> users = new ConcurrentHashMap<>();
    private final Map<String, ChallengeRecord> activeChallenges = new ConcurrentHashMap<>();
    private final Map<String, StoredPackage> storedFiles = new ConcurrentHashMap<>();

    public VaultStorage(Path storageDir, CryptoService crypto) throws IOException {
        Objects.requireNonNull(storageDir, "storageDir must not be null");
        this.crypto = Objects.requireNonNull(crypto, "crypto must not be null");
        this.usersDir = storageDir.resolve("users");
        this.filesDir = storageDir.resolve("files");
        Files.createDirectories(usersDir);
        Files.createDirectories(filesDir);
        loadExistingData();
    }

    private void loadExistingData() throws IOException {
        try (var stream = Files.list(usersDir)) {
            for (Path p : stream.toList()) {
                String name = p.getFileName().toString();
                if (name.endsWith(".pub")) {
                    String username = name.substring(0, name.length() - 4);
                    users.put(username, Files.readAllBytes(p));
                }
            }
        }
        try (var stream = Files.list(filesDir)) {
            for (Path p : stream.toList()) {
                String name = p.getFileName().toString();
                if (name.endsWith(".pkg")) {
                    String fileId = name.substring(0, name.length() - 4);
                    StoredPackage sp = readPackageFile(fileId, p);
                    storedFiles.put(fileId, sp);
                }
            }
        }
    }

    /**
     * Registers a new user with their RSA-3072 public key. Rejects duplicate usernames.
     */
    public void registerUser(String username, byte[] publicKeyBytes)
            throws IOException, GeneralSecurityException {
        FileUtils.validateUsername(username);
        Objects.requireNonNull(publicKeyBytes, "publicKeyBytes must not be null");
        if (publicKeyBytes.length == 0 || publicKeyBytes.length > VaultConfig.MAX_PUBLIC_KEY_BYTES) {
            throw new IllegalArgumentException("Invalid public key length");
        }
        // Verify it parses as a valid RSA public key
        crypto.decodePublicKey(publicKeyBytes);

        lock.writeLock().lock();
        try {
            if (users.containsKey(username)) {
                throw new IllegalStateException("Username '" + username + "' is already registered");
            }
            Path pubPath = usersDir.resolve(username + ".pub");
            Files.write(pubPath, publicKeyBytes);
            users.put(username, publicKeyBytes.clone());
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Issues a single-use, time-limited login challenge nonce for an existing user.
     */
    public byte[] createChallenge(String username) {
        FileUtils.validateUsername(username);
        if (!users.containsKey(username)) {
            throw new IllegalArgumentException("Unknown user: " + username);
        }
        byte[] nonce = crypto.generateChallenge();
        long expiresAt = System.currentTimeMillis() + VaultConfig.CHALLENGE_TTL_MS;
        activeChallenges.put(username, new ChallengeRecord(nonce, expiresAt));
        return nonce.clone();
    }

    /**
     * Verifies and consumes a single-use login challenge signature.
     */
    public boolean verifyChallengeAndConsume(String username, byte[] signature)
            throws GeneralSecurityException {
        FileUtils.validateUsername(username);
        Objects.requireNonNull(signature, "signature must not be null");

        ChallengeRecord record = activeChallenges.remove(username); // Single-use: remove immediately
        if (record == null) {
            return false;
        }
        if (System.currentTimeMillis() > record.expiresAtMillis()) {
            return false;
        }

        byte[] pubBytes = users.get(username);
        if (pubBytes == null) {
            return false;
        }
        PublicKey publicKey = crypto.decodePublicKey(pubBytes);
        byte[] signedData = crypto.buildLoginSignData(username, record.nonce());
        return crypto.verify(signedData, signature, publicKey);
    }

    public List<UserInfo> listUsers() {
        lock.readLock().lock();
        try {
            List<UserInfo> result = new ArrayList<>(users.size());
            for (var entry : users.entrySet()) {
                result.add(new UserInfo(entry.getKey(), entry.getValue()));
            }
            result.sort(Comparator.comparing(UserInfo::username));
            return result;
        } finally {
            lock.readLock().unlock();
        }
    }

    public byte[] getPublicKeyBytes(String username) {
        FileUtils.validateUsername(username);
        byte[] pub = users.get(username);
        if (pub == null) {
            throw new IllegalArgumentException("User not found: " + username);
        }
        return pub.clone();
    }

    /**
     * Stores an encrypted file package on disk and indexes it for the named recipient.
     */
    public String storeEncryptedFile(EncryptedPackage pkg) throws IOException {
        FileUtils.validateUsername(pkg.sender());
        FileUtils.validateUsername(pkg.recipient());
        FileUtils.validateFilename(pkg.filename());
        FileUtils.validateFileSize(pkg.originalSize());

        if (!users.containsKey(pkg.sender())) {
            throw new IllegalArgumentException("Unknown sender: " + pkg.sender());
        }
        if (!users.containsKey(pkg.recipient())) {
            throw new IllegalArgumentException("Unknown recipient: " + pkg.recipient());
        }

        String fileId = UUID.randomUUID().toString();
        long now = System.currentTimeMillis();
        StoredPackage stored = new StoredPackage(fileId, now, pkg);

        lock.writeLock().lock();
        try {
            writePackageFile(filesDir.resolve(fileId + ".pkg"), stored);
            storedFiles.put(fileId, stored);
        } finally {
            lock.writeLock().unlock();
        }
        return fileId;
    }

    /**
     * Lists inbox entries ONLY for the specified recipient.
     */
    public List<InboxEntry> listInboxFor(String recipient) {
        FileUtils.validateUsername(recipient);
        lock.readLock().lock();
        try {
            List<InboxEntry> entries = new ArrayList<>();
            for (StoredPackage sp : storedFiles.values()) {
                if (sp.pkg().recipient().equals(recipient)) {
                    entries.add(new InboxEntry(
                            sp.fileId(),
                            sp.pkg().sender(),
                            sp.pkg().filename(),
                            sp.pkg().originalSize(),
                            sp.timestampMillis()
                    ));
                }
            }
            entries.sort(Comparator.comparingLong(InboxEntry::timestampMillis).reversed());
            return entries;
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Retrieves a stored encrypted package ONLY if {@code requester} is the named recipient.
     */
    public EncryptedPackage getEncryptedFileFor(String fileId, String requester) {
        validateFileId(fileId);
        FileUtils.validateUsername(requester);

        lock.readLock().lock();
        try {
            StoredPackage sp = storedFiles.get(fileId);
            if (sp == null) {
                throw new IllegalArgumentException("File not found: " + fileId);
            }
            if (!sp.pkg().recipient().equals(requester)) {
                throw new SecurityException("Access denied: only recipient '" + sp.pkg().recipient()
                        + "' may download this file");
            }
            return sp.pkg();
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Lists all stored packages for server console inspection.
     */
    public List<String> describeAllFiles() {
        lock.readLock().lock();
        try {
            List<String> lines = new ArrayList<>();
            for (StoredPackage sp : storedFiles.values()) {
                EncryptedPackage p = sp.pkg();
                lines.add(sp.fileId() + " | " + p.sender() + " -> " + p.recipient()
                        + " | " + p.filename() + " (" + FileUtils.formatSize(p.originalSize()) + ")");
            }
            return lines;
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Demo command: flips one bit in the stored ciphertext of {@code fileId} so tampering
     * detection can be demonstrated on download.
     */
    public String tamperFileByte(String fileId) throws IOException {
        validateFileId(fileId);
        lock.writeLock().lock();
        try {
            StoredPackage sp = storedFiles.get(fileId);
            if (sp == null) {
                throw new IllegalArgumentException("File ID not found: " + fileId);
            }
            EncryptedPackage oldPkg = sp.pkg();
            byte[] tamperedCiphertext = oldPkg.ciphertext();
            if (tamperedCiphertext.length == 0) {
                throw new IllegalStateException("Ciphertext is empty");
            }
            int targetIdx = tamperedCiphertext.length / 2;
            tamperedCiphertext[targetIdx] ^= 0x01;

            EncryptedPackage newPkg = new EncryptedPackage(
                    oldPkg.sender(),
                    oldPkg.recipient(),
                    oldPkg.filename(),
                    oldPkg.originalSize(),
                    oldPkg.wrappedAesKey(),
                    oldPkg.iv(),
                    tamperedCiphertext,
                    oldPkg.signature()
            );
            StoredPackage updated = new StoredPackage(fileId, sp.timestampMillis(), newPkg);
            writePackageFile(filesDir.resolve(fileId + ".pkg"), updated);
            storedFiles.put(fileId, updated);
            return "Flipped 1 bit at ciphertext byte " + targetIdx + " of " + fileId
                    + " (" + oldPkg.filename() + ")";
        } finally {
            lock.writeLock().unlock();
        }
    }

    private static void validateFileId(String fileId) {
        if (fileId == null || !FILE_ID_PATTERN.matcher(fileId).matches()) {
            throw new IllegalArgumentException("Invalid fileId format");
        }
    }

    private static void writePackageFile(Path target, StoredPackage sp) throws IOException {
        Path tmp = target.resolveSibling(target.getFileName() + ".tmp");
        try (DataOutputStream dos = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(tmp)))) {
            dos.writeLong(sp.timestampMillis());
            Protocol.writeEncryptedPackage(dos, sp.pkg());
        }
        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
    }

    private static StoredPackage readPackageFile(String fileId, Path source) throws IOException {
        try (DataInputStream dis = new DataInputStream(new BufferedInputStream(Files.newInputStream(source)))) {
            long ts = dis.readLong();
            EncryptedPackage pkg = Protocol.readEncryptedPackage(dis);
            return new StoredPackage(fileId, ts, pkg);
        }
    }
}
