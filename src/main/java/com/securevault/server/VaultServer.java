package com.securevault.server;

import com.securevault.config.VaultConfig;
import com.securevault.crypto.CryptoService;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Multi-client TCP server for SecureVault.
 * Stores only public keys and encrypted file packages; never receives passwords, private keys, or plaintext.
 * Includes a console command (`tamper <fileId>`) to flip one byte for live viva tampering demos.
 */
public final class VaultServer implements Closeable {

    private final VaultStorage storage;
    private final ExecutorService pool;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private ServerSocket serverSocket;
    private Thread acceptThread;

    public VaultServer(Path storageDir) throws IOException {
        this.storage = new VaultStorage(storageDir, new CryptoService());
        this.pool = Executors.newFixedThreadPool(VaultConfig.SERVER_THREAD_POOL_SIZE);
    }

    public VaultStorage getStorage() {
        return storage;
    }

    public int start(int port) throws IOException {
        if (!running.compareAndSet(false, true)) {
            throw new IllegalStateException("Server already running");
        }
        serverSocket = new ServerSocket(port);
        acceptThread = new Thread(this::acceptLoop, "SecureVault-Accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
        return serverSocket.getLocalPort();
    }

    private void acceptLoop() {
        while (running.get()) {
            try {
                Socket client = serverSocket.accept();
                if (!running.get()) {
                    client.close();
                    break;
                }
                pool.submit(new ClientSessionHandler(client, storage));
            } catch (SocketException ex) {
                if (running.get()) {
                    System.out.println("[SERVER] Socket error: " + ex.getMessage());
                }
                break;
            } catch (IOException ex) {
                if (running.get()) {
                    System.out.println("[SERVER] Accept error: " + ex.getMessage());
                }
            }
        }
    }

    @Override
    public void close() throws IOException {
        if (running.compareAndSet(true, false)) {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
            pool.shutdownNow();
        }
    }

    public static void main(String[] args) throws Exception {
        int port = VaultConfig.DEFAULT_PORT;
        if (args.length >= 1) {
            port = Integer.parseInt(args[0]);
        }

        try (VaultServer server = new VaultServer(VaultConfig.SERVER_STORAGE_DIR)) {
            int boundPort = server.start(port);
            System.out.println("====================================================");
            System.out.println(" SecureVault Server listening on port " + boundPort);
            System.out.println(" Storage dir: " + VaultConfig.SERVER_STORAGE_DIR.toAbsolutePath());
            System.out.println(" Commands: list | users | tamper <fileId> | quit");
            System.out.println("====================================================");

            BufferedReader console = new BufferedReader(new InputStreamReader(System.in));
            String line;
            while ((line = console.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                if ("quit".equalsIgnoreCase(trimmed) || "exit".equalsIgnoreCase(trimmed)) {
                    System.out.println("[SERVER] Shutting down...");
                    break;
                } else if ("list".equalsIgnoreCase(trimmed)) {
                    List<String> files = server.getStorage().describeAllFiles();
                    if (files.isEmpty()) {
                        System.out.println("(no stored files)");
                    } else {
                        files.forEach(System.out::println);
                    }
                } else if ("users".equalsIgnoreCase(trimmed)) {
                    var users = server.getStorage().listUsers();
                    if (users.isEmpty()) {
                        System.out.println("(no registered users)");
                    } else {
                        users.forEach(u -> System.out.println(" - " + u.username()));
                    }
                } else if (trimmed.toLowerCase().startsWith("tamper ")) {
                    String fileId = trimmed.substring(7).trim();
                    try {
                        System.out.println("[DEMO] " + server.getStorage().tamperFileByte(fileId));
                    } catch (Exception ex) {
                        System.out.println("[DEMO ERROR] " + ex.getMessage());
                    }
                } else {
                    System.out.println("Unknown command. Use: list | users | tamper <fileId> | quit");
                }
            }
        }
    }
}
