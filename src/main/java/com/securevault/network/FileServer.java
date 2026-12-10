package com.securevault.network;

import com.securevault.auth.AccessControlService;
import com.securevault.config.AppConfig;
import com.securevault.util.LoggerUtil;

import java.io.Closeable;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Receiver-side TCP server listening for incoming peer connections and dispatching each
 * authenticated transfer to a {@link ClientHandler} worker thread.
 */
public final class FileServer implements Closeable {

    private final AccessControlService accessControlService;
    private volatile Path downloadDir;
    private volatile PassphraseProvider passphraseProvider;
    private volatile TransferListener listener;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private ServerSocket serverSocket;
    private ExecutorService workerPool;
    private Thread acceptThread;

    public FileServer(
            AccessControlService accessControlService,
            Path downloadDir,
            PassphraseProvider passphraseProvider,
            TransferListener listener) {
        this.accessControlService = Objects.requireNonNull(accessControlService);
        this.downloadDir = Objects.requireNonNull(downloadDir);
        this.passphraseProvider = Objects.requireNonNull(passphraseProvider);
        this.listener = listener;
    }

    public synchronized void start(int port) throws IOException {
        if (running.get()) {
            throw new IllegalStateException("FileServer is already running on port " + getPort());
        }
        if (port < 0 || port > AppConfig.MAX_PORT) {
            throw new IllegalArgumentException("Port must be between 0 and " + AppConfig.MAX_PORT);
        }

        Files.createDirectories(downloadDir);
        serverSocket = new ServerSocket(port);
        workerPool = Executors.newFixedThreadPool(AppConfig.SERVER_THREAD_POOL_SIZE);
        running.set(true);

        acceptThread = new Thread(this::acceptLoop, "SecureVault-AcceptLoop");
        acceptThread.setDaemon(true);
        acceptThread.start();

        LoggerUtil.info("FileServer listening on port " + getPort()
                + " (PIN protection=" + accessControlService.isPinRequired()
                + ", saveDir=" + downloadDir + ")");
    }

    private void acceptLoop() {
        while (running.get()) {
            try {
                Socket clientSocket = serverSocket.accept();
                if (!running.get()) {
                    clientSocket.close();
                    break;
                }
                workerPool.submit(new ClientHandler(
                        clientSocket,
                        accessControlService,
                        downloadDir,
                        passphraseProvider,
                        listener
                ));
            } catch (SocketException ex) {
                if (running.get()) {
                    LoggerUtil.warn("ServerSocket accept error: " + ex.getMessage());
                }
                break;
            } catch (IOException ex) {
                if (running.get()) {
                    LoggerUtil.error("Error accepting incoming connection", ex);
                }
            }
        }
    }

    public synchronized void stop() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        if (serverSocket != null && !serverSocket.isClosed()) {
            try {
                serverSocket.close();
            } catch (IOException ignored) {
                // Ignore during shutdown
            }
        }
        if (workerPool != null) {
            workerPool.shutdownNow();
        }
        LoggerUtil.info("FileServer stopped.");
    }

    @Override
    public void close() {
        stop();
    }

    public boolean isRunning() {
        return running.get();
    }

    public int getPort() {
        return serverSocket != null ? serverSocket.getLocalPort() : -1;
    }

    public void setDownloadDir(Path downloadDir) {
        this.downloadDir = Objects.requireNonNull(downloadDir);
    }

    public Path getDownloadDir() {
        return downloadDir;
    }

    public AccessControlService getAccessControlService() {
        return accessControlService;
    }

    /**
     * Returns active non-loopback IPv4 addresses on the host for LAN peer discovery.
     */
    public static List<String> getLocalLanAddresses() {
        List<String> addresses = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces != null && interfaces.hasMoreElements()) {
                NetworkInterface nif = interfaces.nextElement();
                if (!nif.isUp() || nif.isLoopback() || nif.isVirtual()) {
                    continue;
                }
                Enumeration<InetAddress> inetAddresses = nif.getInetAddresses();
                while (inetAddresses.hasMoreElements()) {
                    InetAddress addr = inetAddresses.nextElement();
                    if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                        addresses.add(addr.getHostAddress());
                    }
                }
            }
        } catch (SocketException ignored) {
            // Fall back to loopback
        }
        if (addresses.isEmpty()) {
            addresses.add("127.0.0.1");
        }
        return addresses;
    }
}
