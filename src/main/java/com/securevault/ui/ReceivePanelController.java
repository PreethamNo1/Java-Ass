package com.securevault.ui;

import com.securevault.auth.AccessControlService;
import com.securevault.config.AppConfig;
import com.securevault.model.FileMetadata;
import com.securevault.model.TransferProgress;
import com.securevault.model.TransferStatus;
import com.securevault.network.FileServer;
import com.securevault.network.PassphraseProvider;
import com.securevault.util.FileUtils;
import com.securevault.util.LoggerUtil;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JProgressBar;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.border.EmptyBorder;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Desktop;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Swing Receive panel managing the local FileServer, session PIN access control,
 * interactive passphrase prompt, and live decryption/integrity progress.
 */
public final class ReceivePanelController extends JPanel {

    private static final Color SUCCESS_GREEN = new Color(22, 128, 60);
    private static final Color ERROR_RED = new Color(185, 28, 28);
    private static final Color INFO_BLUE = new Color(30, 64, 175);

    private final AccessControlService accessControlService = new AccessControlService();
    private Path downloadDir = AppConfig.DEFAULT_DOWNLOAD_DIR;
    private FileServer fileServer;

    private final JTextField portField = new JTextField(String.valueOf(AppConfig.DEFAULT_PORT));
    private final JTextField sessionPinField = new JTextField();
    private final JTextField downloadDirField = new JTextField(downloadDir.toString());
    private final JCheckBox presetPassphraseCheck = new JCheckBox("Use preset passphrase (otherwise prompt on arrival)");
    private final JPasswordField presetPassphraseField = new JPasswordField();

    private final JButton chooseDirButton = new JButton("Folder...");
    private final JButton openDirButton = new JButton("Open Folder");
    private final JButton toggleServerButton = new JButton("Start Receiver");
    private final JButton applyPinButton = new JButton("Update PIN");

    private final JLabel serverStateLabel = new JLabel("Server Stopped");
    private final JProgressBar progressBar = new JProgressBar(0, 100);
    private final JLabel statusLabel = new JLabel("Status: Waiting to start receiver");

    public ReceivePanelController() {
        setLayout(new BorderLayout(12, 12));
        setBorder(new EmptyBorder(14, 14, 14, 14));

        add(buildConfigPanel(), BorderLayout.NORTH);
        add(buildStatusPanel(), BorderLayout.CENTER);
        wireEvents();
    }

    private JPanel buildConfigPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createTitledBorder("Receiver Listener Configuration"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 8, 6, 8);
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.anchor = GridBagConstraints.WEST;

        // Row 0: Port
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0;
        panel.add(new JLabel("Listen Port:"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        panel.add(portField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        toggleServerButton.setFont(toggleServerButton.getFont().deriveFont(Font.BOLD));
        panel.add(toggleServerButton, gbc);

        // Row 1: Session PIN
        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0;
        panel.add(new JLabel("Session PIN (optional):"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        panel.add(sessionPinField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        panel.add(applyPinButton, gbc);

        // Row 2: Download folder
        downloadDirField.setEditable(false);
        gbc.gridx = 0;
        gbc.gridy = 2;
        gbc.weightx = 0;
        panel.add(new JLabel("Save Directory:"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        panel.add(downloadDirField, gbc);

        JPanel dirButtons = new JPanel();
        dirButtons.add(chooseDirButton);
        dirButtons.add(openDirButton);
        gbc.gridx = 2;
        gbc.weightx = 0;
        panel.add(dirButtons, gbc);

        // Row 3: Preset passphrase toggle
        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.gridwidth = 3;
        panel.add(presetPassphraseCheck, gbc);
        gbc.gridwidth = 1;

        // Row 4: Preset passphrase field
        gbc.gridx = 0;
        gbc.gridy = 4;
        gbc.weightx = 0;
        panel.add(new JLabel("Preset Passphrase:"), gbc);

        gbc.gridx = 1;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        presetPassphraseField.setEnabled(false);
        panel.add(presetPassphraseField, gbc);
        gbc.gridwidth = 1;

        // Row 5: Server state badge
        gbc.gridx = 0;
        gbc.gridy = 5;
        gbc.gridwidth = 3;
        serverStateLabel.setFont(serverStateLabel.getFont().deriveFont(Font.BOLD));
        serverStateLabel.setForeground(Color.DARK_GRAY);
        panel.add(serverStateLabel, gbc);

        return panel;
    }

    private JPanel buildStatusPanel() {
        JPanel panel = new JPanel(new BorderLayout(8, 8));
        panel.setBorder(BorderFactory.createTitledBorder("Incoming Transfer Status"));

        progressBar.setStringPainted(true);
        progressBar.setString("0%");
        statusLabel.setFont(statusLabel.getFont().deriveFont(Font.BOLD, 13f));
        statusLabel.setForeground(INFO_BLUE);

        panel.add(progressBar, BorderLayout.NORTH);
        panel.add(statusLabel, BorderLayout.CENTER);
        return panel;
    }

    private void wireEvents() {
        presetPassphraseCheck.addActionListener(e ->
                presetPassphraseField.setEnabled(presetPassphraseCheck.isSelected()));

        chooseDirButton.addActionListener(e -> chooseDownloadDirectory());
        openDirButton.addActionListener(e -> openDownloadDirectory());
        applyPinButton.addActionListener(e -> applyPinUpdate());
        toggleServerButton.addActionListener(e -> toggleServer());
    }

    private void chooseDownloadDirectory() {
        JFileChooser chooser = new JFileChooser(downloadDir.toFile());
        chooser.setDialogTitle("Select Destination Directory for Received Files");
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            downloadDir = chooser.getSelectedFile().toPath();
            downloadDirField.setText(downloadDir.toAbsolutePath().toString());
            if (fileServer != null) {
                fileServer.setDownloadDir(downloadDir);
            }
        }
    }

    private void openDownloadDirectory() {
        try {
            Files.createDirectories(downloadDir);
            if (Desktop.isDesktopSupported()) {
                Desktop.getDesktop().open(downloadDir.toFile());
            } else {
                JOptionPane.showMessageDialog(this, "Save directory: " + downloadDir);
            }
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Unable to open folder: " + ex.getMessage(),
                    "Folder Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void applyPinUpdate() {
        try {
            accessControlService.setExpectedPin(sessionPinField.getText());
            String mode = accessControlService.isPinRequired()
                    ? "Session PIN updated (PIN required)"
                    : "Session PIN cleared (open access)";
            LoggerUtil.info(mode);
            updateStatus(TransferStatus.IDLE, mode);
        } catch (IllegalArgumentException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Invalid PIN", JOptionPane.WARNING_MESSAGE);
        }
    }

    private void toggleServer() {
        if (fileServer != null && fileServer.isRunning()) {
            stopServer();
        } else {
            startServer();
        }
    }

    private void startServer() {
        int port;
        try {
            port = Integer.parseInt(portField.getText().trim());
            if (port < AppConfig.MIN_PORT || port > AppConfig.MAX_PORT) {
                throw new NumberFormatException("Out of range");
            }
        } catch (NumberFormatException ex) {
            JOptionPane.showMessageDialog(this,
                    "Port must be between " + AppConfig.MIN_PORT + " and " + AppConfig.MAX_PORT + ".",
                    "Invalid Port", JOptionPane.WARNING_MESSAGE);
            return;
        }

        accessControlService.setExpectedPin(sessionPinField.getText());

        PassphraseProvider passphraseProvider = this::obtainPassphraseForTransfer;
        fileServer = new FileServer(accessControlService, downloadDir, passphraseProvider, this::onTransferProgress);
        try {
            fileServer.start(port);
            String lanIps = String.join(", ", FileServer.getLocalLanAddresses());
            serverStateLabel.setText("Listening on " + lanIps + ":" + fileServer.getPort()
                    + (accessControlService.isPinRequired() ? "  [PIN Protected]" : "  [No PIN]"));
            serverStateLabel.setForeground(SUCCESS_GREEN);
            toggleServerButton.setText("Stop Receiver");
            portField.setEditable(false);
            updateStatus(TransferStatus.IDLE, "Ready for incoming peer transfers...");
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Could not start server: " + ex.getMessage(),
                    "Server Error", JOptionPane.ERROR_MESSAGE);
            fileServer = null;
        }
    }

    public void stopServer() {
        if (fileServer != null) {
            fileServer.stop();
            fileServer = null;
        }
        serverStateLabel.setText("Server Stopped");
        serverStateLabel.setForeground(Color.DARK_GRAY);
        toggleServerButton.setText("Start Receiver");
        portField.setEditable(true);
        updateStatus(TransferStatus.IDLE, "Receiver stopped");
    }

    private char[] obtainPassphraseForTransfer(FileMetadata metadata, String peerAddress) {
        if (presetPassphraseCheck.isSelected()) {
            char[] preset = presetPassphraseField.getPassword();
            if (preset.length > 0) {
                return preset;
            }
        }

        AtomicReference<char[]> result = new AtomicReference<>();
        Runnable promptTask = () -> {
            JPasswordField pwd = new JPasswordField();
            Object[] message = {
                    "Incoming Encrypted File from: " + peerAddress,
                    "File: " + metadata.getFileName() + " (" + FileUtils.formatByteSize(metadata.getFileSize()) + ")",
                    "SHA-256: " + metadata.getSha256Hash().substring(0, 16) + "...",
                    " ",
                    "Enter shared decryption passphrase:",
                    pwd
            };
            int choice = JOptionPane.showConfirmDialog(
                    this,
                    message,
                    "SecureVault — Passphrase Required",
                    JOptionPane.OK_CANCEL_OPTION,
                    JOptionPane.QUESTION_MESSAGE
            );
            if (choice == JOptionPane.OK_OPTION) {
                result.set(pwd.getPassword());
            }
        };

        if (SwingUtilities.isEventDispatchThread()) {
            promptTask.run();
        } else {
            try {
                SwingUtilities.invokeAndWait(promptTask);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                return null;
            } catch (InvocationTargetException ex) {
                LoggerUtil.error("Failed to display passphrase dialog", ex);
                return null;
            }
        }
        return result.get();
    }

    private void onTransferProgress(TransferProgress progress) {
        SwingUtilities.invokeLater(() -> {
            int pct = progress.getPercentage();
            progressBar.setValue(pct);
            if (progress.status() == TransferStatus.COMPLETED) {
                progressBar.setString("100% — SHA-256 Verified");
            } else {
                progressBar.setString(pct + "%");
            }
            updateStatus(progress.status(), progress.message());
        });
    }

    private void updateStatus(TransferStatus status, String message) {
        statusLabel.setText("Status [" + status.name() + "]: " + message);
        if (status == TransferStatus.COMPLETED) {
            statusLabel.setForeground(SUCCESS_GREEN);
        } else if (status == TransferStatus.AUTH_FAILED
                || status == TransferStatus.TAMPER_DETECTED
                || status == TransferStatus.DECRYPTION_FAILED
                || status == TransferStatus.FAILED) {
            statusLabel.setForeground(ERROR_RED);
        } else {
            statusLabel.setForeground(INFO_BLUE);
        }
    }
}
