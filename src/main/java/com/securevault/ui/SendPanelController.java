package com.securevault.ui;

import com.securevault.config.AppConfig;
import com.securevault.crypto.AESCipherService;
import com.securevault.crypto.KeyManager;
import com.securevault.model.FileMetadata;
import com.securevault.model.TransferProgress;
import com.securevault.model.TransferStatus;
import com.securevault.network.FileClient;
import com.securevault.util.FileUtils;
import com.securevault.util.LoggerUtil;

import javax.crypto.SecretKey;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import javax.swing.border.EmptyBorder;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

/**
 * Swing Send panel backed by SwingWorker for non-blocking encrypted P2P file transmission.
 */
public final class SendPanelController extends JPanel {

    private static final Color SUCCESS_GREEN = new Color(22, 128, 60);
    private static final Color ERROR_RED = new Color(185, 28, 28);
    private static final Color INFO_BLUE = new Color(30, 64, 175);

    private final JTextField filePathField = new JTextField();
    private final JLabel fileInfoLabel = new JLabel("No file selected");
    private final JTextField hostField = new JTextField("127.0.0.1");
    private final JTextField portField = new JTextField(String.valueOf(AppConfig.DEFAULT_PORT));
    private final JTextField sessionPinField = new JTextField();
    private final JPasswordField passphraseField = new JPasswordField();
    private final JCheckBox showPassphraseCheck = new JCheckBox("Show passphrase");

    private final JButton browseButton = new JButton("Browse...");
    private final JButton sendButton = new JButton("Encrypt & Send File");
    private final JButton exportEncButton = new JButton("Export .enc (Demo)");

    private final JProgressBar progressBar = new JProgressBar(0, 100);
    private final JLabel statusLabel = new JLabel("Status: Ready to send");

    private Path selectedFile;

    public SendPanelController() {
        setLayout(new BorderLayout(12, 12));
        setBorder(new EmptyBorder(14, 14, 14, 14));

        add(buildFormPanel(), BorderLayout.NORTH);
        add(buildStatusPanel(), BorderLayout.CENTER);
        wireEvents();
    }

    private JPanel buildFormPanel() {
        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createTitledBorder("Outbound Encrypted Transfer"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 8, 6, 8);
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.anchor = GridBagConstraints.WEST;

        // Row 0: File picker
        filePathField.setEditable(false);
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0;
        form.add(new JLabel("File to Send:"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(filePathField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        form.add(browseButton, gbc);

        // Row 1: File info
        gbc.gridx = 1;
        gbc.gridy = 1;
        gbc.gridwidth = 2;
        fileInfoLabel.setForeground(Color.DARK_GRAY);
        form.add(fileInfoLabel, gbc);
        gbc.gridwidth = 1;

        // Row 2: Recipient IP
        gbc.gridx = 0;
        gbc.gridy = 2;
        gbc.weightx = 0;
        form.add(new JLabel("Recipient IP / Host:"), gbc);

        gbc.gridx = 1;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        form.add(hostField, gbc);
        gbc.gridwidth = 1;

        // Row 3: Recipient Port
        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.weightx = 0;
        form.add(new JLabel("Recipient Port:"), gbc);

        gbc.gridx = 1;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        form.add(portField, gbc);
        gbc.gridwidth = 1;

        // Row 4: Session PIN
        gbc.gridx = 0;
        gbc.gridy = 4;
        gbc.weightx = 0;
        form.add(new JLabel("Session PIN (optional):"), gbc);

        gbc.gridx = 1;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        form.add(sessionPinField, gbc);
        gbc.gridwidth = 1;

        // Row 5: Shared Passphrase
        gbc.gridx = 0;
        gbc.gridy = 5;
        gbc.weightx = 0;
        form.add(new JLabel("Shared Passphrase:"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        form.add(passphraseField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        form.add(showPassphraseCheck, gbc);

        // Row 6: Action buttons
        JPanel buttonsPanel = new JPanel();
        sendButton.setFont(sendButton.getFont().deriveFont(Font.BOLD));
        buttonsPanel.add(sendButton);
        buttonsPanel.add(exportEncButton);

        gbc.gridx = 0;
        gbc.gridy = 6;
        gbc.gridwidth = 3;
        gbc.anchor = GridBagConstraints.CENTER;
        form.add(buttonsPanel, gbc);

        return form;
    }

    private JPanel buildStatusPanel() {
        JPanel panel = new JPanel(new BorderLayout(8, 8));
        panel.setBorder(BorderFactory.createTitledBorder("Transfer Progress"));

        progressBar.setStringPainted(true);
        progressBar.setString("0%");
        statusLabel.setFont(statusLabel.getFont().deriveFont(Font.BOLD, 13f));
        statusLabel.setForeground(INFO_BLUE);

        panel.add(progressBar, BorderLayout.NORTH);
        panel.add(statusLabel, BorderLayout.CENTER);
        return panel;
    }

    private void wireEvents() {
        char defaultEcho = passphraseField.getEchoChar();
        showPassphraseCheck.addActionListener(e ->
                passphraseField.setEchoChar(showPassphraseCheck.isSelected() ? (char) 0 : defaultEcho));

        browseButton.addActionListener(e -> chooseFile());
        sendButton.addActionListener(e -> startSendTransfer());
        exportEncButton.addActionListener(e -> exportEncryptedCopy());
    }

    private void chooseFile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Select File to Encrypt and Send");
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            selectedFile = chooser.getSelectedFile().toPath();
            filePathField.setText(selectedFile.toAbsolutePath().toString());
            try {
                long size = Files.size(selectedFile);
                fileInfoLabel.setText("Size: " + FileUtils.formatByteSize(size) + " (" + size + " bytes)");
            } catch (IOException ex) {
                fileInfoLabel.setText("Unable to read file size: " + ex.getMessage());
            }
        }
    }

    private void startSendTransfer() {
        if (selectedFile == null || !Files.isRegularFile(selectedFile)) {
            JOptionPane.showMessageDialog(this, "Please select a valid file to send.",
                    "Missing File", JOptionPane.WARNING_MESSAGE);
            return;
        }
        String host = hostField.getText().trim();
        if (host.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Please enter the recipient's IP address or hostname.",
                    "Missing Host", JOptionPane.WARNING_MESSAGE);
            return;
        }
        int port;
        try {
            port = Integer.parseInt(portField.getText().trim());
            if (port < 1 || port > AppConfig.MAX_PORT) {
                throw new NumberFormatException("Out of range");
            }
        } catch (NumberFormatException ex) {
            JOptionPane.showMessageDialog(this, "Port must be an integer between 1 and 65535.",
                    "Invalid Port", JOptionPane.WARNING_MESSAGE);
            return;
        }
        char[] passphrase = passphraseField.getPassword();
        if (passphrase.length == 0) {
            JOptionPane.showMessageDialog(this, "Please enter a shared encryption passphrase.",
                    "Missing Passphrase", JOptionPane.WARNING_MESSAGE);
            return;
        }

        String pin = sessionPinField.getText().trim();
        setControlsEnabled(false);
        progressBar.setValue(0);
        progressBar.setString("0%");
        updateStatus(TransferStatus.CONNECTING, "Initializing secure transfer...");

        SwingWorker<FileMetadata, TransferProgress> worker = new SwingWorker<>() {
            @Override
            protected FileMetadata doInBackground() throws Exception {
                try {
                    FileClient client = new FileClient();
                    return client.sendFile(selectedFile, host, port, pin, passphrase, this::publish);
                } finally {
                    Arrays.fill(passphrase, '\0');
                }
            }

            @Override
            protected void process(List<TransferProgress> chunks) {
                TransferProgress latest = chunks.get(chunks.size() - 1);
                int pct = latest.getPercentage();
                progressBar.setValue(pct);
                progressBar.setString(pct + "%");
                updateStatus(latest.status(), latest.message());
            }

            @Override
            protected void done() {
                setControlsEnabled(true);
                try {
                    FileMetadata metadata = get();
                    progressBar.setValue(100);
                    progressBar.setString("100% — SHA-256 Verified");
                    updateStatus(TransferStatus.COMPLETED,
                            "Sent & SHA-256 Verified: " + metadata.getFileName()
                                    + " (" + metadata.getSha256Hash().substring(0, 12) + "...)");
                } catch (Exception ex) {
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    TransferStatus failureStatus = (cause instanceof SecurityException)
                            ? TransferStatus.AUTH_FAILED
                            : TransferStatus.FAILED;
                    updateStatus(failureStatus, cause.getMessage());
                    JOptionPane.showMessageDialog(
                            SendPanelController.this,
                            cause.getMessage(),
                            "Transfer Failed",
                            JOptionPane.ERROR_MESSAGE
                    );
                }
            }
        };
        worker.execute();
    }

    private void exportEncryptedCopy() {
        if (selectedFile == null || !Files.isRegularFile(selectedFile)) {
            JOptionPane.showMessageDialog(this, "Select a file first to export an encrypted .enc preview.",
                    "Missing File", JOptionPane.WARNING_MESSAGE);
            return;
        }
        char[] passphrase = passphraseField.getPassword();
        if (passphrase.length == 0) {
            JOptionPane.showMessageDialog(this, "Enter a passphrase first to encrypt the .enc file.",
                    "Missing Passphrase", JOptionPane.WARNING_MESSAGE);
            return;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Save Encrypted .enc File");
        chooser.setSelectedFile(selectedFile.resolveSibling(selectedFile.getFileName() + ".enc").toFile());
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            Arrays.fill(passphrase, '\0');
            return;
        }

        Path outEnc = chooser.getSelectedFile().toPath();
        setControlsEnabled(false);

        SwingWorker<String, Void> worker = new SwingWorker<>() {
            @Override
            protected String doInBackground() throws Exception {
                try {
                    KeyManager km = new KeyManager();
                    AESCipherService cipher = new AESCipherService();
                    byte[] salt = km.generateSalt();
                    byte[] iv = km.generateIv();
                    SecretKey key = km.deriveKey(passphrase, salt);
                    long size = Files.size(selectedFile);

                    try (InputStream in = new BufferedInputStream(Files.newInputStream(selectedFile), AppConfig.CHUNK_SIZE);
                         DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(outEnc), AppConfig.CHUNK_SIZE))) {
                        out.write(salt);
                        out.write(iv);
                        cipher.encryptStream(in, out, key, iv, size, null);
                    }
                    return FileUtils.hexPreview(outEnc, 128);
                } finally {
                    Arrays.fill(passphrase, '\0');
                }
            }

            @Override
            protected void done() {
                setControlsEnabled(true);
                try {
                    String hex = get();
                    LoggerUtil.info("Exported encrypted .enc copy to " + outEnc);
                    JTextArea preview = new JTextArea("Saved: " + outEnc + "\n\nFirst 128 encrypted bytes (Hex):\n" + hex);
                    preview.setEditable(false);
                    preview.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
                    JOptionPane.showMessageDialog(
                            SendPanelController.this,
                            new JScrollPane(preview),
                            "Encrypted Ciphertext (.enc) Preview",
                            JOptionPane.INFORMATION_MESSAGE
                    );
                } catch (Exception ex) {
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    JOptionPane.showMessageDialog(SendPanelController.this, cause.getMessage(),
                            "Export Error", JOptionPane.ERROR_MESSAGE);
                }
            }
        };
        worker.execute();
    }

    private void setControlsEnabled(boolean enabled) {
        browseButton.setEnabled(enabled);
        sendButton.setEnabled(enabled);
        exportEncButton.setEnabled(enabled);
        hostField.setEditable(enabled);
        portField.setEditable(enabled);
        sessionPinField.setEditable(enabled);
        passphraseField.setEditable(enabled);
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
