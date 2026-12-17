package com.securevault.client;

import com.securevault.config.VaultConfig;
import com.securevault.protocol.VaultModels.InboxEntry;
import com.securevault.protocol.VaultModels.UserInfo;
import com.securevault.util.FileUtils;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.WindowConstants;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.nio.file.Path;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;

/**
 * Main Swing GUI for SecureVault.
 * All network and cryptographic operations run in SwingWorker so the UI never freezes.
 */
public final class VaultFrame extends JFrame {

    private final SecurityLog securityLog = new SecurityLog();
    private final VaultClient client = new VaultClient(securityLog);

    // Server & Auth controls
    private final JTextField hostField = new JTextField("127.0.0.1", 14);
    private final JTextField portField = new JTextField(String.valueOf(VaultConfig.DEFAULT_PORT), 5);
    private final JTextField userField = new JTextField(12);
    private final JPasswordField passField = new JPasswordField(12);
    private final JButton registerBtn = new JButton("Register");
    private final JButton loginBtn = new JButton("Login");
    private final JButton logoutBtn = new JButton("Logout");
    private final JLabel statusLabel = new JLabel("Not logged in");
    private final JButton myFpBtn = new JButton("My Fingerprint");

    // Main tabs
    private final JTabbedPane tabs = new JTabbedPane();

    // Send tab
    private final JComboBox<String> recipientBox = new JComboBox<>();
    private final JButton refreshUsersBtn = new JButton("Refresh Users");
    private final JButton viewRecipientFpBtn = new JButton("Check Fingerprint");
    private final JTextField filePathField = new JTextField(28);
    private final JButton browseBtn = new JButton("Choose File...");
    private final JButton sendBtn = new JButton("Encrypt & Send");
    private final JProgressBar sendProgress = new JProgressBar(0, 100);
    private Path selectedFile;

    // Inbox tab
    private final DefaultTableModel inboxModel = new DefaultTableModel(
            new String[]{"File ID", "Sender", "Filename", "Size", "Date"}, 0) {
        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    private final JTable inboxTable = new JTable(inboxModel);
    private final JButton refreshInboxBtn = new JButton("Refresh Inbox");
    private final JButton downloadBtn = new JButton("Download, Verify & Decrypt");

    // Activity Log
    private final JTextArea logArea = new JTextArea(9, 80);

    public VaultFrame() {
        super(VaultConfig.APP_NAME + " — Secure File Encryption & Sharing");
        initUi();
        bindEvents();
        setLoggedInState(false);
    }

    private void initUi() {
        setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        setMinimumSize(new Dimension(860, 650));
        setLayout(new BorderLayout(8, 8));

        // Top panel: Server config + Auth
        JPanel topPanel = new JPanel(new BorderLayout(6, 6));
        topPanel.setBorder(new EmptyBorder(8, 10, 4, 10));

        JPanel connBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        connBar.add(new JLabel("Server IP:"));
        connBar.add(hostField);
        connBar.add(new JLabel("Port:"));
        connBar.add(portField);
        connBar.add(statusLabel);
        connBar.add(myFpBtn);

        JPanel authBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        authBar.add(new JLabel("Username:"));
        authBar.add(userField);
        authBar.add(new JLabel("Password:"));
        authBar.add(passField);
        authBar.add(registerBtn);
        authBar.add(loginBtn);
        authBar.add(logoutBtn);

        topPanel.add(connBar, BorderLayout.NORTH);
        topPanel.add(authBar, BorderLayout.SOUTH);
        add(topPanel, BorderLayout.NORTH);

        // Send tab
        JPanel sendPanel = new JPanel(new GridBagLayout());
        sendPanel.setBorder(new EmptyBorder(12, 12, 12, 12));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 6, 6, 6);
        gbc.anchor = GridBagConstraints.WEST;

        gbc.gridx = 0; gbc.gridy = 0;
        sendPanel.add(new JLabel("Recipient:"), gbc);
        gbc.gridx = 1;
        recipientBox.setPreferredSize(new Dimension(180, 26));
        sendPanel.add(recipientBox, gbc);
        gbc.gridx = 2;
        JPanel userBtns = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        userBtns.add(refreshUsersBtn);
        userBtns.add(viewRecipientFpBtn);
        sendPanel.add(userBtns, gbc);

        gbc.gridx = 0; gbc.gridy = 1;
        sendPanel.add(new JLabel("File (<= 100 MB):"), gbc);
        gbc.gridx = 1;
        filePathField.setEditable(false);
        sendPanel.add(filePathField, gbc);
        gbc.gridx = 2;
        sendPanel.add(browseBtn, gbc);

        gbc.gridx = 1; gbc.gridy = 2;
        sendProgress.setStringPainted(true);
        sendProgress.setPreferredSize(new Dimension(300, 22));
        sendPanel.add(sendProgress, gbc);
        gbc.gridx = 2;
        sendPanel.add(sendBtn, gbc);

        tabs.addTab("Send Encrypted File", sendPanel);

        // Inbox tab
        JPanel inboxPanel = new JPanel(new BorderLayout(6, 6));
        inboxPanel.setBorder(new EmptyBorder(8, 8, 8, 8));
        inboxTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        inboxPanel.add(new JScrollPane(inboxTable), BorderLayout.CENTER);

        JPanel inboxActions = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        inboxActions.add(refreshInboxBtn);
        inboxActions.add(downloadBtn);
        inboxPanel.add(inboxActions, BorderLayout.SOUTH);

        tabs.addTab("Inbox (Received Files)", inboxPanel);
        add(tabs, BorderLayout.CENTER);

        // Bottom: Security Activity Log
        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane logScroll = new JScrollPane(logArea);
        logScroll.setBorder(BorderFactory.createTitledBorder("Security Activity Log"));
        add(logScroll, BorderLayout.SOUTH);

        securityLog.addListener(line -> SwingUtilities.invokeLater(() -> {
            logArea.append(line + System.lineSeparator());
            logArea.setCaretPosition(logArea.getDocument().getLength());
        }));

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                try {
                    client.close();
                } catch (Exception ignored) {
                }
            }
        });

        pack();
        setLocationRelativeTo(null);
    }

    private void bindEvents() {
        registerBtn.addActionListener(e -> doRegister());
        loginBtn.addActionListener(e -> doLogin());
        logoutBtn.addActionListener(e -> doLogout());
        myFpBtn.addActionListener(e -> JOptionPane.showMessageDialog(
                this,
                "Your RSA-3072 Public Key Fingerprint:\n" + client.getMyFingerprint(),
                "My Public Key Fingerprint",
                JOptionPane.INFORMATION_MESSAGE));

        refreshUsersBtn.addActionListener(e -> doRefreshUsers());
        viewRecipientFpBtn.addActionListener(e -> doCheckRecipientFingerprint());
        browseBtn.addActionListener(e -> chooseFile());
        sendBtn.addActionListener(e -> doSendFile());
        refreshInboxBtn.addActionListener(e -> doRefreshInbox());
        downloadBtn.addActionListener(e -> doDownloadSelected());
    }

    private void setLoggedInState(boolean loggedIn) {
        tabs.setEnabled(loggedIn);
        hostField.setEnabled(!loggedIn);
        portField.setEnabled(!loggedIn);
        userField.setEnabled(!loggedIn);
        passField.setEnabled(!loggedIn);
        registerBtn.setEnabled(!loggedIn);
        loginBtn.setEnabled(!loggedIn);
        logoutBtn.setEnabled(loggedIn);
        myFpBtn.setEnabled(loggedIn);
        statusLabel.setText(loggedIn ? ("Logged in as: " + client.getCurrentUser()) : "Not logged in");
    }

    private int parsePort() {
        int port = Integer.parseInt(portField.getText().trim());
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port must be 1-65535");
        }
        return port;
    }

    private void doRegister() {
        String host = hostField.getText().trim();
        String user = userField.getText().trim();
        char[] pass = passField.getPassword();
        int port;
        try {
            port = parsePort();
        } catch (Exception ex) {
            showError("Invalid port: " + ex.getMessage());
            return;
        }

        registerBtn.setEnabled(false);
        loginBtn.setEnabled(false);
        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() throws Exception {
                client.register(host, port, user, pass);
                return null;
            }

            @Override
            protected void done() {
                java.util.Arrays.fill(pass, '\0');
                registerBtn.setEnabled(true);
                loginBtn.setEnabled(true);
                try {
                    get();
                    JOptionPane.showMessageDialog(VaultFrame.this,
                            "Registered '" + user + "'! You can now log in.",
                            "Registration Successful", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    showError("Registration failed: " + rootMessage(ex));
                }
            }
        }.execute();
    }

    private void doLogin() {
        String host = hostField.getText().trim();
        String user = userField.getText().trim();
        char[] pass = passField.getPassword();
        int port;
        try {
            port = parsePort();
        } catch (Exception ex) {
            showError("Invalid port: " + ex.getMessage());
            return;
        }

        registerBtn.setEnabled(false);
        loginBtn.setEnabled(false);
        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() throws Exception {
                client.login(host, port, user, pass);
                return null;
            }

            @Override
            protected void done() {
                java.util.Arrays.fill(pass, '\0');
                passField.setText("");
                try {
                    get();
                    setLoggedInState(true);
                    doRefreshUsers();
                    doRefreshInbox();
                } catch (Exception ex) {
                    setLoggedInState(false);
                    showError("Login failed: " + rootMessage(ex));
                }
            }
        }.execute();
    }

    private void doLogout() {
        try {
            client.close();
        } catch (Exception ignored) {
        }
        inboxModel.setRowCount(0);
        recipientBox.removeAllItems();
        setLoggedInState(false);
        securityLog.log("Logged out.");
    }

    private void doRefreshUsers() {
        new SwingWorker<List<UserInfo>, Void>() {
            @Override
            protected List<UserInfo> doInBackground() throws Exception {
                return client.listUsers();
            }

            @Override
            protected void done() {
                try {
                    List<UserInfo> users = get();
                    recipientBox.removeAllItems();
                    for (UserInfo u : users) {
                        recipientBox.addItem(u.username());
                    }
                    securityLog.log("Loaded " + users.size() + " registered user(s).");
                } catch (Exception ex) {
                    showError("Failed to load users: " + rootMessage(ex));
                }
            }
        }.execute();
    }

    private void doCheckRecipientFingerprint() {
        String recipient = (String) recipientBox.getSelectedItem();
        if (recipient == null) {
            showError("Select a recipient first.");
            return;
        }
        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() throws Exception {
                var key = client.fetchAndVerifyRecipientKey(recipient);
                return client.getCrypto().fingerprint(key);
            }

            @Override
            protected void done() {
                try {
                    String fp = get();
                    JOptionPane.showMessageDialog(VaultFrame.this,
                            "Public Key Fingerprint for '" + recipient + "':\n" + fp,
                            "Verify Recipient Identity", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    showError(rootMessage(ex));
                }
            }
        }.execute();
    }

    private void chooseFile() {
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            selectedFile = chooser.getSelectedFile().toPath();
            filePathField.setText(selectedFile.toAbsolutePath().toString());
        }
    }

    private void doSendFile() {
        String recipient = (String) recipientBox.getSelectedItem();
        if (recipient == null || selectedFile == null) {
            showError("Please select a recipient and a file.");
            return;
        }

        sendBtn.setEnabled(false);
        sendProgress.setValue(0);
        new SwingWorker<String, Integer>() {
            @Override
            protected String doInBackground() throws Exception {
                return client.sendFile(recipient, selectedFile, this::publish);
            }

            @Override
            protected void process(List<Integer> chunks) {
                if (!chunks.isEmpty()) {
                    sendProgress.setValue(chunks.get(chunks.size() - 1));
                }
            }

            @Override
            protected void done() {
                sendBtn.setEnabled(true);
                try {
                    String fileId = get();
                    JOptionPane.showMessageDialog(VaultFrame.this,
                            "File encrypted, signed, and uploaded!\nFile ID: " + fileId,
                            "Send Complete", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    sendProgress.setValue(0);
                    showError("Send failed: " + rootMessage(ex));
                }
            }
        }.execute();
    }

    private void doRefreshInbox() {
        new SwingWorker<List<InboxEntry>, Void>() {
            @Override
            protected List<InboxEntry> doInBackground() throws Exception {
                return client.listInbox();
            }

            @Override
            protected void done() {
                try {
                    List<InboxEntry> entries = get();
                    inboxModel.setRowCount(0);
                    SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
                    for (InboxEntry e : entries) {
                        inboxModel.addRow(new Object[]{
                                e.fileId(),
                                e.sender(),
                                e.filename(),
                                FileUtils.formatSize(e.originalSize()),
                                sdf.format(new Date(e.timestampMillis()))
                        });
                    }
                    securityLog.log("Inbox refreshed (" + entries.size() + " file(s)).");
                } catch (Exception ex) {
                    showError("Failed to refresh inbox: " + rootMessage(ex));
                }
            }
        }.execute();
    }

    private void doDownloadSelected() {
        int row = inboxTable.getSelectedRow();
        if (row < 0) {
            showError("Select a file from your Inbox first.");
            return;
        }
        String fileId = (String) inboxModel.getValueAt(row, 0);
        String filename = (String) inboxModel.getValueAt(row, 2);

        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new java.io.File(filename));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path dest = chooser.getSelectedFile().toPath();

        downloadBtn.setEnabled(false);
        new SwingWorker<Path, Void>() {
            @Override
            protected Path doInBackground() throws Exception {
                return client.downloadAndDecrypt(fileId, dest);
            }

            @Override
            protected void done() {
                downloadBtn.setEnabled(true);
                try {
                    Path saved = get();
                    JOptionPane.showMessageDialog(VaultFrame.this,
                            "Signature & SHA-256 verified!\nSaved decrypted file to:\n" + saved,
                            "Download Verified", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    showError("Verification/Decryption failed (nothing saved):\n" + rootMessage(ex));
                }
            }
        }.execute();
    }

    private void showError(String msg) {
        securityLog.log("ERROR: " + msg);
        JOptionPane.showMessageDialog(this, msg, "SecureVault Error", JOptionPane.ERROR_MESSAGE);
    }

    private static String rootMessage(Throwable t) {
        Throwable cur = t;
        while (cur.getCause() != null) {
            cur = cur.getCause();
        }
        return cur.getMessage() != null ? cur.getMessage() : cur.getClass().getSimpleName();
    }
}
