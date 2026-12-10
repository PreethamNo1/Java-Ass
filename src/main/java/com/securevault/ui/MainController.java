package com.securevault.ui;

import com.securevault.config.AppConfig;
import com.securevault.network.FileServer;
import com.securevault.util.LoggerUtil;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;
import javax.swing.border.EmptyBorder;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.function.Consumer;

/**
 * Main Swing application window coordinating Send/Receive views and live security/audit logs.
 */
public final class MainController {

    private final JFrame frame;
    private final SendPanelController sendPanel;
    private final ReceivePanelController receivePanel;
    private final JTextArea logArea;
    private final Consumer<String> logListener;

    public MainController() {
        this.frame = new JFrame(AppConfig.APP_NAME + " v" + AppConfig.APP_VERSION + " — Encrypted P2P File Transfer");
        this.sendPanel = new SendPanelController();
        this.receivePanel = new ReceivePanelController();
        this.logArea = new JTextArea(8, 80);

        this.logListener = line -> SwingUtilities.invokeLater(() -> {
            logArea.append(line + System.lineSeparator());
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });

        initializeUi();
    }

    private void initializeUi() {
        frame.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        frame.setMinimumSize(new Dimension(780, 620));
        frame.setLayout(new BorderLayout(10, 10));

        frame.add(buildHeaderBanner(), BorderLayout.NORTH);
        frame.add(buildTabs(), BorderLayout.CENTER);
        frame.add(buildLogPanel(), BorderLayout.SOUTH);

        LoggerUtil.addListener(logListener);
        frame.addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                receivePanel.stopServer();
                LoggerUtil.removeListener(logListener);
            }
        });

        frame.pack();
        frame.setLocationRelativeTo(null);
    }

    private JPanel buildHeaderBanner() {
        JPanel header = new JPanel(new BorderLayout(8, 4));
        header.setBackground(new Color(15, 23, 42));
        header.setBorder(new EmptyBorder(12, 16, 12, 16));

        JLabel title = new JLabel(AppConfig.APP_NAME + " — P2P Encrypted LAN File Transfer");
        title.setForeground(Color.WHITE);
        title.setFont(title.getFont().deriveFont(Font.BOLD, 17f));

        String lanIp = String.join(", ", FileServer.getLocalLanAddresses());
        JLabel subtitle = new JLabel("AES-256-GCM  •  PBKDF2-HMAC-SHA256 (65,536 iters)  •  SHA-256 Integrity  •  Local IP: " + lanIp);
        subtitle.setForeground(new Color(148, 163, 184));
        subtitle.setFont(subtitle.getFont().deriveFont(12f));

        header.add(title, BorderLayout.NORTH);
        header.add(subtitle, BorderLayout.SOUTH);
        return header;
    }

    private JTabbedPane buildTabs() {
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Send File (Client)", sendPanel);
        tabs.addTab("Receive File (Server)", receivePanel);
        return tabs;
    }

    private JPanel buildLogPanel() {
        JPanel logPanel = new JPanel(new BorderLayout(6, 6));
        logPanel.setBorder(BorderFactory.createCompoundBorder(
                new EmptyBorder(0, 10, 10, 10),
                BorderFactory.createTitledBorder("Security & Audit Log")
        ));

        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        logArea.setBackground(new Color(248, 250, 252));

        JButton clearButton = new JButton("Clear Log");
        clearButton.addActionListener(e -> logArea.setText(""));

        JPanel footer = new JPanel(new BorderLayout());
        footer.add(clearButton, BorderLayout.EAST);

        logPanel.add(new JScrollPane(logArea), BorderLayout.CENTER);
        logPanel.add(footer, BorderLayout.SOUTH);
        return logPanel;
    }

    public void show() {
        frame.setVisible(true);
        LoggerUtil.info("SecureVault UI initialized. Ready for peer connections.");
    }
}
