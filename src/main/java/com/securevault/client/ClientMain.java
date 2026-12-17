package com.securevault.client;

import javax.swing.SwingUtilities;
import javax.swing.UIManager;

/**
 * Entry point for the SecureVault Swing desktop client.
 */
public final class ClientMain {

    private ClientMain() {
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ignored) {
            }
            new VaultFrame().setVisible(true);
        });
    }
}
