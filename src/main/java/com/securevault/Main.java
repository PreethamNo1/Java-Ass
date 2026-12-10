package com.securevault;

import com.securevault.ui.MainController;

import javax.swing.SwingUtilities;
import javax.swing.UIManager;

/**
 * Application entry point for SecureVault desktop client/server.
 */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ignored) {
                // Fall back to default Swing LookAndFeel
            }
            new MainController().show();
        });
    }
}
