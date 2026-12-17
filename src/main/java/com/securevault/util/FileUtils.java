package com.securevault.util;

import com.securevault.config.VaultConfig;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Input validation and formatting helpers for usernames, filenames, and file sizes.
 */
public final class FileUtils {

    private static final Pattern USERNAME_PATTERN = Pattern.compile("^[A-Za-z0-9_]{1," + VaultConfig.MAX_USERNAME_LENGTH + "}$");

    private FileUtils() {
    }

    /**
     * Validates that a username contains only ASCII letters, digits, or underscores.
     * Prevents path traversal when usernames are used in storage paths.
     */
    public static String validateUsername(String username) {
        if (username == null || !USERNAME_PATTERN.matcher(username).matches()) {
            throw new IllegalArgumentException(
                    "Invalid username: must be 1-" + VaultConfig.MAX_USERNAME_LENGTH
                    + " characters using only letters, digits, and underscores");
        }
        return username;
    }

    /**
     * Validates that a filename is a plain single-segment name with no path traversal or control chars.
     */
    public static String validateFilename(String filename) {
        if (filename == null || filename.isBlank()) {
            throw new IllegalArgumentException("Filename must not be empty");
        }
        if (filename.length() > VaultConfig.MAX_FILENAME_LENGTH) {
            throw new IllegalArgumentException("Filename exceeds max length of " + VaultConfig.MAX_FILENAME_LENGTH);
        }
        if (filename.contains("/") || filename.contains("\\") || filename.contains("..")) {
            throw new IllegalArgumentException("Invalid filename: path traversal characters are not allowed");
        }
        if (".".equals(filename) || "..".equals(filename)) {
            throw new IllegalArgumentException("Invalid filename");
        }
        for (int i = 0; i < filename.length(); i++) {
            char c = filename.charAt(i);
            if (c < 0x20 || c == '<' || c == '>' || c == ':' || c == '"' || c == '|' || c == '?' || c == '*') {
                throw new IllegalArgumentException("Invalid character in filename");
            }
        }
        return filename;
    }

    /**
     * Validates that a file size is within [0, 100 MB].
     */
    public static void validateFileSize(long size) {
        if (size < 0 || size > VaultConfig.MAX_FILE_SIZE_BYTES) {
            throw new IllegalArgumentException(
                    "File size must be between 0 and " + formatSize(VaultConfig.MAX_FILE_SIZE_BYTES));
        }
    }

    public static String formatSize(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        double kb = bytes / 1024.0;
        if (kb < 1024) {
            return String.format(Locale.ROOT, "%.1f KB", kb);
        }
        double mb = kb / 1024.0;
        if (mb < 1024) {
            return String.format(Locale.ROOT, "%.2f MB", mb);
        }
        return String.format(Locale.ROOT, "%.2f GB", mb / 1024.0);
    }
}
