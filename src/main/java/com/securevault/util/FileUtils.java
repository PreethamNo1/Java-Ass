package com.securevault.util;

import com.securevault.config.AppConfig;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;
import java.util.UUID;

/**
 * File system utilities for safe filename sanitization, atomic staging, cleanup, and formatting.
 */
public final class FileUtils {

    private FileUtils() {
    }

    /**
     * Strips directory paths and unsafe characters to prevent path traversal and OS filename issues.
     */
    public static String sanitizeFileName(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            throw new IllegalArgumentException("Filename cannot be empty");
        }
        // Extract only the terminal filename component across Unix and Windows separators
        int lastForward = rawName.lastIndexOf('/');
        int lastBack = rawName.lastIndexOf('\\');
        int lastSep = Math.max(lastForward, lastBack);
        String baseName = lastSep >= 0 ? rawName.substring(lastSep + 1) : rawName;

        // Remove control characters and reserved OS filename characters
        String cleaned = baseName.replaceAll("[\\x00-\\x1F<>:\"/\\\\|?*]", "_").trim();
        if (cleaned.isEmpty() || ".".equals(cleaned) || "..".equals(cleaned)) {
            cleaned = "received_file.bin";
        }
        if (cleaned.length() > AppConfig.MAX_FILENAME_LENGTH) {
            cleaned = cleaned.substring(0, AppConfig.MAX_FILENAME_LENGTH);
        }
        return cleaned;
    }

    /**
     * Creates a unique temporary staging file inside the target directory.
     */
    public static Path createTempPartFile(Path targetDir, String safeFileName) throws IOException {
        Files.createDirectories(targetDir);
        String tempName = "." + safeFileName + "." + UUID.randomUUID().toString().substring(0, 8) + ".part";
        return targetDir.resolve(tempName);
    }

    /**
     * Resolves a non-colliding destination path inside targetDir, adding (1), (2), ... if needed.
     */
    public static Path resolveUniqueDestination(Path targetDir, String safeFileName) throws IOException {
        Files.createDirectories(targetDir);
        Path candidate = targetDir.resolve(safeFileName);
        if (!Files.exists(candidate)) {
            return candidate;
        }

        String stem = safeFileName;
        String ext = "";
        int dotIndex = safeFileName.lastIndexOf('.');
        if (dotIndex > 0) {
            stem = safeFileName.substring(0, dotIndex);
            ext = safeFileName.substring(dotIndex);
        }

        int counter = 1;
        while (Files.exists(candidate)) {
            candidate = targetDir.resolve(stem + " (" + counter + ")" + ext);
            counter++;
        }
        return candidate;
    }

    /**
     * Atomically promotes a verified temporary file to its final destination path.
     */
    public static Path promoteTempFile(Path tempFile, Path targetDir, String rawFileName) throws IOException {
        String safeName = sanitizeFileName(rawFileName);
        Path destination = resolveUniqueDestination(targetDir, safeName);
        try {
            Files.move(tempFile, destination, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException atomicUnsupported) {
            Files.move(tempFile, destination, StandardCopyOption.REPLACE_EXISTING);
        }
        return destination;
    }

    /**
     * Deletes a temporary or corrupted file without throwing if deletion fails.
     */
    public static void deleteQuietly(Path path) {
        if (path == null) {
            return;
        }
        try {
            if (Files.deleteIfExists(path)) {
                LoggerUtil.info("Cleaned up temporary/corrupted file: " + path.getFileName());
            }
        } catch (IOException ex) {
            LoggerUtil.warn("Failed to delete temporary file " + path + ": " + ex.getMessage());
        }
    }

    /**
     * Formats a byte count into a human-readable string (e.g., 5.24 MB).
     */
    public static String formatByteSize(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        double value = bytes;
        String[] units = {"KB", "MB", "GB", "TB"};
        int unitIndex = -1;
        while (value >= 1024.0 && unitIndex < units.length - 1) {
            value /= 1024.0;
            unitIndex++;
        }
        return String.format(Locale.US, "%.2f %s", value, units[unitIndex]);
    }

    /**
     * Produces a compact hex dump of the leading bytes of a file (useful for proving ciphertext entropy).
     */
    public static String hexPreview(Path file, int maxBytes) throws IOException {
        int limit = Math.max(1, maxBytes);
        byte[] buffer = new byte[limit];
        int read;
        try (InputStream in = Files.newInputStream(file)) {
            read = in.readNBytes(buffer, 0, limit);
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < read; i++) {
            if (i > 0 && i % 16 == 0) {
                sb.append(System.lineSeparator());
            } else if (i > 0) {
                sb.append(' ');
            }
            sb.append(String.format("%02X", buffer[i]));
        }
        return sb.toString();
    }
}
