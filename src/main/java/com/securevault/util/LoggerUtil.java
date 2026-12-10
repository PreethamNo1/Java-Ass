package com.securevault.util;

import com.securevault.config.AppConfig;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.logging.ConsoleHandler;
import java.util.logging.FileHandler;
import java.util.logging.Formatter;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * Centralized audit and security logger backed by java.util.logging with optional UI log hooks.
 */
public final class LoggerUtil {

    private static final Logger LOGGER = Logger.getLogger("SecureVault");
    private static final List<Consumer<String>> UI_LISTENERS = new CopyOnWriteArrayList<>();
    private static final DateTimeFormatter TIME_FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    static {
        LOGGER.setUseParentHandlers(false);
        LOGGER.setLevel(Level.INFO);

        Formatter formatter = new Formatter() {
            @Override
            public String format(LogRecord record) {
                String timestamp = TIME_FORMATTER.format(Instant.ofEpochMilli(record.getMillis()));
                return String.format("[%s] [%s] %s%n",
                        timestamp, record.getLevel().getName(), formatMessage(record));
            }
        };

        ConsoleHandler consoleHandler = new ConsoleHandler();
        consoleHandler.setLevel(Level.INFO);
        consoleHandler.setFormatter(formatter);
        LOGGER.addHandler(consoleHandler);

        try {
            Path logDir = AppConfig.DEFAULT_LOG_DIR;
            Files.createDirectories(logDir);
            Path logFile = logDir.resolve("securevault.log");
            FileHandler fileHandler = new FileHandler(logFile.toString(), 1_048_576, 3, true);
            fileHandler.setLevel(Level.INFO);
            fileHandler.setFormatter(formatter);
            LOGGER.addHandler(fileHandler);
        } catch (IOException | SecurityException ignored) {
            // Fall back to console + UI listeners if filesystem logging is unavailable
        }
    }

    private LoggerUtil() {
    }

    public static void addListener(Consumer<String> listener) {
        if (listener != null) {
            UI_LISTENERS.add(listener);
        }
    }

    public static void removeListener(Consumer<String> listener) {
        UI_LISTENERS.remove(listener);
    }

    public static void info(String message) {
        log(Level.INFO, message);
    }

    public static void warn(String message) {
        log(Level.WARNING, message);
    }

    public static void securityAlert(String message) {
        log(Level.SEVERE, "[SECURITY ALERT] " + message);
    }

    public static void error(String message, Throwable throwable) {
        String full = throwable != null
                ? message + " (" + throwable.getClass().getSimpleName() + ": " + throwable.getMessage() + ")"
                : message;
        LOGGER.log(Level.SEVERE, full, throwable);
        notifyListeners(Level.SEVERE, full);
    }

    private static void log(Level level, String message) {
        LOGGER.log(level, message);
        notifyListeners(level, message);
    }

    private static void notifyListeners(Level level, String message) {
        String formatted = String.format("[%s] [%s] %s",
                TIME_FORMATTER.format(Instant.now()), level.getName(), message);
        for (Consumer<String> listener : UI_LISTENERS) {
            try {
                listener.accept(formatted);
            } catch (RuntimeException ignored) {
                // UI listener failure must never break transfer logic
            }
        }
    }
}
