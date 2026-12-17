package com.securevault.client;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Thread-safe activity logger that broadcasts timestamped security steps to GUI listeners.
 */
public final class SecurityLog {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");
    private final List<Consumer<String>> listeners = new CopyOnWriteArrayList<>();

    public void addListener(Consumer<String> listener) {
        listeners.add(listener);
    }

    public void removeListener(Consumer<String> listener) {
        listeners.remove(listener);
    }

    public void log(String message) {
        String line = "[" + LocalTime.now().format(TIME_FMT) + "] " + message;
        for (Consumer<String> listener : listeners) {
            listener.accept(line);
        }
    }
}
