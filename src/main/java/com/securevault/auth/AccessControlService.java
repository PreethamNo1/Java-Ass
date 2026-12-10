package com.securevault.auth;

import com.securevault.config.AppConfig;
import com.securevault.util.LoggerUtil;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Validates peer session PIN / access tokens in constant time before file metadata or payload
 * is accepted by the server.
 */
public final class AccessControlService {

    private final AtomicReference<String> expectedPin = new AtomicReference<>("");
    private final AtomicInteger failedAttempts = new AtomicInteger(0);

    public AccessControlService() {
    }

    public AccessControlService(String initialPin) {
        setExpectedPin(initialPin);
    }

    /**
     * Configures the required session PIN. A null or blank PIN disables PIN enforcement.
     */
    public void setExpectedPin(String pin) {
        String normalized = (pin == null) ? "" : pin.trim();
        if (normalized.length() > AppConfig.MAX_PIN_LENGTH) {
            throw new IllegalArgumentException("Session PIN exceeds max length of " + AppConfig.MAX_PIN_LENGTH);
        }
        expectedPin.set(normalized);
        failedAttempts.set(0);
    }

    public String getExpectedPin() {
        return expectedPin.get();
    }

    public boolean isPinRequired() {
        return !expectedPin.get().isEmpty();
    }

    public int getFailedAttempts() {
        return failedAttempts.get();
    }

    /**
     * Validates an incoming peer's session PIN using constant-time byte comparison.
     */
    public boolean authenticate(String providedPin, String peerAddress) {
        String configured = expectedPin.get();
        if (configured.isEmpty()) {
            LoggerUtil.info("Access granted to peer " + peerAddress + " (no session PIN configured)");
            return true;
        }

        String candidate = (providedPin == null) ? "" : providedPin.trim();
        byte[] expectedBytes = configured.getBytes(StandardCharsets.UTF_8);
        byte[] candidateBytes = candidate.getBytes(StandardCharsets.UTF_8);

        boolean matched = MessageDigest.isEqual(expectedBytes, candidateBytes);
        if (matched) {
            failedAttempts.set(0);
            LoggerUtil.info("Access granted to peer " + peerAddress + " (session PIN verified)");
            return true;
        }

        int failures = failedAttempts.incrementAndGet();
        LoggerUtil.securityAlert("Unauthorized transfer attempt rejected from " + peerAddress
                + " (invalid session PIN; consecutive failures=" + failures + ")");
        return false;
    }
}
