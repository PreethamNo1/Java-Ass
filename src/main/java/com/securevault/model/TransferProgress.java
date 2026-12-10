package com.securevault.model;

/**
 * Snapshot of transfer progress reported to UI workers and listeners.
 */
public record TransferProgress(
        TransferStatus status,
        long bytesProcessed,
        long totalBytes,
        String message
) {
    public int getPercentage() {
        if (totalBytes <= 0) {
            return status == TransferStatus.COMPLETED ? 100 : 0;
        }
        int pct = (int) Math.min(100L, (bytesProcessed * 100L) / totalBytes);
        return Math.max(0, pct);
    }
}
