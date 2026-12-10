package com.securevault.network;

import com.securevault.model.TransferProgress;

/**
 * Observer notified of transfer lifecycle state transitions and byte progress.
 */
@FunctionalInterface
public interface TransferListener {
    void onProgress(TransferProgress progress);
}
