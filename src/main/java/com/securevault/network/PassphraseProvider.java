package com.securevault.network;

import com.securevault.model.FileMetadata;

/**
 * Callback invoked by ClientHandler after reading FileMetadata to obtain the shared passphrase
 * needed for AES-256 key derivation.
 */
@FunctionalInterface
public interface PassphraseProvider {

    /**
     * Requests the decryption passphrase for an incoming file transfer.
     *
     * @return the passphrase characters, or {@code null} / empty to decline the transfer
     */
    char[] requestPassphrase(FileMetadata metadata, String peerAddress);
}
