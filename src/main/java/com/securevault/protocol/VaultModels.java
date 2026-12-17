package com.securevault.protocol;

import java.util.Arrays;
import java.util.Objects;

/**
 * Plain data records exchanged over the SecureVault protocol.
 */
public final class VaultModels {

    private VaultModels() {
    }

    public record UserInfo(String username, byte[] publicKeyBytes) {
        public UserInfo {
            Objects.requireNonNull(username, "username must not be null");
            Objects.requireNonNull(publicKeyBytes, "publicKeyBytes must not be null");
            publicKeyBytes = Arrays.copyOf(publicKeyBytes, publicKeyBytes.length);
        }

        @Override
        public byte[] publicKeyBytes() {
            return Arrays.copyOf(publicKeyBytes, publicKeyBytes.length);
        }
    }

    public record InboxEntry(
            String fileId,
            String sender,
            String filename,
            long originalSize,
            long timestampMillis
    ) {
        public InboxEntry {
            Objects.requireNonNull(fileId, "fileId must not be null");
            Objects.requireNonNull(sender, "sender must not be null");
            Objects.requireNonNull(filename, "filename must not be null");
        }
    }
}
