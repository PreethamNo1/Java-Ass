package com.securevault.protocol;

import java.io.IOException;

/**
 * 1-byte wire opcodes for the SecureVault TCP protocol.
 */
public enum Command {
    REGISTER((byte) 1),
    GET_CHALLENGE((byte) 2),
    LOGIN((byte) 3),
    LIST_USERS((byte) 4),
    GET_PUBLIC_KEY((byte) 5),
    UPLOAD_FILE((byte) 6),
    LIST_INBOX((byte) 7),
    DOWNLOAD_FILE((byte) 8),
    LOGOUT((byte) 9);

    public static final byte STATUS_OK = 1;
    public static final byte STATUS_ERROR = 0;

    private final byte code;

    Command(byte code) {
        this.code = code;
    }

    public byte code() {
        return code;
    }

    public static Command fromCode(byte code) throws IOException {
        for (Command cmd : values()) {
            if (cmd.code == code) {
                return cmd;
            }
        }
        throw new IOException("Unknown protocol command code: " + code);
    }
}
