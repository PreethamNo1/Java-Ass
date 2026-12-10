# SecureVault

Peer-to-Peer Encrypted LAN File Transfer application built in Java 17 (Swing + Maven).

## Security Specifications
- **Cipher Suite**: `AES/GCM/NoPadding` (256-bit key, 96-bit IV, 128-bit GCM authentication tag per 64 KB chunk)
- **Key Derivation**: `PBKDF2WithHmacSHA256` with 16-byte random salt and 65,536 iterations
- **Integrity**: Dual-layer protection via AES-GCM chunk authentication tags + end-to-end `SHA-256` verification
- **Access Control**: Constant-time (`MessageDigest.isEqual`) session PIN handshake before metadata/payload transfer

## Build, Test & Run
```powershell
# Run full unit & integration test suite (TC-01 through TC-06)
mvn test

# Build executable JAR
mvn package

# Launch SecureVault Desktop GUI
java -jar target/securevault-1.0.0.jar
```
