# SecureVault: A Java-Based Secure File Encryption and Network Sharing System

SecureVault is a pure-Java (Java 17+, standard JDK only) client-server encrypted file sharing application. All key generation, encryption, decryption, and digital signatures run strictly on the **client**; the **server** acts only as an untrusted relay/vault storing public keys and encrypted packages.

---

## Requirements (What Needs to Be Installed)

- **Java Development Kit (JDK) 17 or higher** (`javac` and `java` on your `PATH`).
  - Verify with `java -version` and `javac -version`.
- **No third-party libraries, Maven, Gradle, or database required** (uses only standard JDK Swing, `java.net` sockets, and JCA cryptography).
- **Same Wi-Fi / LAN** (for two-laptop demo) with TCP port `9090` allowed through the server laptop's firewall.
- **Git** (optional, to clone the repository).

See [REQUIREMENTS.txt](REQUIREMENTS.txt) for a quick checklist.

---

## Compile & Run Commands (Plain `javac` / `java`)

### 1. Compile Everything
From `d:\Java-Ass`:
```powershell
New-Item -ItemType Directory -Force -Path out | Out-Null
Get-ChildItem -Recurse -Filter *.java src | ForEach-Object { $_.FullName } > sources.txt
javac -d out "@sources.txt"
```

### 2. Start the Server
```powershell
java -cp out com.securevault.server.VaultServer 9090
```
Server console commands:
- `list` — list all stored encrypted files (`fileId`, `sender -> recipient`, `filename`, `size`)
- `users` — list registered usernames
- `tamper <fileId>` — flip 1 bit in the stored ciphertext of `<fileId>` to demonstrate tampering detection
- `quit` — shut down the server

### 3. Start the Swing Client (on one or two laptops on the same Wi-Fi)
```powershell
java -cp out com.securevault.client.ClientMain
```
Enter the server's LAN IP address (e.g., `192.168.1.10`) and port (`9090`) at the top of the window.

### 4. Run the Plain-Java Security Tests (No JUnit)
```powershell
java -cp out com.securevault.SecureVaultTests
```

---

## Cryptographic & Protocol Flow

```text
[Registration]
Client (Preetham)                           Server (VaultServer)
  |-- Generate RSA-3072 KeyPair
  |-- Derive AES-256 key via PBKDF2WithHmacSHA256 (600,000 iters, 16B salt)
  |-- Encrypt PrivateKey with AES-256-GCM -> save locally (~/.securevault/keys/)
  |-- REGISTER (username, PublicKey) ------> Store PublicKey (reject duplicates)

[Challenge-Response Login]
Client                                      Server
  |-- GET_CHALLENGE (username) ------------> Generate 32B single-use nonce (60s TTL)
  |<-- nonce -------------------------------|
  |-- Decrypt local PrivateKey (password never leaves client)
  |-- Sign ("SECUREVAULT-LOGIN-V1:" || username || nonce) with RSASSA-PSS
  |-- LOGIN (username, signature) ---------> Verify & consume nonce -> Authenticated

[Encrypt, Wrap, Sign & Upload]
Client (Preetham -> Anish)                  Server
  |-- Fetch Anish PublicKey & check TOFU fingerprint
  |-- Compute SHA-256(plaintext)
  |-- inner = [32B SHA-256 || plaintext]
  |-- Generate fresh AES-256 key + 12B IV
  |-- ciphertext = AES-GCM-Encrypt(inner, AES key, IV)
  |-- wrappedKey = RSA-OAEP-SHA256-Wrap(AES key, Anish PublicKey)
  |-- sig = RSASSA-PSS-Sign("SECUREVAULT-FILE-V1:" || len-prefixed fields)
  |-- UPLOAD_FILE (EncryptedPackage) ------> Store package under <fileId>.pkg

[Download, Verify & Decrypt]
Client (Anish)                              Server
  |-- LIST_INBOX --------------------------> Return only files where recipient == anish
  |-- DOWNLOAD_FILE (fileId) --------------> Enforce recipient == anish; return pkg + senderPub
  |-- 1. Verify sender TOFU fingerprint
  |-- 2. Verify RSASSA-PSS signature BEFORE decrypting
  |-- 3. Unwrap AES key with Anish PrivateKey (RSA-OAEP)
  |-- 4. Decrypt AES-256-GCM ciphertext -> [expectedHash || plaintext]
  |-- 5. Verify SHA-256(plaintext) == expectedHash
  |-- 6. Save plaintext to disk (on ANY failure, save nothing)
```

---

## Known Limitations
1. **No TLS on the transport socket**: Because raw TCP sockets are used without TLS, **usernames, filenames, and file sizes are visible on the network** (even though file contents and keys are encrypted).
2. **Trust-On-First-Use (TOFU) key verification**: The client pins each user's public key fingerprint on first contact and blocks if it changes later, but users should still compare fingerprints out-of-band (e.g., in person or over a call) to prevent a first-contact MITM attack.
3. **100 MB in-memory file limit**: Files are limited to 100 MB so the client can sign and verify the full package cleanly in memory.
4. **Local key file portability**: Encrypted private keys are stored locally in `~/.securevault/keys/<username>.svkey`. If a user switches laptops without copying their `.svkey` file, they cannot log in as that user.

---

## 15  Questions & Answers

1. **Why do you use hybrid encryption (AES-256-GCM + RSA-3072) instead of encrypting the whole file with RSA?**
   RSA can only encrypt small payloads (less than the key modulus minus padding) and is orders of magnitude slower than AES. Hybrid encryption uses fast AES-256-GCM for the file and RSA-OAEP only to wrap the 256-bit AES key.

2. **Why `AES/GCM/NoPadding` instead of `AES/ECB` or `AES/CBC`?**
   ECB leaks patterns in repeated blocks, and CBC without a separate MAC is vulnerable to padding-oracle/tampering attacks. GCM is an Authenticated Encryption with Associated Data (AEAD) mode that provides both confidentiality and integrity via a 128-bit authentication tag.

3. **Why must every file use a fresh random 12-byte IV?**
   Reusing an IV with the same AES-GCM key breaks confidentiality and allows an attacker to recover the authentication key. Generating a fresh 256-bit AES key and 12-byte `SecureRandom` IV per file prevents IV reuse.

4. **Why 600,000 iterations for `PBKDF2WithHmacSHA256`?**
   600,000 iterations (OWASP recommended) intentionally slows down brute-force and dictionary attacks against the password protecting the local private key.

5. **How does login work without sending the password to the server?**
   The client decrypts its local RSA private key using the password-derived key, then signs a random 32-byte server nonce (challenge) with RSASSA-PSS. The server verifies the signature against the stored public key.

6. **Why are login challenges single-use and time-limited?**
   To prevent **replay attacks**: an eavesdropper who captures a signed login response cannot reuse it later because the server deletes the nonce immediately upon verification and rejects expired nonces (60s TTL).

7. **Why do login signatures and file signatures use different prefixes (`SECUREVAULT-LOGIN-V1:` vs `SECUREVAULT-FILE-V1:`)?**
   This is **domain separation**: it prevents cross-protocol attacks where a signature created for a login challenge could be tricked into validating a file (or vice versa).

8. **Why do you put the SHA-256 hash *inside* the encrypted payload instead of sending it in plaintext?**
   Sending a plaintext hash leaks whether two encrypted files have the same content (hash comparison/fingerprinting) and leaks information about known files. Putting it inside the AES-GCM payload keeps it confidential.

9. **Why do you verify the RSASSA-PSS signature *before* decrypting?**
   Following the "verify-then-decrypt" principle prevents chosen-ciphertext attacks and avoids processing or decrypting attacker-crafted data before authenticity is proven.

10. **What is the difference between RSA-OAEP and RSASSA-PSS?**
    Both use RSA with SHA-256 and MGF1, but **RSA-OAEP** is an encryption/key-wrapping padding scheme, whereas **RSASSA-PSS** is a probabilistic digital signature scheme.

11. **Why are all signed fields length-prefixed?**
    Without length prefixes, concatenation like `("ab", "c")` and `("a", "bc")` produces the same byte stream (`"abc"`). Length-prefixing every field prevents ambiguity and boundary-shifting attacks.

12. **How does the client detect if the server replaces a recipient's public key?**
    Through **TOFU (Trust-On-First-Use) fingerprint pinning**: the client saves the SHA-256 fingerprint of each contact's public key on first sight and blocks sending if the fingerprint ever changes.

13. **Why did you avoid Java Object Serialization (`ObjectInputStream`)?**
    Java deserialization is a major security risk (gadget-chain remote code execution) and ties the wire format to JVM class versions. Length-prefixed `DataInputStream`/`DataOutputStream` with strict bounds checks before allocation prevents both RCE and memory-exhaustion DoS.

14. **How do you prevent path traversal attacks?**
    Usernames are restricted to `[A-Za-z0-9_]` (`1-32` chars), filenames reject `/`, `\`, `..`, and control characters, and `fileId`s are restricted to `[A-Za-z0-9-]`.

15. **Why does the Swing GUI use `SwingWorker`?**
    Network I/O, PBKDF2 (600,000 rounds), and RSA-3072 operations are slow; running them on the Event Dispatch Thread (EDT) would freeze the window. `SwingWorker` runs them in a background thread and updates the progress bar and UI safely on the EDT.
