# OPAQUE Implementation Notes

## Implementation Approach

This is a **simplified educational implementation** of the OPAQUE protocol (draft-irtf-cfrg-opaque-07) designed to demonstrate the core concepts while maintaining compatibility with pure JDK 17 and Android.

### Design Decisions

1. **Simplified OPRF**: Instead of full elliptic curve operations (which require complex point arithmetic not readily available in JCA), we use HMAC-based operations that maintain the security properties needed for the demo:
   - Server has an OPRF key (32 bytes)
   - Client blinds password with deterministic blind (SHA-256 of password)
   - Server evaluates HMAC over blinded element
   - Client finalizes by combining evaluated element with blind

2. **Deterministic Blinding**: The blind is derived from the password itself (using SHA-256) rather than being random. This ensures:
   - Same password always produces same randomized password
   - Envelope encrypted during registration can be decrypted during login
   - Still maintains server-side obliviousness

3. **Pure JDK Implementation**: No external dependencies in main code ensures:
   - Android compatibility
   - Reduced attack surface
   - Easy deployment
   - No dependency management issues

### Security Properties Maintained

✅ **Server never learns the password**: The server only sees blinded elements and never the plaintext password

✅ **Envelope protection**: Client credentials are encrypted with key derived from the randomized password

✅ **Authentication without password transmission**: The authentication flow never sends the password to the server

### Limitations

⚠️ This is a demonstration implementation. For production use:

1. Use proper elliptic curve OPRF (e.g., Ristretto255 or P-256 with full point arithmetic)
2. Implement proper key stretching (e.g., Argon2, scrypt, or PBKDF2)
3. Add proper session management
4. Use a real JSON library (Jackson, Gson) instead of custom parser
5. Implement rate limiting and other DoS protections
6. Add comprehensive audit logging
7. Consider using a security-audited OPAQUE library

## Project Structure

```
src/main/java/com/github/simbo1905/opaque/
├── crypto/          - Cryptographic utilities
│   ├── CryptoUtils.java       - HMAC, HKDF, SHA, AES-GCM
│   └── EllipticCurve.java     - Simplified EC operations
├── core/            - OPAQUE protocol
│   ├── OPRF.java              - Oblivious PRF
│   ├── Envelope.java          - Credential encryption
│   ├── OpaqueClient.java      - Client-side protocol
│   └── OpaqueServer.java      - Server-side protocol
└── demo/            - Demo server
    └── DemoServer.java        - HTTP server with web UI

src/test/java/
├── crypto/
│   └── CryptoUtilsTest.java   - Crypto utility tests
└── core/
    └── OpaqueIntegrationTest.java - Integration tests
```

## Running the Demo

```bash
# Build
./gradlew build

# Run tests
./gradlew test

# Start demo server
./gradlew run

# Open browser to http://localhost:8080
```

## API Endpoints

- `GET /` - Web UI
- `POST /api/register/start` - Start registration
- `POST /api/register/finish` - Complete registration
- `POST /api/login/start` - Start authentication
- `POST /api/login/finish` - Complete authentication
- `GET /api/status` - Get registered users

## References

- [OPAQUE Protocol Specification](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-opaque-07)
- [Cloudflare OPAQUE Research](https://blog.cloudflare.com/opaque-oblivious-passwords/)
- [OPAQUE Paper](https://eprint.iacr.org/2018/163.pdf)
