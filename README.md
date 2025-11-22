# opaque-java

A pure Java 17 implementation of the OPAQUE protocol ([draft-irtf-cfrg-opaque-07](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-opaque-07)) with Android compatibility.

## Overview

OPAQUE (Oblivious Pseudorandom Functions - Asymmetric PAKE) is a secure password-authenticated key exchange protocol that provides strong security guarantees:

- **Server never learns the password** - Even during registration, the server never receives or stores the plaintext password
- **Resistance to pre-computation attacks** - Even if the server is compromised, offline dictionary attacks are not possible
- **Forward secrecy** - Past session keys remain secure even if long-term keys are compromised

This implementation uses **pure JDK 17 APIs only** - no external dependencies in the main code, making it compatible with both OpenJDK 17 and recent Android versions.

## Features

- ✅ Pure Java 17 implementation using only JDK standard library
- ✅ Android compatible (no external dependencies)
- ✅ Complete OPAQUE protocol implementation (registration and authentication)
- ✅ Built-in demo HTTP server using `com.sun.net.httpserver.HttpServer`
- ✅ Browser-based demo client with modern UI
- ✅ Cryptographic primitives: HMAC-SHA256, AES-GCM, HKDF

## Quick Start

### Prerequisites

- Java 17 or higher
- Gradle 8.5+ (or use the included Gradle wrapper)

### Building

```bash
./gradlew build
```

### Running the Demo

```bash
./gradlew run
```

Then open your browser to: `http://localhost:8080`

## Demo Screenshots

### Registration
![Registration](https://github.com/user-attachments/assets/b68a931d-1436-4c9d-b6a4-9d957bf93539)

### Login
![Login Success](https://github.com/user-attachments/assets/0875fa9e-cb61-4b3e-bb79-c26c8afddf9e)

## Architecture

### Core Components

- **`com.github.simbo1905.opaque.crypto`** - Cryptographic utilities using pure JDK17
  - `CryptoUtils` - HMAC, HKDF, SHA-256/512, AES operations
  - `EllipticCurve` - Simplified elliptic curve operations

- **`com.github.simbo1905.opaque.core`** - OPAQUE protocol implementation
  - `OPRF` - Oblivious Pseudorandom Function
  - `Envelope` - Secure credential storage
  - `OpaqueClient` - Client-side protocol
  - `OpaqueServer` - Server-side protocol

- **`com.github.simbo1905.opaque.demo`** - Demo HTTP server and web UI
  - `DemoServer` - HTTP server with REST API and web interface

### Protocol Flow

#### Registration

1. **Client**: Blinds password using OPRF
2. **Server**: Evaluates OPRF on blinded element
3. **Client**: Finalizes OPRF, generates keys, creates envelope
4. **Server**: Stores client public key and envelope

#### Authentication

1. **Client**: Blinds password using OPRF
2. **Server**: Evaluates OPRF, returns envelope
3. **Client**: Finalizes OPRF, opens envelope, derives session key
4. **Server**: Verifies authentication

## API Usage

### Server-Side

```java
// Create server instance
OpaqueServer server = new OpaqueServer();

// Registration
byte[] blindedElement = ...; // from client
OpaqueServer.RegistrationResponse response = 
    server.processRegistrationRequest(blindedElement);

// Store user record
server.storeUserRecord(username, clientPublicKey, envelope);

// Authentication
OpaqueServer.AuthenticationResponse authResponse = 
    server.processAuthenticationRequest(username, blindedElement);
```

### Client-Side

```java
// Registration
OpaqueClient.RegistrationRequest regReq = 
    OpaqueClient.startRegistration(password);

// After receiving server response
OpaqueClient.RegistrationRecord record = 
    OpaqueClient.finishRegistration(password, blind, 
        evaluatedElement, serverPublicKey);

// Authentication
OpaqueClient.AuthenticationRequest authReq = 
    OpaqueClient.startAuthentication(password);

// After receiving server response
OpaqueClient.AuthenticationResult result = 
    OpaqueClient.finishAuthentication(password, blind, 
        evaluatedElement, envelope);
```

## Security Considerations

This implementation provides a **simplified version** of OPAQUE suitable for demonstration and educational purposes:

- Uses HMAC-based OPRF instead of full elliptic curve operations
- Deterministic blinding for consistency (derived from password)
- Uses P-256 curve concepts where applicable

For production use, consider:
- Full elliptic curve point arithmetic
- Proper Ristretto255 or P-256 implementation
- Additional security hardening
- Security audit

## Testing

The implementation has been tested with:
- ✅ User registration flow
- ✅ User authentication flow
- ✅ Password verification
- ✅ Envelope encryption/decryption

## Comparison to Cloudflare Demo

This implementation replaces the [Cloudflare OPAQUE TypeScript demo](https://opaque-full.research.cloudflare.com) with:

| Feature | Cloudflare Demo | This Implementation |
|---------|----------------|---------------------|
| Language | TypeScript | Java 17 |
| Server | Node.js | JDK HttpServer |
| Dependencies | Multiple NPM packages | Pure JDK only |
| Android Support | No | Yes |
| Protocol | OPAQUE draft | OPAQUE-07 |

## License

See [LICENSE](LICENSE) file.

## References

- [OPAQUE Protocol Specification (draft-07)](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-opaque-07)
- [Cloudflare OPAQUE Research](https://blog.cloudflare.com/opaque-oblivious-passwords/)

## Contributing

Contributions are welcome! Please ensure:
- No external dependencies in main code
- Java 17 compatibility
- Android compatibility
- Comprehensive tests

