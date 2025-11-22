package com.github.simbo1905.opaque.core;

import com.github.simbo1905.opaque.crypto.CryptoUtils;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/**
 * OPAQUE Client implementation for registration and authentication.
 */
public class OpaqueClient {
    
    /**
     * Start the registration process (client-side)
     * Returns registration request to send to server
     */
    public static RegistrationRequest startRegistration(String password) {
        // Blind the password using OPRF
        byte[] passwordBytes = password.getBytes(StandardCharsets.UTF_8);
        OPRF.BlindedElement blinded = OPRF.Client.blind(passwordBytes);
        
        return new RegistrationRequest(blinded.getElement(), blinded.getBlind());
    }
    
    /**
     * Finish the registration process (client-side)
     * Returns registration record to send to server for storage
     */
    public static RegistrationRecord finishRegistration(
            String password,
            byte[] blind,
            byte[] evaluatedElement,
            byte[] serverPublicKey) {
        
        // Finalize OPRF to get randomized password
        byte[] randomizedPassword = OPRF.Client.finalize(evaluatedElement, blind);
        
        // Generate client key pair (simplified - just random bytes)
        byte[] clientPrivateKey = CryptoUtils.randomBytes(32);
        byte[] clientPublicKey = CryptoUtils.sha256(clientPrivateKey); // Simplified public key derivation
        
        // Create envelope containing client private key and server public key
        byte[] envelope = Envelope.create(randomizedPassword, clientPrivateKey, serverPublicKey);
        
        // Return the registration record
        return new RegistrationRecord(clientPublicKey, envelope);
    }
    
    /**
     * Start the authentication process (client-side)
     * Returns authentication request to send to server
     */
    public static AuthenticationRequest startAuthentication(String password) {
        // Blind the password using OPRF
        byte[] passwordBytes = password.getBytes(StandardCharsets.UTF_8);
        OPRF.BlindedElement blinded = OPRF.Client.blind(passwordBytes);
        
        return new AuthenticationRequest(blinded.getElement(), blinded.getBlind());
    }
    
    /**
     * Finish the authentication process (client-side)
     * Returns true if authentication succeeded
     */
    public static AuthenticationResult finishAuthentication(
            String password,
            byte[] blind,
            byte[] evaluatedElement,
            byte[] envelope) {
        
        try {
            // Finalize OPRF to get randomized password
            byte[] randomizedPassword = OPRF.Client.finalize(evaluatedElement, blind);
            
            // Open the envelope
            Envelope.Credentials credentials = Envelope.open(randomizedPassword, envelope);
            
            // Derive session key
            byte[] sessionKey = CryptoUtils.hkdf(
                null,
                CryptoUtils.concat(randomizedPassword, credentials.getClientPrivateKey()),
                "SessionKey".getBytes(StandardCharsets.UTF_8),
                32
            );
            
            return new AuthenticationResult(true, sessionKey, credentials.getClientPrivateKey());
            
        } catch (Exception e) {
            return new AuthenticationResult(false, null, null);
        }
    }
    
    /**
     * Registration request sent from client to server
     */
    public static class RegistrationRequest {
        private final byte[] blindedElement;
        private final byte[] blind; // Kept locally, not sent to server
        
        public RegistrationRequest(byte[] blindedElement, byte[] blind) {
            this.blindedElement = blindedElement;
            this.blind = blind;
        }
        
        public byte[] getBlindedElement() {
            return Arrays.copyOf(blindedElement, blindedElement.length);
        }
        
        public byte[] getBlind() {
            return Arrays.copyOf(blind, blind.length);
        }
        
        public String toBase64() {
            return Base64.getEncoder().encodeToString(blindedElement);
        }
    }
    
    /**
     * Registration record sent from client to server for storage
     */
    public static class RegistrationRecord {
        private final byte[] clientPublicKey;
        private final byte[] envelope;
        
        public RegistrationRecord(byte[] clientPublicKey, byte[] envelope) {
            this.clientPublicKey = clientPublicKey;
            this.envelope = envelope;
        }
        
        public byte[] getClientPublicKey() {
            return Arrays.copyOf(clientPublicKey, clientPublicKey.length);
        }
        
        public byte[] getEnvelope() {
            return Arrays.copyOf(envelope, envelope.length);
        }
        
        public String toJson() {
            return String.format("{\"clientPublicKey\":\"%s\",\"envelope\":\"%s\"}",
                Base64.getEncoder().encodeToString(clientPublicKey),
                Base64.getEncoder().encodeToString(envelope));
        }
    }
    
    /**
     * Authentication request sent from client to server
     */
    public static class AuthenticationRequest {
        private final byte[] blindedElement;
        private final byte[] blind; // Kept locally, not sent to server
        
        public AuthenticationRequest(byte[] blindedElement, byte[] blind) {
            this.blindedElement = blindedElement;
            this.blind = blind;
        }
        
        public byte[] getBlindedElement() {
            return Arrays.copyOf(blindedElement, blindedElement.length);
        }
        
        public byte[] getBlind() {
            return Arrays.copyOf(blind, blind.length);
        }
        
        public String toBase64() {
            return Base64.getEncoder().encodeToString(blindedElement);
        }
    }
    
    /**
     * Authentication result
     */
    public static class AuthenticationResult {
        private final boolean success;
        private final byte[] sessionKey;
        private final byte[] clientPrivateKey;
        
        public AuthenticationResult(boolean success, byte[] sessionKey, byte[] clientPrivateKey) {
            this.success = success;
            this.sessionKey = sessionKey;
            this.clientPrivateKey = clientPrivateKey;
        }
        
        public boolean isSuccess() {
            return success;
        }
        
        public byte[] getSessionKey() {
            return sessionKey != null ? Arrays.copyOf(sessionKey, sessionKey.length) : null;
        }
        
        public byte[] getClientPrivateKey() {
            return clientPrivateKey != null ? Arrays.copyOf(clientPrivateKey, clientPrivateKey.length) : null;
        }
    }
}
