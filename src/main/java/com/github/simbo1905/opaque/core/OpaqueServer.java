package com.github.simbo1905.opaque.core;

import com.github.simbo1905.opaque.crypto.CryptoUtils;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * OPAQUE Server implementation for registration and authentication.
 */
public class OpaqueServer {
    
    private final OPRF.Server oprfServer;
    private final byte[] serverPrivateKey;
    private final byte[] serverPublicKey;
    private final Map<String, UserRecord> userDatabase;
    
    public OpaqueServer() {
        // Initialize OPRF server with random key
        this.oprfServer = OPRF.Server.generateKey();
        
        // Generate server key pair (simplified)
        this.serverPrivateKey = CryptoUtils.randomBytes(32);
        this.serverPublicKey = CryptoUtils.sha256(serverPrivateKey);
        
        // Initialize user database
        this.userDatabase = new HashMap<>();
    }
    
    /**
     * Process registration request from client
     * Returns evaluated element and server public key
     */
    public RegistrationResponse processRegistrationRequest(byte[] blindedElement) {
        // Evaluate OPRF on the blinded element
        byte[] evaluatedElement = oprfServer.evaluate(blindedElement);
        
        return new RegistrationResponse(evaluatedElement, serverPublicKey);
    }
    
    /**
     * Store user registration record
     */
    public void storeUserRecord(String username, byte[] clientPublicKey, byte[] envelope) {
        UserRecord record = new UserRecord(username, clientPublicKey, envelope);
        userDatabase.put(username, record);
    }
    
    /**
     * Process authentication request from client
     * Returns evaluated element and envelope if user exists
     */
    public AuthenticationResponse processAuthenticationRequest(String username, byte[] blindedElement) {
        // Check if user exists
        UserRecord record = userDatabase.get(username);
        if (record == null) {
            return new AuthenticationResponse(null, null, false);
        }
        
        // Evaluate OPRF on the blinded element
        byte[] evaluatedElement = oprfServer.evaluate(blindedElement);
        
        return new AuthenticationResponse(evaluatedElement, record.getEnvelope(), true);
    }
    
    /**
     * Verify authentication (optional additional check)
     */
    public boolean verifyAuthentication(String username) {
        return userDatabase.containsKey(username);
    }
    
    /**
     * Get user record
     */
    public UserRecord getUserRecord(String username) {
        return userDatabase.get(username);
    }
    
    /**
     * Get all registered usernames (for demo purposes)
     */
    public String[] getRegisteredUsers() {
        return userDatabase.keySet().toArray(new String[0]);
    }
    
    public byte[] getServerPublicKey() {
        return Arrays.copyOf(serverPublicKey, serverPublicKey.length);
    }
    
    /**
     * User record stored on server
     */
    public static class UserRecord {
        private final String username;
        private final byte[] clientPublicKey;
        private final byte[] envelope;
        
        public UserRecord(String username, byte[] clientPublicKey, byte[] envelope) {
            this.username = username;
            this.clientPublicKey = clientPublicKey;
            this.envelope = envelope;
        }
        
        public String getUsername() {
            return username;
        }
        
        public byte[] getClientPublicKey() {
            return Arrays.copyOf(clientPublicKey, clientPublicKey.length);
        }
        
        public byte[] getEnvelope() {
            return Arrays.copyOf(envelope, envelope.length);
        }
        
        public String toJson() {
            return String.format("{\"username\":\"%s\",\"clientPublicKey\":\"%s\",\"envelope\":\"%s\"}",
                username,
                Base64.getEncoder().encodeToString(clientPublicKey),
                Base64.getEncoder().encodeToString(envelope));
        }
    }
    
    /**
     * Registration response sent from server to client
     */
    public static class RegistrationResponse {
        private final byte[] evaluatedElement;
        private final byte[] serverPublicKey;
        
        public RegistrationResponse(byte[] evaluatedElement, byte[] serverPublicKey) {
            this.evaluatedElement = evaluatedElement;
            this.serverPublicKey = serverPublicKey;
        }
        
        public byte[] getEvaluatedElement() {
            return Arrays.copyOf(evaluatedElement, evaluatedElement.length);
        }
        
        public byte[] getServerPublicKey() {
            return Arrays.copyOf(serverPublicKey, serverPublicKey.length);
        }
        
        public String toJson() {
            return String.format("{\"evaluatedElement\":\"%s\",\"serverPublicKey\":\"%s\"}",
                Base64.getEncoder().encodeToString(evaluatedElement),
                Base64.getEncoder().encodeToString(serverPublicKey));
        }
    }
    
    /**
     * Authentication response sent from server to client
     */
    public static class AuthenticationResponse {
        private final byte[] evaluatedElement;
        private final byte[] envelope;
        private final boolean userExists;
        
        public AuthenticationResponse(byte[] evaluatedElement, byte[] envelope, boolean userExists) {
            this.evaluatedElement = evaluatedElement;
            this.envelope = envelope;
            this.userExists = userExists;
        }
        
        public byte[] getEvaluatedElement() {
            return evaluatedElement != null ? Arrays.copyOf(evaluatedElement, evaluatedElement.length) : null;
        }
        
        public byte[] getEnvelope() {
            return envelope != null ? Arrays.copyOf(envelope, envelope.length) : null;
        }
        
        public boolean isUserExists() {
            return userExists;
        }
        
        public String toJson() {
            if (!userExists) {
                return "{\"error\":\"User not found\"}";
            }
            return String.format("{\"evaluatedElement\":\"%s\",\"envelope\":\"%s\"}",
                Base64.getEncoder().encodeToString(evaluatedElement),
                Base64.getEncoder().encodeToString(envelope));
        }
    }
}
