package com.github.simbo1905.opaque.core;

import com.github.simbo1905.opaque.crypto.CryptoUtils;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Envelope encryption/decryption for OPAQUE protocol.
 * The envelope protects the client's credentials.
 */
public class Envelope {
    
    private static final int NONCE_LENGTH = 12; // GCM nonce
    private static final int TAG_LENGTH = 128; // GCM tag in bits
    private static final int KEY_LENGTH = 32; // 256-bit key
    
    /**
     * Create an envelope containing the client private key and server public key
     */
    public static byte[] create(byte[] randomizedPassword, byte[] clientPrivateKey, byte[] serverPublicKey) {
        try {
            // Derive encryption key from randomized password
            byte[] encryptionKey = deriveKey(randomizedPassword, "EnvelopeKey");
            
            // Combine the credentials to encrypt
            byte[] plaintext = CryptoUtils.concat(clientPrivateKey, serverPublicKey);
            
            // Generate random nonce
            byte[] nonce = CryptoUtils.randomBytes(NONCE_LENGTH);
            
            // Encrypt using AES-GCM
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            SecretKeySpec keySpec = new SecretKeySpec(encryptionKey, "AES");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(TAG_LENGTH, nonce);
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);
            
            byte[] ciphertext = cipher.doFinal(plaintext);
            
            // Return nonce || ciphertext (which includes the GCM tag)
            return CryptoUtils.concat(nonce, ciphertext);
            
        } catch (Exception e) {
            throw new RuntimeException("Failed to create envelope", e);
        }
    }
    
    /**
     * Open an envelope and extract the credentials
     */
    public static Credentials open(byte[] randomizedPassword, byte[] envelope) {
        try {
            // Derive encryption key from randomized password
            byte[] encryptionKey = deriveKey(randomizedPassword, "EnvelopeKey");
            
            // Extract nonce and ciphertext
            byte[] nonce = Arrays.copyOfRange(envelope, 0, NONCE_LENGTH);
            byte[] ciphertext = Arrays.copyOfRange(envelope, NONCE_LENGTH, envelope.length);
            
            // Decrypt using AES-GCM
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            SecretKeySpec keySpec = new SecretKeySpec(encryptionKey, "AES");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(TAG_LENGTH, nonce);
            cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);
            
            byte[] plaintext = cipher.doFinal(ciphertext);
            
            // Split into client private key and server public key
            int keyLen = plaintext.length / 2;
            byte[] clientPrivateKey = Arrays.copyOfRange(plaintext, 0, keyLen);
            byte[] serverPublicKey = Arrays.copyOfRange(plaintext, keyLen, plaintext.length);
            
            return new Credentials(clientPrivateKey, serverPublicKey);
            
        } catch (Exception e) {
            throw new RuntimeException("Failed to open envelope", e);
        }
    }
    
    /**
     * Derive a key from the randomized password
     */
    private static byte[] deriveKey(byte[] randomizedPassword, String context) {
        byte[] info = context.getBytes(StandardCharsets.UTF_8);
        return CryptoUtils.hkdf(null, randomizedPassword, info, KEY_LENGTH);
    }
    
    /**
     * Credentials contained in an envelope
     */
    public static class Credentials {
        private final byte[] clientPrivateKey;
        private final byte[] serverPublicKey;
        
        public Credentials(byte[] clientPrivateKey, byte[] serverPublicKey) {
            this.clientPrivateKey = clientPrivateKey;
            this.serverPublicKey = serverPublicKey;
        }
        
        public byte[] getClientPrivateKey() {
            return Arrays.copyOf(clientPrivateKey, clientPrivateKey.length);
        }
        
        public byte[] getServerPublicKey() {
            return Arrays.copyOf(serverPublicKey, serverPublicKey.length);
        }
    }
}
