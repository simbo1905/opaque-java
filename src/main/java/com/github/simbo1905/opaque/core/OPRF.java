package com.github.simbo1905.opaque.core;

import com.github.simbo1905.opaque.crypto.CryptoUtils;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * OPRF (Oblivious Pseudorandom Function) implementation.
 * Simplified version using HMAC for the demo.
 */
public class OPRF {
    
    private static final int OPRF_SEED_LENGTH = 32;
    
    /**
     * OPRF evaluation on server side
     */
    public static class Server {
        private final byte[] privateKey;
        
        public Server(byte[] privateKey) {
            if (privateKey == null || privateKey.length != OPRF_SEED_LENGTH) {
                throw new IllegalArgumentException("Private key must be " + OPRF_SEED_LENGTH + " bytes");
            }
            this.privateKey = Arrays.copyOf(privateKey, privateKey.length);
        }
        
        public static Server generateKey() {
            return new Server(CryptoUtils.randomBytes(OPRF_SEED_LENGTH));
        }
        
        /**
         * Evaluate the OPRF: output = HMAC(privateKey, input)
         */
        public byte[] evaluate(byte[] input) {
            return CryptoUtils.hmacSha256(privateKey, input);
        }
        
        public byte[] getPrivateKey() {
            return Arrays.copyOf(privateKey, privateKey.length);
        }
    }
    
    /**
     * OPRF client side
     */
    public static class Client {
        
        /**
         * Blind the input (in full OPAQUE, this would use EC blinding)
         * For this simplified version, we'll just hash it with a random blind
         */
        public static BlindedElement blind(byte[] input, byte[] blind) {
            if (blind == null || blind.length != OPRF_SEED_LENGTH) {
                throw new IllegalArgumentException("Blind must be " + OPRF_SEED_LENGTH + " bytes");
            }
            
            // Simplified blinding: blind_input = HMAC(blind, input)
            byte[] blindedInput = CryptoUtils.hmacSha256(blind, input);
            return new BlindedElement(blindedInput, blind);
        }
        
        public static BlindedElement blind(byte[] input) {
            // Use deterministic blind derived from input for consistency
            // This ensures the same input always gets the same blind
            byte[] blind = CryptoUtils.sha256(input);
            return blind(input, blind);
        }
        
        /**
         * Finalize the OPRF output after receiving server evaluation
         */
        public static byte[] finalize(byte[] evaluatedElement, byte[] blind) {
            // In full OPAQUE, we'd unblind here
            // For simplified version, we combine the evaluated element with the blind
            byte[] combined = CryptoUtils.concat(evaluatedElement, blind);
            return CryptoUtils.sha256(combined);
        }
    }
    
    /**
     * Blinded element with its blind factor
     */
    public static class BlindedElement {
        private final byte[] element;
        private final byte[] blind;
        
        public BlindedElement(byte[] element, byte[] blind) {
            this.element = element;
            this.blind = blind;
        }
        
        public byte[] getElement() {
            return Arrays.copyOf(element, element.length);
        }
        
        public byte[] getBlind() {
            return Arrays.copyOf(blind, blind.length);
        }
    }
}
