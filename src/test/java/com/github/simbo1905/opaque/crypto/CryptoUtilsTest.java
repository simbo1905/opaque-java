package com.github.simbo1905.opaque.crypto;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class CryptoUtilsTest {
    
    @Test
    void testSha256() {
        byte[] data = "Hello, World!".getBytes();
        byte[] hash = CryptoUtils.sha256(data);
        assertNotNull(hash);
        assertEquals(32, hash.length);
    }
    
    @Test
    void testSha256Deterministic() {
        byte[] data = "test data".getBytes();
        byte[] hash1 = CryptoUtils.sha256(data);
        byte[] hash2 = CryptoUtils.sha256(data);
        assertArrayEquals(hash1, hash2);
    }
    
    @Test
    void testHmacSha256() {
        byte[] key = "secret key".getBytes();
        byte[] data = "message".getBytes();
        byte[] hmac = CryptoUtils.hmacSha256(key, data);
        assertNotNull(hmac);
        assertEquals(32, hmac.length);
    }
    
    @Test
    void testHmacSha256Deterministic() {
        byte[] key = "key".getBytes();
        byte[] data = "data".getBytes();
        byte[] hmac1 = CryptoUtils.hmacSha256(key, data);
        byte[] hmac2 = CryptoUtils.hmacSha256(key, data);
        assertArrayEquals(hmac1, hmac2);
    }
    
    @Test
    void testHkdf() {
        byte[] ikm = "input key material".getBytes();
        byte[] info = "context info".getBytes();
        byte[] derived = CryptoUtils.hkdf(null, ikm, info, 32);
        assertNotNull(derived);
        assertEquals(32, derived.length);
    }
    
    @Test
    void testXor() {
        byte[] a = {0x01, 0x02, 0x03};
        byte[] b = {0x04, 0x05, 0x06};
        byte[] result = CryptoUtils.xor(a, b);
        assertArrayEquals(new byte[]{0x05, 0x07, 0x05}, result);
    }
    
    @Test
    void testXorDifferentLengthThrows() {
        byte[] a = {0x01, 0x02};
        byte[] b = {0x03, 0x04, 0x05};
        assertThrows(IllegalArgumentException.class, () -> CryptoUtils.xor(a, b));
    }
    
    @Test
    void testConcat() {
        byte[] a = {0x01, 0x02};
        byte[] b = {0x03, 0x04};
        byte[] c = {0x05};
        byte[] result = CryptoUtils.concat(a, b, c);
        assertArrayEquals(new byte[]{0x01, 0x02, 0x03, 0x04, 0x05}, result);
    }
    
    @Test
    void testRandomBytes() {
        byte[] random1 = CryptoUtils.randomBytes(32);
        byte[] random2 = CryptoUtils.randomBytes(32);
        
        assertNotNull(random1);
        assertNotNull(random2);
        assertEquals(32, random1.length);
        assertEquals(32, random2.length);
        
        // Random bytes should be different
        assertFalse(java.util.Arrays.equals(random1, random2));
    }
    
    @Test
    void testBytesToHex() {
        byte[] bytes = {0x01, 0x23, (byte)0xAB, (byte)0xFF};
        String hex = CryptoUtils.bytesToHex(bytes);
        assertEquals("0123abff", hex);
    }
    
    @Test
    void testHexToBytes() {
        String hex = "0123abff";
        byte[] bytes = CryptoUtils.hexToBytes(hex);
        assertArrayEquals(new byte[]{0x01, 0x23, (byte)0xAB, (byte)0xFF}, bytes);
    }
    
    @Test
    void testHexRoundTrip() {
        byte[] original = {0x12, 0x34, 0x56, 0x78, (byte)0x9A, (byte)0xBC, (byte)0xDE, (byte)0xF0};
        String hex = CryptoUtils.bytesToHex(original);
        byte[] decoded = CryptoUtils.hexToBytes(hex);
        assertArrayEquals(original, decoded);
    }
}
