package com.github.simbo1905.opaque.core;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class OpaqueIntegrationTest {
    
    @Test
    void testCompleteRegistrationAndAuthenticationFlow() {
        // Setup
        String username = "testuser";
        String password = "SecurePassword123!";
        
        // Create server
        OpaqueServer server = new OpaqueServer();
        
        // === REGISTRATION FLOW ===
        
        // Step 1: Client starts registration
        OpaqueClient.RegistrationRequest regRequest = 
            OpaqueClient.startRegistration(password);
        
        assertNotNull(regRequest);
        assertNotNull(regRequest.getBlindedElement());
        assertNotNull(regRequest.getBlind());
        
        // Step 2: Server processes registration request
        OpaqueServer.RegistrationResponse regResponse = 
            server.processRegistrationRequest(regRequest.getBlindedElement());
        
        assertNotNull(regResponse);
        assertNotNull(regResponse.getEvaluatedElement());
        assertNotNull(regResponse.getServerPublicKey());
        
        // Step 3: Client finishes registration
        OpaqueClient.RegistrationRecord regRecord = 
            OpaqueClient.finishRegistration(
                password,
                regRequest.getBlind(),
                regResponse.getEvaluatedElement(),
                regResponse.getServerPublicKey()
            );
        
        assertNotNull(regRecord);
        assertNotNull(regRecord.getClientPublicKey());
        assertNotNull(regRecord.getEnvelope());
        
        // Step 4: Server stores user record
        server.storeUserRecord(username, regRecord.getClientPublicKey(), regRecord.getEnvelope());
        
        // Verify user was stored
        assertTrue(server.verifyAuthentication(username));
        
        // === AUTHENTICATION FLOW ===
        
        // Step 1: Client starts authentication
        OpaqueClient.AuthenticationRequest authRequest = 
            OpaqueClient.startAuthentication(password);
        
        assertNotNull(authRequest);
        assertNotNull(authRequest.getBlindedElement());
        
        // Step 2: Server processes authentication request
        OpaqueServer.AuthenticationResponse authResponse = 
            server.processAuthenticationRequest(username, authRequest.getBlindedElement());
        
        assertNotNull(authResponse);
        assertTrue(authResponse.isUserExists());
        assertNotNull(authResponse.getEvaluatedElement());
        assertNotNull(authResponse.getEnvelope());
        
        // Step 3: Client finishes authentication
        OpaqueClient.AuthenticationResult authResult = 
            OpaqueClient.finishAuthentication(
                password,
                authRequest.getBlind(),
                authResponse.getEvaluatedElement(),
                authResponse.getEnvelope()
            );
        
        assertNotNull(authResult);
        assertTrue(authResult.isSuccess(), "Authentication should succeed with correct password");
        assertNotNull(authResult.getSessionKey());
        assertNotNull(authResult.getClientPrivateKey());
    }
    
    @Test
    void testAuthenticationFailsWithWrongPassword() {
        // Setup
        String username = "testuser2";
        String correctPassword = "CorrectPassword123!";
        String wrongPassword = "WrongPassword456!";
        
        // Create server and register user
        OpaqueServer server = new OpaqueServer();
        
        // Registration with correct password
        OpaqueClient.RegistrationRequest regRequest = 
            OpaqueClient.startRegistration(correctPassword);
        
        OpaqueServer.RegistrationResponse regResponse = 
            server.processRegistrationRequest(regRequest.getBlindedElement());
        
        OpaqueClient.RegistrationRecord regRecord = 
            OpaqueClient.finishRegistration(
                correctPassword,
                regRequest.getBlind(),
                regResponse.getEvaluatedElement(),
                regResponse.getServerPublicKey()
            );
        
        server.storeUserRecord(username, regRecord.getClientPublicKey(), regRecord.getEnvelope());
        
        // Try to authenticate with wrong password
        OpaqueClient.AuthenticationRequest authRequest = 
            OpaqueClient.startAuthentication(wrongPassword);
        
        OpaqueServer.AuthenticationResponse authResponse = 
            server.processAuthenticationRequest(username, authRequest.getBlindedElement());
        
        OpaqueClient.AuthenticationResult authResult = 
            OpaqueClient.finishAuthentication(
                wrongPassword,
                authRequest.getBlind(),
                authResponse.getEvaluatedElement(),
                authResponse.getEnvelope()
            );
        
        assertFalse(authResult.isSuccess(), "Authentication should fail with wrong password");
        assertNull(authResult.getSessionKey());
    }
    
    @Test
    void testAuthenticationFailsForNonExistentUser() {
        OpaqueServer server = new OpaqueServer();
        
        String password = "SomePassword123!";
        OpaqueClient.AuthenticationRequest authRequest = 
            OpaqueClient.startAuthentication(password);
        
        OpaqueServer.AuthenticationResponse authResponse = 
            server.processAuthenticationRequest("nonexistent", authRequest.getBlindedElement());
        
        assertFalse(authResponse.isUserExists());
        assertNull(authResponse.getEvaluatedElement());
        assertNull(authResponse.getEnvelope());
    }
    
    @Test
    void testMultipleUsers() {
        OpaqueServer server = new OpaqueServer();
        
        // Register multiple users
        String[] usernames = {"alice", "bob", "charlie"};
        String[] passwords = {"AlicePass123!", "BobPass456!", "CharliePass789!"};
        
        for (int i = 0; i < usernames.length; i++) {
            OpaqueClient.RegistrationRequest regRequest = 
                OpaqueClient.startRegistration(passwords[i]);
            
            OpaqueServer.RegistrationResponse regResponse = 
                server.processRegistrationRequest(regRequest.getBlindedElement());
            
            OpaqueClient.RegistrationRecord regRecord = 
                OpaqueClient.finishRegistration(
                    passwords[i],
                    regRequest.getBlind(),
                    regResponse.getEvaluatedElement(),
                    regResponse.getServerPublicKey()
                );
            
            server.storeUserRecord(usernames[i], regRecord.getClientPublicKey(), regRecord.getEnvelope());
        }
        
        // Verify all users can authenticate
        for (int i = 0; i < usernames.length; i++) {
            OpaqueClient.AuthenticationRequest authRequest = 
                OpaqueClient.startAuthentication(passwords[i]);
            
            OpaqueServer.AuthenticationResponse authResponse = 
                server.processAuthenticationRequest(usernames[i], authRequest.getBlindedElement());
            
            OpaqueClient.AuthenticationResult authResult = 
                OpaqueClient.finishAuthentication(
                    passwords[i],
                    authRequest.getBlind(),
                    authResponse.getEvaluatedElement(),
                    authResponse.getEnvelope()
                );
            
            assertTrue(authResult.isSuccess(), 
                "User " + usernames[i] + " should authenticate successfully");
        }
    }
}
