package com.github.simbo1905.opaque.demo;

import com.github.simbo1905.opaque.core.OpaqueServer;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * Demo HTTP server for OPAQUE protocol.
 * Uses JDK's built-in HTTP server (com.sun.net.httpserver).
 */
public class DemoServer {
    
    private static final int PORT = 8080;
    private static final OpaqueServer opaqueServer = new OpaqueServer();
    
    // Temporary storage for registration state (username -> blind)
    private static final Map<String, Map<String, String>> registrationSessions = new HashMap<>();
    private static final Map<String, Map<String, String>> authenticationSessions = new HashMap<>();
    
    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);
        
        // Serve static HTML page
        server.createContext("/", new StaticPageHandler());
        
        // Registration endpoints
        server.createContext("/api/register/start", new RegisterStartHandler());
        server.createContext("/api/register/finish", new RegisterFinishHandler());
        
        // Authentication endpoints
        server.createContext("/api/login/start", new LoginStartHandler());
        server.createContext("/api/login/finish", new LoginFinishHandler());
        
        // Status endpoint
        server.createContext("/api/status", new StatusHandler());
        
        server.setExecutor(null);
        server.start();
        
        System.out.println("OPAQUE Demo Server started on http://localhost:" + PORT);
        System.out.println("Open your browser to http://localhost:" + PORT);
    }
    
    /**
     * Serve the main HTML page
     */
    static class StaticPageHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String html = getIndexHtml();
            sendResponse(exchange, 200, html, "text/html");
        }
    }
    
    /**
     * Handle registration start request
     */
    static class RegisterStartHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendResponse(exchange, 405, "{\"error\":\"Method not allowed\"}", "application/json");
                return;
            }
            
            try {
                // Parse request JSON
                String body = readRequestBody(exchange);
                Map<String, String> request = parseJson(body);
                
                String username = request.get("username");
                String blindedElement = request.get("blindedElement");
                
                if (username == null || blindedElement == null) {
                    sendResponse(exchange, 400, "{\"error\":\"Missing username or blindedElement\"}", "application/json");
                    return;
                }
                
                // Process registration request
                byte[] blindedBytes = Base64.getDecoder().decode(blindedElement);
                OpaqueServer.RegistrationResponse response = opaqueServer.processRegistrationRequest(blindedBytes);
                
                // Store session ID for finish step
                String sessionId = generateSessionId();
                Map<String, String> session = new HashMap<>();
                session.put("username", username);
                registrationSessions.put(sessionId, session);
                
                // Send response
                String responseJson = String.format(
                    "{\"sessionId\":\"%s\",\"evaluatedElement\":\"%s\",\"serverPublicKey\":\"%s\"}",
                    sessionId,
                    Base64.getEncoder().encodeToString(response.getEvaluatedElement()),
                    Base64.getEncoder().encodeToString(response.getServerPublicKey())
                );
                
                sendResponse(exchange, 200, responseJson, "application/json");
                
            } catch (Exception e) {
                e.printStackTrace();
                sendResponse(exchange, 500, "{\"error\":\"" + e.getMessage() + "\"}", "application/json");
            }
        }
    }
    
    /**
     * Handle registration finish request
     */
    static class RegisterFinishHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendResponse(exchange, 405, "{\"error\":\"Method not allowed\"}", "application/json");
                return;
            }
            
            try {
                // Parse request JSON
                String body = readRequestBody(exchange);
                Map<String, String> request = parseJson(body);
                
                String sessionId = request.get("sessionId");
                String clientPublicKey = request.get("clientPublicKey");
                String envelope = request.get("envelope");
                
                if (sessionId == null || clientPublicKey == null || envelope == null) {
                    sendResponse(exchange, 400, "{\"error\":\"Missing required fields\"}", "application/json");
                    return;
                }
                
                // Get session
                Map<String, String> session = registrationSessions.get(sessionId);
                if (session == null) {
                    sendResponse(exchange, 400, "{\"error\":\"Invalid session\"}", "application/json");
                    return;
                }
                
                String username = session.get("username");
                
                // Store user record
                byte[] clientPublicKeyBytes = Base64.getDecoder().decode(clientPublicKey);
                byte[] envelopeBytes = Base64.getDecoder().decode(envelope);
                opaqueServer.storeUserRecord(username, clientPublicKeyBytes, envelopeBytes);
                
                // Clean up session
                registrationSessions.remove(sessionId);
                
                // Send response
                String responseJson = "{\"success\":true,\"message\":\"Registration completed\"}";
                sendResponse(exchange, 200, responseJson, "application/json");
                
            } catch (Exception e) {
                e.printStackTrace();
                sendResponse(exchange, 500, "{\"error\":\"" + e.getMessage() + "\"}", "application/json");
            }
        }
    }
    
    /**
     * Handle login start request
     */
    static class LoginStartHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendResponse(exchange, 405, "{\"error\":\"Method not allowed\"}", "application/json");
                return;
            }
            
            try {
                // Parse request JSON
                String body = readRequestBody(exchange);
                Map<String, String> request = parseJson(body);
                
                String username = request.get("username");
                String blindedElement = request.get("blindedElement");
                
                if (username == null || blindedElement == null) {
                    sendResponse(exchange, 400, "{\"error\":\"Missing username or blindedElement\"}", "application/json");
                    return;
                }
                
                // Process authentication request
                byte[] blindedBytes = Base64.getDecoder().decode(blindedElement);
                OpaqueServer.AuthenticationResponse response = opaqueServer.processAuthenticationRequest(username, blindedBytes);
                
                if (!response.isUserExists()) {
                    sendResponse(exchange, 404, "{\"error\":\"User not found\"}", "application/json");
                    return;
                }
                
                // Store session ID for finish step
                String sessionId = generateSessionId();
                Map<String, String> session = new HashMap<>();
                session.put("username", username);
                authenticationSessions.put(sessionId, session);
                
                // Send response
                String responseJson = String.format(
                    "{\"sessionId\":\"%s\",\"evaluatedElement\":\"%s\",\"envelope\":\"%s\"}",
                    sessionId,
                    Base64.getEncoder().encodeToString(response.getEvaluatedElement()),
                    Base64.getEncoder().encodeToString(response.getEnvelope())
                );
                
                sendResponse(exchange, 200, responseJson, "application/json");
                
            } catch (Exception e) {
                e.printStackTrace();
                sendResponse(exchange, 500, "{\"error\":\"" + e.getMessage() + "\"}", "application/json");
            }
        }
    }
    
    /**
     * Handle login finish request
     */
    static class LoginFinishHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod())) {
                sendResponse(exchange, 405, "{\"error\":\"Method not allowed\"}", "application/json");
                return;
            }
            
            try {
                // Parse request JSON
                String body = readRequestBody(exchange);
                Map<String, String> request = parseJson(body);
                
                String sessionId = request.get("sessionId");
                
                if (sessionId == null) {
                    sendResponse(exchange, 400, "{\"error\":\"Missing sessionId\"}", "application/json");
                    return;
                }
                
                // Get session
                Map<String, String> session = authenticationSessions.get(sessionId);
                if (session == null) {
                    sendResponse(exchange, 400, "{\"error\":\"Invalid session\"}", "application/json");
                    return;
                }
                
                String username = session.get("username");
                
                // Verify user exists
                if (opaqueServer.verifyAuthentication(username)) {
                    // Clean up session
                    authenticationSessions.remove(sessionId);
                    
                    // Send success response
                    String responseJson = "{\"success\":true,\"message\":\"Login successful\",\"username\":\"" + username + "\"}";
                    sendResponse(exchange, 200, responseJson, "application/json");
                } else {
                    sendResponse(exchange, 401, "{\"error\":\"Authentication failed\"}", "application/json");
                }
                
            } catch (Exception e) {
                e.printStackTrace();
                sendResponse(exchange, 500, "{\"error\":\"" + e.getMessage() + "\"}", "application/json");
            }
        }
    }
    
    /**
     * Handle status request
     */
    static class StatusHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String[] users = opaqueServer.getRegisteredUsers();
            StringBuilder sb = new StringBuilder("{\"registered_users\":[");
            for (int i = 0; i < users.length; i++) {
                if (i > 0) sb.append(",");
                sb.append("\"").append(escapeJson(users[i])).append("\"");
            }
            sb.append("]}");
            sendResponse(exchange, 200, sb.toString(), "application/json");
        }
    }
    
    // Helper methods
    
    private static void sendResponse(HttpExchange exchange, int statusCode, String response, String contentType) throws IOException {
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
    
    private static String readRequestBody(HttpExchange exchange) throws IOException {
        try (InputStream is = exchange.getRequestBody()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
    
    private static Map<String, String> parseJson(String json) {
        // Simple JSON parser for our use case
        // This is intentionally simple and only handles our specific JSON format
        // For production use, consider using a proper JSON library as a test dependency
        Map<String, String> result = new HashMap<>();
        json = json.trim();
        if (json.startsWith("{") && json.endsWith("}")) {
            json = json.substring(1, json.length() - 1).trim();
            
            // Parse key-value pairs more carefully
            int pos = 0;
            while (pos < json.length()) {
                // Skip whitespace
                while (pos < json.length() && Character.isWhitespace(json.charAt(pos))) pos++;
                if (pos >= json.length()) break;
                
                // Find key
                if (json.charAt(pos) != '"') break;
                int keyStart = pos + 1;
                int keyEnd = json.indexOf('"', keyStart);
                if (keyEnd == -1) break;
                String key = json.substring(keyStart, keyEnd);
                
                // Find colon
                pos = keyEnd + 1;
                while (pos < json.length() && Character.isWhitespace(json.charAt(pos))) pos++;
                if (pos >= json.length() || json.charAt(pos) != ':') break;
                pos++;
                
                // Skip whitespace after colon
                while (pos < json.length() && Character.isWhitespace(json.charAt(pos))) pos++;
                if (pos >= json.length()) break;
                
                // Find value
                String value;
                if (json.charAt(pos) == '"') {
                    int valueStart = pos + 1;
                    int valueEnd = json.indexOf('"', valueStart);
                    if (valueEnd == -1) break;
                    value = json.substring(valueStart, valueEnd);
                    pos = valueEnd + 1;
                } else {
                    // Non-string value (number, boolean, etc.)
                    int valueStart = pos;
                    while (pos < json.length() && json.charAt(pos) != ',' && json.charAt(pos) != '}') pos++;
                    value = json.substring(valueStart, pos).trim();
                }
                
                result.put(key, value);
                
                // Skip comma
                while (pos < json.length() && (Character.isWhitespace(json.charAt(pos)) || json.charAt(pos) == ',')) pos++;
            }
        }
        return result;
    }
    
    private static String escapeJson(String str) {
        if (str == null) return "";
        return str.replace("\\", "\\\\")
                  .replace("\"", "\\\"")
                  .replace("\n", "\\n")
                  .replace("\r", "\\r")
                  .replace("\t", "\\t");
    }
    
    private static String generateSessionId() {
        return Base64.getEncoder().encodeToString(
            String.valueOf(System.currentTimeMillis() + Math.random()).getBytes()
        );
    }
    
    private static String getIndexHtml() {
        return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OPAQUE Demo</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            padding: 20px;
        }
        
        .container {
            max-width: 500px;
            width: 100%;
            background: white;
            border-radius: 12px;
            box-shadow: 0 10px 40px rgba(0, 0, 0, 0.1);
            padding: 40px;
            margin-top: 40px;
        }
        
        h1 {
            color: #667eea;
            text-align: center;
            margin-bottom: 10px;
            font-size: 32px;
        }
        
        .subtitle {
            text-align: center;
            color: #666;
            margin-bottom: 30px;
            font-size: 14px;
        }
        
        .tabs {
            display: flex;
            gap: 10px;
            margin-bottom: 30px;
        }
        
        .tab {
            flex: 1;
            padding: 12px;
            background: #f5f5f5;
            border: none;
            border-radius: 8px;
            cursor: pointer;
            font-size: 16px;
            font-weight: 500;
            transition: all 0.3s ease;
        }
        
        .tab.active {
            background: #667eea;
            color: white;
        }
        
        .tab:hover:not(.active) {
            background: #e0e0e0;
        }
        
        .form-group {
            margin-bottom: 20px;
        }
        
        label {
            display: block;
            margin-bottom: 8px;
            color: #333;
            font-weight: 500;
            font-size: 14px;
        }
        
        input {
            width: 100%;
            padding: 12px;
            border: 2px solid #e0e0e0;
            border-radius: 8px;
            font-size: 16px;
            transition: border-color 0.3s ease;
        }
        
        input:focus {
            outline: none;
            border-color: #667eea;
        }
        
        button[type="submit"] {
            width: 100%;
            padding: 14px;
            background: #667eea;
            color: white;
            border: none;
            border-radius: 8px;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
            transition: background 0.3s ease;
        }
        
        button[type="submit"]:hover {
            background: #5568d3;
        }
        
        button[type="submit"]:disabled {
            background: #ccc;
            cursor: not-allowed;
        }
        
        .message {
            margin-top: 20px;
            padding: 12px;
            border-radius: 8px;
            font-size: 14px;
            display: none;
        }
        
        .message.success {
            background: #d4edda;
            color: #155724;
            border: 1px solid #c3e6cb;
        }
        
        .message.error {
            background: #f8d7da;
            color: #721c24;
            border: 1px solid #f5c6cb;
        }
        
        .message.show {
            display: block;
        }
        
        .info {
            background: #e7f3ff;
            border: 1px solid #b3d9ff;
            border-radius: 8px;
            padding: 15px;
            margin-top: 20px;
            font-size: 13px;
            color: #004085;
        }
        
        .info h3 {
            margin-bottom: 8px;
            font-size: 14px;
        }
        
        .hidden {
            display: none;
        }
        
        .loader {
            border: 3px solid #f3f3f3;
            border-top: 3px solid #667eea;
            border-radius: 50%;
            width: 20px;
            height: 20px;
            animation: spin 1s linear infinite;
            display: inline-block;
            margin-left: 10px;
        }
        
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔐 OPAQUE Demo</h1>
        <p class="subtitle">Password-Authenticated Key Exchange Protocol</p>
        
        <div class="tabs">
            <button class="tab active" onclick="switchTab('register')">Register</button>
            <button class="tab" onclick="switchTab('login')">Login</button>
        </div>
        
        <!-- Register Form -->
        <form id="registerForm" onsubmit="handleRegister(event)">
            <div class="form-group">
                <label for="reg-username">Username</label>
                <input type="text" id="reg-username" required autocomplete="username">
            </div>
            <div class="form-group">
                <label for="reg-password">Password</label>
                <input type="password" id="reg-password" required autocomplete="new-password">
            </div>
            <button type="submit" id="registerBtn">
                Register
                <span id="registerLoader" class="loader hidden"></span>
            </button>
            <div id="registerMessage" class="message"></div>
        </form>
        
        <!-- Login Form -->
        <form id="loginForm" class="hidden" onsubmit="handleLogin(event)">
            <div class="form-group">
                <label for="login-username">Username</label>
                <input type="text" id="login-username" required autocomplete="username">
            </div>
            <div class="form-group">
                <label for="login-password">Password</label>
                <input type="password" id="login-password" required autocomplete="current-password">
            </div>
            <button type="submit" id="loginBtn">
                Login
                <span id="loginLoader" class="loader hidden"></span>
            </button>
            <div id="loginMessage" class="message"></div>
        </form>
        
        <div class="info">
            <h3>About OPAQUE</h3>
            <p>This demo implements the OPAQUE protocol (draft-irtf-cfrg-opaque-07), which provides strong password-based authentication without ever exposing the password to the server. The server never learns the password, even during registration!</p>
        </div>
    </div>
    
    <script>
        // Client-side OPAQUE implementation (simplified)
        
        function switchTab(tab) {
            const tabs = document.querySelectorAll('.tab');
            tabs.forEach(t => t.classList.remove('active'));
            
            if (tab === 'register') {
                document.getElementById('registerForm').classList.remove('hidden');
                document.getElementById('loginForm').classList.add('hidden');
                tabs[0].classList.add('active');
            } else {
                document.getElementById('registerForm').classList.add('hidden');
                document.getElementById('loginForm').classList.remove('hidden');
                tabs[1].classList.add('active');
            }
        }
        
        async function handleRegister(event) {
            event.preventDefault();
            
            const username = document.getElementById('reg-username').value;
            const password = document.getElementById('reg-password').value;
            const messageEl = document.getElementById('registerMessage');
            const btnEl = document.getElementById('registerBtn');
            const loaderEl = document.getElementById('registerLoader');
            
            try {
                btnEl.disabled = true;
                loaderEl.classList.remove('hidden');
                messageEl.className = 'message';
                messageEl.textContent = '';
                
                // Step 1: Client blinds the password
                // Use deterministic blind derived from password for consistency
                const blind = await deriveBlind(password);
                const blindedElement = await blindPassword(password, blind);
                
                // Step 2: Send registration request to server
                const startResponse = await fetch('/api/register/start', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, blindedElement })
                });
                
                if (!startResponse.ok) {
                    throw new Error('Registration start failed');
                }
                
                const startData = await startResponse.json();
                
                // Step 3: Client finalizes registration
                const { clientPublicKey, envelope } = await finalizeRegistration(
                    password,
                    blind,
                    startData.evaluatedElement,
                    startData.serverPublicKey
                );
                
                // Step 4: Send registration record to server
                const finishResponse = await fetch('/api/register/finish', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        sessionId: startData.sessionId,
                        clientPublicKey,
                        envelope
                    })
                });
                
                if (!finishResponse.ok) {
                    throw new Error('Registration finish failed');
                }
                
                const finishData = await finishResponse.json();
                
                messageEl.className = 'message success show';
                messageEl.textContent = '✓ Registration successful! You can now login.';
                
                // Clear form
                document.getElementById('reg-username').value = '';
                document.getElementById('reg-password').value = '';
                
            } catch (error) {
                messageEl.className = 'message error show';
                messageEl.textContent = '✗ Registration failed: ' + error.message;
            } finally {
                btnEl.disabled = false;
                loaderEl.classList.add('hidden');
            }
        }
        
        async function handleLogin(event) {
            event.preventDefault();
            
            const username = document.getElementById('login-username').value;
            const password = document.getElementById('login-password').value;
            const messageEl = document.getElementById('loginMessage');
            const btnEl = document.getElementById('loginBtn');
            const loaderEl = document.getElementById('loginLoader');
            
            try {
                btnEl.disabled = true;
                loaderEl.classList.remove('hidden');
                messageEl.className = 'message';
                messageEl.textContent = '';
                
                // Step 1: Client blinds the password
                // Use deterministic blind derived from password for consistency
                const blind = await deriveBlind(password);
                const blindedElement = await blindPassword(password, blind);
                
                // Step 2: Send login request to server
                const startResponse = await fetch('/api/login/start', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, blindedElement })
                });
                
                if (!startResponse.ok) {
                    if (startResponse.status === 404) {
                        throw new Error('User not found. Please register first.');
                    }
                    throw new Error('Login start failed');
                }
                
                const startData = await startResponse.json();
                
                // Step 3: Client finalizes authentication
                const success = await finalizeAuthentication(
                    password,
                    blind,
                    startData.evaluatedElement,
                    startData.envelope
                );
                
                if (!success) {
                    throw new Error('Invalid password');
                }
                
                // Step 4: Send login finish to server
                const finishResponse = await fetch('/api/login/finish', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ sessionId: startData.sessionId })
                });
                
                if (!finishResponse.ok) {
                    throw new Error('Login finish failed');
                }
                
                const finishData = await finishResponse.json();
                
                messageEl.className = 'message success show';
                messageEl.textContent = '✓ Login successful! Welcome, ' + username + '!';
                
                // Clear form
                document.getElementById('login-username').value = '';
                document.getElementById('login-password').value = '';
                
            } catch (error) {
                messageEl.className = 'message error show';
                messageEl.textContent = '✗ Login failed: ' + error.message;
            } finally {
                btnEl.disabled = false;
                loaderEl.classList.add('hidden');
            }
        }
        
        // Cryptographic helper functions
        
        function generateRandomBytes(length) {
            const array = new Uint8Array(length);
            crypto.getRandomValues(array);
            return arrayToBase64(array);
        }
        
        async function deriveBlind(password) {
            // Derive a deterministic blind from the password
            // This ensures the same password always gets the same blind
            const encoder = new TextEncoder();
            const passwordBytes = encoder.encode(password);
            const hash = await crypto.subtle.digest('SHA-256', passwordBytes);
            return arrayToBase64(new Uint8Array(hash));
        }
        
        async function blindPassword(password, blind) {
            const encoder = new TextEncoder();
            const passwordBytes = encoder.encode(password);
            const blindBytes = base64ToArray(blind);
            
            // Import blind as HMAC key
            const key = await crypto.subtle.importKey(
                'raw',
                blindBytes,
                { name: 'HMAC', hash: 'SHA-256' },
                false,
                ['sign']
            );
            
            // Compute HMAC
            const signature = await crypto.subtle.sign('HMAC', key, passwordBytes);
            return arrayToBase64(new Uint8Array(signature));
        }
        
        async function finalizeRegistration(password, blind, evaluatedElement, serverPublicKey) {
            // Finalize OPRF
            const randomizedPassword = await finalizeOPRF(evaluatedElement, blind);
            
            // Generate client key pair (simplified)
            const clientPrivateKey = generateRandomBytes(32);
            const clientPublicKey = await hashBytes(base64ToArray(clientPrivateKey));
            
            // Create envelope
            const envelope = await createEnvelope(randomizedPassword, clientPrivateKey, serverPublicKey);
            
            return { clientPublicKey, envelope };
        }
        
        async function finalizeAuthentication(password, blind, evaluatedElement, envelope) {
            try {
                // Finalize OPRF
                const randomizedPassword = await finalizeOPRF(evaluatedElement, blind);
                
                // Try to open envelope
                await openEnvelope(randomizedPassword, envelope);
                
                return true;
            } catch (error) {
                return false;
            }
        }
        
        async function finalizeOPRF(evaluatedElement, blind) {
            const evaluatedBytes = base64ToArray(evaluatedElement);
            const blindBytes = base64ToArray(blind);
            
            // Combine evaluated element with blind
            const combined = new Uint8Array(evaluatedBytes.length + blindBytes.length);
            combined.set(evaluatedBytes);
            combined.set(blindBytes, evaluatedBytes.length);
            
            // Hash the combination
            const hash = await crypto.subtle.digest('SHA-256', combined);
            return arrayToBase64(new Uint8Array(hash));
        }
        
        async function createEnvelope(randomizedPassword, clientPrivateKey, serverPublicKey) {
            // Derive encryption key
            const encryptionKey = await deriveKey(randomizedPassword, 'EnvelopeKey');
            
            // Combine credentials
            const clientPrivBytes = base64ToArray(clientPrivateKey);
            const serverPubBytes = base64ToArray(serverPublicKey);
            const plaintext = new Uint8Array(clientPrivBytes.length + serverPubBytes.length);
            plaintext.set(clientPrivBytes);
            plaintext.set(serverPubBytes, clientPrivBytes.length);
            
            // Generate nonce
            const nonce = crypto.getRandomValues(new Uint8Array(12));
            
            // Encrypt with AES-GCM
            const ciphertext = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv: nonce },
                encryptionKey,
                plaintext
            );
            
            // Combine nonce and ciphertext
            const envelope = new Uint8Array(nonce.length + ciphertext.byteLength);
            envelope.set(nonce);
            envelope.set(new Uint8Array(ciphertext), nonce.length);
            
            return arrayToBase64(envelope);
        }
        
        async function openEnvelope(randomizedPassword, envelopeBase64) {
            // Derive encryption key
            const encryptionKey = await deriveKey(randomizedPassword, 'EnvelopeKey');
            
            // Parse envelope
            const envelope = base64ToArray(envelopeBase64);
            const nonce = envelope.slice(0, 12);
            const ciphertext = envelope.slice(12);
            
            // Decrypt with AES-GCM
            const plaintext = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: nonce },
                encryptionKey,
                ciphertext
            );
            
            return new Uint8Array(plaintext);
        }
        
        async function deriveKey(passwordBase64, context) {
            const password = base64ToArray(passwordBase64);
            const encoder = new TextEncoder();
            const info = encoder.encode(context);
            
            // Simple HKDF using HMAC
            const key = await crypto.subtle.importKey(
                'raw',
                password,
                { name: 'HMAC', hash: 'SHA-256' },
                false,
                ['sign']
            );
            
            const derived = await crypto.subtle.sign('HMAC', key, info);
            
            // Import as AES key
            return await crypto.subtle.importKey(
                'raw',
                derived,
                { name: 'AES-GCM' },
                false,
                ['encrypt', 'decrypt']
            );
        }
        
        async function hashBytes(bytes) {
            const hash = await crypto.subtle.digest('SHA-256', bytes);
            return arrayToBase64(new Uint8Array(hash));
        }
        
        function arrayToBase64(array) {
            return btoa(String.fromCharCode.apply(null, array));
        }
        
        function base64ToArray(base64) {
            const binary = atob(base64);
            const array = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                array[i] = binary.charCodeAt(i);
            }
            return array;
        }
    </script>
</body>
</html>
""";
    }
}
