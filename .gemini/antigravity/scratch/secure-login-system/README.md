# AURA | Secure Login & Management System

A production-grade, highly secure authentication web application built using **Node.js, Express, SQLite3**, and a gorgeous, glassmorphic **Vanilla HTML/CSS/JS** single-page frontend.

---

## 🔒 Security Architectures Implemented

1. **SQL Injection Protection (SQLi)**:
   - Built custom SQLite database wrapper methods using **strict parameterization** (`db.get(sql, params)` and `db.run(sql, params)`). 
   - User inputs are never directly interpolated into query strings.

2. **Credential Hashing**:
   - Uses `bcrypt` with **12 salt rounds** to store passwords, guarding against brute-force and dictionary attacks.
   - Leverages a secure constant-time string comparison (`bcrypt.compare`) to prevent timing attacks.

3. **Session Management**:
   - Managed with `express-session` and configured with:
     - `httpOnly: true`: Prevents client-side scripts from reading the session cookie (XSS protection).
     - `sameSite: 'strict'`: Mitigates Cross-Site Request Forgery (CSRF).
     - Unique, custom cookie session identifiers (`secure_session_id`).

4. **Two-Factor Authentication (2FA)**:
   - Employs **Time-based One-time Password (TOTP)** protocol via `otplib`.
   - Generates and presents unique **QR codes** using the `qrcode` library, compatible with Google Authenticator, Microsoft Authenticator, and Authy.
   - Secure double-phase verification flow: 2FA setup must be successfully verified before active database configuration, and login state remains pending until a valid 2FA token is entered.

5. **Rate Limiting**:
   - Leverages `express-rate-limit` to restrict traffic:
     - Global API limiter: Max 100 requests per 15 minutes.
     - Auth limiter: Max 10 attempts per 15 minutes per IP on `/api/auth/*` and `/api/2fa/*` endpoints.

6. **Security Headers**:
   - Uses `helmet` middleware to set standard HTTP headers, including a custom Content Security Policy (CSP) allowing local resources, base64 QR codes, and Google Fonts securely.

7. **Detailed Input Validation**:
   - Validates username alphanumeric characters, email formats, and enforces strong password rules (minimum 8 characters, with uppercase, lowercase, and numbers) on both the client and server.

---

## 🚀 Running the Web Application

### Prerequisites
- Node.js (v18+) and npm installed.

### Installation
1. Move to the directory:
   ```bash
   cd /Users/gelliruthuvik/.gemini/antigravity/scratch/secure-login-system
   ```
2. Install dependencies (already completed):
   ```bash
   npm install
   ```

### Start Development Server
1. Launch the server:
   ```bash
   npm run dev
   ```
2. Open your web browser and navigate to:
   [http://localhost:3000](http://localhost:3000)
