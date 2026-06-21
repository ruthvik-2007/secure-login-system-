import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import session from 'express-session';
import bcrypt from 'bcrypt';
import { authenticator } from 'otplib';
import qrcode from 'qrcode';

import { dbGet, dbRun } from './database.js';
import { isAuthenticated, is2faPending } from './middleware/auth.js';
import { apiLimiter, authLimiter } from './middleware/rateLimiter.js';

const app = express();
const PORT = process.env.PORT || 3000;

// Configure helmet with Content Security Policy that supports local Google Fonts & base64 QR codes
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"], // Allow self and client-side inline scripts if needed
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "https://*"],
    }
  }
}));

app.use(cors({
  origin: true,
  credentials: true
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Configure Express Session securely
app.use(session({
  name: 'secure_session_id', // Avoid default 'connect.sid'
  secret: 'a_very_long_cryptographically_secure_random_string_1289371298', // In production, use process.env.SESSION_SECRET
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: false, // Set to true if deploying with HTTPS
    httpOnly: true, // Prevents client-side JS from accessing the cookie
    maxAge: 60 * 60 * 1000, // 1 hour session duration
    sameSite: 'strict' // Mitigation against CSRF attacks
  }
}));

// Apply global API rate limiting
app.use('/api', apiLimiter);

// Serve static assets from public/
app.use(express.static('public'));

/**
 * ----------------------------------------------------
 * API Authentication Endpoints
 * ----------------------------------------------------
 */

// Registration Route
app.post('/api/auth/register', authLimiter, async (req, res) => {
  const { username, email, password } = req.body;

  // 1. Basic input validation
  if (!username || !email || !password) {
    return res.status(400).json({ error: 'All fields are required.' });
  }

  // Alphanumeric username check
  const usernameRegex = /^[a-zA-Z0-9_]{3,20}$/;
  if (!usernameRegex.test(username)) {
    return res.status(400).json({ error: 'Username must be 3-20 characters long and contain only letters, numbers, or underscores.' });
  }

  // Email format check
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) {
    return res.status(400).json({ error: 'Please provide a valid email address.' });
  }

  // Password complexity check: min 8 chars, 1 uppercase, 1 lowercase, 1 number
  const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/;
  if (!passwordRegex.test(password)) {
    return res.status(400).json({ error: 'Password must be at least 8 characters long and contain at least one uppercase letter, one lowercase letter, and one number.' });
  }

  try {
    // 2. Check if username or email already exists
    // Using Parameterized Query to prevent SQL Injection
    const existingUser = await dbGet(
      'SELECT id FROM users WHERE username = ? OR email = ?',
      [username.toLowerCase(), email.toLowerCase()]
    );

    if (existingUser) {
      return res.status(409).json({ error: 'Username or email already exists.' });
    }

    // 3. Hash password using bcrypt (12 rounds)
    const passwordHash = await bcrypt.hash(password, 12);

    // 4. Save user to database
    // Using Parameterized Query to prevent SQL Injection
    await dbRun(
      'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
      [username, email.toLowerCase(), passwordHash]
    );

    return res.status(201).json({ success: true, message: 'User registered successfully!' });

  } catch (error) {
    console.error('Registration error:', error);
    return res.status(500).json({ error: 'Internal server error during registration.' });
  }
});

// Login Route
app.post('/api/auth/login', authLimiter, async (req, res) => {
  const { usernameOrEmail, password } = req.body;

  if (!usernameOrEmail || !password) {
    return res.status(400).json({ error: 'Username/Email and Password are required.' });
  }

  try {
    // 1. Fetch user by username or email
    // Using Parameterized Query to prevent SQL Injection
    const user = await dbGet(
      'SELECT * FROM users WHERE username = ? OR email = ?',
      [usernameOrEmail, usernameOrEmail.toLowerCase()]
    );

    // 2. Verify password (constant-time check with bcrypt)
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      // Use generic error message to prevent account enumeration
      return res.status(401).json({ error: 'Invalid username/email or password.' });
    }

    // 3. Check if Two-Factor Authentication (2FA) is enabled
    if (user.two_factor_enabled === 1) {
      // Save user ID temporarily in session for the 2FA verification step
      req.session.tempUserId = user.id;
      return res.json({
        twoFactorRequired: true,
        message: 'Two-factor authentication required.'
      });
    }

    // 4. Establish full session if 2FA is not enabled
    req.session.userId = user.id;
    return res.json({
      success: true,
      message: 'Logged in successfully.',
      user: {
        username: user.username,
        email: user.email,
        twoFactorEnabled: false
      }
    });

  } catch (error) {
    console.error('Login error:', error);
    return res.status(500).json({ error: 'Internal server error during login.' });
  }
});

// Logout Route
app.post('/api/auth/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      console.error('Logout error:', err);
      return res.status(500).json({ error: 'Failed to log out.' });
    }
    res.clearCookie('secure_session_id');
    return res.json({ success: true, message: 'Logged out successfully.' });
  });
});

// Current User Details Route
app.get('/api/auth/me', isAuthenticated, async (req, res) => {
  try {
    const user = await dbGet(
      'SELECT username, email, two_factor_enabled FROM users WHERE id = ?',
      [req.session.userId]
    );

    if (!user) {
      return res.status(404).json({ error: 'User not found.' });
    }

    return res.json({
      success: true,
      user: {
        username: user.username,
        email: user.email,
        twoFactorEnabled: user.two_factor_enabled === 1
      }
    });
  } catch (error) {
    console.error('Profile fetch error:', error);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * ----------------------------------------------------
 * Two-Factor Authentication (2FA) Endpoints
 * ----------------------------------------------------
 */

// Step 1: Request 2FA setup (Generate Secret & QR Code)
app.post('/api/2fa/setup', isAuthenticated, async (req, res) => {
  try {
    const user = await dbGet('SELECT email, two_factor_enabled FROM users WHERE id = ?', [req.session.userId]);
    if (!user) {
      return res.status(404).json({ error: 'User not found.' });
    }

    if (user.two_factor_enabled === 1) {
      return res.status(400).json({ error: 'Two-factor authentication is already enabled.' });
    }

    // Generate a secure, unique secret for the user
    const secret = authenticator.generateSecret();
    
    // Create OTP Auth QR code URI
    const otpAuthUrl = authenticator.keyuri(
      user.email,
      'Secure Login System',
      secret
    );

    // Generate Base64 QR Code image URL
    const qrCodeDataUrl = await qrcode.toDataURL(otpAuthUrl);

    // Temporarily save secret in session until verified
    req.session.temp2faSecret = secret;

    return res.json({
      success: true,
      qrCode: qrCodeDataUrl,
      secret: secret // Show text secret key if QR code can't be scanned
    });

  } catch (error) {
    console.error('2FA setup error:', error);
    return res.status(500).json({ error: 'Failed to initialize 2FA setup.' });
  }
});

// Step 2: Verify and Enable 2FA (Locks secret into DB)
app.post('/api/2fa/verify', isAuthenticated, authLimiter, async (req, res) => {
  const { code } = req.body;
  const tempSecret = req.session.temp2faSecret;

  if (!code) {
    return res.status(400).json({ error: 'Verification code is required.' });
  }
  if (!tempSecret) {
    return res.status(400).json({ error: '2FA setup was not initiated. Please request setup first.' });
  }

  try {
    // Verify user code against temporary secret
    const isValid = authenticator.verify({
      token: code.trim(),
      secret: tempSecret
    });

    if (!isValid) {
      return res.status(400).json({ error: 'Invalid verification code. Please check your authenticator app.' });
    }

    // Update database using parameterized query
    await dbRun(
      'UPDATE users SET two_factor_secret = ?, two_factor_enabled = 1 WHERE id = ?',
      [tempSecret, req.session.userId]
    );

    // Clear temp secret from session
    delete req.session.temp2faSecret;

    return res.json({
      success: true,
      message: 'Two-factor authentication enabled successfully!'
    });

  } catch (error) {
    console.error('2FA verification error:', error);
    return res.status(500).json({ error: 'Failed to verify 2FA code.' });
  }
});

// Step 3: Authenticate during login challenge
app.post('/api/2fa/authenticate', is2faPending, authLimiter, async (req, res) => {
  const { code } = req.body;
  const tempUserId = req.session.tempUserId;

  if (!code) {
    return res.status(400).json({ error: 'Verification code is required.' });
  }

  try {
    // Get user details
    const user = await dbGet(
      'SELECT username, email, two_factor_secret FROM users WHERE id = ?',
      [tempUserId]
    );

    if (!user || !user.two_factor_secret) {
      return res.status(400).json({ error: 'Invalid authentication state.' });
    }

    // Verify code
    const isValid = authenticator.verify({
      token: code.trim(),
      secret: user.two_factor_secret
    });

    if (!isValid) {
      return res.status(400).json({ error: 'Invalid verification code. Please check your authenticator app.' });
    }

    // Code is valid - upgrade to full session
    req.session.userId = user.id;
    delete req.session.tempUserId;

    return res.json({
      success: true,
      message: 'Logged in successfully with 2FA.',
      user: {
        username: user.username,
        email: user.email,
        twoFactorEnabled: true
      }
    });

  } catch (error) {
    console.error('2FA login error:', error);
    return res.status(500).json({ error: 'Failed to verify 2FA during login.' });
  }
});

// Route to Disable 2FA
app.post('/api/2fa/disable', isAuthenticated, authLimiter, async (req, res) => {
  const { code } = req.body;

  if (!code) {
    return res.status(400).json({ error: 'Verification code is required to disable 2FA.' });
  }

  try {
    const user = await dbGet(
      'SELECT two_factor_secret, two_factor_enabled FROM users WHERE id = ?',
      [req.session.userId]
    );

    if (!user || user.two_factor_enabled !== 1) {
      return res.status(400).json({ error: '2FA is not enabled for this account.' });
    }

    // Verify code before disabling
    const isValid = authenticator.verify({
      token: code.trim(),
      secret: user.two_factor_secret
    });

    if (!isValid) {
      return res.status(400).json({ error: 'Invalid verification code. Could not disable 2FA.' });
    }

    // Remove 2FA from database
    await dbRun(
      'UPDATE users SET two_factor_secret = NULL, two_factor_enabled = 0 WHERE id = ?',
      [req.session.userId]
    );

    return res.json({
      success: true,
      message: 'Two-factor authentication disabled successfully.'
    });

  } catch (error) {
    console.error('2FA disabling error:', error);
    return res.status(500).json({ error: 'Failed to disable 2FA.' });
  }
});

// Fallback error handler
app.use((err, req, res, next) => {
  console.error('Unhandled Server Error:', err);
  res.status(500).json({ error: 'An unexpected error occurred.' });
});

// Start the server
app.listen(PORT, () => {
  console.log(`Server is running securely at http://localhost:${PORT}`);
});
