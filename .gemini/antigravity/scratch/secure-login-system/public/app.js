/* ==========================================================================
   AURA CLIENT-SIDE APPLICATION LOGIC
   ========================================================================== */

// Global Application State
let currentUser = null;
let sessionTimer = null;
let sessionSecondsLeft = 3600; // 1 Hour default

// DOM Elements cache
const authSection = document.getElementById('auth-section');
const challengeSection = document.getElementById('2fa-challenge-section');
const dashboardSection = document.getElementById('dashboard-section');
const viewLogin = document.getElementById('view-login');
const viewRegister = document.getElementById('view-register');
const tabLogin = document.getElementById('tab-login');
const tabRegister = document.getElementById('tab-register');
const toastContainer = document.getElementById('toast-container');

// Page Initialization
window.addEventListener('DOMContentLoaded', async () => {
  // Check if session is already active
  try {
    const res = await fetch('/api/auth/me');
    if (res.ok) {
      const data = await res.json();
      if (data.success) {
        currentUser = data.user;
        showDashboard();
        showToast(`Welcome back, ${currentUser.username}!`, 'success');
      } else {
        showSection('auth-section');
      }
    } else {
      showSection('auth-section');
    }
  } catch (err) {
    console.error('Initialization error:', err);
    showSection('auth-section');
  }
});

/**
 * UI Switcher Functions
 */
function showSection(sectionId) {
  const sections = [authSection, challengeSection, dashboardSection];
  sections.forEach(sec => {
    if (sec.id === sectionId) {
      sec.classList.add('active');
    } else {
      sec.classList.remove('active');
    }
  });
}

function switchTab(tab) {
  if (tab === 'login') {
    tabLogin.classList.add('active');
    tabRegister.classList.remove('active');
    viewLogin.classList.add('active');
    viewRegister.classList.remove('active');
  } else {
    tabLogin.classList.remove('active');
    tabRegister.classList.add('active');
    viewLogin.classList.remove('active');
    viewRegister.classList.add('active');
  }
}

function togglePasswordVisibility(inputId) {
  const input = document.getElementById(inputId);
  if (input.type === 'password') {
    input.type = 'text';
  } else {
    input.type = 'password';
  }
}

/**
 * Password Strength Meter Logic
 */
function checkPasswordStrength(password) {
  const strengthBar = document.getElementById('strength-bar');
  const strengthText = document.getElementById('strength-text');
  
  if (!password) {
    strengthBar.style.width = '0%';
    strengthText.textContent = 'Password Strength';
    strengthText.style.color = 'var(--text-muted)';
    return;
  }

  let score = 0;
  
  // Length check
  if (password.length >= 8) score++;
  if (password.length >= 12) score++;
  
  // Complexity checks
  if (/[A-Z]/.test(password)) score++;
  if (/[a-z]/.test(password)) score++;
  if (/[0-9]/.test(password)) score++;
  if (/[^A-Za-z0-9]/.test(password)) score++;

  // Map score to UX
  let width = '20%';
  let color = 'var(--color-error)';
  let label = 'Very Weak';

  if (score >= 5) {
    width = '100%';
    color = 'var(--color-success)';
    label = 'Strong (Secure)';
  } else if (score >= 4) {
    width = '75%';
    color = 'var(--color-warning)';
    label = 'Medium (Acceptable)';
  } else if (score >= 3) {
    width = '50%';
    color = 'hsl(35, 90%, 55%)';
    label = 'Weak';
  }

  strengthBar.style.width = width;
  strengthBar.style.backgroundColor = color;
  strengthText.textContent = `Strength: ${label}`;
  strengthText.style.color = color;
}

/**
 * Authentication Handlers
 */
async function handleRegister(event) {
  event.preventDefault();
  const username = document.getElementById('register-username').value;
  const email = document.getElementById('register-email').value;
  const password = document.getElementById('register-password').value;
  const btn = document.getElementById('btn-register-submit');

  // Client side format check to avoid extra server cycles
  const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/;
  if (!passwordRegex.test(password)) {
    shakeCard('auth-section');
    showToast('Password is too weak. Review constraints.', 'error');
    return;
  }

  btn.disabled = true;
  try {
    const res = await fetch('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, email, password })
    });
    
    const data = await res.json();
    
    if (res.ok) {
      showToast('Registration successful! Please sign in.', 'success');
      document.getElementById('form-register').reset();
      checkPasswordStrength(''); // Reset meter
      switchTab('login');
    } else {
      shakeCard('auth-section');
      showToast(data.error || 'Registration failed.', 'error');
    }
  } catch (err) {
    console.error(err);
    showToast('Network error during registration.', 'error');
  } finally {
    btn.disabled = false;
  }
}

async function handleLogin(event) {
  event.preventDefault();
  const usernameOrEmail = document.getElementById('login-username').value;
  const password = document.getElementById('login-password').value;
  const btn = document.getElementById('btn-login-submit');

  btn.disabled = true;
  try {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ usernameOrEmail, password })
    });
    
    const data = await res.json();
    
    if (res.ok) {
      if (data.twoFactorRequired) {
        // Redirect to 2FA screen
        showSection('2fa-challenge-section');
        document.getElementById('challenge-code').focus();
        showToast('Two-factor verification code required.', 'warning');
      } else {
        // Authenticated fully
        currentUser = data.user;
        showDashboard();
        showToast('Signed in successfully!', 'success');
      }
      document.getElementById('form-login').reset();
    } else {
      shakeCard('auth-section');
      showToast(data.error || 'Authentication failed.', 'error');
    }
  } catch (err) {
    console.error(err);
    showToast('Network error during sign in.', 'error');
  } finally {
    btn.disabled = false;
  }
}

async function handle2faChallenge(event) {
  event.preventDefault();
  const code = document.getElementById('challenge-code').value;

  try {
    const res = await fetch('/api/2fa/authenticate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code })
    });

    const data = await res.json();

    if (res.ok) {
      currentUser = data.user;
      showDashboard();
      showToast('2FA Verified. Welcome!', 'success');
      document.getElementById('form-2fa-challenge').reset();
    } else {
      shakeCard('2fa-challenge-section');
      showToast(data.error || 'Invalid 2FA token.', 'error');
    }
  } catch (err) {
    console.error(err);
    showToast('Server connection failed.', 'error');
  }
}

async function cancel2faChallenge() {
  try {
    await fetch('/api/auth/logout', { method: 'POST' });
    showSection('auth-section');
    showToast('Session cancelled.', 'info');
  } catch (err) {
    showSection('auth-section');
  }
}

async function handleLogout() {
  try {
    const res = await fetch('/api/auth/logout', { method: 'POST' });
    if (res.ok) {
      currentUser = null;
      stopSessionCountdown();
      showSection('auth-section');
      showToast('Logged out securely.', 'info');
      // Hide active configuration panels
      cancel2faSetup();
    }
  } catch (err) {
    console.error(err);
    showToast('Logout request failed.', 'error');
  }
}

/**
 * Dashboard Setup & Rendering
 */
function showDashboard() {
  showSection('dashboard-section');
  
  document.getElementById('user-display-name').textContent = currentUser.username;
  document.getElementById('session-username').textContent = currentUser.username;
  document.getElementById('session-email').textContent = currentUser.email;
  
  // Set Profile Avatar Initial
  const avatar = document.getElementById('dashboard-avatar');
  avatar.textContent = currentUser.username.substring(0, 1).toUpperCase();

  render2faInterface();
  startSessionCountdown();
}

function render2faInterface() {
  const enabledDiv = document.getElementById('tfa-status-enabled');
  const disabledDiv = document.getElementById('tfa-status-disabled');

  if (currentUser.twoFactorEnabled) {
    enabledDiv.classList.remove('hidden');
    disabledDiv.classList.add('hidden');
  } else {
    enabledDiv.classList.add('hidden');
    disabledDiv.classList.remove('hidden');
  }
}

/**
 * Two-Factor Authentication (2FA) Configuration
 */
async function start2faSetup() {
  try {
    const res = await fetch('/api/2fa/setup', { method: 'POST' });
    const data = await res.json();
    
    if (res.ok) {
      document.getElementById('tfa-qr-code').src = data.qrCode;
      document.getElementById('tfa-text-secret').textContent = data.secret;
      document.getElementById('tfa-setup-panel').classList.remove('hidden');
      document.getElementById('verify-code').focus();
      showToast('QR Code generated. Scan to link.', 'info');
    } else {
      showToast(data.error || 'Failed to initialize 2FA configuration.', 'error');
    }
  } catch (err) {
    console.error(err);
    showToast('Failed to fetch 2FA credentials.', 'error');
  }
}

function cancel2faSetup() {
  document.getElementById('tfa-setup-panel').classList.add('hidden');
  document.getElementById('tfa-qr-code').src = '';
  document.getElementById('tfa-text-secret').textContent = '';
  document.getElementById('form-verify-2fa').reset();
}

async function handleVerify2fa(event) {
  event.preventDefault();
  const code = document.getElementById('verify-code').value;

  try {
    const res = await fetch('/api/2fa/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code })
    });

    const data = await res.json();

    if (res.ok) {
      currentUser.twoFactorEnabled = true;
      render2faInterface();
      cancel2faSetup();
      showToast('Two-Factor Authentication activated successfully!', 'success');
    } else {
      shakeCard('dashboard-section');
      showToast(data.error || 'Invalid confirmation code.', 'error');
    }
  } catch (err) {
    console.error(err);
    showToast('Failed to verify token with server.', 'error');
  }
}

async function handleDisable2fa(event) {
  event.preventDefault();
  const code = document.getElementById('disable-code').value;

  try {
    const res = await fetch('/api/2fa/disable', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code })
    });

    const data = await res.json();

    if (res.ok) {
      currentUser.twoFactorEnabled = false;
      render2faInterface();
      document.getElementById('form-disable-2fa').reset();
      showToast('Two-Factor Authentication deactivated.', 'warning');
    } else {
      shakeCard('dashboard-section');
      showToast(data.error || 'Could not verify deactivate token.', 'error');
    }
  } catch (err) {
    console.error(err);
    showToast('Deactivation request failed.', 'error');
  }
}

/**
 * Session Expiry Timer
 */
function startSessionCountdown() {
  stopSessionCountdown();
  sessionSecondsLeft = 3600; // Reset to 1 hour
  
  const expiryDisplay = document.getElementById('session-expiry');
  
  function updateTimer() {
    if (sessionSecondsLeft <= 0) {
      stopSessionCountdown();
      currentUser = null;
      showSection('auth-section');
      showToast('Session expired. Please log in again.', 'warning');
      return;
    }
    
    sessionSecondsLeft--;
    const mins = Math.floor(sessionSecondsLeft / 60);
    const secs = sessionSecondsLeft % 60;
    expiryDisplay.textContent = `${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
  }

  updateTimer();
  sessionTimer = setInterval(updateTimer, 1000);
}

function stopSessionCountdown() {
  if (sessionTimer) {
    clearInterval(sessionTimer);
    sessionTimer = null;
  }
}

/**
 * UI Utilities (Toasts & Shakes)
 */
function showToast(message, type = 'info') {
  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  
  let iconMarkup = '';
  if (type === 'success') {
    iconMarkup = '✓ ';
  } else if (type === 'error') {
    iconMarkup = '✗ ';
  } else if (type === 'warning') {
    iconMarkup = '⚠ ';
  }

  toast.innerHTML = `
    <span><strong>${iconMarkup}</strong> ${message}</span>
    <button class="toast-close">&times;</button>
  `;

  // Close button binding
  toast.querySelector('.toast-close').onclick = () => {
    toast.remove();
  };

  toastContainer.appendChild(toast);

  // Auto-remove toast after 4.5 seconds
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(50px)';
    toast.style.transition = 'all 0.4s ease-out';
    setTimeout(() => toast.remove(), 400);
  }, 4500);
}

function shakeCard(cardId) {
  const card = document.getElementById(cardId);
  if (card) {
    card.classList.add('shake');
    setTimeout(() => {
      card.classList.remove('shake');
    }, 400);
  }
}
