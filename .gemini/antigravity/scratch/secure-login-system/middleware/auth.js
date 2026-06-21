/**
 * Middleware to check if a user is fully authenticated (logged in and finished 2FA if enabled).
 */
export const isAuthenticated = (req, res, next) => {
  if (req.session && req.session.userId) {
    return next();
  }
  return res.status(401).json({ error: 'Unauthorized. Please log in.' });
};

/**
 * Middleware to check if a user is in the middle of a 2FA challenge.
 */
export const is2faPending = (req, res, next) => {
  if (req.session && req.session.tempUserId) {
    return next();
  }
  return res.status(400).json({ error: '2FA authentication not initiated or expired.' });
};
