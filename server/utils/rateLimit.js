// Minimal in-memory fixed-window rate limiter (no new dependency), in the
// same spirit as the existing in-memory token blacklist in auth routes. Good
// enough for a single-process local/self-hosted deployment.
function rateLimit({ windowMs, max, keyFn }) {
  const attempts = new Map();

  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of attempts) {
      if (now - entry.windowStart > windowMs) attempts.delete(key);
    }
  }, windowMs);
  cleanup.unref();

  return (req, res, next) => {
    const key = keyFn(req);
    const now = Date.now();
    const entry = attempts.get(key);

    if (!entry || now - entry.windowStart > windowMs) {
      attempts.set(key, { count: 1, windowStart: now });
      return next();
    }

    entry.count += 1;
    if (entry.count > max) {
      const retryAfterSec = Math.ceil((windowMs - (now - entry.windowStart)) / 1000);
      res.set('Retry-After', String(retryAfterSec));
      return res.status(429).json({ error: 'Too many attempts. Please try again later.' });
    }

    next();
  };
}

export { rateLimit };