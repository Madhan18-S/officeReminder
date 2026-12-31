// Production: keep apiBase empty so the app calls its own HTTPS origin (/api).
// Never point the hosted app at localhost.
window.APP_CONFIG = { apiBase: '' };
