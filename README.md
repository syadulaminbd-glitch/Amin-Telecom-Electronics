# Amin Telecom & Electronics — Social Website Starter

This is a working starter project with a custom modern interface, member registration/login, text posts, likes, comments, and a basic admin summary.

## Run on your computer

1. Install Node.js 20 or newer.
2. Extract this ZIP and open a terminal in the project folder.
3. Copy `.env.example` to `.env`.
4. Edit `.env`:
   - `ADMIN_PHONE`: your own mobile number (digits, optionally with +)
   - `ADMIN_PASSWORD`: a unique password of at least 10 characters
   - `SESSION_SECRET`: a long random secret (32+ characters)
5. Run:
   ```bash
   npm install
   npm start
   ```
6. Open `http://localhost:3000`.

The first account created using `ADMIN_PHONE` and `ADMIN_PASSWORD` becomes the admin. Sign in with those values. Do not put your real password in chat or publish the `.env` file.

## Important before public launch

This is a starter, not a production-ready social network. It currently uses in-memory sessions and has no SMS OTP, password reset, image/video uploads, private messaging, moderation workflow, or persistent production session store. Before opening it to everyone, deploy behind HTTPS, add a persistent session store, SMS verification and recovery via a reputable provider, CSRF protection, backups, abuse reporting/moderation, privacy/terms pages, and proper upload scanning/storage. Configure rate limits and monitoring. SQLite is fine for local testing; a managed PostgreSQL database is preferable for a growing public service.

The registration screen currently accepts a phone number but does not verify ownership by SMS. Do not rely on it as proof of identity.
