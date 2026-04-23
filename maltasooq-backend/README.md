# Maltasooq Backend

Real authentication server for Maltasooq. Runs locally on Node.js.

## Setup (one time)

```bash
# 1. Go into this folder
cd maltasooq-backend

# 2. Install dependencies
npm install

# 3. Create your .env file
cp .env.example .env

# 4. Start the server
npm start
```

Server runs at: http://localhost:3001

## API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | /api/auth/register | No | Create account |
| POST | /api/auth/login | No | Sign in |
| GET | /api/auth/me | Yes | Get current user |
| PATCH | /api/auth/profile | Yes | Update name/phone/avatar |
| PATCH | /api/auth/password | Yes | Change password |
| GET | /api/listings | No | Get all listings |
| POST | /api/listings | Yes | Create a listing |
| DELETE | /api/listings/:id | Yes | Delete your listing |
| GET | /api/messages | Yes | Get your messages |
| POST | /api/messages | Yes | Send a message |
| PATCH | /api/messages/read | Yes | Mark thread as read |

## Data storage

All data is saved in `db.json` in this folder. No external database needed.
Passwords are hashed with bcrypt (12 rounds). JWTs expire after 7 days.

## Development (auto-restart on save)

```bash
npm run dev
```

This uses nodemon — install it if needed: `npm install -g nodemon`
