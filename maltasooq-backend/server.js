require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || 'maltasooq_dev_secret';
const DB_FILE = path.join(__dirname, 'db.json');

app.use(cors({ origin: '*' }));
app.use(express.json({ limit: '20mb' }));

// ── DB helpers ──────────────────────────────────────────────
function readDB() {
  if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(DB_FILE, JSON.stringify({ users: [], listings: [], messages: [] }, null, 2));
  }
  return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
}
function writeDB(data) {
  fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
}

// ── Auth middleware ─────────────────────────────────────────
function authRequired(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer '))
    return res.status(401).json({ error: 'No token provided' });
  try {
    req.user = jwt.verify(header.slice(7), JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// ── AUTH ────────────────────────────────────────────────────
app.post('/api/auth/register', async (req, res) => {
  try {
    const { firstName, lastName, email, password, phone } = req.body;
    if (!firstName || !email || !password)
      return res.status(400).json({ error: 'First name, email and password are required' });
    if (password.length < 6)
      return res.status(400).json({ error: 'Password must be at least 6 characters' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
      return res.status(400).json({ error: 'Please enter a valid email address' });

    const db = readDB();
    if (db.users.find(u => u.email.toLowerCase() === email.toLowerCase()))
      return res.status(409).json({ error: 'An account with this email already exists' });

    const passwordHash = await bcrypt.hash(password, 12);
    const user = {
      id: 'u_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      firstName, lastName: lastName || '',
      name: firstName + (lastName ? ' ' + lastName : ''),
      email: email.toLowerCase(), passwordHash,
      phone: phone || '', avatar: null,
      joined: new Date().toLocaleDateString('en-GB', { month: 'short', year: 'numeric' }),
      createdAt: new Date().toISOString()
    };
    db.users.push(user);
    writeDB(db);
    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
    const { passwordHash: _, ...safeUser } = user;
    res.status(201).json({ token, user: safeUser });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Server error during registration' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ error: 'Email and password are required' });
    const db = readDB();
    const user = db.users.find(u => u.email.toLowerCase() === email.toLowerCase());
    if (!user) return res.status(401).json({ error: 'No account found with this email' });
    if (!await bcrypt.compare(password, user.passwordHash))
      return res.status(401).json({ error: 'Incorrect password' });
    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
    const { passwordHash: _, ...safeUser } = user;
    res.json({ token, user: safeUser });
  } catch (err) {
    res.status(500).json({ error: 'Server error during login' });
  }
});

app.get('/api/auth/me', authRequired, (req, res) => {
  const db = readDB();
  const user = db.users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  const { passwordHash: _, ...safeUser } = user;
  res.json({ user: safeUser });
});

app.patch('/api/auth/profile', authRequired, (req, res) => {
  try {
    const db = readDB();
    const idx = db.users.findIndex(u => u.id === req.user.id);
    if (idx === -1) return res.status(404).json({ error: 'User not found' });
    const { firstName, lastName, phone, avatar } = req.body;
    if (firstName) db.users[idx].firstName = firstName;
    if (lastName !== undefined) db.users[idx].lastName = lastName;
    if (firstName || lastName !== undefined)
      db.users[idx].name = db.users[idx].firstName + (db.users[idx].lastName ? ' ' + db.users[idx].lastName : '');
    if (phone !== undefined) db.users[idx].phone = phone;
    if (avatar !== undefined) db.users[idx].avatar = avatar;
    writeDB(db);
    const { passwordHash: _, ...safeUser } = db.users[idx];
    res.json({ user: safeUser });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update profile' });
  }
});

app.patch('/api/auth/password', authRequired, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword)
      return res.status(400).json({ error: 'Both current and new password required' });
    if (newPassword.length < 6)
      return res.status(400).json({ error: 'New password must be at least 6 characters' });
    const db = readDB();
    const idx = db.users.findIndex(u => u.id === req.user.id);
    if (idx === -1) return res.status(404).json({ error: 'User not found' });
    if (!await bcrypt.compare(currentPassword, db.users[idx].passwordHash))
      return res.status(401).json({ error: 'Current password is incorrect' });
    db.users[idx].passwordHash = await bcrypt.hash(newPassword, 12);
    writeDB(db);
    res.json({ message: 'Password changed successfully' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to change password' });
  }
});

// ── LISTINGS ────────────────────────────────────────────────
app.get('/api/listings', (req, res) => {
  const db = readDB();
  let list = [...db.listings].sort((a, b) => b.ts - a.ts);
  const { type, area, beds, maxPrice, q } = req.query;
  if (type) list = list.filter(l => l.type === type);
  if (area) list = list.filter(l => l.area === area);
  if (beds) {
    if (beds === '3+') list = list.filter(l => l.beds !== 'Studio' && parseInt(l.beds) >= 3);
    else list = list.filter(l => l.beds === beds);
  }
  if (maxPrice) list = list.filter(l => l.price <= parseInt(maxPrice));
  if (q) {
    const ql = q.toLowerCase();
    list = list.filter(l =>
      l.title.toLowerCase().includes(ql) ||
      l.area.toLowerCase().includes(ql) ||
      l.ptype.toLowerCase().includes(ql)
    );
  }
  res.json(list);
});

app.post('/api/listings', authRequired, (req, res) => {
  try {
    const { title, type, area, price, beds, baths, ptype, desc, photos } = req.body;
    if (!title || !type || !area || !price)
      return res.status(400).json({ error: 'Title, type, area and price are required' });
    const db = readDB();
    const seller = db.users.find(u => u.id === req.user.id);
    const listing = {
      id: 'l_' + Date.now(),
      type, title, area, price: parseInt(price),
      beds: beds || '1', baths: baths || '1',
      ptype: ptype || 'Apartment', desc: desc || '',
      photos: photos || [],
      sellerId: req.user.id,
      sellerName: seller ? seller.name : 'Unknown',
      sellerEmail: seller ? seller.email : '',
      sellerAvatar: seller ? seller.avatar : null,
      saved: false, ts: Date.now()
    };
    db.listings.push(listing);
    writeDB(db);
    res.status(201).json(listing);
  } catch (err) {
    res.status(500).json({ error: 'Failed to create listing' });
  }
});

app.patch('/api/listings/:id', authRequired, (req, res) => {
  const db = readDB();
  const idx = db.listings.findIndex(l => l.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Listing not found' });
  if (db.listings[idx].sellerId !== req.user.id) return res.status(403).json({ error: 'Not your listing' });
  const allowed = ['title','type','area','price','beds','baths','ptype','desc','photos'];
  allowed.forEach(k => { if (req.body[k] !== undefined) db.listings[idx][k] = req.body[k]; });
  writeDB(db);
  res.json(db.listings[idx]);
});

app.delete('/api/listings/:id', authRequired, (req, res) => {
  const db = readDB();
  const idx = db.listings.findIndex(l => l.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Listing not found' });
  if (db.listings[idx].sellerId !== req.user.id) return res.status(403).json({ error: 'Not your listing' });
  db.listings.splice(idx, 1);
  writeDB(db);
  res.json({ message: 'Listing deleted' });
});

// ── MESSAGES ────────────────────────────────────────────────
app.get('/api/messages', authRequired, (req, res) => {
  const db = readDB();
  // Return ALL messages where user is sender or receiver, sorted by time
  const myMsgs = db.messages
    .filter(m => m.fromId === req.user.id || m.toId === req.user.id)
    .sort((a, b) => a.ts - b.ts);
  res.json(myMsgs);
});

app.post('/api/messages', authRequired, (req, res) => {
  try {
    const { toId, listingId, text, threadKey } = req.body;
    if (!toId || !text) return res.status(400).json({ error: 'toId and text required' });
    const db = readDB();
    const sender = db.users.find(u => u.id === req.user.id);
    const receiver = db.users.find(u => u.id === toId);
    if (!receiver) return res.status(404).json({ error: 'Recipient not found' });

    // Generate consistent threadKey if not provided
    const tKey = threadKey || `thread_${[String(req.user.id), String(listingId)].sort().join('_')}_l${String(listingId)}`;

    const msg = {
      id: 'm_' + Date.now() + '_' + Math.random().toString(36).slice(2, 5),
      threadKey: tKey,
      fromId: req.user.id,
      fromName: sender ? sender.name : 'Unknown',
      toId, toName: receiver.name,
      listingId: listingId || null,
      text, ts: Date.now(), read: false
    };
    db.messages.push(msg);
    writeDB(db);
    res.status(201).json(msg);
  } catch (err) {
    console.error('Send message error:', err);
    res.status(500).json({ error: 'Failed to send message' });
  }
});

app.patch('/api/messages/read', authRequired, (req, res) => {
  const { threadKey } = req.body;
  if (!threadKey) return res.status(400).json({ error: 'threadKey required' });
  const db = readDB();
  let count = 0;
  db.messages.forEach(m => {
    if (m.threadKey === threadKey && m.toId === req.user.id && !m.read) {
      m.read = true; count++;
    }
  });
  if (count > 0) writeDB(db);
  res.json({ marked: count });
});

// ── HEALTH ──────────────────────────────────────────────────
app.get('/api/health', (req, res) => {
  const db = readDB();
  res.json({
    status: 'ok',
    time: new Date().toISOString(),
    users: db.users.length,
    listings: db.listings.length,
    messages: db.messages.length
  });
});

app.listen(PORT, () => {
  console.log(`\n🇲🇹  Maltasooq API running at http://localhost:${PORT}`);
  console.log(`     Health: http://localhost:${PORT}/api/health\n`);
});
