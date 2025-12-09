require('dotenv').config();           // <-- load .env

const express = require('express');
const path = require('path');
const bcrypt = require('bcrypt');
const session = require('express-session');
const mongoose = require('mongoose');

const app = express();
const PORT = 3000;

// ---------- MongoDB connection ----------
mongoose
  .connect(process.env.MONGODB_URI, { dbName: 'auth_demo' })
  .then(() => console.log('✅ Connected to MongoDB Atlas'))
  .catch((err) => console.error('MongoDB connection error:', err));


// ---------- User model ----------
const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true }, // hashed password
});

const User = mongoose.model('User', userSchema);

// ---------- Middleware ----------
app.use(express.urlencoded({ extended: true }));

// Static files
app.use('/public', express.static(path.join(__dirname, 'public')));

// Sessions
app.use(
  session({
    secret: process.env.SESSION_SECRET || 'fallback-secret',
    resave: false,
    saveUninitialized: false,
  })
);

// Auth guard
function requireLogin(req, res, next) {
  if (!req.session.userId) {
    return res.redirect('/login');
  }
  next();
}

// ---------- Routes ----------

// Protected home -> index.html
app.get('/', requireLogin, (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Auth page (login + signup UI in auth.html)
app.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, 'auth.html'));
});

app.get('/signup', (req, res) => {
  res.sendFile(path.join(__dirname, 'auth.html'));
});

// Signup
app.post('/signup', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // Check if user already exists
    const existing = await User.findOne({ email });
    if (existing) {
      return res.send('❌ Email already registered. Try login.');
    }

    // Hash password
    const hashed = await bcrypt.hash(password, 10);

    // Save to DB
    await User.create({ name, email, password: hashed });

    return res.redirect('/login');
  } catch (err) {
    console.error('Signup error:', err);
    return res.status(500).send('Something went wrong during signup.');
  }
});

// Login
app.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user) return res.send('❌ User not found.');

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.send('❌ Incorrect password.');

    // Save user info in session
    req.session.userId = user._id.toString();
    req.session.userName = user.name;

    return res.redirect('/');
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).send('Something went wrong during login.');
  }
});

// Optional: for showing name on index.html with fetch('/me')
app.get('/me', async (req, res) => {
  if (!req.session.userId) {
    return res.status(401).json({ loggedIn: false });
  }
  const user = await User.findById(req.session.userId).select('name email');
  res.json({ loggedIn: true, name: user.name, email: user.email });
});

// Logout
app.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/login');
  });
});

// Start server
app.listen(PORT, () => {
  console.log(`🚀 Server running: http://localhost:${PORT}`);
});
