
const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const session = require('express-session');
const path = require('path');

const app = express();
const port = 5000;

// Middleware
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));
app.use(express.static('.'));
app.use(session({
  secret: 'your-secret-key-change-this',
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false }
}));

// Initialize SQLite database
const db = new sqlite3.Database('./users.db');

// Create users table if it doesn't exist
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER UNIQUE NOT NULL,
    display_name TEXT,
    description TEXT,
    audio_url TEXT,
    background_url TEXT,
    banner_url TEXT,
    profile_picture TEXT,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id)
  )`);
});

// Routes
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, 'login.html'));
});

app.get('/dashboard', (req, res) => {
  if (!req.session.userId) {
    return res.redirect('/login');
  }
  res.sendFile(path.join(__dirname, 'dashboard/dashboard.html'));
});

// Register endpoint
app.post('/api/register', async (req, res) => {
  const { username, email, password } = req.body;
  
  if (!username || !email || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }
  
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    
    db.run(
      'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
      [username, email, hashedPassword],
      function(err) {
        if (err) {
          if (err.message.includes('UNIQUE constraint failed')) {
            return res.status(400).json({ error: 'Username or email already exists' });
          }
          return res.status(500).json({ error: 'Database error' });
        }
        
        req.session.userId = this.lastID;
        req.session.username = username;
        res.json({ success: true, message: 'Registration successful' });
      }
    );
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Login endpoint
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required' });
  }
  
  db.get(
    'SELECT * FROM users WHERE username = ? OR email = ?',
    [username, username],
    async (err, user) => {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }
      
      if (!user) {
        return res.status(400).json({ error: 'Invalid credentials' });
      }
      
      try {
        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) {
          return res.status(400).json({ error: 'Invalid credentials' });
        }
        
        req.session.userId = user.id;
        req.session.username = user.username;
        res.json({ success: true, message: 'Login successful' });
      } catch (error) {
        res.status(500).json({ error: 'Server error' });
      }
    }
  );
});

// Logout endpoint
app.post('/api/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({ error: 'Could not log out' });
    }
    res.json({ success: true, message: 'Logged out successfully' });
  });
});

// Get current user info
app.get('/api/user', (req, res) => {
  if (!req.session.userId) {
    return res.status(401).json({ error: 'Not authenticated' });
  }
  
  db.get(
    'SELECT id, username, email, created_at FROM users WHERE id = ?',
    [req.session.userId],
    (err, user) => {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }
      
      if (!user) {
        return res.status(404).json({ error: 'User not found' });
      }
      
      res.json(user);
    }
  );
});

// Save profile data
app.post('/api/profile', (req, res) => {
  console.log('Session data:', req.session); // Debug log
  console.log('User ID from session:', req.session.userId); // Debug log
  
  if (!req.session.userId) {
    console.log('Authentication failed: No user ID in session');
    return res.status(401).json({ error: 'Not authenticated' });
  }
  
  const { displayName, description, audioUrl, backgroundUrl, bannerUrl, profilePicture } = req.body;
  
  console.log('Saving profile data:', { displayName, description, audioUrl, backgroundUrl, bannerUrl, profilePicture }); // Debug log
  
  db.run(
    `INSERT OR REPLACE INTO profiles (user_id, display_name, description, audio_url, background_url, banner_url, profile_picture) 
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [req.session.userId, displayName, description, audioUrl, backgroundUrl, bannerUrl, profilePicture],
    function(err) {
      if (err) {
        console.error('Database error:', err);
        return res.status(500).json({ error: 'Database error' });
      }
      console.log('Profile saved successfully');
      res.json({ success: true });
    }
  );
});

// Get profile data
app.get('/api/profile', (req, res) => {
  console.log('Get profile - Session data:', req.session); // Debug log
  console.log('Get profile - User ID from session:', req.session.userId); // Debug log
  
  if (!req.session.userId) {
    console.log('Get profile - Authentication failed: No user ID in session');
    return res.status(401).json({ error: 'Not authenticated' });
  }
  
  db.get(
    'SELECT * FROM profiles WHERE user_id = ?',
    [req.session.userId],
    (err, profile) => {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }
      
      res.json(profile || {});
    }
  );
});

app.listen(port, '0.0.0.0', () => {
  console.log(`Server running on http://0.0.0.0:${port}`);
});
