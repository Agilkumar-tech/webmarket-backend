// WebMarket — Backend API
// server.js  |  Node.js + Express + PostgreSQL

require('dotenv').config();
const express = require('express');
const cors    = require('cors');
const bcrypt  = require('bcryptjs');
const jwt     = require('jsonwebtoken');
const { Pool } = require('pg');

const app        = express();
const PORT       = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'webmarket_secret_2025';

// ── DATABASE ─────────────────────────────────────────────────
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
});

// ── MIDDLEWARE ────────────────────────────────────────────────
app.use(cors({ origin: process.env.CLIENT_URL || '*', credentials: true }));
app.use(express.json());

// ── AUTH MIDDLEWARE ───────────────────────────────────────────
const auth = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token provided' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Invalid or expired token' }); }
};
const adminOnly = (req, res, next) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
};

// ── DATABASE INIT ─────────────────────────────────────────────
async function initDB() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id            SERIAL PRIMARY KEY,
        name          VARCHAR(100)  NOT NULL,
        email         VARCHAR(150)  UNIQUE NOT NULL,
        phone         VARCHAR(20)   NOT NULL,
        company       VARCHAR(150),
        password_hash VARCHAR(255)  NOT NULL,
        role          VARCHAR(20)   DEFAULT 'user' CHECK (role IN ('user','seller','admin')),
        created_at    TIMESTAMP DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS listings (
        id          SERIAL PRIMARY KEY,
        title       VARCHAR(200)  NOT NULL,
        description TEXT,
        type        VARCHAR(20)   NOT NULL CHECK (type IN ('website','app')),
        price       NUMERIC(12,2) NOT NULL,
        tech_stack  TEXT[],
        demo_url    VARCHAR(500),
        image_url   VARCHAR(500),
        seller_id   INTEGER REFERENCES users(id) ON DELETE CASCADE,
        status      VARCHAR(20) DEFAULT 'pending' CHECK (status IN ('pending','active','rejected')),
        rating      NUMERIC(3,1) DEFAULT 0,
        reviews     INTEGER DEFAULT 0,
        created_at  TIMESTAMP DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS orders (
        id           SERIAL PRIMARY KEY,
        listing_id   INTEGER REFERENCES listings(id) ON DELETE SET NULL,
        buyer_id     INTEGER REFERENCES users(id) ON DELETE CASCADE,
        total_price  NUMERIC(12,2) NOT NULL,
        advance_paid NUMERIC(12,2) DEFAULT 0,
        status       VARCHAR(30) DEFAULT 'pending_payment'
                       CHECK (status IN ('pending_payment','in_progress','delivered','cancelled')),
        created_at   TIMESTAMP DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS messages (
        id         SERIAL PRIMARY KEY,
        order_id   INTEGER REFERENCES orders(id) ON DELETE CASCADE,
        sender_id  INTEGER REFERENCES users(id) ON DELETE CASCADE,
        text       TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS cart (
        id         SERIAL PRIMARY KEY,
        user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,
        listing_id INTEGER REFERENCES listings(id) ON DELETE CASCADE,
        added_at   TIMESTAMP DEFAULT NOW(),
        UNIQUE(user_id, listing_id)
      );
    `);
    console.log('✅ Database tables ready');
    // Auto-create admin account if it doesn't exist
const bcryptjs = require('bcryptjs');
const adminExists = await client.query("SELECT id FROM users WHERE email='admin@webmarket.com'");
if (!adminExists.rows.length) {
  const hash = await bcryptjs.hash('admin123', 12);
  await client.query(
    "INSERT INTO users(name,email,phone,password_hash,role) VALUES('Admin','admin@webmarket.com','0000000000',$1,'admin')",
    [hash]
  );
  console.log('✅ Admin account created → admin@webmarket.com / admin123');
} else {
  console.log('✅ Admin account exists');
}
  } finally {
    client.release();
  }
}

// ═══════════════════════════════════════════════════════════════
// AUTH
// ═══════════════════════════════════════════════════════════════

app.post('/api/auth/signup', async (req, res) => {
  const { name, email, phone, company, password } = req.body;
  if (!name || !email || !phone || !password)
    return res.status(400).json({ error: 'Name, email, phone and password are required' });
  try {
    const exists = await pool.query('SELECT id FROM users WHERE email=$1', [email]);
    if (exists.rows.length) return res.status(409).json({ error: 'Email already registered' });
    const hash   = await bcrypt.hash(password, 12);
    const result = await pool.query(
      'INSERT INTO users(name,email,phone,company,password_hash) VALUES($1,$2,$3,$4,$5) RETURNING id,name,email,role',
      [name, email, phone, company || null, hash]
    );
    const user  = result.rows[0];
    const token = jwt.sign({ id:user.id, email:user.email, role:user.role }, JWT_SECRET, { expiresIn:'7d' });
    res.status(201).json({ token, user });
  } catch (err) { res.status(500).json({ error: 'Signup failed' }); }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  try {
    const result = await pool.query('SELECT * FROM users WHERE email=$1', [email]);
    const user   = result.rows[0];
    if (!user) return res.status(401).json({ error: 'Invalid email or password' });
    const valid  = await bcrypt.compare(password, user.password_hash);
    if (!valid)  return res.status(401).json({ error: 'Invalid email or password' });
    const token  = jwt.sign({ id:user.id, email:user.email, role:user.role }, JWT_SECRET, { expiresIn:'7d' });
    res.json({ token, user: { id:user.id, name:user.name, email:user.email, role:user.role } });
  } catch (err) { res.status(500).json({ error: 'Login failed' }); }
});

app.get('/api/auth/me', auth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id,name,email,phone,company,role,created_at FROM users WHERE id=$1', [req.user.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'User not found' });
    res.json(result.rows[0]);
  } catch { res.status(500).json({ error: 'Server error' }); }
});

// ═══════════════════════════════════════════════════════════════
// LISTINGS
// ═══════════════════════════════════════════════════════════════

app.get('/api/listings', async (req, res) => {
  const { type, search } = req.query;
  try {
    let q = `SELECT l.*, u.name AS seller_name FROM listings l
             JOIN users u ON l.seller_id=u.id WHERE l.status='active'`;
    const params = [];
    if (type && type !== 'all') { params.push(type); q += ` AND l.type=$${params.length}`; }
    if (search) {
      params.push(`%${search}%`);
      q += ` AND (l.title ILIKE $${params.length} OR l.description ILIKE $${params.length})`;
    }
    q += ' ORDER BY l.created_at DESC';
    const result = await pool.query(q, params);
    res.json(result.rows);
  } catch { res.status(500).json({ error: 'Could not fetch listings' }); }
});

app.get('/api/listings/:id', async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT l.*, u.name AS seller_name FROM listings l JOIN users u ON l.seller_id=u.id WHERE l.id=$1',
      [req.params.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Not found' });
    res.json(result.rows[0]);
  } catch { res.status(500).json({ error: 'Could not fetch listing' }); }
});

app.post('/api/listings', auth, async (req, res) => {
  const { title, description, type, price, tech_stack, demo_url, image_url } = req.body;
  if (!title || !type || !price) return res.status(400).json({ error: 'Title, type and price required' });
  try {
    const result = await pool.query(
      'INSERT INTO listings(title,description,type,price,tech_stack,demo_url,image_url,seller_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *',
      [title, description, type, price, tech_stack||[], demo_url||null, image_url||null, req.user.id]
    );
    res.status(201).json(result.rows[0]);
  } catch { res.status(500).json({ error: 'Could not create listing' }); }
});

// ═══════════════════════════════════════════════════════════════
// ORDERS
// ═══════════════════════════════════════════════════════════════

app.post('/api/orders', auth, async (req, res) => {
  const { listing_id } = req.body;
  try {
    const listing = await pool.query("SELECT * FROM listings WHERE id=$1 AND status='active'", [listing_id]);
    if (!listing.rows.length) return res.status(404).json({ error: 'Listing not found' });
    const result  = await pool.query(
      'INSERT INTO orders(listing_id,buyer_id,total_price) VALUES($1,$2,$3) RETURNING *',
      [listing_id, req.user.id, listing.rows[0].price]
    );
    res.status(201).json(result.rows[0]);
  } catch { res.status(500).json({ error: 'Could not create order' }); }
});

app.get('/api/orders/mine', auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT o.*, l.title, l.type, u.name AS seller_name FROM orders o
       JOIN listings l ON o.listing_id=l.id
       JOIN users u ON l.seller_id=u.id
       WHERE o.buyer_id=$1 ORDER BY o.created_at DESC`,
      [req.user.id]
    );
    res.json(result.rows);
  } catch { res.status(500).json({ error: 'Could not fetch orders' }); }
});

app.patch('/api/orders/:id/pay-advance', auth, async (req, res) => {
  try {
    const order = await pool.query('SELECT * FROM orders WHERE id=$1 AND buyer_id=$2', [req.params.id, req.user.id]);
    if (!order.rows.length) return res.status(404).json({ error: 'Order not found' });
    const advance = Math.round(parseFloat(order.rows[0].total_price) * 0.3);
    const result  = await pool.query(
      "UPDATE orders SET advance_paid=$1, status='in_progress' WHERE id=$2 RETURNING *",
      [advance, req.params.id]
    );
    res.json(result.rows[0]);
  } catch { res.status(500).json({ error: 'Could not process payment' }); }
});

// ═══════════════════════════════════════════════════════════════
// CHAT
// ═══════════════════════════════════════════════════════════════

app.get('/api/chat/:orderId', auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT m.*, u.name AS sender_name FROM messages m
       JOIN users u ON m.sender_id=u.id
       WHERE m.order_id=$1 ORDER BY m.created_at ASC`,
      [req.params.orderId]
    );
    res.json(result.rows);
  } catch { res.status(500).json({ error: 'Could not fetch messages' }); }
});

app.post('/api/chat/:orderId', auth, async (req, res) => {
  const { text } = req.body;
  if (!text?.trim()) return res.status(400).json({ error: 'Message cannot be empty' });
  try {
    const result = await pool.query(
      'INSERT INTO messages(order_id,sender_id,text) VALUES($1,$2,$3) RETURNING *',
      [req.params.orderId, req.user.id, text.trim()]
    );
    res.status(201).json(result.rows[0]);
  } catch { res.status(500).json({ error: 'Could not send message' }); }
});

// ═══════════════════════════════════════════════════════════════
// CART
// ═══════════════════════════════════════════════════════════════

app.get('/api/cart', auth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT c.id, l.* FROM cart c JOIN listings l ON c.listing_id=l.id WHERE c.user_id=$1',
      [req.user.id]
    );
    res.json(result.rows);
  } catch { res.status(500).json({ error: 'Could not fetch cart' }); }
});

app.post('/api/cart', auth, async (req, res) => {
  try {
    await pool.query('INSERT INTO cart(user_id,listing_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [req.user.id, req.body.listing_id]);
    res.json({ success: true });
  } catch { res.status(500).json({ error: 'Could not add to cart' }); }
});

app.delete('/api/cart/:listingId', auth, async (req, res) => {
  try {
    await pool.query('DELETE FROM cart WHERE user_id=$1 AND listing_id=$2', [req.user.id, req.params.listingId]);
    res.json({ success: true });
  } catch { res.status(500).json({ error: 'Could not remove from cart' }); }
});

// ═══════════════════════════════════════════════════════════════
// ADMIN
// ═══════════════════════════════════════════════════════════════

app.get('/api/admin/stats', auth, adminOnly, async (req, res) => {
  try {
    const [u, l, o, r] = await Promise.all([
      pool.query('SELECT COUNT(*) FROM users'),
      pool.query('SELECT COUNT(*) FROM listings'),
      pool.query('SELECT COUNT(*) FROM orders'),
      pool.query("SELECT COALESCE(SUM(advance_paid),0) AS total FROM orders WHERE status!='pending_payment'"),
    ]);
    res.json({ users:parseInt(u.rows[0].count), listings:parseInt(l.rows[0].count), orders:parseInt(o.rows[0].count), revenue:parseFloat(r.rows[0].total) });
  } catch { res.status(500).json({ error: 'Could not fetch stats' }); }
});

app.get('/api/admin/listings', auth, adminOnly, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT l.*, u.name AS seller_name FROM listings l JOIN users u ON l.seller_id=u.id ORDER BY l.created_at DESC'
    );
    res.json(result.rows);
  } catch { res.status(500).json({ error: 'Could not fetch listings' }); }
});

app.patch('/api/admin/listings/:id', auth, adminOnly, async (req, res) => {
  const { status } = req.body;
  if (!['pending','active','rejected'].includes(status)) return res.status(400).json({ error: 'Invalid status' });
  try {
    const result = await pool.query('UPDATE listings SET status=$1 WHERE id=$2 RETURNING *', [status, req.params.id]);
    res.json(result.rows[0]);
  } catch { res.status(500).json({ error: 'Could not update listing' }); }
});

app.get('/api/admin/users', auth, adminOnly, async (req, res) => {
  try {
    const result = await pool.query('SELECT id,name,email,phone,company,role,created_at FROM users ORDER BY created_at DESC');
    res.json(result.rows);
  } catch { res.status(500).json({ error: 'Could not fetch users' }); }
});

app.patch('/api/admin/users/:id/role', auth, adminOnly, async (req, res) => {
  const { role } = req.body;
  if (!['user','seller','admin'].includes(role)) return res.status(400).json({ error: 'Invalid role' });
  try {
    const result = await pool.query('UPDATE users SET role=$1 WHERE id=$2 RETURNING id,name,email,role', [role, req.params.id]);
    res.json(result.rows[0]);
  } catch { res.status(500).json({ error: 'Could not update role' }); }
});

app.get('/api/admin/orders', auth, adminOnly, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT o.*, l.title AS product, u.name AS buyer FROM orders o
       JOIN listings l ON o.listing_id=l.id
       JOIN users u ON o.buyer_id=u.id
       ORDER BY o.created_at DESC`
    );
    res.json(result.rows);
  } catch { res.status(500).json({ error: 'Could not fetch orders' }); }
});

// ── HEALTH ────────────────────────────────────────────────────
app.get('/health', (_req, res) => res.json({ status:'ok', time:new Date().toISOString() }));

// ── START ─────────────────────────────────────────────────────
initDB().then(() => {
  app.listen(PORT, () => {
    console.log(`🚀 WebMarket API → http://localhost:${PORT}`);
    console.log(`🏥 Health check  → http://localhost:${PORT}/health`);
  });
}).catch(err => {
  console.error('❌ DB init failed:', err.message);
  process.exit(1);
});
