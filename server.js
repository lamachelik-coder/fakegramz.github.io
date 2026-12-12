import 'dotenv/config';
import express from 'express';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import bcrypt from 'bcryptjs';
import Database from 'better-sqlite3';
import jwt from 'jsonwebtoken';
import { Server } from 'socket.io';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const server = http.createServer(app);
const io = new Server(server);
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('Set JWT_SECRET in .env (at least 32 characters).');
  process.exit(1);
}

const dataDir = path.join(__dirname, 'data');
await import('node:fs/promises').then(fs => fs.mkdir(dataDir, { recursive: true }));
const db = new Database(path.join(dataDir, 'fakegram.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS channels (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 slug TEXT UNIQUE NOT NULL,
 title TEXT NOT NULL,
 description TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 room TEXT NOT NULL,
 user_id INTEGER NOT NULL,
 username TEXT NOT NULL,
 body TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const seedChannels = [
 ['fakegramsecurity','FakeGram Security','Официальные новости безопасности и защиты аккаунтов.'],
 ['fakegramnews','FakeGram News','Официальные новости и объявления FakeGram.'],
 ['fakegramupdate','FakeGram Update','Обновления, новые функции и исправления.']
];
const insertChannel = db.prepare('INSERT OR IGNORE INTO channels (slug,title,description) VALUES (?,?,?)');
seedChannels.forEach(c => insertChannel.run(...c));

const seedUsers = [
 ['Zevs', process.env.ZEVS_PASSWORD, 'creator'],
 ['Buxtarik', process.env.BUXTARIK_PASSWORD, 'creator'],
 ['Weizer', process.env.WEIZER_PASSWORD, 'admin']
];
for (const [username, password, role] of seedUsers) {
  if (!password) continue;
  const existing = db.prepare('SELECT id FROM users WHERE username=?').get(username);
  if (!existing) {
    const hash = await bcrypt.hash(password, 12);
    db.prepare('INSERT INTO users (username,password_hash,role) VALUES (?,?,?)').run(username, hash, role);
  }
}
if (!process.env.ZEVS_PASSWORD || !process.env.BUXTARIK_PASSWORD || !process.env.WEIZER_PASSWORD) {
  console.warn('One or more founder/admin seed passwords are not set. Add them to .env before first launch.');
}

app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer /, '');
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Требуется вход в аккаунт.' });
  }
}
function canManage(actor, target) {
  if (actor.role === 'creator') return true;
  return actor.role === 'admin' && target.role === 'user';
}
const publicUser = u => ({ id: u.id, username: u.username, role: u.role });

app.post('/api/register', async (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  if (!/^[a-zA-Z0-9_]{3,24}$/.test(username) || password.length < 10) {
    return res.status(400).json({ error: 'Имя: 3–24 символа (латиница, цифры, _); пароль: минимум 10 символов.' });
  }
  try {
    const hash = await bcrypt.hash(password, 12);
    const info = db.prepare('INSERT INTO users (username,password_hash,role) VALUES (?,?,?)').run(username, hash);
    res.json({ ok: true, user: { id: info.lastInsertRowid, username, role: 'user' } });
  } catch {
    res.status(409).json({ error: 'Такой пользователь уже существует.' });
  }
});

app.post('/api/login', async (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  const user = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: 'Неверное имя пользователя или пароль.' });
  }
  const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: publicUser(user) });
});

app.get('/api/me', auth, (req, res) => res.json({ user: req.user }));
app.get('/api/channels', (req, res) => res.json(db.prepare('SELECT slug,title,description FROM channels ORDER BY id').all()));
app.get('/api/messages/:room', auth, (req, res) => {
  const room = String(req.params.room).slice(0, 80);
  const rows = db.prepare('SELECT id,room,username,body,created_at AS createdAt FROM messages WHERE room=? ORDER BY id DESC LIMIT 100').all(room).reverse();
  res.json(rows);
});
app.post('/api/messages', auth, (req, res) => {
  const room = String(req.body.room || '').slice(0, 80);
  const body = String(req.body.body || '').trim().slice(0, 4000);
  if (!room || !body) return res.status(400).json({ error: 'Пустое сообщение.' });
  const info = db.prepare('INSERT INTO messages (room,user_id,username,body) VALUES (?,?,?,?)')
    .run(room, req.user.id, req.user.username, body);
  const message = db.prepare('SELECT id,room,username,body,created_at AS createdAt FROM messages WHERE id=?').get(info.lastInsertRowid);
  io.to(room).emit('message', message);
  res.json(message);
});
app.get('/api/admin/users', auth, (req, res) => {
  if (!['creator','admin'].includes(req.user.role)) return res.status(403).json({ error: 'Недостаточно прав.' });
  res.json(db.prepare('SELECT id,username,role,created_at AS createdAt FROM users ORDER BY id').all());
});
app.patch('/api/admin/users/:id/role', auth, (req, res) => {
  if (req.user.role !== 'creator') return res.status(403).json({ error: 'Менять роли может только создатель.' });
  const target = db.prepare('SELECT * FROM users WHERE id=?').get(Number(req.params.id));
  const role = String(req.body.role || '');
  if (!target || !['user','admin'].includes(role) || target.role === 'creator') {
    return res.status(400).json({ error: 'Недопустимое изменение роли.' });
  }
  db.prepare('UPDATE users SET role=? WHERE id=?').run(role, target.id);
  res.json({ ok: true });
});
app.delete('/api/admin/users/:id', auth, (req, res) => {
  if (req.user.role !== 'creator') return res.status(403).json({ error: 'Удалять аккаунты может только создатель.' });
  const target = db.prepare('SELECT * FROM users WHERE id=?').get(Number(req.params.id));
  if (!target || target.role === 'creator') return res.status(400).json({ error: 'Нельзя удалить этот аккаунт.' });
  db.prepare('DELETE FROM users WHERE id=?').run(target.id);
  res.json({ ok: true });
});

io.use((socket, next) => {
  try {
    socket.user = jwt.verify(socket.handshake.auth?.token, JWT_SECRET);
    next();
  } catch { next(new Error('Unauthorized')); }
});
io.on('connection', socket => {
  socket.on('join', room => {
    if (typeof room === 'string' && /^[a-zA-Z0-9_-]{1,80}$/.test(room)) socket.join(room);
  });
});

server.listen(PORT, () => console.log(`FakeGram is running at http://localhost:${PORT}`));
