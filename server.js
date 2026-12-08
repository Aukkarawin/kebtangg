require('dotenv').config();
const express = require('express');
const multer = require('multer');
const initSqlJs = require('sql.js');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

const app = express();
const isVercel = process.env.VERCEL === '1';
const dataDir = isVercel ? '/tmp' : __dirname;
const uploadDir = path.join(dataDir, 'uploads');
const dbPath = path.join(dataDir, 'database.db');
const wasmCachePath = path.join(dataDir, 'sql-wasm.wasm');

if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

const upload = multer({ dest: uploadDir });
const JWT_SECRET = process.env.JWT_SECRET || 'matcha-secret-key-2026';

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

let db = null;

function saveDB() {
  if (!db) return;
  const data = db.export();
  fs.writeFileSync(dbPath, Buffer.from(data));
}

async function getDB() {
  if (db) return db;

  if (!fs.existsSync(wasmCachePath)) {
    const wasmRes = await fetch('https://cdnjs.cloudflare.com/ajax/libs/sql.js/1.11.0/sql-wasm.wasm');
    if (!wasmRes.ok) throw new Error('ไม่สามารถดาวน์โหลดไฟล์ฐานข้อมูลได้');
    const wasmBuffer = Buffer.from(await wasmRes.arrayBuffer());
    fs.writeFileSync(wasmCachePath, wasmBuffer);
  }

  const SQL = await initSqlJs({
    locateFile: () => wasmCachePath
  });

  if (fs.existsSync(dbPath)) {
    const fileBuffer = fs.readFileSync(dbPath);
    db = new SQL.Database(fileBuffer);
  } else {
    db = new SQL.Database();
  }

  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE,
      password TEXT,
      accountName TEXT
    );
    CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      userId INTEGER,
      date TEXT,
      amount REAL,
      type TEXT,
      sender TEXT,
      receiver TEXT,
      category TEXT,
      note TEXT,
      transRef TEXT
    );
  `);
  saveDB();
  return db;
}

function queryOne(database, sql, params = []) {
  const stmt = database.prepare(sql);
  stmt.bind(params);
  let row = null;
  if (stmt.step()) {
    row = stmt.getAsObject();
  }
  stmt.free();
  return row;
}

function queryAll(database, sql, params = []) {
  const stmt = database.prepare(sql);
  stmt.bind(params);
  const rows = [];
  while (stmt.step()) {
    rows.push(stmt.getAsObject());
  }
  stmt.free();
  return rows;
}

function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: 'กรุณาเข้าสู่ระบบ' });
  try {
    const token = header.split(' ')[1];
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token หมดอายุ กรุณาเข้าสู่ระบบใหม่' });
  }
}

app.post('/api/register', async (req, res) => {
  const { username, password, accountName } = req.body;
  if (!username || !password || !accountName) {
    return res.status(400).json({ error: 'กรุณากรอกข้อมูลให้ครบถ้วน' });
  }
  try {
    const database = await getDB();
    const existing = queryOne(database, 'SELECT id FROM users WHERE username = ?', [username]);
    if (existing) {
      return res.status(400).json({ error: 'ชื่อผู้ใช้นี้ถูกใช้งานแล้ว' });
    }

    const hashed = bcrypt.hashSync(password, 10);
    database.run('INSERT INTO users (username, password, accountName) VALUES (?, ?, ?)', [username, hashed, accountName]);
    const newUser = queryOne(database, 'SELECT id, username, accountName FROM users WHERE username = ?', [username]);
    saveDB();

    const token = jwt.sign(newUser, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: newUser });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'เกิดข้อผิดพลาด: ' + err.message });
  }
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const database = await getDB();
    const user = queryOne(database, 'SELECT * FROM users WHERE username = ?', [username]);
    if (!user || !bcrypt.compareSync(password, user.password)) {
      return res.status(400).json({ error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
    }
    const payload = { id: user.id, username: user.username, accountName: user.accountName };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: payload });
  } catch (err) {
    res.status(500).json({ error: 'เกิดข้อผิดพลาด: ' + err.message });
  }
});

app.get('/api/transactions', auth, async (req, res) => {
  try {
    const database = await getDB();
    const rows = queryAll(database, 'SELECT * FROM transactions WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    res.json({ data: rows });
  } catch (err) {
    res.status(500).json({ error: 'ไม่สามารถดึงข้อมูลรายการได้' });
  }
});

app.post('/api/transactions', auth, async (req, res) => {
  const { date, amount, type, sender, receiver, category, note, transRef } = req.body;
  try {
    const database = await getDB();
    database.run(
      'INSERT INTO transactions (userId, date, amount, type, sender, receiver, category, note, transRef) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [req.user.id, date, amount, type, sender, receiver, category, note, transRef || '']
    );
    saveDB();
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'ไม่สามารถบันทึกรายการได้' });
  }
});

app.put('/api/transactions/:id', auth, async (req, res) => {
  try {
    const database = await getDB();
    database.run('UPDATE transactions SET category = ? WHERE id = ? AND userId = ?', [req.body.category, Number(req.params.id), req.user.id]);
    saveDB();
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'ไม่สามารถอัปเดตหมวดหมู่ได้' });
  }
});

app.delete('/api/transactions/:id', auth, async (req, res) => {
  try {
    const database = await getDB();
    database.run('DELETE FROM transactions WHERE id = ? AND userId = ?', [Number(req.params.id), req.user.id]);
    saveDB();
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'ไม่สามารถลบรายการได้' });
  }
});

app.post('/api/scan-slip', auth, upload.single('slip'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'ไม่พบไฟล์รูปภาพ' });

  try {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) throw new Error('ยังไม่ได้ตั้งค่า GEMINI_API_KEY ในระบบ');

    const imageBase64 = fs.readFileSync(req.file.path).toString('base64');
    const mimeType = req.file.mimetype || 'image/jpeg';
    const accountName = req.user.accountName;

    const prompt = `อ่านข้อมูลจากสลิปโอนเงินนี้และตอบกลับเป็น JSON เท่านั้น (ห้ามมี markdown หรือข้อความอื่น) ตามรูปแบบนี้:
{
  "date": "YYYY-MM-DD HH:mm",
  "amount": 0.00,
  "sender": "ชื่อผู้โอน",
  "receiver": "ชื่อผู้รับ",
  "transRef": "รหัสอ้างอิงสลิป",
  "category": "เลือก 1 หมวดหมู่จาก: อาหาร, เดินทาง, ช้อปปิ้ง, บิล/ค่าน้ำไฟ, โอนเงิน, เงินเดือน/รายรับ, อื่นๆ",
  "note": "บันทึกช่วยจำสั้นๆ"
}`;

    const url = `https://aiplatform.googleapis.com/v1/publishers/google/models/gemini-3.5-flash-lite:generateContent?key=${apiKey}`;
    const apiRes = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{
          role: 'user',
          parts: [
            { text: prompt },
            { inlineData: { mimeType, data: imageBase64 } }
          ]
        }]
      })
    });

    const data = await apiRes.json();
    if (!apiRes.ok) {
      throw new Error(data.error?.message || 'เกิดข้อผิดพลาดจาก Gemini API');
    }

    const rawText = data.candidates?.[0]?.content?.parts?.[0]?.text || '{}';
    const cleanJson = rawText.replace(/```json|```/g, '').trim();
    const parsed = JSON.parse(cleanJson);

    const isIncome = parsed.receiver && parsed.receiver.includes(accountName);
    const type = isIncome ? 'income' : 'expense';

    const database = await getDB();
    database.run(
      'INSERT INTO transactions (userId, date, amount, type, sender, receiver, category, note, transRef) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [
        req.user.id,
        parsed.date || new Date().toISOString().slice(0, 16).replace('T', ' '),
        parseFloat(parsed.amount) || 0,
        type,
        parsed.sender || '-',
        parsed.receiver || '-',
        parsed.category || 'อื่นๆ',
        parsed.note || '',
        parsed.transRef || ''
      ]
    );
    saveDB();

    fs.unlinkSync(req.file.path);
    res.json({ success: true, data: parsed });
  } catch (err) {
    if (req.file && fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
    res.status(500).json({ success: false, error: err.message });
  }
});

const PORT = process.env.PORT || 3000;
if (!isVercel) {
  app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
}

module.exports = app;
