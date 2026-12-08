require('dotenv').config();
const express = require('express');
const multer = require('multer');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');

const app = express();
const upload = multer({ dest: 'uploads/' });
const db = new Database('database.db');

const JWT_SECRET = process.env.JWT_SECRET || 'my-super-secret-key-2026';

app.use(express.json());
app.use(express.static('public'));

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    account_name TEXT
  );

  CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    date TEXT,
    amount REAL,
    type TEXT,
    sender TEXT,
    receiver TEXT,
    category TEXT,
    note TEXT,
    transRef TEXT,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );
`);

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: 'กรุณาเข้าสู่ระบบก่อน' });

  const token = authHeader.split(' ')[1];
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (err) {
    res.status(401).json({ error: 'เซสชันหมดอายุ กรุณาเข้าสู่ระบบใหม่' });
  }
}

app.post('/api/register', (req, res) => {
  const { username, password, accountName } = req.body;
  if (!username || !password || !accountName) {
    return res.status(400).json({ error: 'กรุณากรอกข้อมูลให้ครบทุกช่อง' });
  }

  try {
    const hashedPassword = bcrypt.hashSync(password, 10);
    const stmt = db.prepare('INSERT INTO users (username, password, account_name) VALUES (?, ?, ?)');
    const info = stmt.run(username, hashedPassword, accountName);

    const token = jwt.sign({ id: info.lastInsertRowid, username, accountName }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ success: true, token, user: { username, accountName } });
  } catch (err) {
    res.status(400).json({ error: 'ชื่อผู้ใช้นี้มีคนใช้แล้ว' });
  }
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  }

  const token = jwt.sign({ id: user.id, username: user.username, accountName: user.account_name }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ success: true, token, user: { username: user.username, accountName: user.account_name } });
});

app.get('/api/transactions', authMiddleware, (req, res) => {
  const rows = db.prepare('SELECT * FROM transactions WHERE user_id = ? ORDER BY id DESC').all(req.user.id);
  res.json({ success: true, data: rows });
});

app.post('/api/scan-slip', authMiddleware, upload.single('slip'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ success: false, error: 'กรุณาอัปโหลดรูปสลิป' });

    const imageBase64 = fs.readFileSync(req.file.path, { encoding: 'base64' });
    const myAccountName = req.user.accountName;

    const prompt = `อ่านข้อมูลจากสลิปโอนเงินนี้และตอบกลับเป็น JSON เท่านั้น
    ชื่อเจ้าของบัญชีคือ "${myAccountName}"
    - หากชื่อผู้โอน (sender) มีคำว่า "${myAccountName}" ให้กำหนด type เป็น "expense"
    - หากชื่อผู้รับเงิน (receiver) มีคำว่า "${myAccountName}" ให้กำหนด type เป็น "income"
    - หากไม่ตรงกับชื่อใดเลย ให้กำหนดเป็น "expense"
    - แปลงวันที่ให้อยู่ในรูปแบบ YYYY-MM-DD HH:mm (ปี ค.ศ.)
    - วิเคราะห์ category จาก: อาหาร, เดินทาง, ช้อปปิ้ง, บิล/ค่าน้ำไฟ, โอนเงิน, เงินเดือน/รายรับ, อื่นๆ
    โครงสร้าง JSON: {"date": "...", "amount": 0, "type": "expense", "sender": "...", "receiver": "...", "category": "...", "note": "...", "transRef": "..."}`;

    const apiUrl = `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${process.env.GEMINI_API_KEY}`;

    const apiRes = await fetch(apiUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{
          role: 'user',
          parts: [
            { inlineData: { mimeType: req.file.mimetype, data: imageBase64 } },
            { text: prompt }
          ]
        }],
        generationConfig: { responseMimeType: 'application/json' }
      })
    });

    const resultJson = await apiRes.json();
    if (fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);

    if (!apiRes.ok) {
      console.error('API Error:', JSON.stringify(resultJson));
      return res.status(500).json({ success: false, error: resultJson.error?.message || 'API Error' });
    }

    const rawText = resultJson.candidates[0].content.parts[0].text;
    const slip = JSON.parse(rawText);

    if (slip.transRef) {
      const dup = db.prepare('SELECT id FROM transactions WHERE user_id = ? AND transRef = ?').get(req.user.id, slip.transRef);
      if (dup) {
        return res.json({ success: false, error: `สลิปซ้ำ (ยอด ${slip.amount} บาท เคยบันทึกไปแล้ว)` });
      }
    }

    const stmt = db.prepare(`
      INSERT INTO transactions (user_id, date, amount, type, sender, receiver, category, note, transRef)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const info = stmt.run(req.user.id, slip.date, slip.amount, slip.type, slip.sender, slip.receiver, slip.category, slip.note || '-', slip.transRef);

    res.json({ success: true, data: { id: info.lastInsertRowid, ...slip } });
  } catch (error) {
    console.error(error);
    if (req.file && fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
    res.status(500).json({ success: false, error: 'อ่านสลิปไม่ได้: ' + error.message });
  }
});

app.post('/api/transactions', authMiddleware, (req, res) => {
  const { date, amount, type, sender, receiver, category, note, transRef } = req.body;
  const stmt = db.prepare(`
    INSERT INTO transactions (user_id, date, amount, type, sender, receiver, category, note, transRef)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const info = stmt.run(req.user.id, date, amount, type, sender, receiver, category, note, transRef);
  res.json({ success: true, id: info.lastInsertRowid });
});

app.put('/api/transactions/:id', authMiddleware, (req, res) => {
  db.prepare('UPDATE transactions SET category = ? WHERE id = ? AND user_id = ?')
    .run(req.body.category, req.params.id, req.user.id);
  res.json({ success: true });
});

app.delete('/api/transactions/:id', authMiddleware, (req, res) => {
  db.prepare('DELETE FROM transactions WHERE id = ? AND user_id = ?')
    .run(req.params.id, req.user.id);
  res.json({ success: true });
});

app.listen(3000, () => {
  console.log('✅ เซิร์ฟเวอร์พร้อมใช้งาน (รองรับคีย์ AQ) ที่ http://localhost:3000');
});