require('dotenv').config();
const express = require('express');
const multer = require('multer');
const initSqlJs = require('sql.js/dist/sql-asm.js');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

const app = express();
const isVercel = process.env.VERCEL === '1';
const dataDir = isVercel ? '/tmp' : __dirname;
const uploadDir = path.join(dataDir, 'uploads');
const dbPath = path.join(dataDir, 'database.db');

if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

const upload = multer({ dest: uploadDir });
const JWT_SECRET = process.env.JWT_SECRET || 'matcha-secret-key-2026';

app.use(express.json({ limit: '5mb' }));
app.use(express.static(path.join(__dirname, 'public')));

let db = null;

function saveDB() {
  if (!db) return;
  const data = db.export();
  fs.writeFileSync(dbPath, Buffer.from(data));
}

async function getDB() {
  if (db) return db;

  const SQL = await initSqlJs();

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
    CREATE TABLE IF NOT EXISTS goals (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      userId INTEGER,
      title TEXT,
      targetAmount REAL,
      savedAmount REAL DEFAULT 0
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

// --- API สมัครสมาชิก / เข้าสู่ระบบ ---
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

// --- API ซิงก์ข้อมูลเมื่อ Vercel สลับ Container ---
app.post('/api/sync', auth, async (req, res) => {
  try {
    const database = await getDB();
    const { transactions = [], goals = [] } = req.body;

    const currentTx = queryAll(database, 'SELECT id FROM transactions WHERE userId = ?', [req.user.id]);
    if (currentTx.length === 0 && transactions.length > 0) {
      for (const t of [...transactions].reverse()) {
        database.run(
          'INSERT INTO transactions (userId, date, amount, type, sender, receiver, category, note, transRef) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
          [req.user.id, t.date, t.amount, t.type, t.sender, t.receiver, t.category, t.note, t.transRef || '']
        );
      }
    }

    const currentGoals = queryAll(database, 'SELECT id FROM goals WHERE userId = ?', [req.user.id]);
    if (currentGoals.length === 0 && goals.length > 0) {
      for (const g of [...goals].reverse()) {
        database.run(
          'INSERT INTO goals (userId, title, targetAmount, savedAmount) VALUES (?, ?, ?, ?)',
          [req.user.id, g.title, g.targetAmount, g.savedAmount || 0]
        );
      }
    }

    saveDB();
    const updatedTx = queryAll(database, 'SELECT * FROM transactions WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    const updatedGoals = queryAll(database, 'SELECT * FROM goals WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    res.json({ transactions: updatedTx, goals: updatedGoals });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- API รายรับ-รายจ่าย ---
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
    const rows = queryAll(database, 'SELECT * FROM transactions WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    res.json({ success: true, transactions: rows });
  } catch (err) {
    res.status(500).json({ error: 'ไม่สามารถบันทึกรายการได้' });
  }
});

app.put('/api/transactions/:id', auth, async (req, res) => {
  try {
    const database = await getDB();
    if (req.body.category) {
      database.run('UPDATE transactions SET category = ? WHERE id = ? AND userId = ?', [req.body.category, Number(req.params.id), req.user.id]);
    }
    if (req.body.type) {
      database.run('UPDATE transactions SET type = ? WHERE id = ? AND userId = ?', [req.body.type, Number(req.params.id), req.user.id]);
    }
    saveDB();
    const rows = queryAll(database, 'SELECT * FROM transactions WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    res.json({ success: true, transactions: rows });
  } catch (err) {
    res.status(500).json({ error: 'ไม่สามารถอัปเดตรายการได้' });
  }
});

app.delete('/api/transactions/:id', auth, async (req, res) => {
  try {
    const database = await getDB();
    const txId = Number(req.params.id);
    const targetTx = queryOne(database, 'SELECT * FROM transactions WHERE id = ? AND userId = ?', [txId, req.user.id]);

    // หากลบรายการที่เป็นการออมเข้าเป้าหมาย ให้หักยอดเงินในเป้าหมายนั้นคืนด้วย
    if (targetTx && targetTx.category === 'ออมเงินเป้าหมาย') {
      const userGoals = queryAll(database, 'SELECT * FROM goals WHERE userId = ?', [req.user.id]);
      const matchedGoal = userGoals.find(g => (targetTx.note || '').includes(`"${g.title}"`));
      if (matchedGoal) {
        const newSaved = Math.max(0, (parseFloat(matchedGoal.savedAmount) || 0) - (parseFloat(targetTx.amount) || 0));
        database.run('UPDATE goals SET savedAmount = ? WHERE id = ? AND userId = ?', [newSaved, matchedGoal.id, req.user.id]);
      }
    }

    database.run('DELETE FROM transactions WHERE id = ? AND userId = ?', [txId, req.user.id]);
    saveDB();
    const rows = queryAll(database, 'SELECT * FROM transactions WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    const goals = queryAll(database, 'SELECT * FROM goals WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    res.json({ success: true, transactions: rows, goals });
  } catch (err) {
    res.status(500).json({ error: 'ไม่สามารถลบรายการได้' });
  }
});

// --- API เป้าหมายการออม (Goals) ---
app.get('/api/goals', auth, async (req, res) => {
  try {
    const database = await getDB();
    const rows = queryAll(database, 'SELECT * FROM goals WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    res.json({ data: rows });
  } catch (err) {
    res.status(500).json({ error: 'ไม่สามารถดึงข้อมูลเป้าหมายได้' });
  }
});

app.post('/api/goals', auth, async (req, res) => {
  const { title, targetAmount } = req.body;
  if (!title || !targetAmount) return res.status(400).json({ error: 'กรุณากรอกชื่อเป้าหมายและจำนวนเงิน' });
  try {
    const database = await getDB();
    database.run('INSERT INTO goals (userId, title, targetAmount, savedAmount) VALUES (?, ?, ?, 0)', [req.user.id, title, parseFloat(targetAmount)]);
    saveDB();
    const rows = queryAll(database, 'SELECT * FROM goals WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    res.json({ success: true, goals: rows });
  } catch (err) {
    res.status(500).json({ error: 'ไม่สามารถสร้างเป้าหมายได้' });
  }
});

app.post('/api/goals/:id/allocate', auth, async (req, res) => {
  const addAmount = parseFloat(req.body.amount);
  const deductFromIncome = req.body.deductFromIncome !== false;
  if (!addAmount || addAmount <= 0) return res.status(400).json({ error: 'จำนวนเงินไม่ถูกต้อง' });

  try {
    const database = await getDB();
    const goal = queryOne(database, 'SELECT * FROM goals WHERE id = ? AND userId = ?', [Number(req.params.id), req.user.id]);
    if (!goal) return res.status(404).json({ error: 'ไม่พบเป้าหมาย' });

    const newSaved = (parseFloat(goal.savedAmount) || 0) + addAmount;
    database.run('UPDATE goals SET savedAmount = ? WHERE id = ? AND userId = ?', [newSaved, Number(req.params.id), req.user.id]);

    if (deductFromIncome) {
      const now = new Date();
      const dateStr = now.getFullYear() + '-' +
        String(now.getMonth() + 1).padStart(2, '0') + '-' +
        String(now.getDate()).padStart(2, '0') + ' ' +
        String(now.getHours()).padStart(2, '0') + ':' +
        String(now.getMinutes()).padStart(2, '0');

      database.run(
        'INSERT INTO transactions (userId, date, amount, type, sender, receiver, category, note, transRef) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
        [req.user.id, dateStr, addAmount, 'expense', 'รายได้หลัก', `กระปุกเป้าหมาย: ${goal.title}`, 'ออมเงินเป้าหมาย', `หักออมเข้าเป้าหมาย "${goal.title}"`, '']
      );
    }

    saveDB();
    const updatedTx = queryAll(database, 'SELECT * FROM transactions WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    const updatedGoals = queryAll(database, 'SELECT * FROM goals WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    res.json({ success: true, transactions: updatedTx, goals: updatedGoals });
  } catch (err) {
    res.status(500).json({ error: 'ไม่สามารถจัดสรรเงินเข้าเป้าหมายได้' });
  }
});

app.delete('/api/goals/:id', auth, async (req, res) => {
  try {
    const database = await getDB();
    database.run('DELETE FROM goals WHERE id = ? AND userId = ?', [Number(req.params.id), req.user.id]);
    saveDB();
    const rows = queryAll(database, 'SELECT * FROM goals WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    res.json({ success: true, goals: rows });
  } catch (err) {
    res.status(500).json({ error: 'ไม่สามารถลบเป้าหมายได้' });
  }
});

// --- API สแกนสลิปด้วย Gemini ---
app.post('/api/scan-slip', auth, upload.single('slip'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'ไม่พบไฟล์รูปภาพ' });

  try {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) throw new Error('ยังไม่ได้ตั้งค่า GEMINI_API_KEY ในระบบ');

    const database = await getDB();

    let clientGoals = [];
    try {
      if (req.body.goalsBackup) clientGoals = JSON.parse(req.body.goalsBackup);
    } catch {}

    let userGoals = queryAll(database, 'SELECT id, title, savedAmount, targetAmount FROM goals WHERE userId = ?', [req.user.id]);
    if (userGoals.length === 0 && clientGoals.length > 0) {
      for (const g of [...clientGoals].reverse()) {
        database.run(
          'INSERT INTO goals (userId, title, targetAmount, savedAmount) VALUES (?, ?, ?, ?)',
          [req.user.id, g.title, g.targetAmount, g.savedAmount || 0]
        );
      }
      saveDB();
      userGoals = queryAll(database, 'SELECT id, title, savedAmount, targetAmount FROM goals WHERE userId = ?', [req.user.id]);
    }

    const goalListText = userGoals.length
      ? userGoals.map(g => `- ID:${g.id} ชื่อเป้าหมาย "${g.title}"`).join('\n')
      : 'ไม่มีเป้าหมาย';

    const imageBase64 = fs.readFileSync(req.file.path).toString('base64');
    const mimeType = req.file.mimetype || 'image/jpeg';
    const accountName = req.user.accountName;

    const prompt = `อ่านข้อมูลจากสลิปโอนเงินนี้ โดยเฉพาะชื่อผู้รับเงินและข้อความในช่อง "บันทึกช่วยจำ / Memo / Note" (หากมี)
รายชื่อเป้าหมายการออมของผู้ใช้ตอนนี้:
${goalListText}

ให้ตอบกลับเป็น JSON ตามรูปแบบนี้เท่านั้น:
{
  "date": "YYYY-MM-DD HH:mm",
  "amount": 0.00,
  "sender": "ชื่อผู้โอน",
  "receiver": "ชื่อผู้รับ",
  "transRef": "รหัสอ้างอิงสลิป",
  "memo": "ข้อความที่เขียนในช่องบันทึกช่วยจำของสลิป (ถ้าไม่มีให้ใส่ค่าว่าง)",
  "matchedGoalId": ใส่ตัวเลข ID ของเป้าหมายที่ตรงกับข้อความในบันทึกช่วยจำ (เช่น บันทึกช่วยจำเขียนว่า ps5 และมีเป้าหมายชื่อ PS5 ให้ใส่ ID ของเป้าหมายนั้น แต่ถ้าไม่ตรงกับเป้าหมายใดเลยให้ใส่ null),
  "category": "ถ้าตรงกับเป้าหมายให้ใส่ 'ออมเงินเป้าหมาย' มิฉะนั้นเลือก 1 หมวดหมู่จาก: อาหาร, เดินทาง, ช้อปปิ้ง, บิล/ค่าน้ำไฟ, โอนเงิน, เงินเดือน/รายรับ, อื่นๆ",
  "note": "สรุปรายการสั้นๆ (ถ้ามีบันทึกช่วยจำให้นำมาใส่ตรงนี้ด้วย)"
}`;

    const fallbackModels = [
      'gemini-3.5-flash-lite',
      'gemini-3.5-flash',
      'gemini-2.5-flash',
      'gemini-2.5-flash-lite',
      'gemini-2.0-flash'
    ];

    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    let data = null;
    let lastError = '';

    for (let i = 0; i < fallbackModels.length; i++) {
      const modelName = fallbackModels[i];
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${modelName}:generateContent?key=${apiKey}`;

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
          }],
          generationConfig: {
            responseMimeType: 'application/json'
          }
        })
      });

      data = await apiRes.json();
      if (apiRes.ok) {
        lastError = '';
        break;
      }

      const errMsg = data.error?.message || 'เกิดข้อผิดพลาดจาก Gemini API';
      if (apiRes.status === 400 || apiRes.status === 401 || apiRes.status === 403) {
        lastError = errMsg;
        break;
      }

      if (apiRes.status !== 404) {
        lastError = errMsg;
      }
      await sleep(1500);
    }

    if (lastError) {
      throw new Error('เซิร์ฟเวอร์ AI ของ Google กำลังหนาแน่นชั่วคราว กรุณากดอัปโหลดใหม่อีกครั้งใน 5 วินาที (' + lastError + ')');
    }

    const rawText = data.candidates?.[0]?.content?.parts?.[0]?.text || '{}';
    const jsonMatch = rawText.match(/\{[\s\S]*\}/);
    const cleanJson = jsonMatch ? jsonMatch[0] : '{}';
    const parsed = JSON.parse(cleanJson);

    const amountVal = parseFloat(parsed.amount) || 0;
    const memoText = (parsed.memo || parsed.note || '').trim();
    const isReceiverMe = parsed.receiver && parsed.receiver.toLowerCase().includes(accountName.toLowerCase());

    let matchedGoal = null;
    if (isReceiverMe) {
      if (parsed.matchedGoalId) {
        matchedGoal = userGoals.find(g => Number(g.id) === Number(parsed.matchedGoalId));
      }
      if (!matchedGoal && memoText) {
        const lowerMemo = memoText.toLowerCase();
        matchedGoal = userGoals.find(g => {
          const lowerTitle = g.title.toLowerCase();
          return lowerMemo.includes(lowerTitle) || lowerTitle.includes(lowerMemo);
        });
      }
    }

    let type = isReceiverMe ? 'income' : 'expense';
    let category = parsed.category || 'อื่นๆ';
    let finalNote = parsed.note || memoText || '';
    let matchedGoalTitle = null;

    if (isReceiverMe && matchedGoal && amountVal > 0) {
      const newSaved = (parseFloat(matchedGoal.savedAmount) || 0) + amountVal;
      database.run('UPDATE goals SET savedAmount = ? WHERE id = ? AND userId = ?', [newSaved, Number(matchedGoal.id), req.user.id]);
      type = 'expense';
      category = 'ออมเงินเป้าหมาย';
      matchedGoalTitle = matchedGoal.title;
      finalNote = `ออมเข้าเป้าหมาย "${matchedGoal.title}"${memoText ? ` (${memoText})` : ''}`;
    }

    const finalDate = parsed.date || new Date().toISOString().slice(0, 16).replace('T', ' ');
    const finalSender = parsed.sender || '-';
    const finalReceiver = parsed.receiver || '-';
    const finalRef = parsed.transRef || '';

    database.run(
      'INSERT INTO transactions (userId, date, amount, type, sender, receiver, category, note, transRef) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [req.user.id, finalDate, amountVal, type, finalSender, finalReceiver, category, finalNote, finalRef]
    );
    saveDB();

    const updatedTx = queryAll(database, 'SELECT * FROM transactions WHERE userId = ? ORDER BY id DESC', [req.user.id]);
    const updatedGoals = queryAll(database, 'SELECT * FROM goals WHERE userId = ? ORDER BY id DESC', [req.user.id]);

    fs.unlinkSync(req.file.path);
    res.json({
      success: true,
      data: {
        ...parsed,
        date: finalDate,
        amount: amountVal,
        type,
        sender: finalSender,
        receiver: finalReceiver,
        category,
        note: finalNote,
        transRef: finalRef,
        matchedGoalTitle
      },
      transactions: updatedTx,
      goals: updatedGoals
    });
  } catch (err) {
    if (req.file && fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
    res.status(500).json({ success: false, error: err.message });
  }
});

// รองรับการเข้าหน้าย่อยทุกหน้า (เช่น /dashboard, /login) ให้เปิดหน้าเว็บหลักเสมอโดยไม่ติด 404
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 3000;
if (!isVercel) {
  app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
}

module.exports = app;
