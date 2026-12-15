import 'dotenv/config';
import crypto from 'crypto';
import express from 'express';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';

const { MONGO_URI, JWT_SECRET, ADMIN_EMAIL, ADMIN_PASSWORD, PORT = 5000, CLIENT_URL } = process.env;
const S = mongoose.Schema;

// ---------- Models ----------
const Admin = mongoose.model('Admin', new S({ email: { type: String, unique: true }, passwordHash: String }));
const Trainer = mongoose.model('Trainer', new S({
  name: String, trainerId: { type: String, unique: true }, passwordHash: String,
  mustChangePassword: { type: Boolean, default: true } }, { timestamps: true }));
const attS = new S({ trainerId: String, trainerName: String, date: String,
  location: { type: String, enum: ['GYM', 'School'] }, amount: Number }, { timestamps: true });
attS.index({ trainerId: 1, date: 1 }, { unique: true });
const Attendance = mongoose.model('Attendance', attS);
const Settings = mongoose.model('Settings', new S({ gymRate: { type: Number, default: 200 }, schoolRate: { type: Number, default: 300 } }));

// ---------- Helpers ----------
const today = () => new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Kolkata' });
const D = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Invalid date');
const strong = z.string().regex(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^\w\s]).{8,}$/, 'Password needs 8+ characters with upper, lower, number and symbol');
const rates = async () => (await Settings.findOne()) || (await Settings.create({}));
const sign = (p) => jwt.sign(p, JWT_SECRET, { expiresIn: '12h' });
const genPw = () => { const c = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789'; let p = ''; for (let i = 0; i < 7; i++) p += c[crypto.randomInt(c.length)]; return p + '@' + crypto.randomInt(10, 99); };
const h = (fn) => (q, s) => fn(q, s).catch((e) =>
  e.code === 11000 ? s.status(409).json({ error: 'Already exists – duplicate attendance date or Trainer ID' })
  : e instanceof z.ZodError ? s.status(400).json({ error: e.issues[0].message })
  : (console.error(e), s.status(500).json({ error: 'Server error' })));
const auth = (role) => (req, res, next) => {
  try {
    const u = jwt.verify((req.headers.authorization || '').slice(7), JWT_SECRET);
    if (role && u.role !== role) return res.status(403).json({ error: 'Forbidden' });
    req.user = u; next();
  } catch { res.status(401).json({ error: 'Please log in again' }); }
};
const flt = (q) => { const f = {}; if (q.trainerId) f.trainerId = q.trainerId; if (q.location) f.location = q.location;
  if (q.from || q.to) f.date = { ...(q.from && { $gte: q.from }), ...(q.to && { $lte: q.to }) }; return f; };
const summarize = (recs) => {
  const m = {};
  for (const r of recs) {
    const s = (m[r.trainerId] ??= { trainerId: r.trainerId, name: r.trainerName, gym: 0, school: 0, total: 0, salary: 0 });
    r.location === 'GYM' ? s.gym++ : s.school++; s.total++; s.salary += r.amount;
  }
  const summary = Object.values(m).sort((a, b) => a.name.localeCompare(b.name));
  return { summary, total: summary.reduce((a, s) => a + s.salary, 0) };
};

const app = express();
const allowedOrigins = [CLIENT_URL, 'http://localhost:5173', 'http://127.0.0.1:5173'].filter(Boolean);
app.use(
  helmet(),
  cors({
    origin: (origin, callback) => {
      if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
      return callback(null, true);
    },
    credentials: true,
  }),
  express.json()
);
const lim = rateLimit({ windowMs: 15 * 60 * 1000, max: 30, message: { error: 'Too many attempts. Try again later.' } });

// ---------- Health ----------
app.get('/', (req, res) => res.json({ message: 'API is working', status: 'OK' }));
app.get('/api', (req, res) => res.json({ message: 'API is working', status: 'OK' }));
app.get('/api/health', (req, res) => res.json({ ok: true, message: 'API is working' }));

// ---------- Auth ----------
const cred = z.object({ id: z.string().min(1), password: z.string().min(1) });
app.post('/api/auth/admin-login', lim, h(async (q, s) => {
  const { id, password } = cred.parse(q.body);
  const a = await Admin.findOne({ email: id.trim().toLowerCase() });
  if (!a || !(await bcrypt.compare(password, a.passwordHash))) return s.status(401).json({ error: 'Invalid Admin ID or password' });
  s.json({ token: sign({ role: 'admin', id: a.id }), role: 'admin', name: 'Admin' });
}));
app.post('/api/auth/trainer-login', lim, h(async (q, s) => {
  const { id, password } = cred.parse(q.body);
  const t = await Trainer.findOne({ trainerId: id.trim().toUpperCase() });
  if (!t || !(await bcrypt.compare(password, t.passwordHash))) return s.status(401).json({ error: 'Invalid Trainer ID or password' });
  s.json({ token: sign({ role: 'trainer', id: t.trainerId }), role: 'trainer', id: t.trainerId, name: t.name, mustChange: t.mustChangePassword });
}));
app.post('/api/auth/change-password', auth(), h(async (q, s) => {
  const { current, next } = z.object({ current: z.string(), next: strong }).parse(q.body);
  const doc = q.user.role === 'admin' ? await Admin.findById(q.user.id) : await Trainer.findOne({ trainerId: q.user.id });
  if (!doc || !(await bcrypt.compare(current, doc.passwordHash))) return s.status(400).json({ error: 'Current password is incorrect' });
  doc.passwordHash = await bcrypt.hash(next, 10); doc.mustChangePassword = false; await doc.save();
  s.json({ ok: true });
}));

// ---------- Settings ----------
app.get('/api/settings', auth(), h(async (q, s) => s.json(await rates())));
app.put('/api/settings', auth('admin'), h(async (q, s) => {
  const b = z.object({ gymRate: z.coerce.number().min(0), schoolRate: z.coerce.number().min(0) }).parse(q.body);
  const r = await rates(); Object.assign(r, b); await r.save(); s.json(r);
}));

// ---------- Trainers (admin) ----------
app.get('/api/trainers', auth('admin'), h(async (q, s) => s.json(await Trainer.find().select('name trainerId createdAt').sort('name'))));
app.post('/api/trainers', auth('admin'), h(async (q, s) => {
  const b = z.object({ name: z.string().trim().min(1, 'Trainer name is required'), trainerId: z.string().optional(), password: z.string().optional() }).parse(q.body);
  let trainerId = (b.trainerId || '').trim().toUpperCase();
  while (!trainerId || (!b.trainerId && (await Trainer.exists({ trainerId })))) trainerId = 'T' + crypto.randomInt(10000, 100000);
  const password = b.password || genPw();
  await Trainer.create({ name: b.name, trainerId, passwordHash: await bcrypt.hash(password, 10), mustChangePassword: true });
  s.json({ name: b.name, trainerId, password });
}));
app.delete('/api/trainers/:trainerId', auth('admin'), h(async (q, s) => {
  await Trainer.deleteOne({ trainerId: q.params.trainerId });
  if (q.query.keepRecords !== 'true') await Attendance.deleteMany({ trainerId: q.params.trainerId });
  s.json({ ok: true });
}));

// ---------- Attendance: trainer ----------
app.post('/api/attendance/mark', auth('trainer'), h(async (q, s) => {
  const b = z.object({ date: D, location: z.enum(['GYM', 'School']) }).parse(q.body);
  if (b.date > today()) return s.status(400).json({ error: 'Future dates are not allowed' });
  const t = await Trainer.findOne({ trainerId: q.user.id });
  if (!t) return s.status(401).json({ error: 'Account removed' });
  const r = await rates();
  s.json(await Attendance.create({ trainerId: t.trainerId, trainerName: t.name, ...b, amount: b.location === 'GYM' ? r.gymRate : r.schoolRate }));
}));
app.get('/api/attendance/my', auth('trainer'), h(async (q, s) => {
  const records = await Attendance.find({ trainerId: q.user.id, ...flt({ from: q.query.from, to: q.query.to }) }).sort('-date');
  s.json({ records, ...summarize(records) });
}));

// ---------- Attendance: admin ----------
const attBody = z.object({ date: D, location: z.enum(['GYM', 'School']), amount: z.coerce.number().min(0).optional() });
app.get('/api/attendance', auth('admin'), h(async (q, s) => s.json(await Attendance.find(flt(q.query)).sort('-date trainerName'))));
app.post('/api/attendance', auth('admin'), h(async (q, s) => {
  const b = attBody.extend({ trainerId: z.string().min(1, 'Choose a trainer') }).parse(q.body);
  const t = await Trainer.findOne({ trainerId: b.trainerId });
  if (!t) return s.status(404).json({ error: 'Trainer not found' });
  const r = await rates();
  s.json(await Attendance.create({ ...b, trainerName: t.name, amount: b.amount ?? (b.location === 'GYM' ? r.gymRate : r.schoolRate) }));
}));
app.put('/api/attendance/:id', auth('admin'), h(async (q, s) => {
  const b = attBody.parse(q.body); const r = await rates();
  s.json(await Attendance.findByIdAndUpdate(q.params.id, { ...b, amount: b.amount ?? (b.location === 'GYM' ? r.gymRate : r.schoolRate) }, { new: true }));
}));
app.delete('/api/attendance/:id', auth('admin'), h(async (q, s) => { await Attendance.findByIdAndDelete(q.params.id); s.json({ ok: true }); }));

// ---------- Salary & reports ----------
const rep = h(async (q, s) => {
  const { from, to, trainerId } = q.query; D.parse(from); D.parse(to);
  const records = await Attendance.find(flt({ from, to, trainerId })).sort('date trainerName');
  s.json({ from, to, records, ...summarize(records) });
});
app.get('/api/salary', auth('admin'), rep);
app.get('/api/reports', auth('admin'), rep);

// ---------- Boot ----------
mongoose.connect(MONGO_URI).then(async () => {
  const email = ADMIN_EMAIL.toLowerCase();
  if (!(await Admin.findOne({ email }))) await Admin.create({ email, passwordHash: await bcrypt.hash(ADMIN_PASSWORD, 10) });
  app.listen(PORT, () => console.log('API running on port ' + PORT));
}).catch((e) => { console.error(e); process.exit(1); });
