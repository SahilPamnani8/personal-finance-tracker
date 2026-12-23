import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';

const app = express();
const PORT = Number(process.env.PORT || 4000);
const JWT_SECRET = process.env.JWT_SECRET || 'local-development-secret-change-me';
const categories = ['Food', 'Transport', 'Entertainment', 'Shopping', 'Bills', 'Health', 'Salary', 'Freelance', 'Other'];
const now = new Date();
const iso = (daysAgo) => new Date(now.getTime() - daysAgo * 86400000).toISOString();

const users = [
  { id: 'u-admin', name: 'Alex Morgan', email: 'admin@finance.local', passwordHash: bcrypt.hashSync('Admin123!', 10), role: 'admin', avatar: 'AM' },
  { id: 'u-user', name: 'Jordan Lee', email: 'user@finance.local', passwordHash: bcrypt.hashSync('User123!', 10), role: 'user', avatar: 'JL' },
  { id: 'u-viewer', name: 'Taylor Kim', email: 'viewer@finance.local', passwordHash: bcrypt.hashSync('Viewer123!', 10), role: 'read-only', avatar: 'TK' }
];
const transactions = [
  { id: randomUUID(), userId: 'u-user', description: 'Monthly salary', amount: 5200, type: 'income', category: 'Salary', date: iso(4), notes: 'Payroll' },
  { id: randomUUID(), userId: 'u-user', description: 'Apartment rent', amount: 1450, type: 'expense', category: 'Bills', date: iso(5), notes: '' },
  { id: randomUUID(), userId: 'u-user', description: 'Grocery run', amount: 86.42, type: 'expense', category: 'Food', date: iso(7), notes: '' },
  { id: randomUUID(), userId: 'u-user', description: 'Train pass', amount: 120, type: 'expense', category: 'Transport', date: iso(11), notes: '' },
  { id: randomUUID(), userId: 'u-user', description: 'Freelance design', amount: 800, type: 'income', category: 'Freelance', date: iso(16), notes: 'Landing page project' },
  { id: randomUUID(), userId: 'u-user', description: 'Cinema and dinner', amount: 74, type: 'expense', category: 'Entertainment', date: iso(20), notes: '' },
  { id: randomUUID(), userId: 'u-user', description: 'Pharmacy', amount: 39.8, type: 'expense', category: 'Health', date: iso(25), notes: '' },
  { id: randomUUID(), userId: 'u-admin', description: 'Consulting retainer', amount: 9400, type: 'income', category: 'Freelance', date: iso(2), notes: '' },
  { id: randomUUID(), userId: 'u-admin', description: 'Office supplies', amount: 215, type: 'expense', category: 'Shopping', date: iso(8), notes: '' },
  { id: randomUUID(), userId: 'u-viewer', description: 'Monthly salary', amount: 4300, type: 'income', category: 'Salary', date: iso(3), notes: '' },
  { id: randomUUID(), userId: 'u-viewer', description: 'Utilities', amount: 112, type: 'expense', category: 'Bills', date: iso(10), notes: '' }
];

const cache = new Map();
const metrics = { hits: 0, misses: 0, sets: 0, invalidations: 0 };
const cacheGet = (key) => { const item = cache.get(key); if (!item || item.expires < Date.now()) { metrics.misses++; return null; } metrics.hits++; return item.value; };
const cacheSet = (key, value, ttlMs) => { metrics.sets++; cache.set(key, { value, expires: Date.now() + ttlMs }); return value; };
const invalidateUser = (userId) => { metrics.invalidations++; for (const key of cache.keys()) if (key.includes(userId)) cache.delete(key); };

app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_ORIGIN || 'http://localhost:5173' }));
app.use(express.json({ limit: '50kb' }));
app.use((req, _res, next) => { req.requestId = randomUUID(); next(); });

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 5, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many auth attempts. Try again later.' } });
const transactionLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 100, standardHeaders: 'draft-7', legacyHeaders: false });
const analyticsLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 50, standardHeaders: 'draft-7', legacyHeaders: false });

const publicUser = (user) => ({ id: user.id, name: user.name, email: user.email, role: user.role, avatar: user.avatar });
const sign = (user) => jwt.sign({ sub: user.id, role: user.role, email: user.email }, JWT_SECRET, { expiresIn: '8h' });
const authenticate = (req, res, next) => {
  try {
    const token = req.headers.authorization?.startsWith('Bearer ') ? req.headers.authorization.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'Authentication required' });
    const payload = jwt.verify(token, JWT_SECRET);
    const user = users.find((item) => item.id === payload.sub);
    if (!user) return res.status(401).json({ error: 'User no longer exists' });
    req.user = user; next();
  } catch { return res.status(401).json({ error: 'Invalid or expired token' }); }
};
const allow = (...roles) => (req, res, next) => roles.includes(req.user.role) ? next() : res.status(403).json({ error: 'You do not have permission for this action' });
const owned = (req, transaction) => req.user.role === 'admin' || transaction.userId === req.user.id;

const transactionSchema = z.object({ description: z.string().trim().min(2).max(120), amount: z.coerce.number().positive().max(100000000), type: z.enum(['income', 'expense']), category: z.string().refine((v) => categories.includes(v), 'Unknown category'), date: z.coerce.date(), notes: z.string().trim().max(500).optional().default('') });

app.get('/api/health', (_req, res) => res.json({ status: 'ok', database: process.env.DATABASE_URL ? 'configured' : 'in-memory demo', cache: process.env.REDIS_URL ? 'configured' : 'in-memory fallback', uptime: Math.round(process.uptime()) }));
app.get('/api/metrics', (_req, res) => res.json({ ...metrics, hitRate: metrics.hits + metrics.misses ? Number((metrics.hits / (metrics.hits + metrics.misses) * 100).toFixed(1)) : 0, cacheEntries: cache.size }));

app.post('/api/auth/register', authLimiter, async (req, res) => {
  const parsed = z.object({ name: z.string().trim().min(2).max(80), email: z.string().email(), password: z.string().min(8).max(72) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Please provide a valid name, email and password.' });
  if (users.some((u) => u.email === parsed.data.email.toLowerCase())) return res.status(409).json({ error: 'Email is already registered' });
  const user = { id: randomUUID(), ...parsed.data, email: parsed.data.email.toLowerCase(), passwordHash: await bcrypt.hash(parsed.data.password, 10), role: 'user', avatar: parsed.data.name.split(' ').map((part) => part[0]).join('').slice(0, 2).toUpperCase() };
  users.push(user); res.status(201).json({ user: publicUser(user), token: sign(user) });
});
app.post('/api/auth/login', authLimiter, async (req, res) => {
  const parsed = z.object({ email: z.string().email(), password: z.string() }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Email and password are required.' });
  const user = users.find((u) => u.email === parsed.data.email.toLowerCase());
  if (!user || !(await bcrypt.compare(parsed.data.password, user.passwordHash))) return res.status(401).json({ error: 'Incorrect email or password' });
  res.json({ user: publicUser(user), token: sign(user) });
});
app.get('/api/auth/me', authenticate, (req, res) => res.json({ user: publicUser(req.user) }));

app.get('/api/categories', authenticate, (_req, res) => res.json({ categories }));
app.get('/api/users', authenticate, allow('admin'), (_req, res) => res.json({ users: users.map(publicUser) }));

app.get('/api/transactions', authenticate, transactionLimiter, (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1); const limit = Math.min(50, Math.max(1, Number(req.query.limit) || 8));
  const search = String(req.query.search || '').toLowerCase(); const type = req.query.type; const category = req.query.category;
  let rows = transactions.filter((t) => (req.user.role === 'admin' ? true : t.userId === req.user.id));
  rows = rows.filter((t) => (!search || `${t.description} ${t.category} ${t.notes}`.toLowerCase().includes(search)) && (!type || t.type === type) && (!category || t.category === category));
  rows.sort((a, b) => new Date(b.date) - new Date(a.date));
  const total = rows.length; const items = rows.slice((page - 1) * limit, page * limit).map((t) => ({ ...t, user: publicUser(users.find((u) => u.id === t.userId)) }));
  res.json({ items, pagination: { page, limit, total, pages: Math.max(1, Math.ceil(total / limit)) } });
});
app.post('/api/transactions', authenticate, transactionLimiter, allow('admin', 'user'), (req, res) => {
  const parsed = transactionSchema.safeParse(req.body); if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0].message });
  const transaction = { id: randomUUID(), userId: req.user.id, ...parsed.data, date: parsed.data.date.toISOString() }; transactions.push(transaction); invalidateUser(req.user.id); res.status(201).json({ transaction });
});
app.put('/api/transactions/:id', authenticate, transactionLimiter, allow('admin', 'user'), (req, res) => {
  const index = transactions.findIndex((t) => t.id === req.params.id); if (index < 0) return res.status(404).json({ error: 'Transaction not found' });
  if (!owned(req, transactions[index])) return res.status(403).json({ error: 'You can only edit your own transactions' });
  const parsed = transactionSchema.safeParse(req.body); if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0].message });
  transactions[index] = { ...transactions[index], ...parsed.data, date: parsed.data.date.toISOString() }; invalidateUser(transactions[index].userId); res.json({ transaction: transactions[index] });
});
app.delete('/api/transactions/:id', authenticate, transactionLimiter, allow('admin', 'user'), (req, res) => {
  const index = transactions.findIndex((t) => t.id === req.params.id); if (index < 0) return res.status(404).json({ error: 'Transaction not found' });
  if (!owned(req, transactions[index])) return res.status(403).json({ error: 'You can only delete your own transactions' });
  const [deleted] = transactions.splice(index, 1); invalidateUser(deleted.userId); res.status(204).send();
});

app.get('/api/analytics', authenticate, analyticsLimiter, (req, res) => {
  const key = `analytics:${req.user.id}`; const cached = cacheGet(key); if (cached) return res.json({ ...cached, cached: true });
  const rows = transactions.filter((t) => req.user.role === 'admin' || t.userId === req.user.id); const income = rows.filter((t) => t.type === 'income').reduce((sum, t) => sum + t.amount, 0); const expense = rows.filter((t) => t.type === 'expense').reduce((sum, t) => sum + t.amount, 0);
  const monthNames = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']; const monthMap = new Map();
  for (let i = 5; i >= 0; i--) { const d = new Date(now.getFullYear(), now.getMonth() - i, 1); monthMap.set(`${d.getFullYear()}-${d.getMonth()}`, { month: monthNames[d.getMonth()], income: 0, expense: 0 }); }
  rows.forEach((t) => { const d = new Date(t.date); const bucket = monthMap.get(`${d.getFullYear()}-${d.getMonth()}`); if (bucket) bucket[t.type] += t.amount; });
  const categoryMap = {}; rows.filter((t) => t.type === 'expense').forEach((t) => { categoryMap[t.category] = (categoryMap[t.category] || 0) + t.amount; });
  const result = { totals: { income, expense, balance: income - expense, savingsRate: income ? ((income - expense) / income) * 100 : 0 }, trend: [...monthMap.values()], categoryBreakdown: Object.entries(categoryMap).map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value), transactionCount: rows.length };
  cacheSet(key, result, 15 * 60 * 1000); res.json({ ...result, cached: false });
});

app.get('/api/docs', (_req, res) => res.json({ openapi: '3.0.3', info: { title: 'Personal Finance Tracker API', version: '1.0.0' }, paths: { '/api/auth/login': { post: { summary: 'Login and receive JWT' } }, '/api/transactions': { get: { summary: 'List transactions' }, post: { summary: 'Create transaction' } }, '/api/analytics': { get: { summary: 'Get cached analytics' } } } }));
app.use((err, _req, res, _next) => { console.error(err); res.status(500).json({ error: 'Unexpected server error' }); });
app.listen(PORT, () => console.log(`Finance API listening on http://localhost:${PORT}`));

export { app, users, transactions };
