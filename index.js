const express = require('express');
const fs = require('fs').promises;
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = 3000;
const JWT_SECRET = 'dev_secret_change_me';

app.use(express.json());

const DATA_DIR = path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const PRODUCTS_FILE = path.join(DATA_DIR, 'products.json');

async function ensureDataFiles() {
	await fs.mkdir(DATA_DIR, { recursive: true });
	try { await fs.access(USERS_FILE); } catch { await fs.writeFile(USERS_FILE, '[]'); }
	try { await fs.access(PRODUCTS_FILE); } catch { await fs.writeFile(PRODUCTS_FILE, '[]'); }
}

async function readJson(filePath) {
	try {
		const txt = await fs.readFile(filePath, 'utf-8');
		return JSON.parse(txt || '[]');
	} catch (e) {
		return [];
	}
}

async function writeJson(filePath, data) {
	await fs.writeFile(filePath, JSON.stringify(data, null, 2));
}

function generateId() {
	return Math.random().toString(36).slice(2, 10);
}

function authMiddleware(req, res, next) {
	const authHeader = req.headers.authorization || '';
	const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
	if (!token) return res.status(401).json({ message: 'Missing token' });
	try {
		const payload = jwt.verify(token, JWT_SECRET);
		req.user = { id: payload.sub, email: payload.email };
		next();
	} catch (e) {
		return res.status(401).json({ message: 'Invalid token' });
	}
}

// Auth
app.post('/register', async (req, res) => {
	await ensureDataFiles();
	const { name, email, password } = req.body;
	if (!name || !email || !password) return res.status(400).json({ message: 'name, email, password required' });
	const users = await readJson(USERS_FILE);
	const exists = users.find(u => u.email === email);
	if (exists) return res.status(409).json({ message: 'Email already registered' });
	const passwordHash = await bcrypt.hash(password, 10);
	const user = { id: generateId(), name, email, passwordHash };
	users.push(user);
	await writeJson(USERS_FILE, users);
	res.status(201).json({ id: user.id, name: user.name, email: user.email });
});

app.post('/login', async (req, res) => {
	await ensureDataFiles();
	const { email, password } = req.body;
	if (!email || !password) return res.status(400).json({ message: 'email and password required' });
	const users = await readJson(USERS_FILE);
	const user = users.find(u => u.email === email);
	if (!user) return res.status(401).json({ message: 'Invalid credentials' });
	const ok = await bcrypt.compare(password, user.passwordHash);
	if (!ok) return res.status(401).json({ message: 'Invalid credentials' });
	const token = jwt.sign({ sub: user.id, email: user.email }, JWT_SECRET, { expiresIn: '1h' });
	res.json({ token });
});

// Products
app.post('/products', authMiddleware, async (req, res) => {
	await ensureDataFiles();
	const { name, price } = req.body;
	if (!name || typeof price !== 'number') return res.status(400).json({ message: 'name and numeric price required' });
	const products = await readJson(PRODUCTS_FILE);
	const product = { id: generateId(), name, price, ownerId: req.user.id };
	products.push(product);
	await writeJson(PRODUCTS_FILE, products);
	res.status(201).json(product);
});

app.get('/products', authMiddleware, async (req, res) => {
	await ensureDataFiles();
	const products = await readJson(PRODUCTS_FILE);
	const mine = products.filter(p => p.ownerId === req.user.id);
	res.json(mine);
});

app.listen(PORT, async () => {
	await ensureDataFiles();
	console.log(`Server running on http://localhost:${PORT}`);
});
