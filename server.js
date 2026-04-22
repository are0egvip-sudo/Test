const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());

// قاعدة بيانات مؤقتة (في الذاكرة)
let users = [];
const SECRET_KEY = 'your_secret_key_change_this_in_production';

// ================ REGISTER ================
app.post('/register', async (req, res) => {
    const { email, password, name } = req.body;

    // التحقق من وجود البيانات
    if (!email || !password || !name) {
        return res.status(400).json({ message: 'جميع الحقول مطلوبة' });
    }

    // التحقق من وجود المستخدم
    const existingUser = users.find(u => u.email === email);
    if (existingUser) {
        return res.status(400).json({ message: 'البريد الإلكتروني مستخدم بالفعل' });
    }

    // تشفير كلمة المرور
    const hashedPassword = await bcrypt.hash(password, 10);

    // إنشاء مستخدم جديد
    const newUser = {
        id: users.length + 1,
        name,
        email,
        password: hashedPassword,
        createdAt: new Date()
    };
    users.push(newUser);

    res.status(201).json({ 
        message: 'تم التسجيل بنجاح', 
        user: { id: newUser.id, name, email } 
    });
});

// ================ LOGIN ================
app.post('/login', async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ message: 'البريد الإلكتروني وكلمة المرور مطلوبة' });
    }

    const user = users.find(u => u.email === email);
    if (!user) {
        return res.status(401).json({ message: 'بيانات الدخول غير صحيحة' });
    }

    const isValidPassword = await bcrypt.compare(password, user.password);
    if (!isValidPassword) {
        return res.status(401).json({ message: 'بيانات الدخول غير صحيحة' });
    }

    const token = jwt.sign(
        { id: user.id, email: user.email }, 
        SECRET_KEY, 
        { expiresIn: '7d' }
    );

    res.json({ 
        message: 'تم تسجيل الدخول بنجاح', 
        token,
        user: { id: user.id, name: user.name, email: user.email }
    });
});

// ================ VERIFY TOKEN MIDDLEWARE ================
function verifyToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

    if (!token) {
        return res.status(403).json({ message: 'غير مصرح: يلزم توفير توكن' });
    }

    try {
        const decoded = jwt.verify(token, SECRET_KEY);
        req.user = decoded;
        next();
    } catch (error) {
        return res.status(401).json({ message: 'توكن غير صالح أو منتهي الصلاحية' });
    }
}

// ================ GET PROFILE (Protected) ================
app.get('/profile', verifyToken, (req, res) => {
    const user = users.find(u => u.id === req.user.id);
    if (!user) {
        return res.status(404).json({ message: 'المستخدم غير موجود' });
    }
    
    res.json({ 
        user: { 
            id: user.id, 
            name: user.name, 
            email: user.email,
            createdAt: user.createdAt
        } 
    });
});

// ================ GET ALL USERS (Protected - Admin) ================
app.get('/users', verifyToken, (req, res) => {
    const safeUsers = users.map(u => ({
        id: u.id,
        name: u.name,
        email: u.email,
        createdAt: u.createdAt
    }));
    res.json(safeUsers);
});

// ================ HOME ROUTE ================
app.get('/', (req, res) => {
    res.json({ 
        message: 'User Auth API is running!',
        endpoints: {
            register: 'POST /register',
            login: 'POST /login',
            profile: 'GET /profile (requires token)',
            users: 'GET /users (requires token)'
        }
    });
});

// ================ START SERVER ================
const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 Server running on port ${PORT}`);
});