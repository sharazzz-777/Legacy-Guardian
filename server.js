require('dotenv').config();

const express    = require('express');
const cors       = require('cors');
const mongoose   = require('mongoose');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const path       = require('path');
const fs         = require('fs');
const crypto     = require('crypto');

// ─── Cloudinary Upload (Cloud Storage) ───────────────────────
const { upload, cloudinary } = require('./config/cloudinary');

const app = express();

// ─── Middleware ───────────────────────────────────────────────
app.use(cors({ origin: '*', credentials: true }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  next();
});
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ─── Serve index.html ────────────────────────────────────────
app.get('/', (req, res) => {
  try {
    let html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
    html = html.replace(/<script[^>]*cdn-cgi[^>]*>.*?<\/script>/gs, '');
    html = html.replace(/<script[^>]*cfasync[^>]*>/g, '<script>');
    html = html.replace(/<a[^>]*__cf_email__[^>]*>$$email[^$$]*\]<\/a>/g, 'user@email.com');
    res.setHeader('Content-Type', 'text/html');
    res.send(html);
  } catch(e) {
    res.status(500).send('index.html not found');
  }
});
app.use(express.static(__dirname));

// ─── MongoDB ─────────────────────────────────────────────────
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('✅ MongoDB Connected!'))
  .catch(err => { console.error('🔴 MongoDB Error:', err.message); process.exit(1); });

// ─── Schemas ─────────────────────────────────────────────────
const userSchema = new mongoose.Schema({
  email:      { type: String, required: true, unique: true, lowercase: true, trim: true },
  password:   { type: String, required: true },
  isVerified: { type: Boolean, default: false },
  lastActive: { type: Date, default: Date.now },
  lastLogin:  { type: Date, default: null },
  nominees: [{
    name: String, relationship: String,
    idType: String, idNumber: String, email: String
  }],
  createdAt: { type: Date, default: Date.now }
});

const assetSchema = new mongoose.Schema({
  userId:         { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  name:           String,
  filePath:       String,        // Now stores Cloudinary URL
  cloudinaryId:   String,        // NEW: Cloudinary public_id for deletion
  blockchainHash: String,
  uploadDate:     { type: Date, default: Date.now }
});

const ticketSchema = new mongoose.Schema({
  userId:      String,
  subject:     String,
  category:    String,
  description: String,
  status:      { type: String, default: 'Open' },
  createdAt:   { type: Date, default: Date.now }
});

const User   = mongoose.model('User',   userSchema);
const Asset  = mongoose.model('Asset',  assetSchema);
const Ticket = mongoose.model('Ticket', ticketSchema);

// ─── OTP Store ───────────────────────────────────────────────
const otpStore = {};

// ─── JWT Middleware ───────────────────────────────────────────
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer '))
    return res.status(401).json({ error: 'No token provided' });
  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = decoded.userId;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token. Please login again.' });
  }
}

// ─── Gmail Transporter ───────────────────────────────────────
const transporter = nodemailer.createTransport({
  host:   'smtp.gmail.com',
  port:   465,
  secure: true,
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

transporter.verify((error) => {
  if (error) {
    console.log('❌ Gmail Error:', error.message);
  } else {
    console.log('✅ Gmail Ready! Sending from:', process.env.EMAIL_USER);
  }
});

// ─── Send OTP Email ──────────────────────────────────────────
async function sendOTPEmail(toEmail, otp) {
  await transporter.sendMail({
    from:    `"LegacyGuardian" <${process.env.EMAIL_USER}>`,
    to:      toEmail,
    subject: 'Your LegacyGuardian Verification Code',
    html: `<!DOCTYPE html>
<html><body style="margin:0;padding:0;background:#f4f4f4;">
<div style="font-family:Arial,sans-serif;max-width:500px;margin:40px auto;background:#0d1219;
  color:#e8edf2;border-radius:16px;padding:40px;border:1px solid rgba(201,168,76,0.3);">
  <h2 style="color:#c9a84c;margin:0 0 8px 0;">LegacyGuardian 🛡️</h2>
  <p style="color:#8fa3b8;margin:0 0 28px 0;font-size:14px;">AI-Driven Privacy & Legacy Platform</p>
  <h3 style="color:#e8edf2;font-weight:300;margin:0 0 8px 0;">Your Verification Code</h3>
  <p style="color:#8fa3b8;font-size:14px;margin:0 0 24px 0;">
    Valid for <strong style="color:#4fc3f7;">10 minutes</strong>. Do not share this code.
  </p>
  <div style="background:#1a2430;border:2px solid #c9a84c;border-radius:12px;
    padding:32px;text-align:center;margin-bottom:24px;">
    <div style="font-size:52px;font-weight:900;letter-spacing:16px;
      color:#c9a84c;font-family:monospace;">${otp}</div>
  </div>
  <p style="color:#4a6070;font-size:12px;line-height:1.6;">
    If you did not request this, please ignore this email.
  </p>
  <hr style="border:none;border-top:1px solid rgba(100,180,255,0.1);margin:20px 0;">
  <p style="color:#4a6070;font-size:11px;margin:0;">© 2026 LegacyGuardian · All rights reserved</p>
</div>
</body></html>`
  });
  console.log(`✅ OTP [${otp}] sent to ${toEmail}`);
}

// ════════════════════════════════════════════════════════════
// HEALTH CHECK
// ════════════════════════════════════════════════════════════
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', time: new Date().toISOString() });
});

// ════════════════════════════════════════════════════════════
// REGISTER
// ════════════════════════════════════════════════════════════
app.post('/api/register', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ error: 'Email and password are required.' });
    if (password.length < 8)
      return res.status(400).json({ error: 'Password must be at least 8 characters.' });

    const existing = await User.findOne({ email: email.toLowerCase() });
    if (existing && existing.isVerified)
      return res.status(400).json({ error: 'Account already exists. Please sign in.' });

    const otp        = Math.floor(100000 + Math.random() * 900000).toString();
    const hashedPass = await bcrypt.hash(password, 10);

    otpStore[email.toLowerCase()] = {
      otp, hashedPass,
      expiresAt: Date.now() + 10 * 60 * 1000
    };

    await sendOTPEmail(email, otp);
    res.json({ message: 'OTP sent! Check your inbox and spam folder.' });

  } catch (err) {
    console.error('Register error:', err.message);
    res.status(500).json({ error: 'Failed to send OTP: ' + err.message });
  }
});

// ════════════════════════════════════════════════════════════
// VERIFY OTP
// ════════════════════════════════════════════════════════════
app.post('/api/verify-otp', async (req, res) => {
  try {
    const { email, otp } = req.body;
    if (!email || !otp)
      return res.status(400).json({ error: 'Email and OTP required.' });

    const record = otpStore[email.toLowerCase()];
    if (!record)
      return res.status(400).json({ error: 'No OTP found. Please register again.' });
    if (Date.now() > record.expiresAt) {
      delete otpStore[email.toLowerCase()];
      return res.status(400).json({ error: 'OTP expired. Please register again.' });
    }
    if (record.otp !== otp.toString())
      return res.status(400).json({ error: 'Incorrect OTP. Check your email.' });

    let user = await User.findOne({ email: email.toLowerCase() });
    if (user) {
      user.password   = record.hashedPass;
      user.isVerified = true;
      user.lastActive = new Date();
      await user.save();
    } else {
      user = await User.create({
        email:      email.toLowerCase(),
        password:   record.hashedPass,
        isVerified: true,
        lastActive: new Date()
      });
    }
    delete otpStore[email.toLowerCase()];

    const token = jwt.sign(
      { userId: user._id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '30d' }
    );

    console.log('✅ Account created:', email);
    res.json({ token, email: user.email, message: 'Account created!' });

  } catch (err) {
    console.error('Verify OTP error:', err.message);
    res.status(500).json({ error: 'Verification failed. Try again.' });
  }
});

// ════════════════════════════════════════════════════════════
// LOGIN
// ════════════════════════════════════════════════════════════
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ error: 'Email and password required.' });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user)
      return res.status(401).json({ error: 'No account found. Please register.' });
    if (!user.isVerified)
      return res.status(401).json({ error: 'Please verify your email first.' });
    if (!await bcrypt.compare(password, user.password))
      return res.status(401).json({ error: 'Incorrect password.' });

    user.lastActive = new Date();
    user.lastLogin  = new Date();
    await user.save();

    const token = jwt.sign(
      { userId: user._id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '30d' }
    );

    console.log('✅ Login:', email);
    res.json({ token, email: user.email, message: 'Login successful!' });

  } catch (err) {
    console.error('Login error:', err.message);
    res.status(500).json({ error: 'Login failed. Try again.' });
  }
});

// ════════════════════════════════════════════════════════════
// ASSETS (NOW USING CLOUDINARY ☁️)
// ════════════════════════════════════════════════════════════
app.get('/api/assets', authMiddleware, async (req, res) => {
  try {
    const assets = await Asset.find({ userId: req.userId }).sort({ uploadDate: -1 });
    res.json(assets);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/assets', authMiddleware, upload.single('file'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    // Generate hash from Cloudinary URL for blockchain simulation
    const hash = '0x' + crypto.createHash('sha256')
      .update(req.file.path + Date.now().toString()).digest('hex').substr(0, 40);

    const asset = await Asset.create({
      userId:         req.userId,
      name:           req.body.name || req.file.originalname,
      filePath:       req.file.path,          // Cloudinary URL
      cloudinaryId:   req.file.filename,      // Cloudinary public_id
      blockchainHash: hash
    });

    console.log(`☁️ Upload to Cloudinary: ${asset.name} by user ${req.userId}`);
    res.json({
      _id: asset._id,
      name: asset.name,
      hash: asset.blockchainHash,
      uploadDate: asset.uploadDate,
      filePath: asset.filePath
    });
  } catch (err) {
    console.error('Upload error:', err.message);
    res.status(500).json({ error: 'Upload failed: ' + err.message });
  }
});

// ════════════════════════════════════════════════════════════
// ASSET DOWNLOAD (NOW REDIRECTS TO CLOUDINARY URL)
// ════════════════════════════════════════════════════════════
app.get('/api/assets/:id/download', authMiddleware, async (req, res) => {
  try {
    const asset = await Asset.findOne({ _id: req.params.id, userId: req.userId });
    if (!asset)
      return res.status(404).json({ error: 'Asset not found' });

    console.log(`📥 Download: ${asset.name} by user ${req.userId}`);

    // Redirect to Cloudinary URL for download
    res.redirect(asset.filePath);
  } catch (err) {
    console.error('Download error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// ════════════════════════════════════════════════════════════
// ASSET DELETE (NOW DELETES FROM CLOUDINARY TOO)
// ════════════════════════════════════════════════════════════
app.delete('/api/assets/:id', authMiddleware, async (req, res) => {
  try {
    const asset = await Asset.findOneAndDelete({ _id: req.params.id, userId: req.userId });
    if (!asset) return res.status(404).json({ error: 'Asset not found' });

    // Delete from Cloudinary cloud storage
    if (asset.cloudinaryId) {
      await cloudinary.uploader.destroy(asset.cloudinaryId);
      console.log(`🗑️ Deleted from Cloudinary: ${asset.cloudinaryId}`);
    }

    res.json({ message: 'Asset deleted' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ════════════════════════════════════════════════════════════
// NOMINEES
// ════════════════════════════════════════════════════════════
app.get('/api/nominees', authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.userId);
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json(user.nominees || []);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/nominees', authMiddleware, async (req, res) => {
  try {
    const { name, relationship, idType, idNumber, email } = req.body;
    if (!name || !idNumber)
      return res.status(400).json({ error: 'Name and ID number required' });
    const user = await User.findById(req.userId);
    user.nominees.push({ name, relationship, idType, idNumber, email });
    await user.save();
    res.json({ message: 'Nominee added!', nominees: user.nominees });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/nominees/:nomineeId', authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.userId);
    user.nominees = user.nominees.filter(n => n._id.toString() !== req.params.nomineeId);
    await user.save();
    res.json({ message: 'Nominee removed', nominees: user.nominees });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ════════════════════════════════════════════════════════════
// AI STATUS
// ════════════════════════════════════════════════════════════
app.get('/api/ai-status', authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.userId);
    if (!user) return res.json({ inactiveDays: 0, pattern: 'normal' });
    const inactiveDays = Math.floor(
      (Date.now() - new Date(user.lastActive || Date.now())) / (1000 * 60 * 60 * 24)
    );
    if (inactiveDays >= 90 && user.nominees?.length > 0) {
      for (const n of user.nominees) {
        if (n.email) {
          transporter.sendMail({
            from:    `"LegacyGuardian" <${process.env.EMAIL_USER}>`,
            to:      n.email,
            subject: 'LegacyGuardian — Inactivity Alert',
            html:    `<p>Dear ${n.name}, the account owner ${user.email} has been inactive for ${inactiveDays} days.</p>`
          }).catch(console.error);
        }
      }
    }
    res.json({ inactiveDays, pattern: inactiveDays >= 90 ? 'alert' : 'normal', lastActive: user.lastActive });
  } catch (err) {
    res.json({ inactiveDays: 0, pattern: 'normal' });
  }
});

// ════════════════════════════════════════════════════════════
// TICKETS
// ════════════════════════════════════════════════════════════
app.get('/api/tickets', authMiddleware, async (req, res) => {
  try {
    const tickets = await Ticket.find({ userId: req.userId }).sort({ createdAt: -1 });
    res.json(tickets);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/tickets', authMiddleware, async (req, res) => {
  try {
    const { subject, category, description } = req.body;
    if (!subject || !description)
      return res.status(400).json({ error: 'Subject and description required' });
    const ticket = await Ticket.create({ userId: req.userId, subject, category, description });
    res.json({ message: 'Ticket submitted!', ticket });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ════════════════════════════════════════════════════════════
// CATCH ALL - SERVE FRONTEND
// ════════════════════════════════════════════════════════════
app.use((req, res) => {
  if (!req.path.startsWith('/api')) {
    res.sendFile(path.join(__dirname, 'index.html'));
  } else {
    res.status(404).json({ error: 'API route not found' });
  }
});

// ─── START ───────────────────────────────────────────────────
const PORT = process.env.PORT || 5000;
app.listen(PORT, '0.0.0.0', () => {
  console.log('\n🚀 ══════════════════════════════════════');
  console.log(`   Server running on PORT ${PORT}`);
  console.log(`   Gmail:      ${process.env.EMAIL_USER || '❌ MISSING'}`);
  console.log(`   JWT:        ${process.env.JWT_SECRET ? '✅ Set' : '❌ MISSING'}`);
  console.log(`   DB:         ${process.env.MONGODB_URI ? '✅ Set' : '❌ MISSING'}`);
  console.log(`   Cloudinary: ${process.env.CLOUDINARY_CLOUD_NAME ? '✅ Set' : '❌ MISSING'}`);
  console.log('🚀 ══════════════════════════════════════\n');
});