const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { License, VerifyLog, Admin } = require('../models/License');
const { generateKey, isValidKeyFormat, calculateExpiryDate } = require('../utils/keygen');
const auth = require('../middleware/auth');

// ============ PUBLIC API (Client App Calls These) ============

// POST /api/activate - Validate key + save HWID
router.post('/activate', async (req, res) => {
  try {
    const { key, hwid } = req.body;
    if (!key || !hwid) {
      return res.status(400).json({ success: false, message: 'Key and HWID are required' });
    }

    const license = await License.findOne({ key: key.toUpperCase() });
    if (!license) {
      await logEvent(key, hwid, 'fail', req.ip);
      return res.status(404).json({ success: false, message: 'Invalid license key' });
    }

    if (license.status === 'blocked') {
      await logEvent(key, hwid, 'fail', req.ip);
      return res.status(403).json({ success: false, message: 'This license has been suspended. Contact support.' });
    }

    if (license.status === 'expired') {
      await logEvent(key, hwid, 'fail', req.ip);
      return res.status(403).json({ success: false, message: 'This license has expired.' });
    }

    if (license.expires_at && new Date() > license.expires_at) {
      license.status = 'expired';
      await license.save();
      await logEvent(key, hwid, 'fail', req.ip);
      return res.status(403).json({ success: false, message: 'This license has expired.' });
    }

    if (license.hwid && license.hwid !== hwid) {
      await logEvent(key, hwid, 'fail', req.ip);
      return res.status(403).json({ success: false, message: 'License already activated on another device. Contact support for transfer.' });
    }

    license.hwid = hwid;
    license.activated_at = license.activated_at || new Date();
    license.status = 'active';
    license.pc_info = { activated_ip: req.ip, activated_at: new Date() };
    await license.save();

    const token = jwt.sign(
      { key: license.key, hwid: license.hwid },
      process.env.JWT_SECRET,
      { expiresIn: '365d' }
    );

    await logEvent(key, hwid, 'activate', req.ip);
    res.json({ success: true, token, message: 'License activated successfully' });
  } catch (err) {
    console.error('Activate error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/verify - Check key still valid + HWID matches
router.post('/verify', async (req, res) => {
  try {
    const { key, hwid } = req.body;
    if (!key || !hwid) {
      return res.status(400).json({ success: false, message: 'Key and HWID required' });
    }

    const license = await License.findOne({ key: key.toUpperCase() });
    if (!license) {
      await logEvent(key, hwid, 'fail', req.ip);
      return res.status(404).json({ success: false, message: 'Invalid license key' });
    }

    if (license.status === 'blocked') {
      await logEvent(key, hwid, 'fail', req.ip);
      return res.status(403).json({ success: false, message: 'License suspended' });
    }

    if (license.status === 'expired') {
      await logEvent(key, hwid, 'fail', req.ip);
      return res.status(403).json({ success: false, message: 'License expired' });
    }

    if (license.expires_at && new Date() > license.expires_at) {
      license.status = 'expired';
      await license.save();
      await logEvent(key, hwid, 'fail', req.ip);
      return res.status(403).json({ success: false, message: 'License expired' });
    }

    if (license.hwid !== hwid) {
      await logEvent(key, hwid, 'fail', req.ip);
      return res.status(403).json({ success: false, message: 'HWID mismatch' });
    }

    await logEvent(key, hwid, 'verify', req.ip);
    res.json({ success: true, message: 'License valid', expires_at: license.expires_at });
  } catch (err) {
    console.error('Verify error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ============ ADMIN API (Protected with JWT) ============

// POST /api/admin/login
router.post('/admin/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ message: 'Email and password required' });
    }
    const admin = await Admin.findOne({ email });
    if (!admin || !bcrypt.compareSync(password, admin.password)) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }
    const token = jwt.sign({ id: admin._id, email: admin.email }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ success: true, token });
  } catch (err) {
    console.error('Admin login error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// POST /api/admin/generate - Generate new license key
router.post('/admin/generate', auth, async (req, res) => {
  try {
    const { client_name, client_phone, plan, notes } = req.body;
    let key;
    let exists = true;
    let attempts = 0;
    while (exists && attempts < 10) {
      key = generateKey();
      exists = await License.findOne({ key });
      attempts++;
    }
    if (exists) {
      return res.status(500).json({ message: 'Failed to generate unique key' });
    }

    const license = new License({
      key,
      client_name: client_name || '',
      client_phone: client_phone || '',
      plan: plan || 'lifetime',
      expires_at: calculateExpiryDate(plan || 'lifetime'),
      notes: notes || ''
    });
    await license.save();
    res.json({ success: true, license });
  } catch (err) {
    console.error('Generate error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// POST /api/admin/block - Block/deactivate a key
router.post('/admin/block', auth, async (req, res) => {
  try {
    const { key } = req.body;
    if (!key) return res.status(400).json({ message: 'Key required' });

    const license = await License.findOne({ key: key.toUpperCase() });
    if (!license) return res.status(404).json({ message: 'License not found' });

    license.status = 'blocked';
    await license.save();
    await logEvent(key, license.hwid || '', 'block', req.ip);
    res.json({ success: true, message: 'License blocked', license });
  } catch (err) {
    console.error('Block error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// POST /api/admin/unblock - Reactivate a blocked key
router.post('/admin/unblock', auth, async (req, res) => {
  try {
    const { key } = req.body;
    if (!key) return res.status(400).json({ message: 'Key required' });

    const license = await License.findOne({ key: key.toUpperCase() });
    if (!license) return res.status(404).json({ message: 'License not found' });

    license.status = 'active';
    await license.save();
    res.json({ success: true, message: 'License unblocked', license });
  } catch (err) {
    console.error('Unblock error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// POST /api/admin/transfer - Reset HWID for new device
router.post('/admin/transfer', auth, async (req, res) => {
  try {
    const { key } = req.body;
    if (!key) return res.status(400).json({ message: 'Key required' });

    const license = await License.findOne({ key: key.toUpperCase() });
    if (!license) return res.status(404).json({ message: 'License not found' });

    license.hwid = null;
    license.activated_at = null;
    license.status = 'active';
    await license.save();
    await logEvent(key, '', 'transfer', req.ip);
    res.json({ success: true, message: 'HWID reset. Client can activate on new device.', license });
  } catch (err) {
    console.error('Transfer error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// GET /api/admin/licenses - List all licenses
router.get('/admin/licenses', auth, async (req, res) => {
  try {
    const { search, status, page = 1, limit = 50 } = req.query;
    const filter = {};
    if (status && status !== 'all') filter.status = status;
    if (search) {
      filter.$or = [
        { key: { $regex: search, $options: 'i' } },
        { client_name: { $regex: search, $options: 'i' } }
      ];
    }
    const total = await License.countDocuments(filter);
    const licenses = await License.find(filter)
      .sort({ created_at: -1 })
      .skip((page - 1) * limit)
      .limit(parseInt(limit));
    res.json({ success: true, licenses, total, page: parseInt(page), pages: Math.ceil(total / limit) });
  } catch (err) {
    console.error('List error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// GET /api/admin/license/:key - Get details of one license
router.get('/admin/license/:key', auth, async (req, res) => {
  try {
    const license = await License.findOne({ key: req.params.key.toUpperCase() });
    if (!license) return res.status(404).json({ message: 'License not found' });
    const logs = await VerifyLog.find({ key: license.key }).sort({ timestamp: -1 }).limit(50);
    res.json({ success: true, license, logs });
  } catch (err) {
    console.error('Detail error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// GET /api/admin/stats - Dashboard stats
router.get('/admin/stats', auth, async (req, res) => {
  try {
    const total = await License.countDocuments();
    const active = await License.countDocuments({ status: 'active' });
    const blocked = await License.countDocuments({ status: 'blocked' });
    const expired = await License.countDocuments({ status: 'expired' });
    const activated = await License.countDocuments({ hwid: { $ne: null } });
    const recent = await License.find().sort({ created_at: -1 }).limit(5);
    res.json({ success: true, stats: { total, active, blocked, expired, activated, recent } });
  } catch (err) {
    console.error('Stats error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// GET /api/admin/verify-logs - Get all verify logs
router.get('/admin/verify-logs', auth, async (req, res) => {
  try {
    const { page = 1, limit = 100 } = req.query;
    const total = await VerifyLog.countDocuments();
    const logs = await VerifyLog.find().sort({ timestamp: -1 }).skip((page - 1) * limit).limit(parseInt(limit));
    res.json({ success: true, logs, total, page: parseInt(page), pages: Math.ceil(total / limit) });
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

async function logEvent(key, hwid, event, ip) {
  try {
    await new VerifyLog({ key, hwid, event, ip }).save();
  } catch (e) {
    console.error('Log error:', e);
  }
}

module.exports = router;
