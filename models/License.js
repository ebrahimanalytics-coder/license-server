const mongoose = require('mongoose');

const licenseSchema = new mongoose.Schema({
  key: {
    type: String,
    required: true,
    unique: true,
    index: true
  },
  client_name: {
    type: String,
    default: ''
  },
  client_phone: {
    type: String,
    default: ''
  },
  plan: {
    type: String,
    enum: ['6months', '1year', 'lifetime'],
    default: 'lifetime'
  },
  expires_at: {
    type: Date,
    default: null
  },
  status: {
    type: String,
    enum: ['active', 'blocked', 'expired'],
    default: 'active'
  },
  hwid: {
    type: String,
    default: null
  },
  activated_at: {
    type: Date,
    default: null
  },
  pc_info: {
    type: Object,
    default: {}
  },
  notes: {
    type: String,
    default: ''
  },
  created_at: {
    type: Date,
    default: Date.now
  }
});

const verifyLogSchema = new mongoose.Schema({
  key: { type: String, required: true },
  hwid: { type: String, default: '' },
  event: { type: String, enum: ['activate', 'verify', 'fail', 'block', 'transfer'], required: true },
  ip: { type: String, default: '' },
  timestamp: { type: Date, default: Date.now }
});

const adminSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  created_at: { type: Date, default: Date.now }
});

const License = mongoose.model('License', licenseSchema);
const VerifyLog = mongoose.model('VerifyLog', verifyLogSchema);
const Admin = mongoose.model('Admin', adminSchema);

module.exports = { License, VerifyLog, Admin };
