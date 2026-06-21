require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const path = require('path');
const bcrypt = require('bcryptjs');
const apiRoutes = require('./routes/api');
const { Admin } = require('./models/License');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

app.use('/api', apiRoutes);

app.get('*', (req, res) => {
  if (!req.path.startsWith('/api')) {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
  }
});

async function seedAdmin() {
  try {
    const existing = await Admin.findOne({ email: process.env.ADMIN_EMAIL || 'admin@ebrahim.com' });
    if (!existing) {
      const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD || 'admin123', 10);
      await Admin.create({
        email: process.env.ADMIN_EMAIL || 'admin@ebrahim.com',
        password: hash
      });
      console.log('Admin account created:', process.env.ADMIN_EMAIL || 'admin@ebrahim.com');
    }
  } catch (err) {
    console.error('Seed admin error:', err);
  }
}

async function start() {
  try {
    const mongoUri = process.env.MONGODB_URI;
    if (!mongoUri) {
      console.error('MONGODB_URI is not set in environment variables');
      process.exit(1);
    }
    await mongoose.connect(mongoUri);
    console.log('Connected to MongoDB');
    await seedAdmin();
    app.listen(PORT, () => {
      console.log(`License Server running on port ${PORT}`);
      console.log(`Admin Panel: http://localhost:${PORT}`);
    });
  } catch (err) {
    console.error('Failed to start server:', err);
    process.exit(1);
  }
}

start();
