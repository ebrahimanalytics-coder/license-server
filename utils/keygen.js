const crypto = require('crypto');

const CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const PREFIX = 'EBR';
const SEGMENT_LENGTHS = [4, 4, 4, 4];

function generateKey() {
  const segments = SEGMENT_LENGTHS.map(len => {
    let segment = '';
    for (let i = 0; i < len; i++) {
      const index = crypto.randomInt(0, CHARS.length);
      segment += CHARS[index];
    }
    return segment;
  });
  return `${PREFIX}-${segments.join('-')}`;
}

function isValidKeyFormat(key) {
  const regex = /^EBR-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/;
  return regex.test(key);
}

function calculateExpiryDate(plan) {
  if (plan === 'lifetime') return null;
  const now = new Date();
  if (plan === '6months') {
    now.setMonth(now.getMonth() + 6);
  } else if (plan === '1year') {
    now.setFullYear(now.getFullYear() + 1);
  }
  return now;
}

module.exports = { generateKey, isValidKeyFormat, calculateExpiryDate };
