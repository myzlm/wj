// ============================================================
//  邮件模块 · 凭据加密（AES-256-GCM）
//  授权码 / refresh_token 落盘前必须经过这里，明文永不写文件
// ============================================================
const crypto = require('crypto');
const CFG = require('./config');

const SALT = 'moyun-mail-v1';
const KEY = crypto.scryptSync(CFG.secret, SALT, 32);

/** 加密任意 JSON 可序列化对象 → "v1.<iv>.<tag>.<cipher>" */
function seal(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const plain = Buffer.from(JSON.stringify(obj), 'utf8');
  const enc = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  return ['v1', iv.toString('base64url'), tag.toString('base64url'), enc.toString('base64url')].join('.');
}

/** 解密；失败返回 null（密钥变更 / 文件损坏 → 提示重新授权） */
function open(payload) {
  try {
    const [ver, ivB64, tagB64, dataB64] = String(payload).split('.');
    if (ver !== 'v1' || !ivB64 || !tagB64 || !dataB64) return null;
    const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, Buffer.from(ivB64, 'base64url'));
    decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
    const dec = Buffer.concat([decipher.update(Buffer.from(dataB64, 'base64url')), decipher.final()]);
    return JSON.parse(dec.toString('utf8'));
  } catch (_) {
    return null;
  }
}

function randomId(bytes = 24) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function accountId(provider, email) {
  return crypto.createHash('sha256')
    .update(`${provider}:${String(email).toLowerCase()}`)
    .digest('hex').slice(0, 20);
}

module.exports = { seal, open, randomId, accountId };
