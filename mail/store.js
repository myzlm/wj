// ============================================================
//  邮件模块 · 落盘存储
//  maildata/accounts.json  已授权邮箱（密码/令牌为密文）
//  maildata/sessions.json  浏览器会话 → 邮箱的映射（仅存随机 id）
// ============================================================
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const CFG = require('./config');

const ACCOUNTS_FILE = path.join(CFG.dataDir, 'accounts.json');
const SESSIONS_FILE = path.join(CFG.dataDir, 'sessions.json');

let accounts = null;   // { [id]: record }
let sessions = null;   // { [sid]: { accountId, exp, createdAt } }
let writeChain = Promise.resolve();

function ensureDir() {
  try { fs.mkdirSync(CFG.dataDir, { recursive: true }); } catch (_) {}
}

function readJson(file, fallback) {
  try {
    const raw = fs.readFileSync(file, 'utf8');
    const obj = JSON.parse(raw);
    return obj && typeof obj === 'object' ? obj : fallback;
  } catch (_) {
    return fallback;
  }
}

async function atomicWrite(file, obj) {
  const tmp = `${file}.${process.pid}.tmp`;
  await fsp.writeFile(tmp, JSON.stringify(obj, null, 2), { mode: 0o600 });
  await fsp.rename(tmp, file);
}

/** 串行化写入，避免并发请求互相覆盖 */
function persist(file, snapshot) {
  writeChain = writeChain.then(
    () => atomicWrite(file, snapshot),
    () => atomicWrite(file, snapshot)
  ).catch(() => {});
  return writeChain;
}

function load() {
  if (accounts) return;
  ensureDir();
  const a = readJson(ACCOUNTS_FILE, {});
  accounts = a.accounts && typeof a.accounts === 'object' ? a.accounts : {};
  const s = readJson(SESSIONS_FILE, {});
  sessions = s.sessions && typeof s.sessions === 'object' ? s.sessions : {};
}

function getAccount(id) {
  load();
  return accounts[id] || null;
}

function listAccounts() {
  load();
  return Object.values(accounts);
}

async function saveAccount(record) {
  load();
  accounts[record.id] = record;
  await persist(ACCOUNTS_FILE, { version: 1, accounts });
  return record;
}

async function removeAccount(id) {
  load();
  if (accounts[id]) {
    delete accounts[id];
    await persist(ACCOUNTS_FILE, { version: 1, accounts });
  }
  // 连带清掉该邮箱的全部会话
  let dirty = false;
  for (const [sid, rec] of Object.entries(sessions)) {
    if (rec.accountId === id) { delete sessions[sid]; dirty = true; }
  }
  if (dirty) await persist(SESSIONS_FILE, { version: 1, sessions });
}

function createSession(accountId, meta = {}) {
  load();
  const sid = require('./crypt').randomId(32);
  const now = Date.now();
  sessions[sid] = { accountId, createdAt: now, exp: now + CFG.sessionTtlMs, ua: (meta.ua || '').slice(0, 120) };
  sweepSessions();
  persist(SESSIONS_FILE, { version: 1, sessions });
  return sid;
}

function getSession(sid) {
  if (!sid) return null;
  load();
  const rec = sessions[sid];
  if (!rec) return null;
  if (rec.exp < Date.now()) {
    delete sessions[sid];
    persist(SESSIONS_FILE, { version: 1, sessions });
    return null;
  }
  return rec;
}

function dropSession(sid) {
  load();
  if (sessions[sid]) {
    delete sessions[sid];
    persist(SESSIONS_FILE, { version: 1, sessions });
  }
}

function sweepSessions() {
  load();
  const now = Date.now();
  let n = 0;
  for (const [sid, rec] of Object.entries(sessions)) {
    if (!rec || rec.exp < now) { delete sessions[sid]; n++; }
  }
  return n;
}

// 每小时清理过期会话
const sweeper = setInterval(() => { try { sweepSessions(); } catch (_) {} }, 3600 * 1000);
if (sweeper.unref) sweeper.unref();

module.exports = {
  getAccount, listAccounts, saveAccount, removeAccount,
  createSession, getSession, dropSession
};
