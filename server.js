// ============================================================
//  墨韵后端 - 安全加固版（跨域部署 + WebRTC 信令 + 时间戳日志 + 云盘）
//  运行：node server.js
//  依赖：express express-session cors helmet compression
//        express-rate-limit bcrypt dotenv ws memorystore multer
//  安装：npm i express express-session cors helmet compression \
//              express-rate-limit bcrypt dotenv ws memorystore multer
//  版权所有：zlm-请勿盗用
// ============================================================

// ---- 加载 .env（必须在读取 process.env 之前） ----
try { require('dotenv').config(); } catch (_) {}

const express = require('express');
const session = require('express-session');
const MemoryStore = require('memorystore')(session);
const cors = require('cors');
const http = require('http');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const os = require('os');
const { Transform, PassThrough } = require('stream');
const helmet = require('helmet');
const compression = require('compression');
const { rateLimit, ipKeyGenerator } = require('express-rate-limit');
const bcrypt = require('bcrypt');
const qqlogin = require('./qqlogin');
const { WebSocketServer, WebSocket } = require('ws');
const multer = require('multer');
const QRCode = require('qrcode');

const app = express();
const PORT = process.env.PORT || 3001;
const NODE_ENV = process.env.NODE_ENV || 'development';

// ============================================================
//  统一时间戳日志
// ============================================================
function ts() {
  const d = new Date();
  const p = (n, len = 2) => String(n).padStart(len, '0');
  return `[${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ` +
         `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.` +
         `${p(d.getMilliseconds(), 3)}]`;
}
// ---- 系统日志落盘：logs/sys_log_YYYY-MM-DD.txt（[API]/启动/WS 等所有控制台日志持久化） ----
const SYS_LOG_DIR = path.join(__dirname, 'logs');
let sysLogFile = null, sysLogDay = '';
function sysLogWrite(line) {
  try {
    const day = new Date().toISOString().slice(0, 10);
    if (sysLogDay !== day || !sysLogFile) {
      if (sysLogFile) { try { sysLogFile.end(); } catch (_) {} }
      fs.mkdirSync(SYS_LOG_DIR, { recursive: true });
      sysLogFile = fs.createWriteStream(
        path.join(SYS_LOG_DIR, 'sys_log_' + day + '.txt'), { flags: 'a' }
      );
      sysLogDay = day;
    }
    sysLogFile.write(line + '\n');
  } catch (_) {}
}
const LOG_HAS_TS_RE = /^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/;   // 行首已带时间戳（如 driveLog 传入）
const log   = (...args) => {
  const body = args.join(' ');
  const line = LOG_HAS_TS_RE.test(body) ? body : ts() + ' ' + body;
  console.log(line);
  sysLogWrite(line);
};
const warn  = (...args) => {
  const line = ts() + ' [warn] ' + args.join(' ');
  console.warn(line);
  sysLogWrite(line);
};
const err   = (...args) => {
  const line = ts() + ' [error] ' + args.join(' ');
  console.error(line);
  sysLogWrite(line);
};

// ============================================================
//  配置
// ============================================================
const OWNER_USERNAME = process.env.OWNER_USERNAME || 'zlm';
const OWNER_INIT_PASSWORD = process.env.OWNER_INIT_PASSWORD || 'zlm20130503';

const SESSION_SECRET = process.env.SESSION_SECRET
  || ('ink-blog-' + crypto.randomBytes(32).toString('hex'));

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);

const TRUST_PROXY = process.env.TRUST_PROXY === 'true' ? 1 : false;

// 数据文件路径
const DATA_DIR = __dirname;
const SITES_FILE = path.join(DATA_DIR, 'data.json');
const ARTICLES_FILE = path.join(DATA_DIR, 'articles.json');
const APPLICATIONS_FILE = path.join(DATA_DIR, 'article_applications.json');
const QUESTIONS_FILE = path.join(DATA_DIR, 'questions.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const DELETE_REQUESTS_FILE = path.join(DATA_DIR, 'delete_requests.json');
const CLIPBOARDS_FILE = path.join(DATA_DIR, 'clipboards.json');
const BOOKS_FILE = path.join(DATA_DIR, 'books.json');
const BOOKS_DIR = path.join(DATA_DIR, 'books');
const IMPORT_DIR = path.join(DATA_DIR, 'imports');

// ---- 云盘配置 ----
const DRIVE_DIR = path.join(DATA_DIR, 'drive');
const DRIVE_FILES_FILE = path.join(DATA_DIR, 'drive_files.json');
const DRIVE_MAX_SIZE = 10 * 1024 * 1024 * 1024; // 10 GB

// ---- 局域网传输配置 ----
// 文件落在服务器上，局域网内的设备凭「配对码」来取走。
// 过期后自动删除文件与记录（避免磁盘被临时文件撑爆）。
const LAN_DIR = path.join(DATA_DIR, 'lan_tmp');
const LAN_MAX_SIZE = 4 * 1024 * 1024 * 1024;              // 单次传输上限 4 GB
const LAN_TTL_MS = Math.max(5 * 60 * 1000, parseInt(process.env.LAN_TTL_MINUTES || '120', 10) * 60 * 1000);
const LAN_PAIR_CODE_LEN = 6;                               // 配对码位数（纯数字，便于手机输入）
// 传输记录存内存 + 落盘，重启后仍可取文件（配对码不会失效）
const LAN_STATE_FILE = path.join(DATA_DIR, 'lan_state.json');

// ---- 压缩包白名单：仅允许 .zip / .rar（可用 .env 的 DRIVE_ALLOWED_EXT 覆盖） ----
const DRIVE_ALLOWED_EXT = (process.env.DRIVE_ALLOWED_EXT || '.zip,.rar')
  .split(',').map(s => s.trim().toLowerCase()).filter(s => /^\.[a-z0-9]{1,8}$/.test(s));

function isAllowedArchiveName(name) {
  return DRIVE_ALLOWED_EXT.includes(path.extname(name || '').toLowerCase());
}

// 文件头魔数校验：改后缀伪装的文件在这里现形
// zip: PK\x03\x04（标准）/ PK\x05\x06（空包）/ PK\x07\x08（跨盘）
// rar: Rar!\x1A\x07
async function hasArchiveMagic(filePath) {
  const fh = await fsp.open(filePath, 'r');
  try {
    const buf = Buffer.alloc(8);
    const { bytesRead } = await fh.read(buf, 0, 8, 0);
    if (bytesRead < 6) return false;
    if (buf[0] === 0x50 && buf[1] === 0x4B) { // "PK"
      return buf[2] === 0x03 || buf[2] === 0x05 || buf[2] === 0x07;
    }
    return buf[0] === 0x52 && buf[1] === 0x61 && buf[2] === 0x72
        && buf[3] === 0x21 && buf[4] === 0x1A && buf[5] === 0x07; // "Rar!\x1A\x07"
  } finally {
    await fh.close();
  }
}

// 安全下载类型：按扩展名固定 MIME，杜绝伪装成压缩包的 HTML/脚本被浏览器执行
function archiveContentType(name) {
  const ext = path.extname(name || '').toLowerCase();
  if (ext === '.zip') return 'application/zip';
  if (ext === '.rar') return 'application/vnd.rar';
  return 'application/octet-stream';
}
const DRIVE_TICKET_TTL_MS = 12 * 60 * 60 * 1000; // 下载票据 12 小时有效（分片/断点续传需长期复用）
// 带宽限速（字节/秒，0 = 不限速），可用 .env 覆盖
// 部署走 Serveo SSH 隧道，带宽有限：默认值保守，且限制"单连接 + 全局总量"两层，
// 保证多个下载同时进行时也不会挤爆隧道（通话信令、API 留有裕量）
const DRIVE_DL_SPEED = Math.max(0, parseInt(process.env.DRIVE_DL_SPEED || '1048576', 10));   // 单连接下载 1 MB/s
const DRIVE_DL_TOTAL = Math.max(0, parseInt(process.env.DRIVE_DL_TOTAL || '4194304', 10));   // 下载全局总量 4 MB/s（前端 3 路并行，按隧道实际带宽在 .env 调整）
const DRIVE_UL_SPEED = Math.max(0, parseInt(process.env.DRIVE_UL_SPEED || '1048576', 10));   // 单连接上传 1 MB/s
const DRIVE_UL_TOTAL = Math.max(0, parseInt(process.env.DRIVE_UL_TOTAL || '2097152', 10));   // 上传全局总量 2 MB/s
const dlBucket = DRIVE_DL_TOTAL > 0 ? makeTokenBucket(DRIVE_DL_TOTAL) : null;
const ulBucket = DRIVE_UL_TOTAL > 0 ? makeTokenBucket(DRIVE_UL_TOTAL) : null;

const DAILY_APPLY_LIMIT = 3;

const CLIPBOARD_QUOTA = {
  owner: Infinity,
  admin: 10,
  member: 5
};

// ---- WebRTC / 信令配置 ----
const RTC_TICKET_TTL_MS = 60 * 1000;
const RTC_WS_PATH = '/ws/rtc';
const RTC_MSG_RATE = 150;
const RTC_MAX_PAYLOAD = 256 * 1024;
const RTC_MEMBERS_MAX = 32; // call:members 名单上限

// ---- Session 存储配置 ----
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const SESSION_CHECK_PERIOD_MS = 60 * 60 * 1000;

// ---- 请求日志配置 ----
const LOG_API_REQUESTS = process.env.LOG_API_REQUESTS !== 'false';

// ============================================================
//  全内存数据存储
// ============================================================
let DB = {
  sites: [],
  articles: [],
  applications: [],
  questions: [],
  users: Object.create(null),
  deleteRequests: [],
  clipboards: [],
  books: [],
  driveFiles: []   // 云盘文件元数据
};

// ============================================================
//  通用工具
// ============================================================
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const USERNAME_RE = /^[\w\u3400-\u4dbf\u4e00-\u9fff]+$/;
const VALID_ROLES = ['owner', 'admin', 'member'];

const RESERVED_USERNAMES = new Set([
  '__proto__', 'constructor', 'prototype',
  'hasOwnProperty', 'toString', 'valueOf'
]);

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function isValidUsername(u) {
  if (typeof u !== 'string') return false;
  const chars = Array.from(u);
  if (chars.length < 2 || chars.length > 32) return false;
  if (u !== u.trim()) return false;
  if (RESERVED_USERNAMES.has(u)) return false;
  return USERNAME_RE.test(u);
}

function isValidVisibility(v) {
  return v === 'public' || v === 'private' || v === 'shared';
}

function isValidUrl(u) {
  if (typeof u !== 'string' || u.length > 500) return false;
  let parsed;
  try { parsed = new URL(u); } catch { return false; }
  return parsed.protocol === 'http:' || parsed.protocol === 'https:';
}

function safeStr(v, max = 10000) {
  if (typeof v !== 'string') return '';
  const s = v.trim();
  return s.length > max ? s.substring(0, max) : s;
}

function safeStrKeep(v, max = 100000) {
  if (typeof v !== 'string') return '';
  return v.length > max ? v.substring(0, max) : v;
}

function safeTagArray(arr, maxCount = 50, maxLen = 30) {
  if (!Array.isArray(arr)) return [];
  return arr
    .filter(t => typeof t === 'string')
    .map(t => t.trim().substring(0, maxLen))
    .filter(Boolean)
    .slice(0, maxCount);
}

function safeSharedWith(arr, ownerUsername) {
  if (!Array.isArray(arr)) return [];
  const seen = new Set();
  const out = [];
  for (const u of arr) {
    if (typeof u !== 'string') continue;
    if (u === ownerUsername) continue;
    if (!isValidUsername(u)) continue;
    if (!hasOwn(DB.users, u)) continue;
    if (seen.has(u)) continue;
    seen.add(u);
    out.push(u);
    if (out.length >= 200) break;
  }
  return out;
}

function safeImageArray(arr, maxCount = 20, maxLen = 2000) {
  if (!Array.isArray(arr)) return [];
  return arr
    .filter(x => typeof x === 'string')
    .map(x => x.trim().substring(0, maxLen))
    .filter(Boolean)
    .slice(0, maxCount);
}

/* 统一的时间戳工具，方便给实体补字段 */
function nowISO() {
  return new Date().toISOString();
}

// ============================================================
//  原子写 + 恢复型写队列
// ============================================================
const writeQueue = {};

async function atomicWrite(file, data) {
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  await fsp.writeFile(tmp, JSON.stringify(data, null, 2), 'utf-8');
  await fsp.rename(tmp, file);
}

function scheduleWrite(file, data) {
  writeQueue[file] = (writeQueue[file] || Promise.resolve())
    .catch(() => {})
    .then(() => atomicWrite(file, data))
    .catch(e => err(`写入 ${file} 失败:`, e));
  return writeQueue[file];
}

// ============================================================
//  数据加载
// ============================================================
async function readIfExists(file, fallback) {
  try {
    const raw = await fsp.readFile(file, 'utf-8');
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function sanitizeUsers(raw) {
  const out = Object.create(null);
  if (!raw || typeof raw !== 'object') return out;
  for (const [k, v] of Object.entries(raw)) {
    if (!isValidUsername(k)) {
      warn(`⚠️ 丢弃非法用户名: "${k}"`);
      continue;
    }
    if (!v || typeof v !== 'object') continue;
    if (typeof v.password !== 'string') continue;
    const role = VALID_ROLES.includes(v.role) ? v.role : 'member';
    out[k] = {
      password: v.password,
      role,
      mustChangePassword: !!v.mustChangePassword,
      createdAt: typeof v.createdAt === 'string' ? v.createdAt : nowISO(),
      updatedAt: typeof v.updatedAt === 'string' ? v.updatedAt : nowISO()
    };
  }
  return out;
}

async function loadAllData() {
  const [sites, articles, applications, questions, usersRaw, deleteRequests, clipboards, books, driveFiles] = await Promise.all([
    readIfExists(SITES_FILE, []),
    readIfExists(ARTICLES_FILE, []),
    readIfExists(APPLICATIONS_FILE, []),
    readIfExists(QUESTIONS_FILE, []),
    readIfExists(USERS_FILE, {}),
    readIfExists(DELETE_REQUESTS_FILE, []),
    readIfExists(CLIPBOARDS_FILE, []),
    readIfExists(BOOKS_FILE, []),
    readIfExists(DRIVE_FILES_FILE, [])
  ]);
  DB.sites = Array.isArray(sites) ? sites : [];
  DB.articles = Array.isArray(articles) ? articles : [];
  DB.applications = Array.isArray(applications) ? applications : [];
  DB.questions = Array.isArray(questions) ? questions : [];
  DB.users = sanitizeUsers(usersRaw);
  DB.deleteRequests = Array.isArray(deleteRequests) ? deleteRequests : [];
  DB.clipboards = Array.isArray(clipboards) ? clipboards : [];
  DB.books = Array.isArray(books) ? books : [];
  DB.driveFiles = Array.isArray(driveFiles) ? driveFiles : [];
  log('📂 数据已全部加载到内存');
}

// ============================================================
//  密码升级与 owner 保障
// ============================================================
async function upgradePasswords() {
  let modified = false;
  for (const [username, user] of Object.entries(DB.users)) {
    if (typeof user.password !== 'string') continue;
    if (!user.password.startsWith('$2')) {
      log(`🔐 正在将用户 ${username} 的明文密码升级为哈希...`);
      DB.users[username].password = await bcrypt.hash(user.password, 12);
      modified = true;
    }
  }
  if (modified) {
    scheduleWrite(USERS_FILE, DB.users);
    log('✅ 所有密码已升级为 bcrypt 哈希');
  }
}

function ensureOwner() {
  if (!hasOwn(DB.users, OWNER_USERNAME)) {
    if (!OWNER_INIT_PASSWORD || OWNER_INIT_PASSWORD.length < 8) {
      throw new Error('OWNER_INIT_PASSWORD 必须至少 8 位');
    }
    DB.users[OWNER_USERNAME] = {
      password: bcrypt.hashSync(OWNER_INIT_PASSWORD, 12),
      role: 'owner',
      mustChangePassword: true,
      createdAt: nowISO(),
      updatedAt: nowISO()
    };
    scheduleWrite(USERS_FILE, DB.users);
    log(`👤 已创建默认所有者账户 ${OWNER_USERNAME}`);
  } else if (DB.users[OWNER_USERNAME].role !== 'owner') {
    DB.users[OWNER_USERNAME].role = 'owner';
    DB.users[OWNER_USERNAME].updatedAt = nowISO();
    scheduleWrite(USERS_FILE, DB.users);
    log(`🔧 已将 ${OWNER_USERNAME} 角色修正为 owner`);
  }
}

// ============================================================
//  中间件
// ============================================================
app.set('trust proxy', TRUST_PROXY);
app.disable('x-powered-by');

app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
  crossOriginResourcePolicy: { policy: 'cross-origin' },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' }
}));

app.use(compression());
app.use(express.json({ limit: '2mb' }));

// ---- API 请求日志（每个请求都带时间戳；跳过日志监控站自身轮询，避免刷屏）----
const API_LOG_SKIP = [/^\/api\/logsite\//];   // 日志站自己的 dates/logs/search 不记录
if (LOG_API_REQUESTS) {
  app.use('/api', (req, res, next) => {
    const base = req.originalUrl.split('?')[0];
    if (API_LOG_SKIP.some(re => re.test(base))) return next();
    const start = Date.now();
    const origin = req.get('origin') || '-';
    res.on('finish', () => {
      const ms = Date.now() - start;
      const status = res.statusCode;
      const flag = status >= 500 ? '❌' : status >= 400 ? '⚠️' : '✓';
      log(`[API] ${flag} ${req.method} ${req.originalUrl} → ${status} (${ms}ms) | origin=${origin}`);
    });
    next();
  });
}

// ============================================================
//  局域网直连（LAN）
//  —— 背景：对外访问走 Serveo 隧道，而隧道会缓冲整个 HTTP 请求体，
//     弱网下分片上传极慢（实测 660KB 传了 2 分 16 秒）、连接还可能被截断。
//     同一局域网内改走内网地址是千兆直传，绕开隧道所有问题。
// ============================================================

// Node 在双栈监听时返回的是 IPv4 映射的 IPv6 地址（::ffff:192.168.1.5），
// 直接拿去做 IPv4 正则匹配会全部落空，这里统一归一化
function normalizeIP(ip) {
  if (typeof ip !== 'string') return '';
  let s = ip.trim().toLowerCase();
  if (s.startsWith('::ffff:')) s = s.slice(7);
  return s;
}

// RFC1918 私有网段：10/8、172.16/12、192.168/16
function isPrivateIPv4(ip) {
  const s = normalizeIP(ip);
  const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const a = +m[1], b = +m[2];
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

function isLoopbackHost(ip) {
  const s = normalizeIP(ip);
  if (!s) return true;
  if (s === '::1') return true;
  return /^127\./.test(s);
}

// 虚拟网卡识别：VMware / VirtualBox / Hyper-V / WSL / 隧道 等
// 这些网卡上的 IP 手机是连不上的，二维码绝不能指向它们。
const VIRTUAL_IFACE_PATTERNS = [
  /virtualbox/i, /vmware/i, /vethernet/i, /hyper-v/i, /vnic/i,
  /loopback/i, /tap-|tun\d/i, /docker/i, /wsl/i, /bluetooth/i,
  /virbr/i, /vbox/i, /zerotier/i, /tailscale/i, /hamachi/i, /openvpn/i
];
// MAC OUI 前缀：00:05:69 / 00:0C:29 / 00:1C:14 / 0A:00:27 等是虚拟机厂商
const VIRTUAL_MAC_PREFIXES = ['00:05:69', '00:0c:29', '00:1c:14', '0a:00:27', '00:50:56', '00:03:ff', '08:00:27'];

function isVirtualInterface(name, mac){
  const n = String(name || '');
  if (VIRTUAL_IFACE_PATTERNS.some(re => re.test(n))) return true;
  const m = String(mac || '').toLowerCase();
  if (m && VIRTUAL_MAC_PREFIXES.some(p => m.startsWith(p))) return true;
  return false;
}

// 网卡「可信度」打分：越像真实物理网卡越靠前
// 目的：二维码优先指向手机真正能连上的地址
function scoreInterface(name, ip){
  const n = String(name || '');
  let score = 50;
  // 无线网卡通常才是手机所在的那张网
  if (/wlan|wi-fi|wireless|无线/i.test(n)) score += 40;
  // 以太网物理网卡
  if (/以太网|ethernet/i.test(n) && !/virtualbox|vmware|vethernet/i.test(n)) score += 25;
  // 常见虚拟网卡直接判死
  if (isVirtualInterface(name)) score -= 100;
  // 网段启发：192.168.56.x / 192.168.47.x 常见于 VMware 默认网段
  if (/^192\.168\.(56|47|48)\./.test(ip)) score -= 30;
  // 家用/办公常见网段加分（192.168.1.x / 192.168.0.x / 192.168.10.x）
  if (/^192\.168\.(0|1|10|31|32)\./.test(ip)) score += 10;
  // 10.x 段是企业网常见
  if (/^10\./.test(ip)) score += 5;
  return score;
}

// 本机所有可用的局域网 IPv4（排除回环、链路本地 169.254、虚拟网卡）
function lanAddresses() {
  const out = [];
  let ifaces = {};
  try { ifaces = os.networkInterfaces() || {}; } catch (_) {}
  for (const name of Object.keys(ifaces)) {
    for (const it of ifaces[name] || []) {
      const fam = it.family === 4 || it.family === 'IPv4';
      if (!fam || it.internal) continue;
      const ip = it.address;
      if (!isPrivateIPv4(ip)) continue;
      // 虚拟网卡不作为对外可用地址（手机连不上）
      if (isVirtualInterface(name, it.mac)) continue;
      if (out.some(x => x.address === ip)) continue;
      out.push({ address: ip, iface: name, score: scoreInterface(name, ip) });
    }
  }
  // 真实网卡优先，虚拟网卡排后面（保留但降权，便于用户手动选择）
  out.sort((a, b) => b.score - a.score);
  return out;
}

// 首选局域网地址（最可能是手机能连上的那台）
function primaryLanAddress() {
  const lan = lanAddresses();
  return lan.length ? lan[0] : null;
}

// 判断这次连接是不是从局域网直连进来的。
// 关键：看「本地地址」而不是远端地址 —— 隧道是在本机 127.0.0.1 上接入的，
// 直连时本地地址就是本机的内网 IP。
function isLanRequest(req) {
  try {
    const local = req.socket && (req.socket.localAddress || '');
    if (!local || isLoopbackHost(local)) return false;
    return isPrivateIPv4(local);
  } catch (_) { return false; }
}

// ---- CORS ----
const corsOptions = {
  origin(origin, cb) {
    if (!origin) return cb(null, true);

    if (ALLOWED_ORIGINS.length === 0) {
      return NODE_ENV === 'production'
        ? cb(null, false)
        : cb(null, true);
    }

    if (ALLOWED_ORIGINS.includes(origin)) {
      return cb(null, true);
    }

    for (const allowed of ALLOWED_ORIGINS) {
      try {
        const a = new URL(allowed);
        const o = new URL(origin);
        if (a.protocol === o.protocol && a.hostname === o.hostname) {
          return cb(null, true);
        }
      } catch (_) {}
    }

    // 局域网直连：允许私有网段 / localhost 的任意端口来源
    try {
      const o = new URL(origin);
      const host = o.hostname.replace(/^\[|\]$/g, '');
      if (o.protocol === 'http:' && (isPrivateIPv4(host) || host === 'localhost')) {
        return cb(null, true);
      }
    } catch (_) {}

    // Origin: "null"（file:// 本地页面、沙箱 iframe 等不透明来源）轮询时每次都会触发本警告，
    // 但响应会被浏览器拦截、页面读不到数据，实际无害，不再刷屏
    if (origin !== 'null') {
      warn('[CORS] ❌ 拒绝来源:', origin, '白名单:', ALLOWED_ORIGINS);
    }
    return cb(null, false);
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'X-Requested-With', 'X-CSRF-Token', 'Range'],
  exposedHeaders: ['Set-Cookie', 'Content-Range', 'Accept-Ranges', 'Content-Length', 'ETag'],
  maxAge: 86400
};
app.use(cors(corsOptions));
app.options(/.*/, cors(corsOptions));

// ============================================================
//  邮件收件箱（自建 IMAP 只读收信 · 独立 cookie 会话）
//  挂载在站点 session / CSRF 之前：访客用自己的邮箱登录，不需要先注册本站账号
// ============================================================
try {
  const createMailRouter = require('./mail');
  app.use('/api/mail', createMailRouter({ log, warn, err }));
  app.get(['/mail', '/mail.html'], (req, res) => {
    res.sendFile(path.join(__dirname, 'mail.html'));
  });
  log('[mail] 邮件模块已挂载 → /mail');
} catch (e) {
  err('[mail] 邮件模块加载失败:', e.message);
}

// ---- Session ----
// secure=true 时 express-session 拒绝在 HTTP 请求上下发 Set-Cookie：
// 仅 HTTPS（如 Serveo 隧道）可用。HTTP 局域网调试时设 COOKIE_SECURE=false。
const cookieSecure = process.env.COOKIE_SECURE !== 'false';
const cookieSameSite = process.env.COOKIE_SAMESITE || 'none';

// 明文 HTTP 下浏览器会直接丢弃带 Secure 标记的 cookie，
// 而 SameSite=None 又强制要求 Secure —— 于是「局域网 HTTP 直连」根本带不上登录态，
// 表现为一登录就掉线。这里按每次请求的实际协议决定 cookie 属性：
//   走隧道(HTTPS，跨站) → SameSite=None + Secure
//   局域网明文直连(同源) → SameSite=Lax 且不带 Secure
function sessionCookieOptions(req) {
  const fwd = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  const proto = fwd || (req.secure ? 'https' : String(req.protocol || '').replace(/^http\//, ''));
  if (proto === 'https') {
    return {
      secure: cookieSecure !== false,
      sameSite: cookieSameSite,
      httpOnly: true,
      maxAge: SESSION_TTL_MS,
      path: '/'
    };
  }
  return {
    secure: false,
    sameSite: 'lax',
    httpOnly: true,
    maxAge: SESSION_TTL_MS,
    path: '/'
  };
}

const sessionStore = new MemoryStore({
  checkPeriod: SESSION_CHECK_PERIOD_MS
});

const sessionMiddleware = session({
  name: 'ink.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  store: sessionStore,
  // cookie 按请求动态决定：隧道(HTTPS)用 none+secure，局域网明文直连用 lax
  cookie: sessionCookieOptions
});
app.use(sessionMiddleware);

// ---- 全局限流 ----
// 注意：GitHub Pages 前端（wp）分片下载使用唯一 URL，每个请求都会触发新的 CORS 预检，
// 分片频率远超普通 API（3 路并行可达数百次/分钟）——下载接口已有票据+限速双保险，
// 跳过全局限流；OPTIONS 预检与日志站轮询同样不计入。
app.use('/api', rateLimit({
  windowMs: 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: '请求太频繁' },
  skip: (req) => req.method === 'OPTIONS'
    || req.originalUrl.startsWith('/api/drive/download/')
    || req.originalUrl.startsWith('/api/logsite/')
}));

// ---- 登录限流 ----
const loginLimiter = rateLimit({
  windowMs: 3 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: '登录尝试过多，请3分钟后重试' },
  keyGenerator: (req) => {
    const u = (req.body && typeof req.body.username === 'string')
      ? req.body.username.toLowerCase()
      : '';
    return `${ipKeyGenerator(req.ip, 56)}|${u}`;
  }
});
app.use('/api/login', loginLimiter);

// ============================================================
//  权限中间件
// ============================================================
function requireLogin(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: '请先登录' });
  next();
}

function requireOwner(req, res, next) {
  if (!req.session.user || req.session.user.role !== 'owner') {
    return res.status(403).json({ error: '需要所有者权限' });
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user || !['owner', 'admin'].includes(req.session.user.role)) {
    return res.status(403).json({ error: '需要管理员或所有者权限' });
  }
  next();
}

function requireMember(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: '请先登录' });
  next();
}

// ============================================================
//  实时用户校验
// ============================================================
app.use((req, res, next) => {
  const username = req.session.user && req.session.user.username;
  if (!username) return next();

  if (!hasOwn(DB.users, username)) {
    return req.session.destroy(() => {
      res.clearCookie('ink.sid');
      res.status(401).json({ error: '会话已失效，请重新登录' });
    });
  }

  const u = DB.users[username];
  req.session.user = { username, role: u.role };
  next();
});

// ============================================================
//  CSRF 校验
// ============================================================
const CSRF_EXEMPT = new Set([
  '/api/login',
  '/api/logout',
  '/api/csrf'
]);

function requireCsrf(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const full = req.baseUrl + (req.path === '/' ? '' : req.path);
  if (CSRF_EXEMPT.has(full)) return next();
  if (!req.session.user) return next();

  const token = req.get('X-CSRF-Token');
  if (!req.session.csrfToken || !token || token !== req.session.csrfToken) {
    return res.status(403).json({ error: 'CSRF 校验失败，请刷新页面' });
  }
  next();
}
app.use('/api', requireCsrf);

// ============================================================
//  HTTP 服务器 + WebSocket 信令
// ============================================================
const server = http.createServer(app);

// ---- 大文件上传：放宽/关闭超时限制 ----
server.requestTimeout = 0;        // 不限制请求总时长（10 GB 上传必需）
server.headersTimeout = 0;        // 不限制 headers 接收时长
server.keepAliveTimeout = 120000; // 保持 2 分钟空闲连接

const wss = new WebSocketServer({
  noServer: true,
  maxPayload: RTC_MAX_PAYLOAD,
  clientTracking: true,
  perMessageDeflate: false  // 信令包小，压缩徒增延迟，关闭以降低通话时延
});

// ---- 临时票据 ----
const rtcTickets = new Map();

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of rtcTickets) {
    if (v.expires < now) rtcTickets.delete(k);
  }
}, 30 * 1000).unref();

// ---- 连接状态 ----
const clients = new Map();
const userSockets = new Map();

// ---- ICE 服务器配置 ----
function getIceServers() {
  const list = [];

  const stunRaw = process.env.STUN_URLS
    || 'stun:stun.l.google.com:19302,stun:stun1.l.google.com:19302';
  const stunUrls = stunRaw.split(',').map(s => s.trim()).filter(Boolean);
  if (stunUrls.length) list.push({ urls: stunUrls });

  const turnRaw = process.env.TURN_URLS || '';
  const turnUrls = turnRaw.split(',').map(s => s.trim()).filter(Boolean);
  if (turnUrls.length) {
    list.push({
      urls: turnUrls,
      username: process.env.TURN_USERNAME || '',
      credential: process.env.TURN_CREDENTIAL || ''
    });
  }

  return list;
}

// ---- 安全发送 ----
function safeSend(ws, obj) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  try { ws.send(JSON.stringify(obj)); return true; } catch (_) { return false; }
}

function sendToUser(username, obj) {
  const set = userSockets.get(username);
  if (!set || set.size === 0) return false;
  let ok = false;
  for (const ws of set) {
    if (safeSend(ws, obj)) ok = true;
  }
  return ok;
}

function broadcastPresence() {
  const users = [...userSockets.keys()];
  const payload = {
    type: 'presence',
    users,
    timestamp: nowISO()
  };
  for (const ws of clients.keys()) {
    safeSend(ws, payload);
  }
}

// ---- 在线状态防抖：短时间多次上/下线合并为一次广播，避免风暴 ----
let presenceTimer = null;
function schedulePresence() {
  if (presenceTimer) return;
  presenceTimer = setTimeout(() => {
    presenceTimer = null;
    broadcastPresence();
  }, 80);
}

// ---- 某用户所有连接全部断开时即时通知（前端据此秒级清理画面）----
function broadcastPeerOffline(username) {
  const payload = { type: 'peer:offline', to: username, timestamp: nowISO() };
  for (const ws of clients.keys()) {
    if (ws.__username === username) continue;
    safeSend(ws, payload);
  }
}

// ---- 可转发的消息类型 ----
const FORWARD_TYPES = new Set([
  'call:invite',
  'call:accept',
  'call:reject',
  'call:cancel',
  'call:hangup',
  'call:leave',
  'call:members',  // 群聊成员名单广播（mesh 组网必需，之前缺失导致"未知消息"）
  'rtc:offer',
  'rtc:answer',
  'rtc:ice'
]);

function handleWsMessage(ws, from, msg) {
  if (!msg || typeof msg !== 'object') return;

  const type = msg.type;
  if (typeof type !== 'string' || !FORWARD_TYPES.has(type)) {
    safeSend(ws, { type: 'error', error: '未知消息类型: ' + type, timestamp: nowISO() });
    return;
  }

  // call:members 名单做轻量净化：只留合法用户名、去重、限量
  if (type === 'call:members' && Array.isArray(msg.members)) {
    const seen = new Set();
    const members = [];
    for (const m of msg.members) {
      if (typeof m !== 'string' || seen.has(m) || !isValidUsername(m)) continue;
      seen.add(m);
      members.push(m);
      if (members.length >= RTC_MEMBERS_MAX) break;
    }
    msg.members = members;
  }

  const to = msg.to;
  if (typeof to !== 'string' || !isValidUsername(to)) {
    safeSend(ws, { type: 'error', error: '目标用户无效', timestamp: nowISO() });
    return;
  }
  if (to === from) {
    safeSend(ws, { type: 'error', error: '不能给自己发消息', timestamp: nowISO() });
    return;
  }
  if (!hasOwn(DB.users, to)) {
    safeSend(ws, { type: 'error', error: '用户不存在', timestamp: nowISO() });
    return;
  }
  if (!userSockets.has(to)) {
    if (type === 'call:invite') {
      safeSend(ws, { type: 'error', error: '对方不在线', timestamp: nowISO() });
    }
    return;
  }

  // 转发：补上 from + 时间戳，抹掉 to
  const payload = Object.assign({}, msg, {
    from,
    timestamp: nowISO()
  });
  delete payload.to;
  sendToUser(to, payload);
}

// ---- 升级处理 ----
server.on('upgrade', (req, socket, head) => {
  let pathname = '';
  try {
    const u = new URL(req.url, 'http://localhost');
    pathname = u.pathname;
  } catch (_) {
    socket.destroy();
    return;
  }

  if (pathname !== RTC_WS_PATH) {
    socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }

  const fakeRes = {
    setHeader: () => {},
    getHeader: () => undefined,
    removeHeader: () => {},
    writeHead: () => {},
    write: () => {},
    end: () => {},
    on: () => {},
    once: () => {},
    emit: () => {},
    removeListener: () => {},
    headersSent: false,
    writableEnded: false
  };

  sessionMiddleware(req, fakeRes, () => {
    const username = req.session && req.session.user && req.session.user.username;
    if (!username || !hasOwn(DB.users, username)) {
      socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    let ticket = '';
    try {
      ticket = new URL(req.url, 'http://localhost').searchParams.get('ticket') || '';
    } catch (_) { ticket = ''; }

    const rec = ticket ? rtcTickets.get(ticket) : null;
    if (!rec || rec.expires < Date.now() || rec.username !== username) {
      socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    rtcTickets.delete(ticket);

    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.__username = username;
      wss.emit('connection', ws, req);
    });
  });
});

// ---- 连接建立 ----
wss.on('connection', (ws) => {
  const username = ws.__username;
  if (!username) { try { ws.close(); } catch (_) {} return; }

  ws.isAlive = true;
  ws.rateCount = 0;
  ws.rateReset = Date.now() + 1000;
  ws.connectedAt = nowISO();

  clients.set(ws, { username, connectedAt: ws.connectedAt });
  if (!userSockets.has(username)) userSockets.set(username, new Set());
  userSockets.get(username).add(ws);

  log(`[WS] ${username} 已连接（连接数 ${clients.size}）`);

  safeSend(ws, {
    type: 'ready',
    self: username,
    iceServers: getIceServers(),
    timestamp: nowISO()
  });

  schedulePresence();

  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', (raw) => {
    const now = Date.now();
    if (now > ws.rateReset) {
      ws.rateCount = 0;
      ws.rateReset = now + 1000;
    }
    if (++ws.rateCount > RTC_MSG_RATE) {
      // 同一窗口内只警告一次，避免错误消息本身形成风暴
      if (!ws.rateWarned) {
        ws.rateWarned = true;
        safeSend(ws, { type: 'error', error: '发送过于频繁', timestamp: nowISO() });
      }
      return;
    }
    ws.rateWarned = false;

    let msg;
    try {
      const text = Buffer.isBuffer(raw) ? raw.toString('utf-8') : String(raw);
      msg = JSON.parse(text);
    } catch (_) {
      return;
    }

    try {
      handleWsMessage(ws, username, msg);
    } catch (e) {
      err('[WS] 处理消息失败:', e);
      safeSend(ws, { type: 'error', error: '服务端处理失败', timestamp: nowISO() });
    }
  });

  ws.on('close', () => {
    clients.delete(ws);
    const set = userSockets.get(username);
    if (set) {
      set.delete(ws);
      if (set.size === 0) {
        userSockets.delete(username);
        // 该用户已完全离线，即时通知其他用户（比等待 presence 更快）
        broadcastPeerOffline(username);
      }
    }
    log(`[WS] ${username} 已断开（连接数 ${clients.size}）`);
    schedulePresence();
  });

  ws.on('error', (e) => {
    err(`[WS] ${username} 错误:`, e.message);
  });
});

// ---- 心跳保活 ----
const wsHeartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) {
      try { ws.terminate(); } catch (_) {}
      continue;
    }
    ws.isAlive = false;
    try { ws.ping(); } catch (_) {}
  }
}, 30 * 1000);
if (wsHeartbeat.unref) wsHeartbeat.unref();

wss.on('close', () => clearInterval(wsHeartbeat));

// ============================================================
//  页面托管
// ============================================================
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});
app.get('/index.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ---- 局域网传输接收页（手机浏览器打开；与 wp 同源，登录态共用） ----
app.get(['/lan', '/lan/', '/lan.html', '/lan/:code'], (req, res) => {
  const f = path.join(__dirname, 'wp', 'lan.html');
  if (!fs.existsSync(f)) {
    return res.status(404).send('未找到局域网传输页面（请把 wp 仓库克隆到 ' + path.join(__dirname, 'wp') + '）');
  }
  res.sendFile(f);
});

// ---- 局域网会话页（电脑 ↔ 电脑 / 手机扫码加入；同源，登录态共用） ----
app.get(['/room', '/room/', '/room.html', '/room/:code'], (req, res) => {
  const f = path.join(__dirname, 'wp', 'room.html');
  if (!fs.existsSync(f)) {
    return res.status(404).send('未找到局域网会话页面（请把 wp 仓库克隆到 ' + path.join(__dirname, 'wp') + '）');
  }
  res.sendFile(f);
});

// ---- 网盘前端（wp）：局域网直连入口 ----
// 把 wp 前端托管在本机后，局域网内直接访问 http://<内网IP>:3001/wp/
// 页面与 API 同源 → 不走隧道、不受隧道缓冲与限速影响，千兆直传。
app.get(['/wp', '/wp/', '/wp/index.html'], (req, res) => {
  const f = path.join(__dirname, 'wp', 'index.html');
  if (!fs.existsSync(f)) {
    return res.status(404).send('未找到 wp 前端目录（请把 wp 仓库克隆到 ' + path.join(__dirname, 'wp') + '）');
  }
  res.sendFile(f);
});

// ---- MC 服务器状态页（Paper 26.3 小服） ----
const mcStatus = require('./mc-status');
app.get('/mc', (req, res) => {
  res.sendFile(path.join(__dirname, 'mc.html'));
});
app.get('/mc.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'mc.html'));
});
// 实时状态：Server List Ping 探测，模块内置 5 秒缓存；MC_HOST / MC_PORT 可在 .env 覆盖
app.get('/api/mc/status', async (req, res, next) => {
  try {
    res.json(await mcStatus.getStatus());
  } catch (e) {
    next(e);
  }
});

// ============================================================
//  通用接口
// ============================================================
app.get('/api/csrf', (req, res) => {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  res.json({ csrfToken: req.session.csrfToken, timestamp: nowISO() });
});

app.get('/api/me', (req, res) => {
  if (!req.session.user) return res.json(null);
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  res.json({
    username: req.session.user.username,
    role: req.session.user.role,
    mustChangePassword: !!DB.users[req.session.user.username]?.mustChangePassword,
    csrfToken: req.session.csrfToken,
    serverTime: nowISO()
  });
});

app.post('/api/login', async (req, res, next) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: '用户名和密码不能为空' });
  }
  if (!isValidUsername(username)) {
    return res.status(401).json({ error: '账号或密码错误' });
  }
  if (!hasOwn(DB.users, username)) {
    return res.status(401).json({ error: '账号或密码错误' });
  }
  const user = DB.users[username];
  let match = false;
  try {
    match = await bcrypt.compare(password, user.password);
  } catch {
    match = false;
  }
  if (!match) return res.status(401).json({ error: '账号或密码错误' });

  req.session.regenerate(err2 => {
    if (err2) return next(err2);
    req.session.user = { username, role: user.role };
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    req.session.save(saveErr => {
      if (saveErr) return next(saveErr);
      log('[login] session saved for', username, 'sid=', req.sessionID);
      res.json({
        username,
        role: user.role,
        mustChangePassword: !!user.mustChangePassword,
        csrfToken: req.session.csrfToken,
        loginAt: nowISO()
      });
    });
  });
});

app.post('/api/logout', (req, res) => {
  const username = req.session.user ? req.session.user.username : null;
  req.session.destroy(err2 => {
    if (err2) return res.status(500).json({ error: '登出失败' });
    // 清 cookie 必须带上当初下发时的属性，否则浏览器删不掉它
    const co = sessionCookieOptions(req);
    res.clearCookie('ink.sid', { sameSite: co.sameSite, secure: co.secure, path: '/' });
    // 兜底：把另一种协议下发的同名 cookie 也清掉（隧道 ⇄ 局域网切换登录态时残留）
    res.clearCookie('ink.sid', { sameSite: 'none', secure: true, path: '/' });
    res.clearCookie('ink.sid', { sameSite: 'lax', secure: false, path: '/' });
    if (username) log(`[logout] ${username} 已登出`);
    res.json({ message: '已登出', logoutAt: nowISO() });
  });
});

// ============================================================
//  QQ 互联快捷登录（GET 跳转，与 /api/login 共用同一套 session）
// ============================================================
const qqLogin = qqlogin.create({
  get DB() { return DB; },
  saveUsers: () => scheduleWrite(USERS_FILE, DB.users),
  log,
  warn
});

app.get('/api/auth/qq/start', (req, res) => qqLogin.start(req, res));

app.get('/api/auth/qq/callback', (req, res, next) => {
  qqLogin.callback(req, res).catch(next);
});

// ============================================================
//  RTC 票据接口
// ============================================================
app.post('/api/rtc/ticket', requireMember, (req, res) => {
  const username = req.session.user.username;
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + RTC_TICKET_TTL_MS;
  rtcTickets.set(token, {
    username,
    expires: expiresAt
  });

  const now = Date.now();
  for (const [k, v] of rtcTickets) {
    if (v.expires < now) rtcTickets.delete(k);
  }

  res.json({
    token,
    expiresIn: Math.floor(RTC_TICKET_TTL_MS / 1000),
    expiresAt: new Date(expiresAt).toISOString(),
    iceServers: getIceServers(),
    issuedAt: nowISO()
  });
});

app.get('/api/rtc/online', requireMember, (req, res) => {
  res.json({
    count: userSockets.size,
    users: [...userSockets.keys()],
    timestamp: nowISO()
  });
});

// ============================================================
//  导航页 API
// ============================================================
app.get('/api/sites', (req, res) => res.json(DB.sites));

app.post('/api/sites', requireAdmin, (req, res) => {
  const { name, url, desc, seal, category } = req.body || {};
  const nameS = safeStr(name, 100);
  const urlS = safeStr(url, 500);
  if (!nameS || !urlS) return res.status(400).json({ error: '名称和网址不能为空' });
  if (!isValidUrl(urlS)) return res.status(400).json({ error: '网址必须为 http/https' });
  const site = {
    name: nameS,
    url: urlS,
    desc: safeStr(desc, 500),
    seal: safeStr(seal, 2) || '🔗',
    category: safeStr(category, 50) || '其他',
    visits: 0,
    createdAt: nowISO(),
    updatedAt: nowISO()
  };
  DB.sites.push(site);
  scheduleWrite(SITES_FILE, DB.sites);
  res.status(201).json(site);
});

app.delete('/api/sites/:index', requireAdmin, (req, res) => {
  const index = parseInt(req.params.index, 10);
  if (isNaN(index) || index < 0 || index >= DB.sites.length) {
    return res.status(404).json({ error: '站点不存在' });
  }
  const deleted = DB.sites.splice(index, 1)[0];
  scheduleWrite(SITES_FILE, DB.sites);
  res.json({ message: '已删除', deleted, deletedAt: nowISO() });
});

app.post('/api/sites/:index/visit', (req, res) => {
  const index = parseInt(req.params.index, 10);
  if (isNaN(index) || index < 0 || index >= DB.sites.length) {
    return res.status(404).json({ error: '站点不存在' });
  }
  DB.sites[index].visits = (DB.sites[index].visits || 0) + 1;
  DB.sites[index].lastVisitedAt = nowISO();
  scheduleWrite(SITES_FILE, DB.sites);
  res.json({ visits: DB.sites[index].visits, timestamp: nowISO() });
});

// ============================================================
//  用户管理
// ============================================================
app.get('/api/users/list', requireMember, (req, res) => {
  res.json(Object.keys(DB.users));
});

app.get('/api/users', requireAdmin, (req, res) => {
  res.json(Object.keys(DB.users).map(u => ({
    username: u,
    role: DB.users[u].role,
    createdAt: DB.users[u].createdAt || null,
    updatedAt: DB.users[u].updatedAt || null
  })));
});

app.post('/api/users', requireAdmin, async (req, res, next) => {
  try {
    const { username, password, role } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: '用户名和密码不能为空' });
    }
    if (!isValidUsername(username)) {
      return res.status(400).json({ error: '用户名只能包含中文、字母、数字、下划线，长度2-32' });
    }
    if (password.length < 6 || password.length > 128) {
      return res.status(400).json({ error: '密码长度 6-128 位' });
    }
    if (hasOwn(DB.users, username)) {
      return res.status(400).json({ error: '用户已存在' });
    }
    const currentUserRole = req.session.user.role;
    let targetRole = 'member';
    if (role === 'owner') {
      return res.status(403).json({ error: '禁止通过此接口创建所有者账号' });
    }
    if (role === 'admin') {
      if (currentUserRole !== 'owner') {
        return res.status(403).json({ error: '只有所有者才能创建管理员账号' });
      }
      targetRole = 'admin';
    }
    const hash = await bcrypt.hash(password, 12);
    DB.users[username] = {
      password: hash,
      role: targetRole,
      mustChangePassword: false,
      createdAt: nowISO(),
      updatedAt: nowISO()
    };
    scheduleWrite(USERS_FILE, DB.users);
    res.status(201).json({ username, role: targetRole, createdAt: DB.users[username].createdAt });
  } catch (e) { next(e); }
});

app.delete('/api/users/:username', requireOwner, (req, res) => {
  const { username } = req.params;
  if (!isValidUsername(username)) return res.status(400).json({ error: '非法用户名' });
  if (username === OWNER_USERNAME) {
    return res.status(400).json({ error: '不能删除主所有者' });
  }
  if (!hasOwn(DB.users, username)) return res.status(404).json({ error: '用户不存在' });
  if (DB.users[username].role === 'owner') {
    return res.status(400).json({ error: '不能删除其他所有者' });
  }
  delete DB.users[username];
  scheduleWrite(USERS_FILE, DB.users);
  res.json({ message: '用户已删除', deletedAt: nowISO() });
});

app.put('/api/users/:username/password', requireOwner, async (req, res, next) => {
  try {
    const { username } = req.params;
    const { newPassword } = req.body || {};
    if (!isValidUsername(username)) return res.status(400).json({ error: '非法用户名' });
    if (typeof newPassword !== 'string' || newPassword.length < 6 || newPassword.length > 128) {
      return res.status(400).json({ error: '新密码长度 6-128 位' });
    }
    if (!hasOwn(DB.users, username)) return res.status(404).json({ error: '用户不存在' });
    DB.users[username].password = await bcrypt.hash(newPassword, 12);
    DB.users[username].mustChangePassword = false;
    DB.users[username].updatedAt = nowISO();
    scheduleWrite(USERS_FILE, DB.users);
    res.json({ success: true, message: `已修改 ${username} 的密码`, updatedAt: DB.users[username].updatedAt });
  } catch (e) { next(e); }
});

app.put('/api/me/password', requireLogin, async (req, res, next) => {
  try {
    const { oldPassword, newPassword } = req.body || {};
    if (typeof oldPassword !== 'string' || typeof newPassword !== 'string') {
      return res.status(400).json({ error: '请输入旧密码和新密码' });
    }
    if (newPassword.length < 6 || newPassword.length > 128) {
      return res.status(400).json({ error: '新密码长度 6-128 位' });
    }
    const username = req.session.user.username;
    const user = DB.users[username];
    if (!user) return res.status(500).json({ error: '用户数据异常' });
    const match = await bcrypt.compare(oldPassword, user.password);
    if (!match) return res.status(401).json({ error: '旧密码错误' });
    user.password = await bcrypt.hash(newPassword, 12);
    user.mustChangePassword = false;
    user.updatedAt = nowISO();
    scheduleWrite(USERS_FILE, DB.users);
    res.json({ success: true, message: '密码修改成功', updatedAt: user.updatedAt });
  } catch (e) { next(e); }
});

// ============================================================
//  管理员申请删除成员
// ============================================================
app.post('/api/delete-requests', requireAdmin, (req, res) => {
  if (req.session.user.role === 'owner') {
    return res.status(400).json({ error: '所有者可直接删除，无需申请' });
  }
  const { username } = req.body || {};
  if (!isValidUsername(username)) return res.status(400).json({ error: '请提供有效用户名' });
  if (!hasOwn(DB.users, username)) return res.status(404).json({ error: '目标用户不存在' });
  if (username === OWNER_USERNAME || DB.users[username].role === 'owner') {
    return res.status(400).json({ error: '不能对所有者执行此操作' });
  }
  if (DB.users[username].role === 'admin') {
    return res.status(403).json({ error: '管理员不能申请删除其他管理员' });
  }
  const existed = DB.deleteRequests.find(r => r.target === username && r.status === 'pending');
  if (existed) return res.status(400).json({ error: '该用户的删除申请已存在' });
  const request = {
    id: crypto.randomUUID(),
    applicant: req.session.user.username,
    target: username,
    status: 'pending',
    createdAt: nowISO()
  };
  DB.deleteRequests.push(request);
  scheduleWrite(DELETE_REQUESTS_FILE, DB.deleteRequests);
  res.status(201).json({ message: '删除申请已提交', request });
});

app.get('/api/delete-requests', requireOwner, (req, res) => {
  res.json(DB.deleteRequests);
});

app.post('/api/delete-requests/:id/approve', requireOwner, async (req, res) => {
  const reqId = req.params.id;
  const index = DB.deleteRequests.findIndex(r => r.id === reqId);
  if (index === -1) return res.status(404).json({ error: '申请不存在' });
  const request = DB.deleteRequests[index];
  if (request.status !== 'pending') return res.status(400).json({ error: '该申请已处理' });
  const target = request.target;
  if (!hasOwn(DB.users, target)) {
    request.status = 'failed';
    request.result = '目标用户已不存在';
    request.processedAt = nowISO();
    scheduleWrite(DELETE_REQUESTS_FILE, DB.deleteRequests);
    return res.status(400).json({ error: '目标用户不存在' });
  }
  delete DB.users[target];
  scheduleWrite(USERS_FILE, DB.users);
  request.status = 'approved';
  request.result = '已删除';
  request.processedAt = nowISO();
  scheduleWrite(DELETE_REQUESTS_FILE, DB.deleteRequests);
  res.json({ message: `已批准并删除用户 ${target}`, request });
});

app.post('/api/delete-requests/:id/reject', requireOwner, (req, res) => {
  const reqId = req.params.id;
  const index = DB.deleteRequests.findIndex(r => r.id === reqId);
  if (index === -1) return res.status(404).json({ error: '申请不存在' });
  const request = DB.deleteRequests[index];
  if (request.status !== 'pending') return res.status(400).json({ error: '该申请已处理' });
  request.status = 'rejected';
  request.result = '已拒绝';
  request.processedAt = nowISO();
  scheduleWrite(DELETE_REQUESTS_FILE, DB.deleteRequests);
  res.json({ message: '已拒绝该申请', request });
});

// ============================================================
//  博客文章 API
// ============================================================
app.get('/api/articles', (req, res) => {
  const sorted = [...DB.articles].sort(
    (a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0)
      || new Date(b.createdAt) - new Date(a.createdAt)
  );
  res.json(sorted);
});

app.get('/api/articles/:id', (req, res) => {
  const article = DB.articles.find(a => a.id === req.params.id);
  if (!article) return res.status(404).json({ error: '文章不存在' });
  res.json(article);
});

app.post('/api/articles', requireAdmin, (req, res) => {
  const { title, content, summary, tags, seal, pinned } = req.body || {};
  const titleS = safeStr(title, 200);
  const contentS = safeStrKeep(content, 1000000);
  if (!titleS || !contentS) return res.status(400).json({ error: '标题和内容不能为空' });
  const article = {
    id: crypto.randomUUID(),
    title: titleS,
    content: contentS,
    summary: safeStr(summary, 1000) || contentS.substring(0, 150),
    tags: safeTagArray(tags),
    seal: safeStr(seal, 2) || '墨',
    pinned: !!pinned,
    author: req.session.user.username,
    createdAt: nowISO(),
    updatedAt: nowISO()
  };
  DB.articles.push(article);
  scheduleWrite(ARTICLES_FILE, DB.articles);
  res.status(201).json(article);
});

app.put('/api/articles/:id', requireAdmin, (req, res) => {
  const idx = DB.articles.findIndex(a => a.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: '文章不存在' });
  const { title, content, summary, tags, seal, pinned, annotations } = req.body || {};
  const titleS = safeStr(title, 200);
  const contentS = safeStrKeep(content, 1000000);
  if (!titleS || !contentS) return res.status(400).json({ error: '标题和内容不能为空' });
  const existing = DB.articles[idx];
  DB.articles[idx] = {
    ...existing,
    title: titleS,
    content: contentS,
    summary: safeStr(summary, 1000) || contentS.substring(0, 150),
    tags: safeTagArray(tags).length ? safeTagArray(tags) : (existing.tags || []),
    seal: safeStr(seal, 2) || existing.seal || '墨',
    pinned: pinned !== undefined ? !!pinned : existing.pinned,
    annotations: Array.isArray(annotations) ? annotations : (existing.annotations || []),
    updatedAt: nowISO()
  };
  scheduleWrite(ARTICLES_FILE, DB.articles);
  res.json(DB.articles[idx]);
});

app.delete('/api/articles/:id', requireAdmin, (req, res) => {
  const idx = DB.articles.findIndex(a => a.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: '文章不存在' });
  const deleted = DB.articles.splice(idx, 1)[0];
  scheduleWrite(ARTICLES_FILE, DB.articles);
  res.json({ message: '已删除', deleted, deletedAt: nowISO() });
});

// ============================================================
//  文章申请 API
// ============================================================
app.get('/api/apply-quota', requireMember, (req, res) => {
  const username = req.session.user.username;
  const today = new Date().toISOString().substring(0, 10);
  const used = DB.applications.filter(
    a => a.applicant === username && a.createdAt.startsWith(today)
  ).length;
  res.json({
    limit: DAILY_APPLY_LIMIT,
    used,
    remaining: Math.max(0, DAILY_APPLY_LIMIT - used),
    timestamp: nowISO()
  });
});

app.get('/api/apply-quota/all', requireAdmin, (req, res) => {
  const today = new Date().toISOString().substring(0, 10);
  const result = Object.keys(DB.users).map(username => ({
    username,
    used: DB.applications.filter(
      a => a.applicant === username && a.createdAt.startsWith(today)
    ).length,
    limit: DAILY_APPLY_LIMIT
  }));
  res.json(result);
});

app.post('/api/apply-quota/reset/:username', requireAdmin, (req, res) => {
  const { username } = req.params;
  if (!hasOwn(DB.users, username)) return res.status(404).json({ error: '用户不存在' });
  const today = new Date().toISOString().substring(0, 10);
  DB.applications = DB.applications.filter(
    a => !(a.applicant === username && a.createdAt.startsWith(today))
  );
  scheduleWrite(APPLICATIONS_FILE, DB.applications);
  res.json({ message: `已重置 ${username} 今日申请次数`, resetAt: nowISO() });
});

app.post('/api/article-applications', requireMember, (req, res) => {
  const username = req.session.user.username;
  const { title, content, summary, tags, seal } = req.body || {};
  const titleS = safeStr(title, 200);
  const contentS = safeStrKeep(content, 1000000);
  if (!titleS || !contentS) return res.status(400).json({ error: '标题和内容不能为空' });
  const today = new Date().toISOString().substring(0, 10);
  const used = DB.applications.filter(
    a => a.applicant === username && a.createdAt.startsWith(today)
  ).length;
  if (used >= DAILY_APPLY_LIMIT) return res.status(429).json({ error: '今日申请次数已用尽' });

  const appItem = {
    id: crypto.randomUUID(),
    title: titleS,
    content: contentS,
    summary: safeStr(summary, 1000) || contentS.substring(0, 150),
    tags: safeTagArray(tags),
    seal: safeStr(seal, 2) || '墨',
    applicant: username,
    createdAt: nowISO()
  };
  DB.applications.push(appItem);
  scheduleWrite(APPLICATIONS_FILE, DB.applications);
  res.status(201).json(appItem);
});

app.get('/api/article-applications', requireAdmin, (req, res) => {
  res.json(DB.applications);
});

app.post('/api/article-applications/:id/approve', requireAdmin, (req, res) => {
  const idx = DB.applications.findIndex(a => a.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: '申请不存在' });
  const appItem = DB.applications[idx];
  const article = {
    id: crypto.randomUUID(),
    title: appItem.title,
    content: appItem.content,
    summary: appItem.summary,
    tags: appItem.tags,
    seal: appItem.seal,
    pinned: false,
    author: appItem.applicant,
    createdAt: nowISO(),
    updatedAt: nowISO()
  };
  DB.articles.push(article);
  DB.applications.splice(idx, 1);
  scheduleWrite(ARTICLES_FILE, DB.articles);
  scheduleWrite(APPLICATIONS_FILE, DB.applications);
  res.json({ message: '已批准并发布', article, approvedAt: nowISO() });
});

app.delete('/api/article-applications/:id', requireAdmin, (req, res) => {
  const idx = DB.applications.findIndex(a => a.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: '申请不存在' });
  DB.applications.splice(idx, 1);
  scheduleWrite(APPLICATIONS_FILE, DB.applications);
  res.json({ message: '申请已拒绝', rejectedAt: nowISO() });
});

// ============================================================
//  题库 API
// ============================================================
app.get('/api/questions', requireMember, (req, res) => {
  const categories = [...new Set(DB.questions.map(q => q.category).filter(Boolean))].sort();
  res.json({ questions: DB.questions, categories });
});

app.post('/api/questions', requireAdmin, (req, res) => {
  const { number, name, category, content, images, code } = req.body || {};
  const numberS = safeStr(number, 50);
  const nameS = safeStr(name, 200);
  if (!numberS || !nameS) return res.status(400).json({ error: '题号与题名必填' });
  const q = {
    id: crypto.randomUUID(),
    number: numberS,
    name: nameS,
    category: safeStr(category, 50),
    content: safeStrKeep(content, 500000),
    images: safeImageArray(images),
    code: safeStrKeep(code, 200000),
    createdAt: nowISO(),
    updatedAt: nowISO()
  };
  DB.questions.push(q);
  scheduleWrite(QUESTIONS_FILE, DB.questions);
  res.status(201).json({ success: true, question: q });
});

app.put('/api/questions/:id', requireAdmin, (req, res) => {
  const idx = DB.questions.findIndex(q => q.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: '题目不存在' });
  const { number, name, category, content, images, code } = req.body || {};
  const numberS = safeStr(number, 50);
  const nameS = safeStr(name, 200);
  if (!numberS || !nameS) return res.status(400).json({ error: '编号和名称不能为空' });
  const existing = DB.questions[idx];
  DB.questions[idx] = {
    ...existing,
    number: numberS,
    name: nameS,
    category: safeStr(category, 50),
    content: safeStrKeep(content, 500000),
    images: safeImageArray(images).length ? safeImageArray(images) : (existing.images || []),
    code: safeStrKeep(code, 200000),
    updatedAt: nowISO()
  };
  scheduleWrite(QUESTIONS_FILE, DB.questions);
  res.json({ success: true, question: DB.questions[idx] });
});

app.delete('/api/questions/:id', requireAdmin, (req, res) => {
  const idx = DB.questions.findIndex(q => q.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: '题目不存在' });
  const deleted = DB.questions.splice(idx, 1)[0];
  scheduleWrite(QUESTIONS_FILE, DB.questions);
  res.json({ success: true, deleted, deletedAt: nowISO() });
});

// ============================================================
//  云剪贴板 API
// ============================================================
function getUserRole(username) {
  return hasOwn(DB.users, username) ? DB.users[username].role : null;
}

function getClipboardQuota(role) {
  return hasOwn(CLIPBOARD_QUOTA, role) ? CLIPBOARD_QUOTA[role] : 0;
}

app.get('/api/clipboards', requireMember, (req, res) => {
  const username = req.session.user.username;
  const visible = DB.clipboards.filter(cb => {
    if (cb.visibility === 'public') return true;
    if (cb.visibility === 'private') return cb.createdBy === username;
    if (cb.visibility === 'shared') {
      return cb.createdBy === username
        || (Array.isArray(cb.sharedWith) && cb.sharedWith.includes(username));
    }
    return false;
  });
  visible.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  res.json(visible);
});

app.post('/api/clipboards', requireMember, (req, res) => {
  const username = req.session.user.username;
  const { title, content, visibility, sharedWith } = req.body || {};
  const contentS = safeStrKeep(content, 200000);
  if (!contentS) return res.status(400).json({ error: '内容不能为空' });

  const role = getUserRole(username);
  const quota = getClipboardQuota(role);
  const userClipboards = DB.clipboards.filter(cb => cb.createdBy === username);
  if (userClipboards.length >= quota) {
    return res.status(403).json({ error: `已达到创建上限（${quota}条）` });
  }

  let finalVisibility = isValidVisibility(visibility) ? visibility : 'private';
  let finalSharedWith = [];
  if (finalVisibility === 'shared') {
    finalSharedWith = safeSharedWith(sharedWith, username);
  }

  const newClip = {
    id: crypto.randomUUID(),
    title: safeStr(title, 200),
    content: contentS,
    visibility: finalVisibility,
    sharedWith: finalSharedWith,
    createdBy: username,
    createdAt: nowISO(),
    updatedAt: nowISO()
  };
  DB.clipboards.push(newClip);
  scheduleWrite(CLIPBOARDS_FILE, DB.clipboards);
  res.status(201).json(newClip);
});

app.put('/api/clipboards/:id', requireMember, (req, res) => {
  const id = req.params.id;
  const username = req.session.user.username;
  const { title, content, visibility, sharedWith } = req.body || {};
  const idx = DB.clipboards.findIndex(cb => cb.id === id);
  if (idx === -1) return res.status(404).json({ error: '条目不存在' });
  const clip = DB.clipboards[idx];
  if (clip.createdBy !== username) {
    return res.status(403).json({ error: '只能编辑自己创建的条目' });
  }
  if (content !== undefined) {
    const contentS = safeStrKeep(content, 200000);
    if (contentS) clip.content = contentS;
  }
  if (title !== undefined) clip.title = safeStr(title, 200);

  if (isValidVisibility(visibility)) {
    clip.visibility = visibility;
    if (visibility !== 'shared') clip.sharedWith = [];
    else clip.sharedWith = safeSharedWith(sharedWith, username);
  }

  clip.updatedAt = nowISO();
  scheduleWrite(CLIPBOARDS_FILE, DB.clipboards);
  res.json(clip);
});

app.delete('/api/clipboards/:id', requireMember, (req, res) => {
  const id = req.params.id;
  const username = req.session.user.username;
  const role = getUserRole(username);
  const idx = DB.clipboards.findIndex(cb => cb.id === id);
  if (idx === -1) return res.status(404).json({ error: '条目不存在' });
  const clip = DB.clipboards[idx];
  const creatorRole = getUserRole(clip.createdBy) || 'member';

  let canDelete = false;
  if (role === 'owner') canDelete = true;
  else if (role === 'admin') {
    if (creatorRole === 'member') canDelete = true;
    else return res.status(403).json({ error: '管理员只能删除成员创建的条目' });
  } else if (clip.createdBy === username) {
    canDelete = true;
  }
  if (!canDelete) return res.status(403).json({ error: '没有权限删除此条目' });

  const deleted = DB.clipboards.splice(idx, 1)[0];
  scheduleWrite(CLIPBOARDS_FILE, DB.clipboards);
  res.json({ message: '已删除', deleted, deletedAt: nowISO() });
});

// ============================================================
//  书库：路径与文件工具
// ============================================================
function assertUuid(id, label = 'ID') {
  if (typeof id !== 'string' || !UUID_RE.test(id)) {
    const e = new Error(`非法${label}`);
    e.status = 400;
    throw e;
  }
}

function safeBookDir(bookId) {
  assertUuid(bookId, '书籍 ID');
  const base = path.resolve(BOOKS_DIR);
  const dir = path.resolve(base, bookId);
  if (!dir.startsWith(base + path.sep)) {
    const e = new Error('非法路径');
    e.status = 400;
    throw e;
  }
  return dir;
}

function safeChapterFile(bookId, chapterId) {
  assertUuid(chapterId, '章节 ID');
  const dir = safeBookDir(bookId);
  const file = path.resolve(dir, `${chapterId}.md`);
  if (!file.startsWith(dir + path.sep)) {
    const e = new Error('非法路径');
    e.status = 400;
    throw e;
  }
  return file;
}

async function ensureBookDir(bookId) {
  const dir = safeBookDir(bookId);
  await fsp.mkdir(dir, { recursive: true });
  return dir;
}

async function readChapterContent(bookId, chapterId) {
  const filePath = safeChapterFile(bookId, chapterId);
  try { return await fsp.readFile(filePath, 'utf-8'); }
  catch { return null; }
}

async function writeChapterContent(bookId, chapterId, content) {
  const filePath = safeChapterFile(bookId, chapterId);
  await fsp.mkdir(path.dirname(filePath), { recursive: true });
  await fsp.writeFile(filePath, typeof content === 'string' ? content : '', 'utf-8');
}

async function deleteChapterFile(bookId, chapterId) {
  try { await fsp.unlink(safeChapterFile(bookId, chapterId)); } catch (_) {}
}

async function deleteBookDir(bookId) {
  try {
    const dir = safeBookDir(bookId);
    await fsp.rm(dir, { recursive: true, force: true });
  } catch (_) {}
}

function canViewBook(book, username) {
  if (!book) return false;
  if (book.visibility === 'public') return true;
  if (book.visibility === 'private') return book.createdBy === username;
  if (book.visibility === 'shared') {
    return book.createdBy === username
      || (Array.isArray(book.sharedWith) && book.sharedWith.includes(username));
  }
  return false;
}

// ============================================================
//  书库 API
// ============================================================
app.get('/api/books', requireMember, (req, res) => {
  const username = req.session.user.username;
  const visible = DB.books.filter(book => canViewBook(book, username));
  visible.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  res.json(visible);
});

app.post('/api/books', requireOwner, async (req, res, next) => {
  try {
    const username = req.session.user.username;
    const { name, description, visibility, sharedWith } = req.body || {};
    const nameS = safeStr(name, 200);
    if (!nameS) return res.status(400).json({ error: '书名不能为空' });

    const bookId = crypto.randomUUID();
    let vis = isValidVisibility(visibility) ? visibility : 'private';
    const newBook = {
      id: bookId,
      name: nameS,
      description: safeStr(description, 2000),
      visibility: vis,
      sharedWith: vis === 'shared' ? safeSharedWith(sharedWith, username) : [],
      createdBy: username,
      createdAt: nowISO(),
      updatedAt: nowISO(),
      chapters: []
    };
    DB.books.push(newBook);
    scheduleWrite(BOOKS_FILE, DB.books);
    await ensureBookDir(bookId);
    res.status(201).json(newBook);
  } catch (e) { next(e); }
});

app.get('/api/books/:id', requireMember, (req, res) => {
  const book = DB.books.find(b => b.id === req.params.id);
  if (!book) return res.status(404).json({ error: '书籍不存在' });
  if (!canViewBook(book, req.session.user.username)) {
    return res.status(403).json({ error: '无权查看此书' });
  }
  res.json(book);
});

app.get('/api/books/:id/chapters/:chapterId', requireMember, async (req, res, next) => {
  try {
    const { id, chapterId } = req.params;
    if (!UUID_RE.test(id) || !UUID_RE.test(chapterId)) {
      return res.status(400).json({ error: '非法 ID' });
    }
    const book = DB.books.find(b => b.id === id);
    if (!book) return res.status(404).json({ error: '书籍不存在' });
    if (!canViewBook(book, req.session.user.username)) {
      return res.status(403).json({ error: '无权查看此章节' });
    }
    const chapter = book.chapters.find(c => c.id === chapterId);
    if (!chapter) return res.status(404).json({ error: '章节不存在' });
    const content = await readChapterContent(id, chapterId);
    if (content === null) return res.status(404).json({ error: '章节文件丢失' });
    res.json({ ...chapter, content, loadedAt: nowISO() });
  } catch (e) { next(e); }
});

app.post('/api/books/:id/chapters', requireOwner, async (req, res, next) => {
  try {
    const bookId = req.params.id;
    if (!UUID_RE.test(bookId)) return res.status(400).json({ error: '非法书籍 ID' });
    const book = DB.books.find(b => b.id === bookId);
    if (!book) return res.status(404).json({ error: '书籍不存在' });

    const { title, content } = req.body || {};
    const titleS = safeStr(title, 200);
    if (!titleS) return res.status(400).json({ error: '章节标题不能为空' });

    const chapterId = crypto.randomUUID();
    const newChapter = {
      id: chapterId,
      title: titleS,
      createdAt: nowISO(),
      updatedAt: nowISO()
    };
    book.chapters.push(newChapter);
    book.updatedAt = nowISO();
    scheduleWrite(BOOKS_FILE, DB.books);
    await writeChapterContent(bookId, chapterId, safeStrKeep(content, 2000000));
    res.status(201).json(newChapter);
  } catch (e) { next(e); }
});

app.put('/api/books/:id/chapters/:chapterId', requireOwner, async (req, res, next) => {
  try {
    const { id, chapterId } = req.params;
    if (!UUID_RE.test(id) || !UUID_RE.test(chapterId)) {
      return res.status(400).json({ error: '非法 ID' });
    }
    const book = DB.books.find(b => b.id === id);
    if (!book) return res.status(404).json({ error: '书籍不存在' });
    const chapter = book.chapters.find(c => c.id === chapterId);
    if (!chapter) return res.status(404).json({ error: '章节不存在' });

    const { title, content } = req.body || {};
    if (title !== undefined) {
      const t = safeStr(title, 200);
      if (t) chapter.title = t;
    }
    chapter.updatedAt = nowISO();
    book.updatedAt = nowISO();
    scheduleWrite(BOOKS_FILE, DB.books);
    if (content !== undefined) {
      await writeChapterContent(id, chapterId, safeStrKeep(content, 2000000));
    }
    res.json(chapter);
  } catch (e) { next(e); }
});

app.delete('/api/books/:id/chapters/:chapterId', requireOwner, async (req, res, next) => {
  try {
    const { id, chapterId } = req.params;
    if (!UUID_RE.test(id) || !UUID_RE.test(chapterId)) {
      return res.status(400).json({ error: '非法 ID' });
    }
    const book = DB.books.find(b => b.id === id);
    if (!book) return res.status(404).json({ error: '书籍不存在' });
    const idx = book.chapters.findIndex(c => c.id === chapterId);
    if (idx === -1) return res.status(404).json({ error: '章节不存在' });
    book.chapters.splice(idx, 1);
    book.updatedAt = nowISO();
    scheduleWrite(BOOKS_FILE, DB.books);
    await deleteChapterFile(id, chapterId);
    res.json({ message: '章节已删除', deletedAt: nowISO() });
  } catch (e) { next(e); }
});

app.put('/api/books/:id', requireOwner, (req, res) => {
  const bookId = req.params.id;
  if (!UUID_RE.test(bookId)) return res.status(400).json({ error: '非法书籍 ID' });
  const book = DB.books.find(b => b.id === bookId);
  if (!book) return res.status(404).json({ error: '书籍不存在' });

  const { name, description, visibility, sharedWith } = req.body || {};
  if (name !== undefined) {
    const n = safeStr(name, 200);
    if (n) book.name = n;
  }
  if (description !== undefined) book.description = safeStr(description, 2000);
  if (isValidVisibility(visibility)) {
    book.visibility = visibility;
    if (visibility !== 'shared') book.sharedWith = [];
    else book.sharedWith = safeSharedWith(sharedWith, req.session.user.username);
  }
  book.updatedAt = nowISO();
  scheduleWrite(BOOKS_FILE, DB.books);
  res.json(book);
});

app.delete('/api/books/:id', requireOwner, async (req, res, next) => {
  try {
    const bookId = req.params.id;
    if (!UUID_RE.test(bookId)) return res.status(400).json({ error: '非法书籍 ID' });
    const idx = DB.books.findIndex(b => b.id === bookId);
    if (idx === -1) return res.status(404).json({ error: '书籍不存在' });
    DB.books.splice(idx, 1);
    scheduleWrite(BOOKS_FILE, DB.books);
    await deleteBookDir(bookId);
    res.json({ message: '书籍已删除', deletedAt: nowISO() });
  } catch (e) { next(e); }
});

// ============================================================
//  批量导入
// ============================================================
app.post('/api/admin/import-books', requireOwner, async (req, res, next) => {
  try {
    try { await fsp.mkdir(IMPORT_DIR, { recursive: true }); } catch (_) {}
    try { await fsp.mkdir(BOOKS_DIR, { recursive: true }); } catch (_) {}

    const entries = await fsp.readdir(IMPORT_DIR, { withFileTypes: true });
    const added = [];
    const skipped = [];

    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const sourceName = entry.name;
      if (!/^[\w\u4e00-\u9fa5\-. ]{1,200}$/.test(sourceName)) {
        skipped.push(`${sourceName}（非法目录名）`);
        continue;
      }
      if (DB.books.some(b => b.importSource === sourceName)) {
        skipped.push(`${sourceName}（已导入）`);
        continue;
      }

      const srcPath = path.join(IMPORT_DIR, sourceName);
      const files = await fsp.readdir(srcPath);
      const mdFiles = files.filter(f => f.toLowerCase().endsWith('.md'));
      if (mdFiles.length === 0) {
        skipped.push(`${sourceName}（无 .md 文件）`);
        continue;
      }

      const sorted = mdFiles.sort((a, b) => {
        const na = parseInt((a.match(/\d+/) || ['0'])[0], 10);
        const nb = parseInt((b.match(/\d+/) || ['0'])[0], 10);
        if (na !== nb) return na - nb;
        return a.localeCompare(b, 'zh');
      });

      const bookId = crypto.randomUUID();
      const bookDir = path.join(BOOKS_DIR, bookId);
      await fsp.mkdir(bookDir, { recursive: true });

      const chapters = [];
      for (const file of sorted) {
        const chapterId = crypto.randomUUID();
        const srcFile = path.join(srcPath, file);
        const dstFile = path.join(bookDir, `${chapterId}.md`);
        try {
          await fsp.copyFile(srcFile, dstFile);
        } catch (e) {
          err('复制失败:', srcFile, e);
          continue;
        }

        let title = file.replace(/\.md$/i, '');
        const m = title.match(/^(第\s*\d+\s*[集章节])\s*[-_：:.、 ]?\s*(.*)/);
        if (m && m[2] && m[2].trim()) title = m[2];
        if (!title.trim()) title = file.replace(/\.md$/i, '');

        chapters.push({
          id: chapterId,
          title: title.trim().substring(0, 200),
          createdAt: nowISO(),
          updatedAt: nowISO()
        });
      }

      if (chapters.length === 0) {
        skipped.push(`${sourceName}（无可用章节）`);
        continue;
      }

      DB.books.push({
        id: bookId,
        name: safeStr(sourceName, 200),
        description: `从 ${sourceName} 导入`,
        visibility: 'private',
        sharedWith: [],
        createdBy: req.session.user.username,
        createdAt: nowISO(),
        updatedAt: nowISO(),
        importSource: sourceName,
        chapters
      });
      added.push(sourceName);
    }

    scheduleWrite(BOOKS_FILE, DB.books);
    log(`📚 批量导入：新增 ${added.length} 本，跳过 ${skipped.length} 本`);
    res.json({
      message: `导入完成：新增 ${added.length} 本，跳过 ${skipped.length} 本`,
      added,
      skipped,
      importedAt: nowISO()
    });
  } catch (e) { next(e); }
});

// ============================================================
//  章节排序
// ============================================================
app.put('/api/books/:id/order', requireOwner, (req, res) => {
  const bookId = req.params.id;
  if (!UUID_RE.test(bookId)) return res.status(400).json({ error: '非法书籍 ID' });

  const { chapterIds } = req.body || {};
  if (!Array.isArray(chapterIds)) {
    return res.status(400).json({ error: '需要提供 chapterIds 数组' });
  }

  const book = DB.books.find(b => b.id === bookId);
  if (!book) return res.status(404).json({ error: '书籍不存在' });

  const ids = chapterIds.filter(x => typeof x === 'string');
  const unique = [...new Set(ids)];
  const existingIds = book.chapters.map(c => c.id);

  if (unique.length !== existingIds.length
    || unique.some(id => !existingIds.includes(id))) {
    return res.status(400).json({ error: 'chapterIds 必须包含全部章节且不重复' });
  }

  const chapterMap = Object.create(null);
  for (const ch of book.chapters) chapterMap[ch.id] = ch;

  book.chapters = unique.map(id => chapterMap[id]);
  book.updatedAt = nowISO();
  scheduleWrite(BOOKS_FILE, DB.books);
  res.json(book);
});

// ============================================================
//  局域网直连：信息接口
// ============================================================
// 探测用：任何来源都能访问，只回一个 ok + 是否来自局域网。
// 前端拿到这个 200 就说明内网地址可达，可以切到直连模式。
app.get('/api/net/ping', (req, res) => {
  res.json({ ok: true, lan: isLanRequest(req), ts: Date.now() });
});

// 网卡信息：返回本机内网地址列表，前端据此逐个探测内网直连是否可用
app.get('/api/net/lan-info', (req, res) => {
  const lan = lanAddresses();
  res.json({
    ok: true,
    port: PORT,
    lan,
    // 前端按这些地址逐个 ping（1.5s 超时），能通就切内网直连
    urls: lan.map(x => 'http://' + x.address + ':' + PORT + '/wp/'),
    // 本次请求是不是从内网直连进来的
    lanRequest: isLanRequest(req),
    // 直连时限速会被自动跳过，这里如实告知前端当前阈值
    limits: {
      uploadPerConn: DRIVE_UL_SPEED,
      uploadTotal: DRIVE_UL_TOTAL,
      downloadPerConn: DRIVE_DL_SPEED,
      downloadTotal: DRIVE_DL_TOTAL
    },
    lanUnlimited: true
  });
});

// ============================================================
//  局域网传输
// ------------------------------------------------------------
//  类似 send.kutool.com 的用法：发送方在网页里选文件上传，
//  服务器生成「配对码 + 二维码」，同一局域网内的手机扫码即可取走。
//
//  设计要点：
//  1) 创建与接收【都需要登录】（requireLogin）——按需求「需要登录才能使用」
//  2) 二维码内容是【局域网地址】，不是隧道地址：手机在内网直连，不绕外网
//  3) 配对码 6 位数字，随机生成；传输记录带 TTL，过期自动删文件
//  4) 文件落在服务器磁盘，靠「配对码 + 登录态」双保险，不做公网匿名分享
// ============================================================

// 传输记录：id → { id, code, name, size, mime, storedName, filePath, createdBy, createdAt, expiresAt, status }
const lanTransfers = new Map();
let lanStateLoaded = false;

function makePairCode() {
  // 6 位纯数字：手机键盘好输入；避开 0/1 开头造成的误读（仍保留全 10 数字空间）
  let code;
  do {
    code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  } while ([...lanTransfers.values()].some(t => t.code === code));
  return code;
}

function saveLanState() {
  const list = [...lanTransfers.values()].map(t => ({
    id: t.id, code: t.code, name: t.name, size: t.size, mime: t.mime,
    storedName: t.storedName, filePath: t.filePath,
    createdBy: t.createdBy, createdAt: t.createdAt,
    expiresAt: t.expiresAt, status: t.status
  }));
  try {
    fs.writeFileSync(LAN_STATE_FILE, JSON.stringify(list, null, 2));
  } catch (e) {
    log('⚠️ 局域网传输状态保存失败:', e.message);
  }
}

function loadLanState() {
  if (lanStateLoaded) return;
  lanStateLoaded = true;
  try {
    const raw = fs.readFileSync(LAN_STATE_FILE, 'utf8');
    const list = JSON.parse(raw) || [];
    for (const t of list) {
      // 文件已被手动删掉的记录直接丢弃
      if (!t.filePath || !fs.existsSync(t.filePath)) continue;
      lanTransfers.set(t.id, t);
    }
    log('📡 已恢复局域网传输记录:', lanTransfers.size, '条');
  } catch (e) {
    // 首次运行没有文件是正常的
  }
}
loadLanState();

// 清理过期传输：删文件 + 删记录
async function cleanupLanTransfers() {
  const now = Date.now();
  let changed = false;
  for (const [id, t] of lanTransfers) {
    if (t.expiresAt > now) continue;
    try { await fsp.unlink(t.filePath); } catch (_) {}
    lanTransfers.delete(id);
    changed = true;
    log('🧹 清理过期局域网传输:', t.code, t.name);
  }
  if (changed) saveLanState();
}
setInterval(() => { cleanupLanTransfers().catch(() => {}); }, 60 * 1000).unref();

// 供二维码使用：本机当前可用的局域网地址（优先第一个 IPv4）
function lanBaseUrls() {
  const lan = lanAddresses();
  return lan.map(x => 'http://' + x.address + ':' + PORT);
}

// ---- 创建传输（需登录） ----
app.post('/api/lan/create', requireLogin, async (req, res, next) => {
  try {
    const { name, size, mime } = req.body || {};
    if (typeof name !== 'string' || !name.trim() || name.length > 255) {
      return res.status(400).json({ error: '文件名不合法' });
    }
    const sizeNum = Number(size);
    if (!Number.isFinite(sizeNum) || sizeNum <= 0 || sizeNum > LAN_MAX_SIZE) {
      return res.status(400).json({ error: '文件超过 4 GB 上限' });
    }
    await fsp.mkdir(LAN_DIR, { recursive: true });

    const id = crypto.randomUUID();
    const code = makePairCode();
    const storedName = id + (path.extname(name) || '');
    const filePath = path.join(LAN_DIR, storedName);
    await fsp.writeFile(filePath, Buffer.alloc(0));

    const t = {
      id, code,
      name: name.trim(),
      size: Math.floor(sizeNum),
      mime: (typeof mime === 'string' && mime) ? mime : 'application/octet-stream',
      storedName, filePath,
      createdBy: req.session.user.username,
      createdAt: nowISO(),
      expiresAt: Date.now() + LAN_TTL_MS,
      status: 'uploading',
      received: 0
    };
    lanTransfers.set(id, t);
    saveLanState();
    log('📡 创建局域网传输:', code, t.name, '(' + t.size + 'B) by', t.createdBy);
    res.status(201).json({
      id, code, name: t.name, size: t.size,
      expiresAt: new Date(t.expiresAt).toISOString(),
      lanUrls: lanBaseUrls()
    });
  } catch (e) { next(e); }
});

// ---- 上传文件内容（整块 PUT，需登录且为创建者） ----
app.put('/api/lan/upload/:id', requireLogin, async (req, res, next) => {
  try {
    const t = lanTransfers.get(req.params.id);
    if (!t) return res.status(404).json({ error: '传输不存在或已过期' });
    if (t.createdBy !== req.session.user.username) {
      return res.status(403).json({ error: '无权操作该传输' });
    }
    if (t.status === 'done') {
      return res.json({ received: t.size, status: 'done' });
    }

    // 单块直传：一次请求把整个文件 body 写进临时文件
    const written = await writeChunkBody(req, t.filePath, 0, t.size);
    t.received = written;
    t.status = 'done';
    t.updatedAt = Date.now();
    saveLanState();
    log('📡 局域网传输就绪:', t.code, t.name, '(' + t.size + 'B)');
    res.json({ received: t.received, status: t.status, code: t.code });
  } catch (e) {
    if (e && e.clientAbort) {
      // 客户端中断：回报已落盘的真实进度，便于续传
      if (!res.headersSent) {
        res.status(499).json({ error: e.message || '客户端中断', received: 0 });
      }
      return;
    }
    next(e);
  }
});

// ---- 查询传输状态（需登录） ----
app.get('/api/lan/status/:code', requireLogin, (req, res) => {
  const t = [...lanTransfers.values()].find(x => x.code === req.params.code);
  if (!t) return res.status(404).json({ error: '配对码无效或已过期' });
  res.json({
    code: t.code, name: t.name, size: t.size, status: t.status,
    expiresAt: new Date(t.expiresAt).toISOString(),
    lanUrls: lanBaseUrls()
  });
});

// ---- 我的传输列表（需登录，只返回自己创建的） ----
app.get('/api/lan/list', requireLogin, (req, res) => {
  const mine = [...lanTransfers.values()]
    .filter(t => t.createdBy === req.session.user.username)
    .sort((a, b) => (b.createdAt > a.createdAt ? 1 : -1))
    .map(t => ({
      id: t.id, code: t.code, name: t.name, size: t.size,
      status: t.status, received: t.received || 0,
      createdAt: t.createdAt,
      expiresAt: new Date(t.expiresAt).toISOString(),
      downloads: t.downloads || 0
    }));
  res.json({ transfers: mine, lanUrls: lanBaseUrls() });
});

// ---- 取消 / 删除传输（需登录，仅创建者） ----
app.delete('/api/lan/:id', requireLogin, async (req, res) => {
  const t = lanTransfers.get(req.params.id);
  if (!t) return res.json({ success: true });   // 幂等：已删过也算成功
  if (t.createdBy !== req.session.user.username) {
    return res.status(403).json({ error: '无权操作该传输' });
  }
  try { await fsp.unlink(t.filePath); } catch (_) {}
  lanTransfers.delete(t.id);
  saveLanState();
  log('🗑️ 删除局域网传输:', t.code, t.name);
  res.json({ success: true });
});

// ---- 生成二维码（需登录）：返回 SVG，二维码内容是局域网地址 ----
app.get('/api/lan/qr/:code', requireLogin, async (req, res, next) => {
  try {
    const t = [...lanTransfers.values()].find(x => x.code === req.params.code);
    if (!t) return res.status(404).json({ error: '配对码无效或已过期' });
    // 用最可靠的局域网地址（真实物理网卡优先）作为二维码内容
    const bases = lanBaseUrls();
    const base = bases[0] || ('http://127.0.0.1:' + PORT);
    const target = base + '/lan/' + t.code;
    const qrSvg = await QRCode.toString(target, {
      type: 'svg', margin: 1, width: 260, errorCorrectionLevel: 'M'
    });
    res.type('image/svg+xml').send(qrSvg);
  } catch (e) { next(e); }
});

// ---- 下载文件（需登录 + 配对码匹配） ----
app.get('/api/lan/download/:code', requireLogin, async (req, res, next) => {
  try {
    const t = [...lanTransfers.values()].find(x => x.code === req.params.code);
    if (!t) return res.status(404).json({ error: '配对码无效或已过期' });
    if (t.status !== 'done') return res.status(409).json({ error: '文件尚未上传完成' });
    if (!fs.existsSync(t.filePath)) {
      lanTransfers.delete(t.id);
      saveLanState();
      return res.status(404).json({ error: '文件已不存在' });
    }
    t.downloads = (t.downloads || 0) + 1;
    saveLanState();
    log('📥 局域网传输下载:', t.code, t.name, 'by', req.session.user.username);

    const stat = await fsp.stat(t.filePath);
    res.setHeader('Content-Type', t.mime || 'application/octet-stream');
    res.setHeader('Content-Length', stat.size);
    // 中文文件名走 RFC 5987 编码，否则浏览器会乱码
    const safeName = t.name.replace(/[\r\n"]/g, '');
    res.setHeader('Content-Disposition',
      "attachment; filename=\"" + encodeURIComponent(safeName).replace(/"/g, '') + '"' +
      "; filename*=UTF-8''" + encodeURIComponent(safeName));
    fs.createReadStream(t.filePath).pipe(res);
  } catch (e) { next(e); }
});

// ============================================================
//  局域网会话（电脑 ↔ 电脑 双向互传）
// ------------------------------------------------------------
//  与上面「一次性取件」不同，会话是双人房间：双方都能发、都能收。
//  创建者得到 6 位连接码（附二维码），对方输入码加入；双方都在线后，
//  任一方发送的文件会立刻出现在对方列表里。
//
//  两个关键设计：
//  1) 成员按【浏览器会话 sessionID】识别，不按用户名
//     —— 否则同一账号在两台电脑登录会被认成同一个人，永远「等不到对方」。
//  2) 事件靠 1.5s 短轮询，不用 WebSocket：隧道会缓冲/掐断长连接，
//     短轮询穿越隧道最稳，延迟 1.5s 对传文件完全够。
// ============================================================

const LAN_ROOM_DIR = path.join(DATA_DIR, 'lan_rooms');
const LAN_ROOM_STATE_FILE = path.join(DATA_DIR, 'lan_rooms.json');
const LAN_ROOM_MAX_MEMBERS = 2;                    // 一对一，刚好两台电脑
const LAN_ROOM_MEMBER_TTL = 25 * 1000;             // 25 秒没轮询 = 掉线
const LAN_ROOM_IDLE_MS = 30 * 60 * 1000;           // 30 分钟无活动自动回收
const LAN_ROOM_MAX_SIZE = 4 * 1024 * 1024 * 1024;  // 单文件 4 GB
const LAN_ROOM_LOCK_STALE = 30 * 1000;             // 写锁超 30 秒可抢占

// code → { code, hostKey, createdAt, lastActiveAt, members:{key:…}, items:[], seq }
const lanRooms = new Map();

function lanRoomDir(code) { return path.join(LAN_ROOM_DIR, code); }

function makeRoomCode() {
  let code;
  do {
    code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  } while (lanRooms.has(code) || [...lanTransfers.values()].some(t => t.code === code));
  return code;
}

function saveRoomState() {
  const list = [...lanRooms.values()].map(r => ({
    code: r.code,
    hostKey: r.hostKey,
    hostName: r.hostName,
    createdAt: r.createdAt,
    lastActiveAt: r.lastActiveAt,
    members: r.members,
    seq: r.seq,
    items: r.items.map(i => ({
      id: i.id, name: i.name, size: i.size, mime: i.mime, from: i.from,
      storedName: i.storedName, received: i.received, status: i.status,
      createdAt: i.createdAt
    }))
  }));
  try {
    fs.writeFileSync(LAN_ROOM_STATE_FILE, JSON.stringify(list, null, 2));
  } catch (e) {
    log('⚠️ 局域网会话状态保存失败:', e.message);
  }
}

function loadRoomState() {
  try {
    const list = JSON.parse(fs.readFileSync(LAN_ROOM_STATE_FILE, 'utf8')) || [];
    for (const r of list) {
      const dir = lanRoomDir(r.code);
      if (!fs.existsSync(dir)) continue;
      // 重启后成员一律标记为离线，等各自轮询时自然恢复在线
      for (const k of Object.keys(r.members || {})) r.members[k].lastSeen = 0;
      r.items = (r.items || []).map(i => Object.assign(i, {
        filePath: path.join(dir, i.storedName),
        writing: false, lockAt: 0
      }));
      // 文件被手动删掉的条目丢弃
      r.items = r.items.filter(i => i.status !== 'ready' || fs.existsSync(i.filePath));
      lanRooms.set(r.code, r);
    }
    if (lanRooms.size) log('📡 已恢复局域网会话:', lanRooms.size, '个');
  } catch (_) { /* 首次运行没有文件是正常的 */ }
}
loadRoomState();

function lanRoomView(r, myKey) {
  const now = Date.now();
  const members = Object.values(r.members).map(m => ({
    username: m.username,
    role: m.role,
    online: now - m.lastSeen < LAN_ROOM_MEMBER_TTL,
    self: m.key === myKey,
    joinedAt: m.joinedAt
  }));
  return {
    code: r.code,
    seq: r.seq,
    hostName: r.hostName,
    members,
    // 对方是否已进入（有另一个在线成员）
    peerOnline: members.some(m => !m.self && m.online),
    items: r.items.map(i => ({
      id: i.id, name: i.name, size: i.size, mime: i.mime,
      fromName: (r.members[i.from] && r.members[i.from].username) || '对方',
      self: i.from === myKey,
      status: i.status, received: i.received, createdAt: i.createdAt
    })),
    expiresHint: '连接在 30 分钟无活动后自动关闭',
    serverTime: now
  };
}

// 拿到房间 + 校验是本会话成员，避免每个路由重复写
function requireRoomMember(req, res) {
  const r = lanRooms.get(String(req.params.code || ''));
  if (!r) { res.status(404).json({ error: '连接已关闭或不存在' }); return null; }
  const m = r.members[req.sessionID];
  if (!m) { res.status(403).json({ error: '你不在该连接中，请重新加入' }); return null; }
  m.lastSeen = Date.now();
  r.lastActiveAt = m.lastSeen;
  return r;
}

// ---- 创建连接 ----
app.post('/api/lan/room/create', requireLogin, async (req, res, next) => {
  try {
    const username = req.session.user.username;
    // 同一会话已在房间里：直接返回那个房间（幂等，刷新页面不会重复建）
    for (const r of lanRooms.values()) {
      if (r.members[req.sessionID]) return res.json(Object.assign({ existing: true, lanUrls: lanBaseUrls() }, lanRoomView(r, req.sessionID)));
    }

    const code = makeRoomCode();
    const dir = lanRoomDir(code);
    await fsp.mkdir(dir, { recursive: true });

    const now = Date.now();
    const r = {
      code,
      hostKey: req.sessionID,
      hostName: username,
      createdAt: nowISO(),
      lastActiveAt: now,
      members: {
        [req.sessionID]: { key: req.sessionID, username, role: 'host', joinedAt: nowISO(), lastSeen: now }
      },
      items: [],
      seq: 1
    };
    lanRooms.set(code, r);
    saveRoomState();
    log('📡 创建局域网会话:', code, 'by', username);
    res.status(201).json(Object.assign({ lanUrls: lanBaseUrls() }, lanRoomView(r, req.sessionID)));
  } catch (e) { next(e); }
});

// ---- 加入连接 ----
app.post('/api/lan/room/join', requireLogin, (req, res) => {
  const code = String((req.body && req.body.code) || '').replace(/\D/g, '').slice(0, 6);
  const r = lanRooms.get(code);
  if (!r) return res.status(404).json({ error: '连接码无效或连接已关闭' });

  const username = req.session.user.username;
  const now = Date.now();

  // 已在房间里（刷新页面 / 换标签页）：幂等
  if (r.members[req.sessionID]) {
    r.members[req.sessionID].lastSeen = now;
    r.lastActiveAt = now;
    return res.json(Object.assign({ lanUrls: lanBaseUrls() }, lanRoomView(r, req.sessionID)));
  }

  // 满员时：允许顶掉已掉线的非创建者，否则拒绝
  if (Object.keys(r.members).length >= LAN_ROOM_MAX_MEMBERS) {
    const staleKey = Object.keys(r.members).find(k => k !== r.hostKey && now - r.members[k].lastSeen > LAN_ROOM_MEMBER_TTL);
    if (!staleKey) return res.status(403).json({ error: '该连接已满（2 台设备），请让创建方重新创建' });
    delete r.members[staleKey];
  }

  r.members[req.sessionID] = {
    key: req.sessionID, username, role: 'guest', joinedAt: nowISO(), lastSeen: now
  };
  r.seq++;
  r.lastActiveAt = now;
  saveRoomState();
  log('📡 加入局域网会话:', code, 'by', username, '| 成员数', Object.keys(r.members).length);
  res.json(Object.assign({ lanUrls: lanBaseUrls() }, lanRoomView(r, req.sessionID)));
});

// ---- 轮询：成员在线状态 + 文件列表（兼心跳） ----
app.get('/api/lan/room/:code/poll', requireLogin, (req, res) => {
  const r = requireRoomMember(req, res);
  if (!r) return;
  res.json(lanRoomView(r, req.sessionID));
});

// ---- 离开连接（创建者离开则关闭整个连接） ----
app.post('/api/lan/room/:code/leave', requireLogin, async (req, res) => {
  const r = lanRooms.get(String(req.params.code || ''));
  if (!r) return res.json({ success: true });
  if (!r.members[req.sessionID]) return res.json({ success: true });

  delete r.members[req.sessionID];
  r.seq++;

  if (req.sessionID === r.hostKey || Object.keys(r.members).length === 0) {
    // 创建者走了 / 房间空了：关闭并清空文件
    try { await fsp.rm(lanRoomDir(r.code), { recursive: true, force: true }); } catch (_) {}
    lanRooms.delete(r.code);
    log('🔌 关闭局域网会话:', r.code);
  } else {
    r.lastActiveAt = Date.now();
  }
  // 两个分支都要落盘：否则关房后状态文件还留着已删除的房间（重启被过滤，但属脏数据）
  saveRoomState();
  res.json({ success: true });
});

// ---- 创建文件条目（发送方） ----
app.post('/api/lan/room/:code/item', requireLogin, async (req, res, next) => {
  try {
    const r = requireRoomMember(req, res);
    if (!r) return;
    const { name, size, mime } = req.body || {};
    if (typeof name !== 'string' || !name.trim() || name.length > 255) {
      return res.status(400).json({ error: '文件名不合法' });
    }
    const sizeNum = Number(size);
    if (!Number.isFinite(sizeNum) || sizeNum <= 0 || sizeNum > LAN_ROOM_MAX_SIZE) {
      return res.status(400).json({ error: '文件大小不合法（上限 4 GB）' });
    }
    // 房间内未完成的条目不超过 20 个，避免刷爆磁盘
    if (r.items.filter(i => i.status !== 'ready').length >= 20) {
      return res.status(429).json({ error: '未完成的传输太多，请等当前文件传完' });
    }

    const id = crypto.randomUUID();
    const storedName = id + (path.extname(name) || '');
    const filePath = path.join(lanRoomDir(r.code), storedName);
    await fsp.mkdir(lanRoomDir(r.code), { recursive: true });
    await fsp.writeFile(filePath, Buffer.alloc(0));

    const item = {
      id, name: name.trim(),
      size: Math.floor(sizeNum),
      mime: (typeof mime === 'string' && mime) ? mime : 'application/octet-stream',
      from: req.sessionID,
      storedName, filePath,
      received: 0, status: 'uploading',
      createdAt: nowISO(), writing: false, lockAt: 0
    };
    r.items.push(item);
    r.seq++;
    r.lastActiveAt = Date.now();
    saveRoomState();
    res.status(201).json({ itemId: id, name: item.name, size: item.size });
  } catch (e) { next(e); }
});

// ---- 上传分片（raw body，query: offset） ----
// 与云盘分片同一套语义：写锁可抢占、部分写入回报真实进度、中途断开不吞数据
app.put('/api/lan/room/:code/item/:itemId/chunk', requireLogin, async (req, res, next) => {
  try {
    const r = requireRoomMember(req, res);
    if (!r) return;
    const it = r.items.find(x => x.id === req.params.itemId);
    if (!it) return res.status(404).json({ error: '文件不存在' });
    if (it.from !== req.sessionID) return res.status(403).json({ error: '无权写入该文件' });
    if (it.status === 'ready') return res.json({ received: it.size, status: 'ready' });

    const offset = parseInt(req.query.offset, 10) || 0;
    const cl = parseInt(req.headers['content-length'], 10);
    if (!Number.isFinite(cl) || cl <= 0) return res.status(400).json({ error: '缺少 Content-Length' });
    if (offset < 0 || offset + cl > it.size) return res.status(400).json({ error: '分片越界' });

    // 幂等：这段早写好了（上次响应丢了，客户端重发同一片）
    if (offset + cl <= it.received) return res.json({ received: it.received, skipped: true });
    if (offset !== it.received) {
      return res.status(409).json({ error: '分片不连续', received: it.received });
    }

    const now = Date.now();
    if (it.writing && now - it.lockAt < LAN_ROOM_LOCK_STALE) {
      res.setHeader('Retry-After', '1');
      return res.status(503).json({ error: '该分片正在写入，请稍后重试', received: it.received });
    }
    it.writing = true;
    it.lockAt = now;
    try {
      const written = await writeChunkBody(req, it.filePath, offset, cl);
      it.received = offset + written;
      r.lastActiveAt = Date.now();
      saveRoomState();
      res.json({ received: it.received });
    } finally {
      it.writing = false;
    }
  } catch (e) {
    if (e && e.clientAbort) {
      if (!res.headersSent) res.status(499).end();
      return;
    }
    next(e);
  }
});

// ---- 完成上传 ----
app.post('/api/lan/room/:code/item/:itemId/finish', requireLogin, (req, res) => {
  const r = requireRoomMember(req, res);
  if (!r) return;
  const it = r.items.find(x => x.id === req.params.itemId);
  if (!it) return res.status(404).json({ error: '文件不存在' });
  if (it.from !== req.sessionID) return res.status(403).json({ error: '无权操作该文件' });
  if (it.status === 'ready') return res.json({ status: 'ready', size: it.size });
  if (it.received !== it.size) {
    return res.status(409).json({ error: '文件尚未传完', received: it.received });
  }
  it.status = 'ready';
  r.seq++;
  r.lastActiveAt = Date.now();
  saveRoomState();
  log('📡 会话文件就绪:', r.code, it.name, '(' + it.size + 'B)');
  res.json({ status: 'ready', size: it.size });
});

// ---- 下载（仅本连接成员） ----
app.get('/api/lan/room/:code/item/:itemId/download', requireLogin, async (req, res, next) => {
  try {
    const r = requireRoomMember(req, res);
    if (!r) return;
    const it = r.items.find(x => x.id === req.params.itemId);
    if (!it) return res.status(404).json({ error: '文件不存在' });
    if (it.status !== 'ready') return res.status(409).json({ error: '文件尚未传完' });
    if (!fs.existsSync(it.filePath)) {
      return res.status(404).json({ error: '文件已不存在' });
    }
    const stat = await fsp.stat(it.filePath);
    res.setHeader('Content-Type', it.mime || 'application/octet-stream');
    res.setHeader('Content-Length', stat.size);
    const safeName = String(it.name).replace(/[\r\n"]/g, '');
    res.setHeader('Content-Disposition',
      'attachment; filename="' + safeName.replace(/[^\x20-\x7e]/g, '_') + '"' +
      '; filename*=UTF-8\'\'' + encodeURIComponent(safeName));
    log('📥 会话文件下载:', r.code, it.name, 'by', req.session.user.username);
    fs.createReadStream(it.filePath).pipe(res);
  } catch (e) { next(e); }
});

// ---- 会话二维码（内容为局域网地址，手机扫码即加入） ----
app.get('/api/lan/room/:code/qr', requireLogin, async (req, res, next) => {
  try {
    const r = requireRoomMember(req, res);
    if (!r) return;
    const bases = lanBaseUrls();
    const base = bases[0] || ('http://127.0.0.1:' + PORT);
    const svg = await QRCode.toString(base + '/room/' + r.code, {
      type: 'svg', margin: 1, width: 260, errorCorrectionLevel: 'M'
    });
    res.type('image/svg+xml').send(svg);
  } catch (e) { next(e); }
});

// ---- 定期回收空闲会话 ----
setInterval(() => {
  const now = Date.now();
  let changed = false;
  for (const [code, r] of lanRooms) {
    if (now - r.lastActiveAt > LAN_ROOM_IDLE_MS) {
      fsp.rm(lanRoomDir(code), { recursive: true, force: true }).catch(() => {});
      lanRooms.delete(code);
      changed = true;
      log('🧹 回收空闲局域网会话:', code);
    } else if (r.items.some(i => i.status === 'uploading' && now - new Date(i.createdAt).getTime() > 60 * 60 * 1000)) {
      // 一小时没传完的半成品：删文件删条目
      const keep = [];
      for (const i of r.items) {
        if (i.status === 'uploading' && now - new Date(i.createdAt).getTime() > 60 * 60 * 1000) {
          try { fs.unlinkSync(i.filePath); } catch (_) {}
        } else keep.push(i);
      }
      r.items = keep;
      changed = true;
    }
  }
  if (changed) saveRoomState();
}, 60 * 1000).unref();

// ============================================================
//  云盘 API
// ============================================================

// 确保云盘目录存在
async function ensureDriveDir() {
  try { await fsp.mkdir(DRIVE_DIR, { recursive: true }); } catch (_) {}
}

// multer 存储配置
const driveStorage = multer.diskStorage({
  destination: function (req, file, cb) {
    ensureDriveDir().then(() => cb(null, DRIVE_DIR)).catch(e => cb(e));
  },
  filename: function (req, file, cb) {
    // 使用 UUID 作为存储文件名，保留原始扩展名
    const ext = path.extname(file.originalname) || '';
    const storedName = crypto.randomUUID() + ext;
    cb(null, storedName);
  }
});

const driveUpload = multer({
  storage: driveStorage,
  limits: { fileSize: DRIVE_MAX_SIZE }
});

// 下载票据存储
const driveTickets = new Map();

setInterval(() => {
  const now = Date.now();
  let dirty = false;
  for (const [k, v] of driveTickets) {
    if (v.expires < now) { driveTickets.delete(k); dirty = true; }
  }
  if (dirty) saveDriveState();
}, 30 * 1000).unref();

// ---- 上传文件（仅所有者；可选上传限速） ----
app.post('/api/drive/upload', requireOwner, (req, res, next) => {
  let reqStream = req;
  // 局域网直连不限速（同上）
  const ulRate = isLanRequest(req) ? 0 : (DRIVE_UL_SPEED > 0 ? DRIVE_UL_SPEED : DRIVE_UL_TOTAL);
  if (ulRate > 0) {
    // 用限速流包裹请求体，再交给 multer 消费（单连接 + 全局共享总量）
    const th = new SpeedThrottle(ulRate, ulBucket);
    const fake = new PassThrough();
    fake.headers = req.headers;
    fake.rawHeaders = req.rawHeaders || [];
    fake.httpVersion = req.httpVersion;
    fake.method = req.method;
    fake.url = req.url;
    // 断链兜底：限速流/假请求流上任何一个 error 事件没有监听者都会变成
    // uncaughtException（进程直接退出），必须显式吞掉并主动收尾
    const abortUp = () => {
      try { th.destroy(); } catch (_) {}
      try { fake.destroy(); } catch (_) {}
    };
    th.on('error', abortUp);
    fake.on('error', abortUp);
    req.on('error', abortUp);
    req.on('close', () => { if (!req.complete) abortUp(); });
    req.pipe(th).pipe(fake);
    reqStream = fake;
  }
  driveUpload.single('file')(reqStream, res, function (err) {
    // multer 把 file/body 挂在传给它的那个对象上；限速时那是 fake 流而不是 req，
    // 用 up 统一取，否则永远拿到 undefined（表现为"请选择文件"）
    const up = reqStream;
    const upFile = up.file;
    const upBody = up.body || {};
    if (err) {
      // 出错时 multer 可能已经落了一部分磁盘文件，清掉避免残留占空间
      if (upFile && upFile.path) {
        fsp.unlink(upFile.path).catch(() => {});
      }
      if (err.code === 'LIMIT_FILE_SIZE') {
        return res.status(413).json({ error: '文件超过 10 GB 上限' });
      }
      return res.status(400).json({ error: '上传失败：' + err.message });
    }

    (async () => {
      try {
        if (!upFile) return res.status(400).json({ error: '请选择文件' });
        if (!isAllowedArchiveName(upFile.originalname)) {
          try { await fsp.unlink(upFile.path); } catch (_) {}
          return res.status(400).json({
            error: '仅支持上传 ' + DRIVE_ALLOWED_EXT.join(' / ') + ' 压缩包'
          });
        }
        if (!await hasArchiveMagic(upFile.path)) {
          try { await fsp.unlink(upFile.path); } catch (_) {}
          return res.status(400).json({ error: '文件内容不是有效的压缩包（禁止改名伪装）' });
        }
        const password = safeStr(upBody.password || '', 128);
        if (password.length < 4 || password.length > 128) {
          // 删除已上传的文件
          try { await fsp.unlink(upFile.path); } catch (_) {}
          return res.status(400).json({ error: '下载密码需 4-128 位' });
        }

        const note = safeStr(upBody.note || '', 200);
        const passwordHash = await bcrypt.hash(password, 12);
        const fileId = crypto.randomUUID();

        const meta = {
          id: fileId,
          name: upFile.originalname,
          storedName: upFile.filename,
          size: upFile.size,
          mimeType: upFile.mimetype || 'application/octet-stream',
          passwordHash,
          note,
          createdBy: req.session.user.username,
          createdAt: nowISO(),
          downloads: 0
        };

        DB.driveFiles.push(meta);
        scheduleWrite(DRIVE_FILES_FILE, DB.driveFiles);
        driveLog('📁 云盘上传', meta.name, '(' + fileId + ') by', meta.createdBy);

        res.status(201).json({
          id: meta.id,
          name: meta.name,
          size: meta.size,
          note: meta.note,
          createdAt: meta.createdAt
        });
      } catch (e) {
        next(e);
      }
    })();
  });
});

// ============================================================
//  分片上传（Serveo 隧道友好：8MB/片、单片重试、断点续传）
// ============================================================
const uploadSessions = new Map();      // uploadId -> 会话
const completedUploads = new Map();    // uploadId -> 已完成的转正结果（complete 重试幂等用）
const COMPLETED_TTL = 2 * 3600 * 1000; // 完成记录保留 2 小时
const UPLOAD_CHUNK_MAX = 32 * 1024 * 1024;      // 单片上限 32MB
const UPLOAD_SESSION_TTL = 24 * 3600 * 1000;    // 会话 24h 过期
const UPLOAD_IDLE_TTL = 2 * 3600 * 1000;        // 会话 2 小时无进展即作废（清理半成品）
// 分片写入看门狗：多久没有新数据就判定链路断了。
// 原来 60s 过长——客户端 20s 就放弃重试，而服务端还锁着写权限 40 秒，
// 重试全被 503 挡回，最终「客户端判失败、服务端其实已写完」。
// 现在服务端 25s 先松手并回报真实进度，客户端据此续传。
const CHUNK_STALL_MS = Math.max(5000, parseInt(process.env.DRIVE_CHUNK_STALL_MS || '25000', 10));
// 写锁被视为「僵尸」的时间：持锁者超过这么久还没完成，后来者可以抢占
const CHUNK_LOCK_STALE_MS = Math.max(5000, parseInt(process.env.DRIVE_CHUNK_LOCK_STALE_MS || '30000', 10));
const DRIVE_STATE_FILE = path.join(DATA_DIR, 'drive_state.json');

// ---- 云盘传输状态持久化 ----
// 上传会话与下载票据原本只在内存里：进程一重启（改代码、崩溃、控制台关了重开）
// 正在上传的分片会话和正在下载的票据全部作废 —— 大文件表现为"传一半突然失败"
// 或"下载到一半 403 卡死"。这里把两者落盘，重启后原地续上。
let stateTimer = null;
let stateWrites = 0;
function driveStateSnapshot() {
  return {
    savedAt: Date.now(),
    sessions: [...uploadSessions].map(([id, s]) => ({
      id, name: s.name, size: s.size, mime: s.mime,
      passwordHash: s.passwordHash, note: s.note, createdBy: s.createdBy,
      received: s.received, updatedAt: s.updatedAt,
      tmpFile: path.basename(s.tmpPath)
    })),
    tickets: [...driveTickets].map(([ticket, v]) => ({
      ticket, fileId: v.fileId, expires: v.expires, counted: !!v.counted
    }))
  };
}
function saveDriveState() {
  if (stateTimer) return;
  stateTimer = setTimeout(() => {
    stateTimer = null;
    try {
      // 走统一的写入队列：多次保存按顺序落盘，不会被旧快照覆盖新快照
      scheduleWrite(DRIVE_STATE_FILE, driveStateSnapshot()).then(() => { stateWrites++; });
    } catch (e) {
      warn('💾 云盘状态序列化失败:', e.message);
    }
  }, 2000);
  stateTimer.unref && stateTimer.unref();
}
// 退出前同步落盘：否则最后 2 秒内的上传进度会随进程一起消失
function flushDriveStateSync() {
  if (stateTimer) { clearTimeout(stateTimer); stateTimer = null; }
  try {
    fs.writeFileSync(DRIVE_STATE_FILE, JSON.stringify(driveStateSnapshot()));
  } catch (_) {}
}

async function loadDriveState() {
  let raw;
  try { raw = JSON.parse(await fsp.readFile(DRIVE_STATE_FILE, 'utf8')); }
  catch (_) { return { sessions: 0, tickets: 0 }; }

  let sessions = 0, tickets = 0;
  const now = Date.now();
  for (const s of (Array.isArray(raw.sessions) ? raw.sessions : [])) {
    if (!s || typeof s.id !== 'string' || !s.tmpFile) continue;
    if (now - (s.updatedAt || 0) > UPLOAD_SESSION_TTL) continue;
    const tmpPath = path.join(DRIVE_DIR, path.basename(s.tmpFile));
    let st;
    try { st = await fsp.stat(tmpPath); } catch (_) { continue; }
    // 临时文件比记录的进度还短，说明数据不可信，放弃这个会话（客户端会拿到 404 从头再来）
    if (st.size < s.received) continue;
    uploadSessions.set(s.id, {
      name: s.name, size: s.size, mime: s.mime || 'application/octet-stream',
      passwordHash: s.passwordHash, note: s.note || '',
      createdBy: s.createdBy, tmpPath,
      received: s.received, updatedAt: s.updatedAt || now, writing: false,
      writeAt: 0, lockToken: ''
    });
    sessions++;
  }
  for (const t of (Array.isArray(raw.tickets) ? raw.tickets : [])) {
    if (!t || typeof t.ticket !== 'string' || !t.fileId) continue;
    if (!(t.expires > now)) continue;
    if (!DB.driveFiles.some(f => f.id === t.fileId)) continue;
    driveTickets.set(t.ticket, { fileId: t.fileId, expires: t.expires, counted: !!t.counted });
    tickets++;
  }
  if (sessions || tickets) {
    driveLog('♻️ 恢复云盘传输状态：上传会话', sessions, '个，下载票据', tickets, '个');
  }
  return { sessions, tickets };
}

// 定期清理过期会话及其临时文件
setInterval(() => {
  const now = Date.now();
  let dirty = false;
  for (const [id, s] of uploadSessions) {
    if (now - s.updatedAt > UPLOAD_SESSION_TTL) {
      try { fs.unlinkSync(s.tmpPath); } catch (_) {}
      uploadSessions.delete(id);
      dirty = true;
      log('🧹 清理过期上传会话:', id);
    } else if (now - s.updatedAt > UPLOAD_IDLE_TTL && s.received < s.size) {
      // 【新增】长时间没有进展的半成品：会话和临时文件一起清掉。
      // 之前这些会话要挂满 24 小时才清理，白白占着磁盘（大文件尤其明显）。
      try { fs.unlinkSync(s.tmpPath); } catch (_) {}
      uploadSessions.delete(id);
      dirty = true;
      log('🧹 清理停滞的上传会话:', id, '已传', s.received + '/' + s.size);
    }
  }
  for (const [id, c] of completedUploads) {
    if (c.expires < now) completedUploads.delete(id);
  }
  if (dirty) saveDriveState();
}, 10 * 60 * 1000).unref();

// ---- 初始化 / 恢复分片上传会话 ----
app.post('/api/drive/up/init', requireOwner, async (req, res, next) => {
  try {
    const { name, size, mime, password, note, uploadId } = req.body || {};
    if (typeof name !== 'string' || !name.trim() || name.length > 255) {
      return res.status(400).json({ error: '文件名不合法' });
    }
    if (!isAllowedArchiveName(name)) {
      return res.status(400).json({
        error: '仅支持上传 ' + DRIVE_ALLOWED_EXT.join(' / ') + ' 压缩包'
      });
    }
    const sizeNum = Number(size);
    if (!Number.isFinite(sizeNum) || sizeNum <= 0 || sizeNum > DRIVE_MAX_SIZE) {
      return res.status(400).json({ error: '文件超过 10 GB 上限' });
    }
    if (typeof password !== 'string'
        || password.length < 4 || password.length > 128) {
      return res.status(400).json({ error: '下载密码需 4-128 位' });
    }

    // 断点续传：携带旧 uploadId 且文件一致 → 返回已收字节数
    if (typeof uploadId === 'string' && uploadSessions.has(uploadId)) {
      const s = uploadSessions.get(uploadId);
      if (s.name === name && s.size === Math.floor(sizeNum)
          && s.createdBy === req.session.user.username) {
        s.updatedAt = Date.now();
        saveDriveState();
        return res.json({ uploadId, received: s.received });
      }
    }

    const id = crypto.randomUUID();
    const tmpPath = path.join(DRIVE_DIR, 'upload_' + id + '.part');
    await fsp.writeFile(tmpPath, Buffer.alloc(0));
    const passwordHash = await bcrypt.hash(password, 12);
    // 会话只保留最近 20 个（多半是用户点了"开始上传"又直接关页面留下的）
    if (uploadSessions.size >= 20) {
      const oldest = [...uploadSessions].sort((a, b) => a[1].updatedAt - b[1].updatedAt)[0];
      if (oldest) {
        try { await fsp.unlink(oldest[1].tmpPath); } catch (_) {}
        uploadSessions.delete(oldest[0]);
      }
    }
    uploadSessions.set(id, {
      name: name.trim(),
      size: Math.floor(sizeNum),
      mime: (typeof mime === 'string' && mime)
        ? mime : 'application/octet-stream',
      passwordHash,
      note: safeStr(note || '', 200),
      createdBy: req.session.user.username,
      tmpPath,
      received: 0,
      updatedAt: Date.now(),
      writing: false,
      writeAt: 0,
      lockToken: ''
    });
    driveLog('📁 分片上传开始', name, '(' + id + ')');
    saveDriveState();
    res.status(201).json({ uploadId: id, received: 0 });
  } catch (e) { next(e); }
});

// ---- 上传分片（raw body；query: uploadId, offset） ----
// 把请求体按绝对偏移写入临时文件；返回真正写下的字节数
// 关键点：
//  1) 客户端中途断开（隧道抖动）时用 req.complete 判断，避免把半截数据当成成功
//  2) 写流/请求流都挂 error 监听，防止未捕获的 error 事件杀掉进程
//  3) CHUNK_STALL_MS 秒无数据即主动断开，避免链路挂死后连接永久占用
//  4) 【新增】中断时把「已经落盘的字节数」挂到错误对象上 ——
//     这些字节是真实写进了临时文件的，客户端可以从这里续传，不必重传
function writeChunkBody(req, tmpPath, offset, expected) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let stall = null;
    const ws = fs.createWriteStream(tmpPath, { flags: 'r+', start: offset });
    // 已经交给操作系统的字节数（销毁流后仍然有效：写进去的就是写进去了）
    const writtenNow = () => {
      try { return Math.min(expected, ws.bytesWritten || 0); } catch (_) { return 0; }
    };
    const clearStall = () => { if (stall) { clearTimeout(stall); stall = null; } };
    const arm = () => {
      clearStall();
      stall = setTimeout(() => fail(makeErr(
        '分片传输超时（' + Math.round(CHUNK_STALL_MS / 1000) + '秒无数据，链路可能中断）'
      )), CHUNK_STALL_MS);
    };
    function makeErr(msg) { const e = new Error(msg); e.clientAbort = true; return e; }
    // 连接被掐断时 Node 抛的是 ECONNRESET / 'aborted'，同样按"客户端中断"处理
    const markAbort = (e) => {
      if (!e) return makeErr('客户端中断');
      if (e.code === 'ECONNRESET' || e.code === 'EPIPE' || e.message === 'aborted') {
        e.clientAbort = true;
      }
      return e;
    };
    const done = (e, n) => {
      if (settled) return;
      settled = true;
      clearStall();
      req.removeListener('data', arm);
      e ? reject(e) : resolve(n);
    };
    const fail = (e) => {
      const w = writtenNow();
      try { ws.destroy(); } catch (_) {}
      const err = markAbort(e);
      err.written = w;               // 已落盘字节数：可作为续传起点
      done(err);
    };

    ws.on('error', (e) => fail(e));
    ws.on('finish', () => {
      const n = writtenNow();
      if (n !== expected) {
        return fail(new Error(`分片写入不完整（期望 ${expected}B，实际 ${n}B）`));
      }
      done(null, n);
    });
    req.on('error', (e) => fail(e));
    // 'close' 在正常结束（req.complete=true）与异常断开时都会触发
    req.on('close', () => {
      if (!req.complete) fail(makeErr('客户端中断'));
    });
    req.on('data', arm);
    arm();
    req.pipe(ws);
  });
}

app.put('/api/drive/up/chunk', requireOwner, async (req, res, next) => {
  try {
    const uploadId = String(req.query.uploadId || '');
    const offset = parseInt(req.query.offset, 10);
    const session = uploadSessions.get(uploadId);
    if (!session) {
      return res.status(404).json({ error: '上传会话不存在或已过期' });
    }
    if (!Number.isInteger(offset) || offset < 0 || offset > session.size) {
      return res.status(400).json({ error: '分片偏移不合法' });
    }
    const cl = parseInt(req.headers['content-length'], 10);
    if (!Number.isFinite(cl) || cl <= 0 || cl > UPLOAD_CHUNK_MAX) {
      return res.status(400).json({ error: '分片大小不合法（1B - 32MB）' });
    }
    if (offset + cl > session.size) {
      return res.status(400).json({ error: '分片超出文件范围' });
    }

    // 幂等：这段数据早就写好了（上次响应在隧道上丢了，客户端重发同一片）
    // 直接返回成功，别再用 409 让客户端反复校正/重试
    if (offset < session.received) {
      if (offset + cl <= session.received) {
        return res.json({ received: session.received, skipped: true });
      }
      return res.status(409).json({ error: '分片偏移不连续', received: session.received });
    }
    // 同一会话同时只允许一个写入流：两个请求同时写同一段会把文件写成混合垃圾
    // 用 503 而不是 409：客户端把 5xx 当作瞬态故障自动退避重试，
    // 而 409 会被当成"进度对不上"，重试几次就放弃了
    //
    // 【关键修复】持锁者可能是僵尸：客户端早已断开（隧道抖动），但隧道还挂着连接，
    // 服务端这边 req 一直不结束，写锁就永远不放 —— 客户端后续所有重试都被 503 挡回，
    // 重试耗尽判失败，而服务端其实早已把数据写完。
    // 现在锁带时间戳：超过 CHUNK_LOCK_STALE_MS 视为僵尸，后来者可以抢占。
    if (session.writing) {
      const age = Date.now() - (session.writeAt || 0);
      if (age < CHUNK_LOCK_STALE_MS) {
        res.setHeader('Retry-After', '1');
        return res.status(503).json({
          error: '该分片正在写入，请稍后重试',
          received: session.received,
          lockAge: age,
          retryAfterMs: CHUNK_LOCK_STALE_MS - age
        });
      }
      driveLog('⚠️ 抢占僵尸写锁', uploadId, '持锁', Math.round(age / 1000) + '秒');
      session.writing = false;
    }
    if (offset !== session.received) {
      return res.status(409).json({ error: '分片偏移不连续', received: session.received });
    }

    // 锁令牌：僵尸锁被抢占后，旧持有者结束时不能把新持有者的状态覆盖掉
    const lockToken = crypto.randomUUID();
    session.writing = true;
    session.writeAt = Date.now();
    session.lockToken = lockToken;
    try {
      // 从 offset 原地写入临时文件；重试同一 offset 会覆盖半截数据
      const written = await writeChunkBody(req, session.tmpPath, offset, cl);
      if (session.lockToken === lockToken) {
        session.received = offset + written;
        session.updatedAt = Date.now();
        saveDriveState();
      }
      res.json({ received: session.received });
    } catch (e) {
      // 部分写入也是真实进度：已经落盘的字节可以续传，告诉客户端确切位置
      if (session.lockToken === lockToken) {
        const w = (e && typeof e.written === 'number') ? e.written : 0;
        if (w > 0 && offset + w > session.received) {
          session.received = offset + w;
          session.updatedAt = Date.now();
          saveDriveState();
        }
      }
      // 客户端自己断的，不算服务端错误：回 499 让日志清爽，客户端会重试
      if (e && e.clientAbort) {
        if (!res.headersSent) {
          res.status(499).json({
            error: e.message || '客户端中断',
            received: session.received
          });
        }
        return;
      }
      throw e;
    } finally {
      // 只有还是自己这把锁才释放，避免把别人的锁误开
      if (session.lockToken === lockToken) {
        session.writing = false;
        session.writeAt = 0;
        session.lockToken = '';
      }
    }
  } catch (e) {
    next(e);
  }
});

// ---- 完成：校验并转正 ----
app.post('/api/drive/up/complete', requireOwner, async (req, res, next) => {
  try {
    const { uploadId } = req.body || {};
    const session = uploadSessions.get(uploadId);
    if (!session) {
      // 上一次 complete 其实成功了，只是响应在隧道上丢了；重试直接返回同一个结果，
      // 否则客户端会看到"会话不存在"，文件明明已经传上去却报失败
      const done = completedUploads.get(uploadId);
      if (done && done.expires > Date.now()) {
        return res.status(201).json(done.meta);
      }
      return res.status(404).json({ error: '上传会话不存在或已过期' });
    }
    if (session.received !== session.size) {
      return res.status(400).json({
        error: '分片未传完',
        received: session.received, size: session.size
      });
    }
    const st = await fsp.stat(session.tmpPath);
    if (st.size !== session.size) {
      try { await fsp.unlink(session.tmpPath); } catch (_) {}
      uploadSessions.delete(uploadId);
      return res.status(400).json({ error: '文件大小校验失败，请重新上传' });
    }
    // 内容魔数校验：防止改后缀伪装成压缩包的任意文件
    if (!await hasArchiveMagic(session.tmpPath)) {
      try { await fsp.unlink(session.tmpPath); } catch (_) {}
      uploadSessions.delete(uploadId);
      return res.status(400).json({ error: '文件内容不是有效的压缩包（禁止改名伪装）' });
    }
    const ext = path.extname(session.name) || '';
    const storedName = crypto.randomUUID() + ext;
    const finalPath = path.join(DRIVE_DIR, storedName);
    await fsp.rename(session.tmpPath, finalPath);

    const meta = {
      id: crypto.randomUUID(),
      name: session.name,
      storedName,
      size: session.size,
      mimeType: session.mime,
      passwordHash: session.passwordHash,
      note: session.note,
      createdBy: session.createdBy,
      createdAt: nowISO(),
      downloads: 0
    };
    DB.driveFiles.push(meta);
    scheduleWrite(DRIVE_FILES_FILE, DB.driveFiles);
    uploadSessions.delete(uploadId);
    saveDriveState();
    driveLog('📁 分片上传完成', meta.name, '(' + meta.id + ') by', meta.createdBy);
    const payload = {
      id: meta.id, name: meta.name, size: meta.size,
      note: meta.note, createdAt: meta.createdAt
    };
    completedUploads.set(uploadId, { meta: payload, expires: Date.now() + COMPLETED_TTL });
    res.status(201).json(payload);
  } catch (e) { next(e); }
});

// ---- 放弃会话（取消上传时清理临时文件） ----
app.post('/api/drive/up/abort', requireOwner, async (req, res) => {
  const { uploadId } = req.body || {};
  const session = uploadSessions.get(uploadId);
  if (session) {
    try { await fsp.unlink(session.tmpPath); } catch (_) {}
    uploadSessions.delete(uploadId);
    saveDriveState();
    driveLog('🗑️ 分片上传已取消', uploadId);
  }
  res.json({ success: true });
});

// ============================================================
//  本地导入：把手动放进网盘目录、未经上传流程的文件登记进元数据
// ============================================================

// 扫描：孤儿文件（磁盘有、元数据无）+ 幽灵登记（元数据有、磁盘无）
app.get('/api/drive/import/scan', requireOwner, async (req, res, next) => {
  try {
    const referenced = new Set(DB.driveFiles.map(f => f.storedName));
    let names = [];
    try { names = await fsp.readdir(DRIVE_DIR); } catch (_) {}

    const orphans = [];
    for (const nm of names) {
      if (referenced.has(nm)) continue;
      if (nm.startsWith('upload_') && nm.endsWith('.part')) continue; // 上传临时文件
      const full = path.join(DRIVE_DIR, nm);
      let st;
      try { st = await fsp.stat(full); } catch (_) { continue; }
      if (!st.isFile()) continue;
      const ext = path.extname(nm).toLowerCase();
      const isArchive = DRIVE_ALLOWED_EXT.includes(ext);
      let validMagic = false;
      if (isArchive) {
        try { validMagic = await hasArchiveMagic(full); } catch (_) {}
      }
      orphans.push({
        storedName: nm,
        size: st.size,
        mtime: st.mtime.toISOString(),
        isArchive,
        validMagic,
        suggestedName: nm
      });
    }

    const ghosts = [];
    for (const f of DB.driveFiles) {
      try { await fsp.access(path.join(DRIVE_DIR, f.storedName)); }
      catch (_) { ghosts.push({ id: f.id, name: f.name, storedName: f.storedName }); }
    }

    res.json({ orphans, ghosts });
  } catch (e) { next(e); }
});

// 登记：把一个孤儿文件正式收编为网盘文件
app.post('/api/drive/import', requireOwner, async (req, res, next) => {
  try {
    const { storedName, name, password, note } = req.body || {};

    // storedName 只能是网盘目录下的纯文件名，禁止路径穿越与临时文件
    if (typeof storedName !== 'string' || !storedName
        || path.basename(storedName) !== storedName
        || storedName.includes('/') || storedName.includes('\\')
        || storedName.startsWith('upload_')) {
      return res.status(400).json({ error: '文件名不合法' });
    }
    const full = path.join(DRIVE_DIR, storedName);
    let st;
    try { st = await fsp.stat(full); } catch (_) {
      return res.status(404).json({ error: '网盘目录里找不到这个文件' });
    }
    if (!st.isFile()) return res.status(400).json({ error: '不是普通文件' });
    if (st.size <= 0) return res.status(400).json({ error: '空文件无法导入' });
    if (DB.driveFiles.some(f => f.storedName === storedName)) {
      return res.status(409).json({ error: '该文件已被登记，无需重复导入' });
    }
    if (typeof name !== 'string' || !name.trim() || name.length > 255
        || !isAllowedArchiveName(name.trim())) {
      return res.status(400).json({ error: '显示名需为 ' + DRIVE_ALLOWED_EXT.join(' / ') + ' 压缩包名' });
    }
    if (!await hasArchiveMagic(full)) {
      return res.status(400).json({ error: '文件内容不是有效的压缩包（禁止改名伪装）' });
    }
    if (typeof password !== 'string' || password.length < 4 || password.length > 128) {
      return res.status(400).json({ error: '下载密码需 4-128 位' });
    }

    const meta = {
      id: crypto.randomUUID(),
      name: name.trim(),
      storedName,
      size: st.size,
      mimeType: 'application/octet-stream',
      passwordHash: await bcrypt.hash(password, 12),
      note: safeStr(note || '', 200),
      createdBy: req.session.user.username,
      createdAt: nowISO(),
      downloads: 0,
      imported: true
    };
    DB.driveFiles.push(meta);
    scheduleWrite(DRIVE_FILES_FILE, DB.driveFiles);
    driveLog('📥 本地导入', meta.name, '(' + meta.id + ') by', meta.createdBy);
    res.status(201).json({
      id: meta.id, name: meta.name, size: meta.size, createdAt: meta.createdAt
    });
  } catch (e) { next(e); }
});


// ---- 我的文件列表（仅所有者） ----
app.get('/api/drive/files', requireOwner, (req, res) => {
  const list = DB.driveFiles
    .slice()
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
    .map(f => ({
      id: f.id,
      name: f.name,
      size: f.size,
      note: f.note,
      downloads: f.downloads || 0,
      createdAt: f.createdAt,
      updatedAt: f.updatedAt || f.createdAt
    }));
  res.json(list);
});

// ---- 修改文件密码（仅所有者） ----
app.put('/api/drive/files/:id', requireOwner, async (req, res, next) => {
  try {
    const id = req.params.id;
    if (!UUID_RE.test(id)) return res.status(400).json({ error: '非法文件 ID' });
    const idx = DB.driveFiles.findIndex(f => f.id === id);
    if (idx === -1) return res.status(404).json({ error: '文件不存在' });

    const { password } = req.body || {};
    if (typeof password !== 'string' || password.length < 4 || password.length > 128) {
      return res.status(400).json({ error: '密码需 4-128 位' });
    }
    DB.driveFiles[idx].passwordHash = await bcrypt.hash(password, 12);
    DB.driveFiles[idx].updatedAt = nowISO();
    scheduleWrite(DRIVE_FILES_FILE, DB.driveFiles);
    res.json({ success: true, message: '密码已更新' });
  } catch (e) { next(e); }
});

// ---- 删除文件（仅所有者） ----
app.delete('/api/drive/files/:id', requireOwner, async (req, res, next) => {
  try {
    const id = req.params.id;
    if (!UUID_RE.test(id)) return res.status(400).json({ error: '非法文件 ID' });
    const idx = DB.driveFiles.findIndex(f => f.id === id);
    if (idx === -1) return res.status(404).json({ error: '文件不存在' });

    const meta = DB.driveFiles[idx];
    // 删除物理文件；Windows 上偶发 EBUSY（杀软/索引占用），重试几次再放弃，
    // 实在删不掉也要留下日志——否则磁盘会堆出"元数据里没有"的孤儿文件
    const absPath = path.join(DRIVE_DIR, meta.storedName);
    let removed = false;
    for (let i = 0; i < 3 && !removed; i++) {
      try { await fsp.unlink(absPath); removed = true; }
      catch (e) {
        if (e.code === 'ENOENT') { removed = true; break; }
        if (i === 2) warn('🗑️ 云盘物理文件删除失败（已从列表移除，可稍后用导入扫描清理）:', absPath, e.code || e.message);
        else await new Promise(r => setTimeout(r, 120));
      }
    }

    DB.driveFiles.splice(idx, 1);
    scheduleWrite(DRIVE_FILES_FILE, DB.driveFiles);
    log(`🗑️ 云盘删除：${meta.name} (${id}) by ${req.session.user.username}`);
    res.json({ message: '文件已删除' });
  } catch (e) { next(e); }
});

// ---- 解锁（验证密码，返回下载票据） ----
app.post('/api/drive/files/:id/unlock', async (req, res, next) => {
  try {
    const id = req.params.id;
    if (!UUID_RE.test(id)) return res.status(400).json({ error: '非法文件 ID' });
    const file = DB.driveFiles.find(f => f.id === id);
    if (!file) return res.status(404).json({ error: '文件不存在' });

    const { password } = req.body || {};
    if (typeof password !== 'string' || !password) {
      return res.status(400).json({ error: '请输入下载密码' });
    }

    const match = await bcrypt.compare(password, file.passwordHash);
    if (!match) return res.status(401).json({ error: '密码错误' });

    // 生成一次性下载票据
    const ticket = crypto.randomBytes(32).toString('hex');
    driveTickets.set(ticket, {
      fileId: id,
      expires: Date.now() + DRIVE_TICKET_TTL_MS,
      counted: false
    });
    saveDriveState();

    res.json({
      ticket,
      name: file.name,
      size: file.size,
      expiresIn: Math.floor(DRIVE_TICKET_TTL_MS / 1000)
    });
  } catch (e) { next(e); }
});

// ---- 全局令牌桶：所有连接共享总带宽（允许瞬时透支，靠后续等待自动补回） ----
function makeTokenBucket(rate) {
  return { rate: Math.max(1, rate | 0), tokens: rate, last: Date.now() };
}
function bucketWait(bucket, need) {
  const now = Date.now();
  bucket.tokens += (now - bucket.last) / 1000 * bucket.rate;
  bucket.last = now;
  if (bucket.tokens >= need) return 0;
  return Math.ceil((need - bucket.tokens) / bucket.rate * 1000);
}
function bucketConsume(bucket, need) {
  bucket.tokens -= need;
}

// ---- 通用限速流：按字节/秒放行数据（可选接入全局令牌桶共享总带宽） ----
class SpeedThrottle extends Transform {
  constructor(bytesPerSec, sharedBucket) {
    super();
    this.rate = Math.max(1, bytesPerSec | 0);
    this.bucket = sharedBucket || null;
    this.allowed = 0;          // 当前可立即放行的字节数
    this.last = Date.now();
  }
  _transform(chunk, enc, cb) {
    const push = () => {
      const now = Date.now();
      this.allowed += (now - this.last) / 1000 * this.rate;
      this.last = now;
      let wait = 0;
      if (this.allowed >= chunk.length) {
        // 本连接额度够，还需全局桶有额度
        if (this.bucket) wait = bucketWait(this.bucket, chunk.length);
        if (wait <= 0) {
          this.allowed -= chunk.length;
          if (this.bucket) bucketConsume(this.bucket, chunk.length);
          this.push(chunk);
          cb();
          return;
        }
      } else {
        wait = Math.ceil((chunk.length - this.allowed) / this.rate * 1000);
        if (this.bucket) {
          wait = Math.max(wait, bucketWait(this.bucket, chunk.length));
        }
      }
      setTimeout(push, Math.max(1, Math.min(1000, wait)));
    };
    push();
  }
}

// ---- 网盘事件日志：带时间戳写入本地 txt（logs/drive_log_YYYY-MM-DD.txt），便于排查下载问题 ----
const DRIVE_LOG_DIR = path.join(__dirname, 'logs');
let driveLogFile = null, driveLogDay = '';
function driveLog(...parts) {
  const line = ts() + ' ' + parts.join(' ');
  try {
    const day = new Date().toISOString().slice(0, 10);
    if (driveLogDay !== day || !driveLogFile) {
      if (driveLogFile) { try { driveLogFile.end(); } catch (_) {} }
      fs.mkdirSync(DRIVE_LOG_DIR, { recursive: true });
      driveLogFile = fs.createWriteStream(
        path.join(DRIVE_LOG_DIR, 'drive_log_' + day + '.txt'), { flags: 'a' }
      );
      driveLogDay = day;
    }
    driveLogFile.write(line + '\n');
  } catch (_) {}
  try { log(line); } catch (_) {} // 控制台同步可见
}

// ============================================================
//  日志查看站（纯只读新增路由，不影响任何原有功能）
//  页面：/logsite        数据：/api/logsite/dates | /logs | /search
//  日志来源：sys（sys_log_*.txt，[API]/启动/WS 等系统日志）
//            drive（drive_log_*.txt，云盘事件日志）
// ============================================================
const LOGSITE_LINE_RE = /^\[(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)\]\s*(.*)$/;
const LOGSITE_TYPE_MAP = [
  ['[API]', 'api', 'API'], ['[WS]', 'ws', 'WS'],
  ['🚀', 'start', '启动'], ['📥', 'download', '下载'], ['📤', 'upload', '上传'],
  ['📁', 'upload', '上传'], ['✅', 'done', '完成'], ['⚠️', 'warn', '警告'],
  ['⚠', 'warn', '警告'], ['🗑', 'delete', '删除'], ['❌', 'error', '错误'],
  ['🧹', 'clean', '清理'],
];
const LOGSITE_PREFIX = { sys: 'sys_log_', drive: 'drive_log_' };
const logsiteCache = new Map(); // 文件路径 -> { mtime, lines }

function logsiteParse(content) {
  const lines = [];
  for (const raw of content.split(/\r?\n/)) {
    if (!raw.trim()) continue;
    const m = LOGSITE_LINE_RE.exec(raw);
    if (m) {
      const t = LOGSITE_TYPE_MAP.find(([e]) => m[3].includes(e))
        || [null, 'other', '其他'];
      lines.push({ time: m[2], date: m[1], msg: m[3], type: t[1], label: t[2] });
    } else {
      lines.push({ time: '', date: '', msg: raw, type: 'other', label: '其他' });
    }
  }
  return lines;
}

function logsiteRead(date, source) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return null;
  const prefix = LOGSITE_PREFIX[source === 'sys' ? 'sys' : 'drive'];
  const file = path.join(DRIVE_LOG_DIR, `${prefix}${date}.txt`);
  let st;
  try { st = fs.statSync(file); } catch (_) { return null; }
  const hit = logsiteCache.get(file);
  if (hit && hit.mtime === st.mtimeMs) return hit.lines;
  let lines;
  try { lines = logsiteParse(fs.readFileSync(file, 'utf8')); }
  catch (_) { return null; }
  logsiteCache.set(file, { mtime: st.mtimeMs, lines });
  if (logsiteCache.size > 50) logsiteCache.delete(logsiteCache.keys().next().value);
  return lines;
}

function logsiteDates() {
  let files = [];
  try {
    files = fs.readdirSync(DRIVE_LOG_DIR)
      .map(f => { const m = /^(sys|drive)_log_(\d{4}-\d{2}-\d{2})\.txt$/.exec(f); return m && { source: m[1], date: m[2], f }; })
      .filter(Boolean);
  } catch (_) {}
  const items = [];
  for (const { source, date, f } of files) {
    try {
      const st = fs.statSync(path.join(DRIVE_LOG_DIR, f));
      const lines = logsiteRead(date, source) || [];
      const counts = {};
      for (const l of lines) counts[l.type] = (counts[l.type] || 0) + 1;
      items.push({ date, source, size: st.size, count: lines.length, counts, mtime: st.mtimeMs });
    } catch (_) {}
  }
  return items.sort((a, b) => b.date.localeCompare(a.date) || a.source.localeCompare(b.source));
}

app.get('/api/logsite/dates', (req, res) => {
  res.json({ dir: DRIVE_LOG_DIR, dates: logsiteDates(), now: Date.now() });
});

app.get('/api/logsite/logs', (req, res) => {
  const date = String(req.query.date || '');
  const source = String(req.query.source || 'drive');
  const lines = logsiteRead(date, source);
  if (!lines) return res.status(404).json({ error: '未找到该日期的日志', date, source });
  res.json({ date, source, total: lines.length, lines });
});

app.get('/api/logsite/search', (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  const type = String(req.query.type || '');
  const source = String(req.query.source || 'all');
  if (!q) return res.status(400).json({ error: '缺少关键词 q' });
  const results = [];
  for (const d of logsiteDates()) {          // 日期从新到旧
    if (source !== 'all' && d.source !== source) continue;
    for (const l of logsiteRead(d.date, d.source) || []) {
      if (!l.msg.toLowerCase().includes(q)) continue;
      if (type && l.type !== type) continue;
      results.push(l);
    }
  }
  res.json({ q, total: results.length, lines: results });
});

app.get(['/logsite', '/logsite.html'], (req, res) => {
  // 文件缺失（如只同步了 server.js 没带页面）时，自动跳转到 GitHub Pages 托管的同一前端
  res.sendFile(path.join(__dirname, 'logsite.html'), (err) => {
    if (err && !res.headersSent) {
      res.redirect('https://myzlm.github.io/rz/');
    }
  });
});

// ---- 下载文件（使用票据；支持 Range 断点续传） ----
app.get('/api/drive/download/:id', async (req, res, next) => {
  try {
    const id = req.params.id;
    if (!UUID_RE.test(id)) return res.status(400).json({ error: '非法文件 ID' });

    const ticket = req.query.ticket;
    if (typeof ticket !== 'string' || !ticket) {
      return res.status(403).json({ error: '缺少下载票据' });
    }

    // 票据在有效期内可复用：断点续传、多线程下载器都需要多次请求
    const rec = driveTickets.get(ticket);
    if (!rec || rec.expires < Date.now() || rec.fileId !== id) {
      return res.status(403).json({ error: '下载票据无效或已过期' });
    }

    const file = DB.driveFiles.find(f => f.id === id);
    if (!file) return res.status(404).json({ error: '文件不存在' });

    const filePath = path.join(DRIVE_DIR, file.storedName);
    let stat;
    try { stat = await fsp.stat(filePath); } catch (_) {
      return res.status(404).json({ error: '文件已丢失' });
    }
    const total = stat.size;

    // 资源标识：配合 If-Range 保证续传内容一致
    const etag = `"${file.id}-${total}-${Math.floor(stat.mtimeMs / 1000)}"`;
    const lastModStr = stat.mtime.toUTCString();
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('ETag', etag);
    res.setHeader('Last-Modified', lastModStr);

    // 解析 Range（单区间；total 为 0 时不支持区间）
    const rangeHeader = req.headers.range;
    driveLog('📥 下载请求', file.name, 'Range:', rangeHeader || '全量',
      '票据剩余:', Math.max(0, Math.round((rec.expires - Date.now()) / 60000)) + '分钟');
    let start = 0, end = total - 1, isPartial = false;
    if (rangeHeader && total > 0) {
      const ifRange = req.headers['if-range'];
      const ifRangeOk = !ifRange
        || ifRange.trim() === etag
        || ifRange.trim() === lastModStr;
      const m = ifRangeOk
        ? /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim()) : null;
      if (m && (m[1] !== '' || m[2] !== '')) {
        if (m[1] === '') {
          // 后缀区间 bytes=-N：最后 N 字节
          const n = Math.min(parseInt(m[2], 10), total);
          if (n <= 0) {
            res.setHeader('Content-Range', `bytes */${total}`);
            return res.status(416).json({ error: 'Range 不合法' });
          }
          start = total - n;
        } else {
          start = parseInt(m[1], 10);
          end = m[2] === '' ? total - 1
            : Math.min(parseInt(m[2], 10), total - 1);
        }
        if (isNaN(start) || isNaN(end) || start > end || start >= total) {
          res.setHeader('Content-Range', `bytes */${total}`);
          return res.status(416).json({ error: 'Range 不合法' });
        }
        isPartial = true;
      }
    }

    // 下载次数按「票据」计：一次解锁算一次下载。
    // 前端是 128KB 一段的 Range 并发拉取，按「全量请求」计数永远是 0。
    if (!rec.counted) {
      rec.counted = true;
      file.downloads = (file.downloads || 0) + 1;
      scheduleWrite(DRIVE_FILES_FILE, DB.driveFiles);
      saveDriveState();
    }

    // 按扩展名给固定安全类型，并禁止浏览器嗅探（即使库里混入伪装文件也不会被当成网页执行）
    res.setHeader('Content-Type', archiveContentType(file.name));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const filename = encodeURIComponent(file.name);
    res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${filename}`);
    // 关掉反向代理/隧道侧的缓冲，否则小分片会被攒着不发，客户端读到一半超时
    res.setHeader('X-Accel-Buffering', 'no');
    res.setHeader('Cache-Control', 'no-transform');

    if (isPartial) {
      res.status(206);
      res.setHeader('Content-Range', `bytes ${start}-${end}/${total}`);
      res.setHeader('Content-Length', end - start + 1);
    } else {
      res.setHeader('Content-Length', total);
    }

    const raw = fs.createReadStream(
      filePath, isPartial ? { start, end } : undefined
    );
    // 局域网直连不限速：内网带宽足够，限速只会白白拖慢（隧道才需要限速保护）
    const lanDirect = isLanRequest(req);
    const dlRate = lanDirect ? 0 : (DRIVE_DL_SPEED > 0 ? DRIVE_DL_SPEED : DRIVE_DL_TOTAL);
    let out = raw;
    if (dlRate > 0) {
      // 单连接限速 + 全局共享总量（多下载并行时自动均分，保护 Serveo 隧道）
      const th = new SpeedThrottle(dlRate, dlBucket);
      raw.pipe(th);
      out = th;
    }
    out.on('error', (e) => {
      err('云盘下载流错误:', e);
      if (!res.headersSent) res.status(500).json({ error: '下载失败' });
    });
    raw.on('error', (e) => {
      err('云盘下载读流错误:', e);
      try { out.destroy(e); } catch (_) {}
    });
    // 关键修复：仅当客户端提前断开（响应没发完）才销毁流。
    // 之前在 raw close 时立即销毁限速流，会把缓冲中的尾部数据掐断，
    // 响应体比 Content-Length 短 → 客户端每个分片都报错（尤其并行限速排队时）。
    let gone = false;
    const onGone = () => {
      if (gone) return;
      gone = true;
      if (res.writableEnded) return; // 正常发完，无需处理
      driveLog('⚠️ 客户端提前断开', file.name, 'Range:', rangeHeader || '全量');
      try { raw.destroy(); } catch (_) {}
      if (out !== raw) { try { out.destroy(); } catch (_) {} }
    };
    req.on('aborted', onGone);
    req.on('close', () => { if (!req.complete) onGone(); });
    res.on('close', onGone);
    // 响应流自身出错（客户端 RST 等）：不加监听会冒泡成 uncaughtException 直接退进程
    res.on('error', (e) => {
      warn('云盘下载响应错误:', e.message);
      onGone();
    });
    out.pipe(res);
    res.on('finish', () => {
      driveLog('✅ 发送完成', file.name, isPartial
        ? ('bytes ' + start + '-' + end + ' (' + (end - start + 1) + 'B)')
        : ('全量 ' + (total / 1048576).toFixed(1) + 'MB'));
    });
  } catch (e) { next(e); }
});

// ============================================================
//  统一错误处理
// ============================================================
app.use((error, req, res, next) => {
  err('❌ 请求错误:', error.message);
  if (res.headersSent) return next(error);
  const status = error.status || 500;
  res.status(status).json({
    error: NODE_ENV === 'production' && status === 500
      ? '服务器错误'
      : error.message,
    timestamp: nowISO()
  });
});

// ============================================================
//  启动服务器
// ============================================================
const useCluster = process.env.CLUSTER === 'true';

function startServer() {
  (async () => {
    try {
      await loadAllData();
      await upgradePasswords();
      ensureOwner();
      try { await fsp.mkdir(BOOKS_DIR, { recursive: true }); } catch (_) {}
      try { await fsp.mkdir(IMPORT_DIR, { recursive: true }); } catch (_) {}
      await ensureDriveDir();

      // 恢复上次运行中未完成的上传会话与仍有效的下载票据（重启不再毁掉进行中的传输）
      try { await loadDriveState(); } catch (e) { warn('恢复云盘状态失败:', e.message); }

      // 清理孤儿分片临时文件：只删「没有对应会话」的，别把可续传的进度一起删了
      try {
        const keep = new Set([...uploadSessions.values()].map(s => path.basename(s.tmpPath)));
        const stale = await fsp.readdir(DRIVE_DIR);
        let cleaned = 0;
        for (const f of stale) {
          if (f.startsWith('upload_') && f.endsWith('.part') && !keep.has(f)) {
            try { await fsp.unlink(path.join(DRIVE_DIR, f)); cleaned++; } catch (_) {}
          }
        }
        if (cleaned) log('🧹 已清理孤儿分片临时文件', cleaned, '个');
      } catch (_) {}

      log('--- 启动配置 ---');
      log('NODE_ENV:', NODE_ENV);
      log('PORT:', PORT);
      log('TRUST_PROXY:', TRUST_PROXY);
      log('ALLOWED_ORIGINS:', ALLOWED_ORIGINS);
      log('cookie.secure:', cookieSecure);
      log('cookie.sameSite:', cookieSameSite);
      log('Session store: memorystore (LRU + 定时清理)');
      // 局域网直连入口：打印出来方便同网段的人直接访问，绕开隧道
      try {
        const lan = lanAddresses();
        if (lan.length) {
          log('🌐 局域网直连地址:');
          for (const x of lan) {
            log('   → http://' + x.address + ':' + PORT + '/wp/   (' + x.iface + ')');
          }
        } else {
          log('🌐 局域网直连地址: 未检测到私有网段网卡');
        }
      } catch (_) {}
      log('RTC_WS_PATH:', RTC_WS_PATH);
      log('LOG_API_REQUESTS:', LOG_API_REQUESTS);
      log('ICE servers:', JSON.stringify(getIceServers()));
      log('云盘目录:', DRIVE_DIR);
      log('云盘最大文件:', (DRIVE_MAX_SIZE / 1024 / 1024 / 1024).toFixed(1), 'GB');
      log('下载限速/连接:', DRIVE_DL_SPEED > 0
        ? (DRIVE_DL_SPEED / 1048576).toFixed(1) + ' MB/s' : '不限',
        '/ 全局总量:', DRIVE_DL_TOTAL > 0
        ? (DRIVE_DL_TOTAL / 1048576).toFixed(1) + ' MB/s' : '不限');
      log('上传限速/连接:', DRIVE_UL_SPEED > 0
        ? (DRIVE_UL_SPEED / 1048576).toFixed(1) + ' MB/s' : '不限',
        '/ 全局总量:', DRIVE_UL_TOTAL > 0
        ? (DRIVE_UL_TOTAL / 1048576).toFixed(1) + ' MB/s' : '不限');
      log('----------------');

      server.listen(PORT, () => {
        log(`墨韵后端已启动，端口 ${PORT}`);
        log(`环境: ${NODE_ENV}`);
        log(`REST API 服务就绪`);
        log(`WebSocket 信令: ${RTC_WS_PATH}`);
        log(`所有者: ${OWNER_USERNAME}`);
        log(`版权所有：zlm-请勿盗用`);
        driveLog('🚀 后端启动', '端口 ' + PORT, '环境 ' + NODE_ENV);
      });
    } catch (e) {
      err('❌ 启动失败:', e);
      process.exit(1);
    }
  })();
}

if (useCluster) {
  warn('⚠️  警告：Cluster 模式与内存 DB、JSON 文件存储、WebSocket 信令均不兼容，建议关闭 CLUSTER。');
  warn('⚠️  多进程下用户分布在不同进程，信令无法互通，请使用 Redis 适配器或改为单进程。');
  const cluster = require('cluster');
  const numCPUs = require('os').cpus().length;
  if (cluster.isMaster) {
    log(`🚀 启动 Cluster 模式，使用 ${numCPUs} 个进程`);
    for (let i = 0; i < numCPUs; i++) cluster.fork();
    cluster.on('exit', (worker) => {
      log(`💀 Worker ${worker.process.pid} 退出，重新启动...`);
      cluster.fork();
    });
  } else {
    startServer();
  }
} else {
  startServer();
}

process.on('uncaughtException', (e) => {
  err('❌ 未捕获异常:', e);
  process.exit(1);
});

process.on('unhandledRejection', (e) => {
  // 只记录不退出：单次未处理的 Promise 拒绝不应杀死整个文件服务/信令服务
  err('❌ 未处理 Promise 拒绝（已忽略，服务继续运行）:', e);
});

// ---- 优雅退出：先温和关闭信令连接，再退出 ----
let shuttingDown = false;
function shutdown(sig) {
  if (shuttingDown) return;
  shuttingDown = true;
  log(`收到 ${sig}，正在关闭服务器...`);
  try { flushDriveStateSync(); } catch (_) {}
  try {
    for (const ws of wss.clients) {
      try { ws.close(1001, '服务器关闭'); } catch (_) {}
    }
  } catch (_) {}
  try { server.close(() => process.exit(0)); } catch (_) { process.exit(0); }
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));