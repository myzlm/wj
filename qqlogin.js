'use strict';
// ============================================================
//  QQ 互联快捷登录（只做「登录本站」，不涉及邮箱授权）
//
//  说明：QQ 互联不开放邮件 IMAP 权限，所以这个按钮登进来的是 wj 站点账号，
//  不是 QQ 邮箱。登录成功后拿到 openid，映射到一个固定用户名（qq_xxxxxxxx），
//  该账号在 users.json 里自动建好（密码是随机 32 字节，无法用密码登录）。
//
//  需要的环境变量：
//    QQ_APP_ID        QQ 互联应用的 APP ID
//    QQ_APP_KEY       QQ 互联应用的 APP Key
//    QQ_REDIRECT_URI  可选，默认 <当前访问域名>/api/auth/qq/callback
//                     必须与 QQ 互联后台填写的「回调地址」完全一致
// ============================================================

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcrypt');

const AUTH_URL = 'https://graph.qq.com/oauth2.0/authorize';
const TOKEN_URL = 'https://graph.qq.com/oauth2.0/token';
const OPENID_URL = 'https://graph.qq.com/oauth2.0/me';
const INFO_URL = 'https://graph.qq.com/user/get_user_info';

const STATE_COOKIE = 'qq.state';
const BINDINGS_FILE = path.join(__dirname, 'qq-bindings.json');
const STATE_TTL_MS = 10 * 60 * 1000;
const FETCH_TIMEOUT_MS = 12000;

// ---------- 配置 ----------
function conf() {
  return {
    appId: String(process.env.QQ_APP_ID || '').trim(),
    appKey: String(process.env.QQ_APP_KEY || '').trim(),
    redirectUri: String(process.env.QQ_REDIRECT_URI || '').trim()
  };
}

function isEnabled() {
  const c = conf();
  return !!(c.appId && c.appKey);
}

// ---------- 基础工具 ----------
function isHttps(req) {
  const fwd = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  if (fwd) return fwd === 'https';
  return !!(req.secure || req.protocol === 'https');
}

function publicBase(req) {
  const fwdHost = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
  const host = fwdHost || String(req.headers.host || '').trim();
  const proto = isHttps(req) ? 'https' : 'http';
  return host ? `${proto}://${host}` : '';
}

function redirectUriFor(req) {
  const c = conf();
  if (c.redirectUri) return c.redirectUri;
  const base = publicBase(req);
  return base ? `${base}/api/auth/qq/callback` : '';
}

/** 只允许回跳到白名单来源 / 当前站点，避免开放重定向 */
function safeReturn(req, raw) {
  const fallback = '/';
  let u;
  try {
    u = new URL(String(raw || ''), publicBase(req) || 'http://localhost');
  } catch {
    return fallback;
  }
  if (!/^https?:$/.test(u.protocol)) return fallback;

  const allow = String(process.env.ALLOWED_ORIGINS || '')
    .split(',').map(s => s.trim().replace(/\/+$/, '')).filter(Boolean);
  const here = publicBase(req).replace(/\/+$/, '');
  const origin = u.origin;
  if (here && origin === here) return u.toString();
  if (allow.includes(origin)) return u.toString();
  // 本机调试：两边都是 localhost 才放行，避免在没有 Host 头时误跳到 localhost
  const localRe = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/;
  if (localRe.test(origin) && localRe.test(here)) return u.toString();
  return fallback;
}

function appendQuery(url, key, value) {
  const u = new URL(url, 'http://localhost');
  u.searchParams.set(key, value);
  const isAbs = /^https?:/i.test(url);
  return isAbs ? u.toString() : u.pathname + u.search;
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64url(s) {
  return Buffer.from(String(s || '').replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

function cookiePair(name, value, maxAge, req) {
  const bits = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'HttpOnly'];
  bits.push(`SameSite=${isHttps(req) ? 'None' : 'Lax'}`);
  if (isHttps(req)) bits.push('Secure');
  bits.push(`Max-Age=${maxAge}`);
  return bits.join('; ');
}

function readState(req) {
  const raw = String(req.headers.cookie || '');
  const m = raw.match(new RegExp(`(?:^|;\\s*)${STATE_COOKIE.replace('.', '\\.')}=([^;]+)`));
  if (!m) return null;
  try {
    return JSON.parse(fromB64url(decodeURIComponent(m[1])).toString('utf8'));
  } catch {
    return null;
  }
}

function stateMatches(a, b) {
  const x = Buffer.from(String(a || ''));
  const y = Buffer.from(String(b || ''));
  return x.length === y.length && x.length > 0 && crypto.timingSafeEqual(x, y);
}

// ---------- 绑定表（openid → 本站用户名） ----------
function readBindings() {
  try {
    const raw = JSON.parse(fs.readFileSync(BINDINGS_FILE, 'utf8'));
    return raw && typeof raw === 'object' ? raw : {};
  } catch {
    return {};
  }
}

function writeBindings(data) {
  const tmp = `${BINDINGS_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, BINDINGS_FILE);
}

function keyOf(openid) {
  return crypto.createHash('sha256').update(String(openid)).digest('hex').slice(0, 32);
}

function usernameOf(openid) {
  return `qq_${keyOf(openid).slice(0, 12)}`;
}

// ---------- QQ 接口 ----------
async function qqGet(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  const text = await res.text();
  if (!res.ok) throw new Error(`QQ 接口返回 ${res.status}`);
  // 部分接口默认返回 callback({...}) 形式的 JSONP，统一剥掉外层
  const trimmed = text.trim();
  if (trimmed.startsWith('callback')) {
    const s = trimmed.indexOf('(');
    const e = trimmed.lastIndexOf(')');
    return JSON.parse(trimmed.slice(s + 1, e));
  }
  try {
    return JSON.parse(trimmed);
  } catch {
    // token 接口默认是 query string 形式，fmt=json 不生效时兜底
    const p = new URLSearchParams(trimmed);
    const obj = {};
    for (const [k, v] of p) obj[k] = v;
    return obj;
  }
}

async function exchangeCode({ code, redirectUri }) {
  const c = conf();
  const qs = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: c.appId,
    client_secret: c.appKey,
    code,
    redirect_uri: redirectUri,
    fmt: 'json'
  });
  const tok = await qqGet(`${TOKEN_URL}?${qs}`);
  if (!tok || !tok.access_token) {
    const msg = (tok && (tok.error_description || tok.error)) || '未取得 access_token';
    const e = new Error(`换取令牌失败：${msg}`);
    e.qqCode = (tok && tok.error) || '';
    throw e;
  }

  const meQs = new URLSearchParams({ access_token: tok.access_token, fmt: 'json' });
  const me = await qqGet(`${OPENID_URL}?${meQs}`);
  const openid = (me && (me.openid || me.open_id)) || '';
  if (!openid) throw new Error('未能获取 QQ 用户标识（openid）');

  let nickname = '';
  let avatar = '';
  try {
    const infoQs = new URLSearchParams({
      access_token: tok.access_token,
      oauth_consumer_key: c.appId,
      openid
    });
    const info = await qqGet(`${INFO_URL}?${infoQs}`);
    if (info && !info.ret) {
      nickname = String(info.nickname || '').trim();
      avatar = String(info.figureurl_qq_2 || info.figureurl_qq_1 || '').trim();
    }
  } catch {
    // 昵称拿不到不影响登录
  }

  return { openid, nickname, avatar };
}

// ---------- 路由 ----------
function create(ctx) {
  function fail(req, res, ret, message) {
    ctx.log(`[qq] 登录失败：${message}`);
    const target = safeReturn(req, ret);
    res.redirect(302, appendQuery(target, 'qq_error', message));
  }

  /** GET /api/auth/qq/start?return=<回跳地址> */
  function start(req, res) {
    const ret = safeReturn(req, req.query.return);
    if (!isEnabled()) {
      return fail(req, res, ret, 'QQ 登录未配置：请在 wj 的 .env 里填写 QQ_APP_ID / QQ_APP_KEY');
    }
    const redirectUri = redirectUriFor(req);
    if (!redirectUri) return fail(req, res, ret, '无法确定 QQ 回调地址，请设置 QQ_REDIRECT_URI');

    const state = crypto.randomBytes(16).toString('hex');
    const payload = b64url(JSON.stringify({ s: state, r: ret, t: Date.now() }));
    res.append('Set-Cookie', cookiePair(STATE_COOKIE, payload, Math.floor(STATE_TTL_MS / 1000), req));

    const c = conf();
    const qs = new URLSearchParams({
      response_type: 'code',
      client_id: c.appId,
      redirect_uri: redirectUri,
      state,
      scope: 'get_user_info'
    });
    ctx.log(`[qq] 发起授权，回调 ${redirectUri}`);
    res.redirect(302, `${AUTH_URL}?${qs}`);
  }

  /** GET /api/auth/qq/callback?code=&state= */
  async function callback(req, res) {
    const stash = readState(req);
    res.append('Set-Cookie', cookiePair(STATE_COOKIE, '', 0, req));

    const ret = (stash && stash.r) || '/';
    const { code, state, error, error_description: desc } = req.query;

    if (error) return fail(req, res, ret, String(desc || error));
    if (!stash || !stateMatches(state, stash.s)) {
      return fail(req, res, ret, '授权校验失败（state 不匹配或已过期），请重新点击 QQ 登录');
    }
    if (Date.now() - Number(stash.t || 0) > STATE_TTL_MS) {
      return fail(req, res, ret, '授权已超时，请重新点击 QQ 登录');
    }
    if (!code) return fail(req, res, ret, '授权回调缺少 code');

    let profile;
    try {
      profile = await exchangeCode({ code: String(code), redirectUri: redirectUriFor(req) });
    } catch (e) {
      return fail(req, res, ret, e.message || 'QQ 授权失败');
    }

    const { openid, nickname, avatar } = profile;
    const bindings = readBindings();
    const key = keyOf(openid);
    const username = (bindings[key] && bindings[key].username) || usernameOf(openid);
    const now = new Date().toISOString();

    // 1) 没有本站账号就自动建一个（随机密码，等同「仅 QQ 登录」）
    if (!ctx.DB.users[username]) {
      ctx.DB.users[username] = {
        password: bcrypt.hashSync(crypto.randomBytes(32).toString('hex'), 10),
        role: 'member',
        mustChangePassword: false,
        createdAt: now,
        updatedAt: now
      };
      ctx.saveUsers();
      ctx.log(`[qq] 自动创建账号 ${username}（${nickname || 'QQ 用户'}）`);
    }

    // 2) 记录绑定关系，便于以后改昵称 / 排查
    bindings[key] = {
      username,
      openid,
      nickname: nickname || (bindings[key] && bindings[key].nickname) || '',
      avatar: avatar || (bindings[key] && bindings[key].avatar) || '',
      createdAt: (bindings[key] && bindings[key].createdAt) || now,
      lastLoginAt: now
    };
    try {
      writeBindings(bindings);
    } catch (e) {
      ctx.warn('[qq] 写入绑定表失败:', e.message);
    }

    const role = (ctx.DB.users[username] && ctx.DB.users[username].role) || 'member';

    // 3) 建会话：与密码登录完全同一套
    req.session.regenerate(err2 => {
      if (err2) return fail(req, res, ret, '会话创建失败');
      req.session.user = { username, role };
      req.session.csrfToken = crypto.randomBytes(32).toString('hex');
      req.session.save(saveErr => {
        if (saveErr) return fail(req, res, ret, '会话保存失败');
        ctx.log(`[qq] ${username} 已通过 QQ 登录（sid=${req.sessionID}）`);
        res.redirect(302, appendQuery(safeReturn(req, ret), 'qq', '1'));
      });
    });
  }

  return { start, callback, isEnabled };
}

module.exports = { create, isEnabled };
