// ============================================================
//  邮件模块 · 路由
//  挂载点：/api/mail/*    页面：/mail
//  独立会话（mail.sid），不依赖站点登录态，方便匿名访客收取自己的邮件
// ============================================================
const express = require('express');
const CFG = require('./config');
const store = require('./store');
const imap = require('./imap');
const oauth = require('./oauth');
const render = require('./html');
const { publicProviders, getProvider, resolveImapTarget, PRESET_HOSTS } = require('./providers');
const { seal, open, accountId } = require('./crypt');

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@.]+(\.[^\s@.]+)+$/;

// ---- 简易内存限流 ----
function makeLimiter({ windowMs, max }) {
  const hits = new Map();
  const timer = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
  }, 60 * 1000);
  if (timer.unref) timer.unref();
  return (key) => {
    const now = Date.now();
    let rec = hits.get(key);
    if (!rec || rec.reset < now) { rec = { count: 0, reset: now + windowMs }; hits.set(key, rec); }
    rec.count++;
    return rec.count <= max;
  };
}

function parseCookies(req) {
  const raw = req.headers.cookie || '';
  const out = {};
  raw.split(';').forEach(part => {
    const i = part.indexOf('=');
    if (i < 0) return;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  });
  return out;
}

function isHttps(req) {
  const p = String(req.headers['x-forwarded-proto'] || req.protocol || '').split(',')[0].trim();
  return p === 'https';
}

// 跨站前端（如 GitHub Pages）需要 SameSite=None 才能带上 cookie，且必须配 Secure
// 自动判断：https 下用 None（允许跨域前端），http 本地调试用 lax；可用 MAIL_COOKIE_SAMESITE 强制覆盖
function cookieSameSite(req) {
  const env = String(process.env.MAIL_COOKIE_SAMESITE || '').toLowerCase();
  if (env === 'none') return 'None';
  if (env === 'lax') return 'Lax';
  return isHttps(req) ? 'None' : 'Lax';
}

function setSessionCookie(req, res, sid) {
  const sameSite = cookieSameSite(req);
  const bits = [
    `${CFG.sessionCookie}=${encodeURIComponent(sid)}`,
    'Path=/',
    'HttpOnly',
    `SameSite=${sameSite}`,
    `Max-Age=${Math.floor(CFG.sessionTtlMs / 1000)}`
  ];
  if (sameSite === 'None' || isHttps(req)) bits.push('Secure');
  res.append('Set-Cookie', bits.join('; '));
}

function clearSessionCookie(req, res) {
  const sameSite = cookieSameSite(req);
  const bits = [`${CFG.sessionCookie}=`, 'Path=/', 'HttpOnly', `SameSite=${sameSite}`, 'Max-Age=0'];
  if (sameSite === 'None' || isHttps(req)) bits.push('Secure');
  res.append('Set-Cookie', bits.join('; '));
}

function clientIp(req) {
  return (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown';
}

/** 同源或白名单来源：白名单用于 GitHub Pages 这类纯静态前端跨域调用 */
function trustedOrigins() {
  return (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
}

function sameOrigin(req, res, next) {
  const origin = req.headers.origin;
  if (!origin) return next();
  try {
    const o = new URL(origin);
    const host = req.headers['x-forwarded-host'] || req.headers.host;
    if (o.host === host) return next();
    for (const a of trustedOrigins()) {
      try {
        const u = new URL(a);
        if (u.protocol === o.protocol && u.hostname === o.hostname) return next();
      } catch (_) {}
    }
  } catch (_) {}
  return res.status(403).json({ error: '拒绝跨站请求' });
}

/** 校验 OAuth 回跳地址：只允许同源或白名单来源，只取 origin+pathname，防开放重定向 */
function safeReturn(req, raw) {
  if (!raw) return '';
  try {
    const r = new URL(String(raw));
    if (r.protocol !== 'https:' && r.protocol !== 'http:') return '';
    const host = req.headers['x-forwarded-host'] || req.headers.host;
    let ok = r.host === host;
    if (!ok) {
      for (const a of trustedOrigins()) {
        try {
          const u = new URL(a);
          if (u.protocol === r.protocol && u.hostname === r.hostname) { ok = true; break; }
        } catch (_) {}
      }
    }
    return ok ? r.origin + r.pathname : '';
  } catch (_) {
    return '';
  }
}

/** 把回跳地址存成短时 cookie，供 OAuth 回调（含失败分支）读取 */
function setReturnCookie(req, res, ret) {
  if (!ret) return;
  const sameSite = cookieSameSite(req);
  const bits = [
    `mail.ret=${encodeURIComponent(ret)}`,
    'Path=/',
    'HttpOnly',
    `SameSite=${sameSite}`,
    'Max-Age=600'
  ];
  if (sameSite === 'None' || isHttps(req)) bits.push('Secure');
  res.append('Set-Cookie', bits.join('; '));
}

function publicAccount(rec) {
  if (!rec) return null;
  return {
    email: rec.email,
    provider: rec.provider,
    providerName: (getProvider(rec.provider) || {}).name || rec.provider,
    authType: rec.authType,
    imap: `${rec.imap.host}:${rec.imap.port}`,
    createdAt: rec.createdAt,
    lastLoginAt: rec.lastLoginAt
  };
}

/** 取出可用凭据；OAuth 令牌过期就自动刷新并落盘 */
async function getCredentials(account, log) {
  const sec = open(account.secret);
  if (!sec) {
    const e = new Error('凭据已失效（服务器密钥可能已更换），请重新连接邮箱');
    e.status = 401;
    e.code = 'REAUTH';
    throw e;
  }
  if (sec.kind === 'password') {
    return { kind: 'password', password: sec.password };
  }
  if (sec.accessToken && sec.expiresAt && sec.expiresAt - 60 * 1000 > Date.now()) {
    return { kind: 'oauth', accessToken: sec.accessToken };
  }
  if (!sec.refreshToken) {
    const e = new Error('授权已过期，请重新连接');
    e.status = 401;
    e.code = 'REAUTH';
    throw e;
  }
  try {
    const fresh = await oauth.refresh({ provider: account.provider, refreshToken: sec.refreshToken });
    const next = { ...sec, ...fresh, kind: 'oauth' };
    account.secret = seal(next);
    account.lastLoginAt = Date.now();
    await store.saveAccount(account);
    if (log) log(`[mail] 已刷新 ${account.email} 的访问令牌`);
    return { kind: 'oauth', accessToken: fresh.accessToken };
  } catch (e) {
    const err = new Error('刷新授权失败，请重新连接邮箱（' + e.message + '）');
    err.status = 401;
    err.code = 'REAUTH';
    throw err;
  }
}

function createRouter(deps = {}) {
  const log = deps.log || (() => {});
  const warn = deps.warn || (() => {});
  const errLog = deps.err || (() => {});

  const router = express.Router();
  router.use(express.json({ limit: '64kb' }));

  const connectLimiter = makeLimiter({ windowMs: 10 * 60 * 1000, max: 12 });
  const apiLimiter = makeLimiter({ windowMs: 60 * 1000, max: 120 });
  const detailLimiter = makeLimiter({ windowMs: 60 * 1000, max: 40 });

  // ---- 会话解析 ----
  router.use((req, res, next) => {
    req.mail = { session: null, account: null };
    try {
      const sid = parseCookies(req)[CFG.sessionCookie];
      const sess = store.getSession(sid);
      if (sess) {
        const acc = store.getAccount(sess.accountId);
        if (acc) { req.mail.session = sess; req.mail.account = acc; req.mail.sid = sid; }
        else store.dropSession(sid);
      }
    } catch (e) { warn('[mail] 会话解析失败:', e.message); }
    next();
  });

  const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

  function requireAccount(req, res, next) {
    if (!req.mail.account) return res.status(401).json({ error: '尚未连接邮箱', code: 'NO_SESSION' });
    next();
  }

  // ============================================================
  //  元信息
  // ============================================================
  router.get('/config', (req, res) => {
    res.json({
      ok: true,
      title: CFG.pageTitle,
      providers: publicProviders(),
      presets: PRESET_HOSTS,
      account: publicAccount(req.mail.account),
      limits: { defaultLimit: CFG.defaultLimit, maxLimit: CFG.maxLimit },
      disclaimerVersion: '2026-12-04'
    });
  });

  router.get('/health', (req, res) => {
    res.json({
      ok: true,
      enabled: CFG.enabled,
      uptime: Math.floor(process.uptime()),
      accounts: store.listAccounts().length,
      secretGenerated: CFG.secretGenerated
    });
  });

  // ============================================================
  //  连接邮箱
  // ============================================================
  router.post('/connect', sameOrigin, wrap(async (req, res) => {
    if (!CFG.enabled) return res.status(503).json({ error: '邮件功能已关闭' });
    if (!connectLimiter(clientIp(req))) {
      return res.status(429).json({ error: '尝试次数过多，请 10 分钟后再试' });
    }

    const providerId = String(req.body.provider || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const agreed = req.body.agreed === true || req.body.agreed === 'true';

    if (!agreed) {
      return res.status(400).json({ error: '请先阅读并同意免责声明' });
    }
    const provider = getProvider(providerId);
    if (!provider) return res.status(400).json({ error: '不支持的服务商' });
    if (provider.kind !== 'password') {
      return res.status(400).json({ error: '该服务商必须走 OAuth 2.0 授权登录' });
    }
    if (!EMAIL_RE.test(email)) return res.status(400).json({ error: '邮箱地址格式不正确' });
    if (password.length < 4 || password.length > 200) {
      return res.status(400).json({ error: '授权码长度不正确，请检查是否复制完整' });
    }

    const target = resolveImapTarget(providerId, email, req.body.host, req.body.port);
    if (!target) {
      return res.status(400).json({ error: '无法确定 IMAP 服务器，请手动填写服务器地址' });
    }

    const id = accountId(providerId, email);
    const now = Date.now();
    const record = {
      id,
      provider: providerId,
      email,
      authType: 'password',
      imap: target,
      secret: seal({ kind: 'password', password }),
      createdAt: now,
      lastLoginAt: now
    };

    try {
      await imap.verify(record, { kind: 'password', password });
    } catch (e) {
      warn(`[mail] 连接失败 ${email} (${target.host}): ${e.detail || e.message}`);
      return res.status(502).json({
        error: e.message || '连接失败',
        hint: e.hint || '',
        detail: e.detail || ''
      });
    }

    const existed = store.getAccount(id);
    if (existed && existed.createdAt) record.createdAt = existed.createdAt;
    await store.saveAccount(record);

    if (req.mail.sid) store.dropSession(req.mail.sid);
    const sid = store.createSession(id, { ua: req.headers['user-agent'] });
    setSessionCookie(req, res, sid);

    log(`[mail] ${email} 已连接（${provider.name} / ${target.host}）`);
    res.json({ ok: true, account: publicAccount(record) });
  }));

  // ---- OAuth 2.0：发起 ----
  // ---- OAuth 2.0：发起 ----
  router.get('/oauth/start', wrap(async (req, res) => {
    if (!CFG.enabled) return res.status(503).send('邮件功能已关闭');
    const provider = String(req.query.provider || 'outlook');
    const email = String(req.query.email || '').trim();
    const ret = safeReturn(req, req.query.return);
    try {
      const redirectUri = oauth.redirectUriFor(req);
      const { url } = oauth.buildAuthorizeUrl({ provider, redirectUri, email, ret });
      setReturnCookie(req, res, ret);
      res.redirect(302, url);
    } catch (e) {
      const msg = encodeURIComponent(e.message || '发起授权失败');
      res.redirect(302, `${ret || '/mail'}?error=${msg}`);
    }
  }));
  // ---- OAuth 2.0：回调 ----
  router.get('/oauth/callback', wrap(async (req, res) => {
    const { code, state, error, error_description: desc } = req.query;
    // 回跳地址：优先 start 时存下的 cookie（覆盖失败分支），其次 state 里带的
    const back = () => safeReturn(req, parseCookies(req)['mail.ret']) || '/mail';
    if (error) {
      return res.redirect(302, `${back()}?error=${encodeURIComponent(desc || error)}`);
    }
    if (!code || !state) {
      return res.redirect(302, `${back()}?error=${encodeURIComponent('授权回调参数缺失')}`);
    }

    let token;
    try {
      token = await oauth.exchangeCode({ code: String(code), state: String(state) });
    } catch (e) {
      errLog('[mail] OAuth 换取令牌失败:', e.message);
      return res.redirect(302, `${back()}?error=${encodeURIComponent(e.message)}`);
    }

    const dest = safeReturn(req, token.ret) || back();

    if (!token.email || !EMAIL_RE.test(token.email)) {
      return res.redirect(302, `${dest}?error=${encodeURIComponent('未能获取邮箱地址，请重试')}`);
    }
    if (!token.refreshToken) {
      return res.redirect(302, `${dest}?error=${encodeURIComponent('授权服务器未返回 refresh_token，请重新授权')}`);
    }

    const provider = getProvider(token.provider);
    const target = resolveImapTarget(token.provider, token.email);
    if (!target) return res.redirect(302, `${dest}?error=${encodeURIComponent('无法确定 IMAP 服务器')}`);

    const id = accountId(token.provider, token.email);
    const existed = store.getAccount(id);
    const now = Date.now();
    const record = {
      id,
      provider: token.provider,
      email: token.email.toLowerCase(),
      authType: 'oauth',
      imap: target,
      secret: seal({
        kind: 'oauth',
        accessToken: token.accessToken,
        refreshToken: token.refreshToken,
        expiresAt: token.expiresAt,
        scope: token.scope
      }),
      createdAt: (existed && existed.createdAt) || now,
      lastLoginAt: now
    };
    await store.saveAccount(record);

    if (req.mail.sid) store.dropSession(req.mail.sid);
    const sid = store.createSession(id, { ua: req.headers['user-agent'] });
    setSessionCookie(req, res, sid);

    log(`[mail] ${record.email} 已通过 OAuth 2.0 连接（${(provider && provider.name) || token.provider}）`);
    res.redirect(302, `${dest}?connected=1`);
  }));

  // ============================================================
  //  会话
  // ============================================================
  router.get('/session', (req, res) => {
    res.json({ ok: true, account: publicAccount(req.mail.account) });
  });

  router.post('/logout', sameOrigin, (req, res) => {
    if (req.mail.sid) store.dropSession(req.mail.sid);
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  /** 断开并删除本机保存的凭据 */
  router.delete('/account', sameOrigin, wrap(async (req, res) => {
    const acc = req.mail.account;
    if (!acc) return res.status(401).json({ error: '尚未连接邮箱' });
    imap.dropPool(acc.id);
    await store.removeAccount(acc.id);
    clearSessionCookie(req, res);
    log(`[mail] ${acc.email} 已断开，凭据已从本机删除`);
    res.json({ ok: true });
  }));

  // ============================================================
  //  收件箱
  // ============================================================
  router.get('/messages', requireAccount, wrap(async (req, res) => {
    if (!apiLimiter(`${clientIp(req)}:list`)) {
      return res.status(429).json({ error: '刷新过于频繁，请稍后' });
    }
    const limit = Math.max(5, Math.min(CFG.maxLimit, Number(req.query.limit) || CFG.defaultLimit));
    const creds = await getCredentials(req.mail.account, log);
    const data = await imap.listMessages(req.mail.account, creds, { limit });
    res.json({ ok: true, ...data, account: publicAccount(req.mail.account) });
  }));

  router.get('/messages/:uid', requireAccount, wrap(async (req, res) => {
    const uid = Number(req.params.uid);
    if (!Number.isFinite(uid) || uid <= 0) return res.status(400).json({ error: '参数错误' });
    if (!detailLimiter(`${clientIp(req)}:detail`)) {
      return res.status(429).json({ error: '打开太快了，缓一缓' });
    }
    const allowRemoteImages = req.query.images === '1';
    const creds = await getCredentials(req.mail.account, log);
    const msg = await imap.parseMessage(req.mail.account, creds, uid, {
      markSeen: req.query.markSeen === '1'
    });
    const body = render.render(msg, { allowRemoteImages });
    res.json({
      ok: true,
      message: {
        uid: msg.uid,
        subject: msg.subject,
        from: msg.from,
        to: msg.to,
        cc: msg.cc,
        date: msg.date,
        messageId: msg.messageId,
        html: body.html,
        plainOnly: body.plainOnly,
        blockedImages: body.blockedImages,
        attachments: msg.attachments.map(a => ({
          index: a.index,
          filename: a.filename,
          contentType: a.contentType,
          size: a.size,
          inline: a.related
        }))
      }
    });
  }));

  router.get('/messages/:uid/attachment/:index', requireAccount, wrap(async (req, res) => {
    const uid = Number(req.params.uid);
    const index = Number(req.params.index);
    if (!Number.isFinite(uid) || !Number.isFinite(index)) return res.status(400).send('参数错误');
    const creds = await getCredentials(req.mail.account, log);
    const att = await imap.getAttachment(req.mail.account, creds, uid, index);

    const safeName = String(att.filename || 'attachment').replace(/[\r\n"\\/]+/g, '_').slice(0, 120);
    const asciiName = safeName.replace(/[^\x20-\x7e]/g, '_');
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'private, max-age=300');
    res.setHeader('Content-Disposition',
      `attachment; filename="${asciiName}"; filename*=UTF-8''${encodeURIComponent(safeName)}`);
    res.setHeader('Content-Length', att.content.length);
    res.end(att.content);
  }));

  /** 标记已读 / 未读 */
  router.post('/messages/:uid/seen', requireAccount, sameOrigin, wrap(async (req, res) => {
    const uid = Number(req.params.uid);
    if (!Number.isFinite(uid)) return res.status(400).json({ error: '参数错误' });
    const seen = req.body.seen !== false;
    const { ImapFlow } = require('imapflow');
    const creds = await getCredentials(req.mail.account, log);
    const account = req.mail.account;
    const client = new ImapFlow({
      host: account.imap.host, port: account.imap.port || 993,
      secure: account.imap.secure !== false,
      auth: creds.kind === 'oauth'
        ? { user: account.email, accessToken: creds.accessToken }
        : { user: account.email, pass: creds.password },
      logger: false, emitLogs: false,
      connectionTimeout: CFG.imapTimeoutMs,
      tls: { rejectUnauthorized: true, servername: account.imap.host }
    });
    try {
      await client.connect();
      const lock = await client.getMailboxLock('INBOX', { readOnly: false });
      try {
        if (seen) await client.messageFlagsAdd(String(uid), ['\\Seen'], { uid: true });
        else await client.messageFlagsRemove(String(uid), ['\\Seen'], { uid: true });
      } finally { try { lock.release(); } catch (_) {} }
      await client.logout();
      res.json({ ok: true, seen });
    } catch (e) {
      try { client.close(); } catch (_) {}
      throw imap.friendlyError(e);
    }
  }));

  // ---- 统一错误出口 ----
  router.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    const status = error.status || 500;
    if (status >= 500) errLog('[mail] 接口错误:', error.message);
    res.status(status).json({
      error: error.message || '邮件服务异常',
      hint: error.hint || '',
      code: error.code || ''
    });
  });

  return router;
}

module.exports = createRouter;
module.exports.shutdown = () => imap.shutdown();
