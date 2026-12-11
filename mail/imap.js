// ============================================================
//  邮件模块 · IMAP 收信（imapflow + mailparser）
//  只做「收」：列收件箱、读正文、下附件、标记已读
// ============================================================
const { ImapFlow } = require('imapflow');
const { simpleParser } = require('mailparser');
const CFG = require('./config');

// ---- 连接池：同一邮箱 2 分钟内复用同一条 IMAP 连接 ----
const pools = new Map(); // accountId → { client, lastUsed, creds }
const IDLE_MS = 2 * 60 * 1000;

function friendlyError(e) {
  const raw = String((e && (e.responseText || e.message)) || e || '');
  const code = (e && e.code) || '';
  let msg = raw || '邮件服务器返回未知错误';
  let hint = '';

  if (/AUTHENTICATIONFAILED|AUTHENTICATE failed|LOGIN failed|Login fail|Invalid credentials|authentication failed|password is incorrect/i.test(raw)) {
    msg = '邮箱拒绝登录';
    hint = /service is not open/i.test(raw)
      ? '该邮箱还没开启 IMAP 服务，请到邮箱「设置 → 账号」里开启后再试'
      : '请确认：①邮箱已开启 IMAP/SMTP 服务；②填的是授权码 / 应用专用密码，不是登录密码；③可先在网页版登录一次，解除异地登录风控';
  } else if (/Unsafe Login|ID command|需要发送 ID/i.test(raw)) {
    msg = '邮箱要求客户端标识（ID）';
    hint = '请稍后重试；若仍失败，请先在网页版登录一次该邮箱解除异地登录限制';
  } else if (/too many|rate limited|frequency limited|次数过多/i.test(raw)) {
    msg = '请求过于频繁，被邮件服务器限流';
    hint = '请等 1 分钟再试';
  } else if (/ETIMEDOUT|timeout|timed out/i.test(raw) || code === 'ETIMEDOUT') {
    msg = '连接邮件服务器超时';
    hint = '服务器网络不可达，或端口被屏蔽；可稍后重试';
  } else if (/ENOTFOUND|EAI_AGAIN|getaddrinfo/i.test(raw)) {
    msg = 'IMAP 服务器地址解析失败';
    hint = '请检查邮箱域名与 IMAP 地址是否正确';
  } else if (/ECONNREFUSED/i.test(raw)) {
    msg = '邮件服务器拒绝连接';
    hint = '端口可能不是 993，或服务器禁止该 IP 访问';
  } else if (/certificate|self signed|SSL/i.test(raw)) {
    msg = 'TLS 证书校验失败';
    hint = '服务器证书异常，出于安全考虑已中止连接';
  }

  const err = new Error(msg + (hint ? `（${hint}）` : ''));
  err.status = 502;
  err.hint = hint;
  err.detail = raw.slice(0, 300);
  return err;
}

function buildClient(record, creds) {
  const opts = {
    host: record.imap.host,
    port: record.imap.port || 993,
    secure: record.imap.secure !== false,
    auth: { user: record.email },
    logger: false,
    emitLogs: false,
    connectionTimeout: CFG.imapTimeoutMs,
    greetingTimeout: CFG.imapTimeoutMs,
    socketTimeout: 60 * 1000,
    tls: { rejectUnauthorized: true, servername: record.imap.host },
    clientInfo: { name: 'MoyunMail', version: '1.0.0', vendor: 'moyun' }
  };
  if (creds.kind === 'oauth') {
    opts.auth = { user: record.email, accessToken: creds.accessToken };
  } else {
    opts.auth = { user: record.email, pass: creds.password };
  }
  return new ImapFlow(opts);
}

async function acquire(record, creds) {
  const key = record.id;
  const hit = pools.get(key);
  if (hit && Date.now() - hit.lastUsed < IDLE_MS && hit.client.usable) {
    hit.lastUsed = Date.now();
    hit.creds = creds;
    return hit.client;
  }
  if (hit) {
    try { await hit.client.logout(); } catch (_) {}
    pools.delete(key);
  }
  const client = buildClient(record, creds);
  try {
    await client.connect();
  } catch (e) {
    try { client.close(); } catch (_) {}
    throw friendlyError(e);
  }
  client.on('error', () => {
    try { client.close(); } catch (_) {}
    pools.delete(key);
  });
  pools.set(key, { client, lastUsed: Date.now(), creds });
  return client;
}

/** 供「连接测试」用：连上就关 */
async function verify(record, creds) {
  const client = buildClient(record, creds);
  try {
    await client.connect();
    await client.logout();
    return true;
  } catch (e) {
    try { client.close(); } catch (_) {}
    throw friendlyError(e);
  }
}

function dropPool(accountId) {
  const hit = pools.get(accountId);
  if (hit) {
    try { hit.client.logout(); } catch (_) {}
    pools.delete(accountId);
  }
}

function decodeEnvelopeAddress(list) {
  if (!Array.isArray(list) || !list.length) return [];
  return list.map(a => ({
    name: a.name || '',
    address: a.address || ''
  })).filter(a => a.address || a.name);
}

function formatAddress(list) {
  if (!list || !list.length) return '';
  const a = list[0];
  if (a.name && a.address) return `${a.name} <${a.address}>`;
  return a.address || a.name || '';
}

/** 收件箱列表（最新在前） */
async function listMessages(record, creds, { limit = CFG.defaultLimit } = {}) {
  const client = await acquire(record, creds);
  const lock = await client.getMailboxLock('INBOX', { readOnly: true });
  try {
    const total = client.mailbox.exists || 0;
    if (!total) return { total: 0, messages: [], mailbox: 'INBOX' };
    const n = Math.min(limit, total);
    const range = `${total - n + 1}:*`;
    const out = [];
    for await (const m of client.fetch(range, {
      uid: true, envelope: true, flags: true, internalDate: true, size: true, bodyStructure: true
    })) {
      const env = m.envelope || {};
      const flags = m.flags || new Set();
      out.push({
        uid: m.uid,
        seq: m.seq,
        subject: env.subject || '(无主题)',
        from: formatAddress(env.from),
        fromName: (env.from && env.from[0] && (env.from[0].name || env.from[0].address)) || '(未知发件人)',
        fromAddress: (env.from && env.from[0] && env.from[0].address) || '',
        date: (env.date || m.internalDate || new Date()).toISOString(),
        seen: flags.has('\\Seen') || flags.has('Seen'),
        flagged: flags.has('\\Flagged') || flags.has('Flagged'),
        size: m.size || 0,
        hasAttachments: hasAttachmentParts(m.bodyStructure)
      });
    }
    out.sort((a, b) => b.uid - a.uid);
    return { total, messages: out, mailbox: 'INBOX' };
  } catch (e) {
    dropPool(record.id);
    throw friendlyError(e);
  } finally {
    try { lock.release(); } catch (_) {}
  }
}

function hasAttachmentParts(node) {
  if (!node) return false;
  if (node.disposition === 'attachment') return true;
  if (node.filename) return true;
  if (Array.isArray(node.childNodes)) return node.childNodes.some(hasAttachmentParts);
  return false;
}

/** 单封邮件原文 → 解析结果（带内存缓存） */
const cache = new Map(); // key → { at, data }
const CACHE_TTL = 10 * 60 * 1000;
const CACHE_MAX = 30;

function cacheGet(key) {
  const hit = cache.get(key);
  if (!hit) return null;
  if (Date.now() - hit.at > CACHE_TTL) { cache.delete(key); return null; }
  return hit.data;
}
function cacheSet(key, data) {
  if (cache.size >= CACHE_MAX) {
    const oldest = [...cache.entries()].sort((a, b) => a[1].at - b[1].at)[0];
    if (oldest) cache.delete(oldest[0]);
  }
  cache.set(key, { at: Date.now(), data });
}

async function fetchRaw(record, creds, uid) {
  const client = await acquire(record, creds);
  const lock = await client.getMailboxLock('INBOX', { readOnly: true });
  try {
    const msg = await client.fetchOne(String(uid), { source: true, size: true }, { uid: true });
    if (!msg || !msg.source) {
      const e = new Error('邮件不存在或已被删除');
      e.status = 404;
      throw e;
    }
    return { source: msg.source, size: msg.size || msg.source.length };
  } catch (e) {
    if (e.status === 404) throw e;
    dropPool(record.id);
    throw friendlyError(e);
  } finally {
    try { lock.release(); } catch (_) {}
  }
}

async function parseMessage(record, creds, uid, { markSeen = false } = {}) {
  const key = `${record.id}:${uid}`;
  let data = cacheGet(key);
  if (!data) {
    const { source, size } = await fetchRaw(record, creds, uid);
    if (size > CFG.maxMessageBytes) {
      const e = new Error('邮件体积过大，暂不支持在线预览');
      e.status = 413;
      throw e;
    }
    const parsed = await simpleParser(source, {
      skipHtmlToText: false,
      skipTextToHtml: true,
      skipImageLinks: true,
      maxHtmlLengthToParse: 6 * 1024 * 1024
    });
    data = {
      uid,
      subject: parsed.subject || '(无主题)',
      from: parsed.from ? parsed.from.text : '',
      to: parsed.to ? parsed.to.text : '',
      cc: parsed.cc ? parsed.cc.text : '',
      date: (parsed.date || new Date()).toISOString(),
      messageId: parsed.messageId || '',
      text: (parsed.text || '').slice(0, 400 * 1024),
      html: (parsed.html || '').slice(0, 2 * 1024 * 1024),
      attachments: (parsed.attachments || []).map((a, i) => ({
        index: i,
        filename: a.filename || `附件-${i + 1}`,
        contentType: a.contentType || 'application/octet-stream',
        size: a.size || (a.content ? a.content.length : 0),
        cid: a.cid || '',
        content: a.content,
        related: Boolean(a.related)
      }))
    };
    cacheSet(key, data);
  }

  if (markSeen) {
    try {
      const client = await acquire(record, creds);
      const lock = await client.getMailboxLock('INBOX', { readOnly: false });
      try { await client.messageFlagsAdd(String(uid), ['\\Seen'], { uid: true }); }
      finally { try { lock.release(); } catch (_) {} }
    } catch (_) {}
  }
  return data;
}

async function getAttachment(record, creds, uid, index) {
  const data = await parseMessage(record, creds, uid);
  const att = data.attachments[Number(index)];
  if (!att || !att.content) {
    const e = new Error('附件不存在');
    e.status = 404;
    throw e;
  }
  if (att.size > CFG.maxAttachmentBytes) {
    const e = new Error('附件超过 25 MB，请到原邮箱下载');
    e.status = 413;
    throw e;
  }
  return att;
}

function shutdown() {
  for (const [, hit] of pools) {
    try { hit.client.logout(); } catch (_) {}
  }
  pools.clear();
}

module.exports = {
  verify, listMessages, parseMessage, getAttachment,
  dropPool, shutdown, friendlyError
};
