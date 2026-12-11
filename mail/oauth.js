// ============================================================
//  邮件模块 · OAuth 2.0（授权码 + PKCE）
//  Microsoft identity platform（个人 / 工作账号通用）
//  也支持 .env 里自定义的通用 OAuth 服务商
// ============================================================
const crypto = require('crypto');
const CFG = require('./config');

// 待完成的授权流程：state → { verifier, provider, email, redirectUri, exp }
const pending = new Map();
const FLOW_TTL = 10 * 60 * 1000;

function sweep() {
  const now = Date.now();
  for (const [k, v] of pending) if (v.exp < now) pending.delete(k);
}
const sweeper = setInterval(sweep, 60 * 1000);
if (sweeper.unref) sweeper.unref();

function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function makePkce() {
  const verifier = b64url(crypto.randomBytes(48));
  const challenge = b64url(crypto.createHash('sha256').update(verifier).digest());
  return { verifier, challenge };
}

function endpoints(provider) {
  if (provider === 'outlook') {
    const t = CFG.ms.tenant || 'common';
    return {
      authorize: `https://login.microsoftonline.com/${t}/oauth2/v2.0/authorize`,
      token: `https://login.microsoftonline.com/${t}/oauth2/v2.0/token`,
      scope: CFG.ms.scope,
      clientId: CFG.ms.clientId,
      clientSecret: CFG.ms.clientSecret
    };
  }
  if (provider === 'oauth-generic') {
    return {
      authorize: CFG.oauthGeneric.authorizeUrl,
      token: CFG.oauthGeneric.tokenUrl,
      scope: CFG.oauthGeneric.scope,
      clientId: CFG.oauthGeneric.clientId,
      clientSecret: CFG.oauthGeneric.clientSecret
    };
  }
  return null;
}

/** 生成授权跳转地址，返回 { url, state } */
function buildAuthorizeUrl({ provider, redirectUri, email, ret }) {
  const ep = endpoints(provider);
  if (!ep || !ep.authorize || !ep.clientId) {
    const e = new Error('该服务商未配置 OAuth 客户端 ID');
    e.status = 400;
    throw e;
  }
  const state = b64url(crypto.randomBytes(24));
  const { verifier, challenge } = makePkce();
  pending.set(state, {
    verifier, provider, email: email || '', ret: ret || '',
    redirectUri, exp: Date.now() + FLOW_TTL
  });

  const u = new URL(ep.authorize);
  u.searchParams.set('client_id', ep.clientId);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('redirect_uri', redirectUri);
  u.searchParams.set('response_mode', 'query');
  u.searchParams.set('scope', ep.scope);
  u.searchParams.set('state', state);
  u.searchParams.set('code_challenge', challenge);
  u.searchParams.set('code_challenge_method', 'S256');
  if (email && provider === 'outlook') {
    u.searchParams.set('login_hint', email);
    u.searchParams.set('prompt', 'select_account');
  }
  return { url: u.toString(), state };
}

async function postForm(url, params) {
  const body = new URLSearchParams(params).toString();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 20000);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Accept': 'application/json'
      },
      body,
      signal: ctrl.signal
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch (_) {}
    if (!res.ok) {
      const desc = (json && (json.error_description || json.error)) || text.slice(0, 300);
      const e = new Error(`授权服务器拒绝：${desc}`);
      e.status = 400;
      throw e;
    }
    return json || {};
  } finally {
    clearTimeout(timer);
  }
}

/** 从 id_token 里取邮箱（仅用于显示与账号标识，令牌来自 TLS 直连的 token 端点） */
function emailFromIdToken(idToken) {
  try {
    const payload = String(idToken || '').split('.')[1];
    if (!payload) return '';
    const json = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return json.preferred_username || json.email || json.upn || json.unique_name || '';
  } catch (_) {
    return '';
  }
}

/** 换取令牌 */
async function exchangeCode({ code, state }) {
  sweep();
  const flow = pending.get(state);
  if (!flow) {
    const e = new Error('授权会话已过期，请重新点击登录');
    e.status = 400;
    throw e;
  }
  pending.delete(state);

  const ep = endpoints(flow.provider);
  if (!ep || !ep.token) {
    const e = new Error('该服务商未配置 token 端点');
    e.status = 400;
    throw e;
  }

  const params = {
    client_id: ep.clientId,
    grant_type: 'authorization_code',
    code,
    redirect_uri: flow.redirectUri,
    code_verifier: flow.verifier,
    scope: ep.scope
  };
  if (ep.clientSecret) params.client_secret = ep.clientSecret;

  const tok = await postForm(ep.token, params);
  const email = emailFromIdToken(tok.id_token) || flow.email;
  return {
    provider: flow.provider,
    email,
    ret: flow.ret || '',
    accessToken: tok.access_token || '',
    refreshToken: tok.refresh_token || '',
    expiresAt: Date.now() + (Number(tok.expires_in || 3600) * 1000),
    scope: tok.scope || ep.scope
  };
}

/** 刷新访问令牌（Outlook 的 access_token 只有 1 小时） */
async function refresh({ provider, refreshToken }) {
  const ep = endpoints(provider);
  if (!ep || !ep.token) throw new Error('无法刷新：服务商配置缺失');
  const params = {
    client_id: ep.clientId,
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
    scope: ep.scope
  };
  if (ep.clientSecret) params.client_secret = ep.clientSecret;
  const tok = await postForm(ep.token, params);
  return {
    accessToken: tok.access_token || '',
    refreshToken: tok.refresh_token || refreshToken,
    expiresAt: Date.now() + (Number(tok.expires_in || 3600) * 1000)
  };
}

function redirectUriFor(req) {
  if (CFG.publicUrl) return `${CFG.publicUrl}/api/mail/oauth/callback`;
  const proto = (req.headers['x-forwarded-proto'] || req.protocol || 'http').split(',')[0].trim();
  const host = req.headers['x-forwarded-host'] || req.headers.host;
  return `${proto}://${host}/api/mail/oauth/callback`;
}

module.exports = { buildAuthorizeUrl, exchangeCode, refresh, redirectUriFor };
