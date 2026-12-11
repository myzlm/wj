// ============================================================
//  邮件模块 · 服务商定义
//
//  outlook  : 微软账号，标准 OAuth 2.0（授权码 + PKCE），IMAP 走 XOAUTH2
//  qq       : QQ 邮箱，官方未对第三方客户端开放邮件 OAuth，Foxmail 同款方案是
//             「授权码」（邮箱设置里生成的 16 位专用密码），IMAP 走 LOGIN
//  custom   : 任意 IMAP 服务器（163 / 126 / Gmail 应用专用密码 / 自建邮件服务器）
//  oauth-generic : 预留，配了 MAIL_OAUTH_* 才启用（腾讯企业邮等支持 XOAUTH2 的服务）
// ============================================================
const CFG = require('./config');

const PRESET_HOSTS = [
  { host: 'imap.qq.com', port: 993, label: 'QQ 邮箱' },
  { host: 'imap.163.com', port: 993, label: '网易 163' },
  { host: 'imap.126.com', port: 993, label: '网易 126' },
  { host: 'imap.gmail.com', port: 993, label: 'Gmail' },
  { host: 'imap.mail.me.com', port: 993, label: 'iCloud' },
  { host: 'imap.sina.com', port: 993, label: '新浪邮箱' },
  { host: 'imap.exmail.qq.com', port: 993, label: '腾讯企业邮' }
];

function buildProviders() {
  const list = [
    {
      id: 'outlook',
      name: 'Outlook / Hotmail',
      kind: 'oauth',
      authLabel: 'OAuth 2.0 授权登录',
      enabled: Boolean(CFG.ms.clientId),
      disabledReason: CFG.ms.clientId
        ? ''
        : '服务端未配置 MS_CLIENT_ID（微软 Azure 应用 ID），Outlook 必须走 OAuth 2.0，无法用密码登录',
      helpUrl: 'https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade',
      host: 'outlook.office365.com',
      note: '跳转微软官方登录页，本服务不会接触你的密码'
    },
    {
      id: 'qq',
      name: 'QQ 邮箱',
      kind: 'password',
      authLabel: '授权码（Foxmail 同款）',
      enabled: true,
      helpUrl: 'https://service.mail.qq.com/detail/0/75',
      host: 'imap.qq.com',
      port: 993,
      note: '不是 QQ 密码，是邮箱设置里生成的 16 位授权码'
    },
    {
      id: 'custom',
      name: '其他邮箱',
      kind: 'password',
      authLabel: '授权码 / 应用专用密码',
      enabled: true,
      helpUrl: '',
      host: '',
      port: 993,
      note: '支持任意开启 IMAP 的邮箱，如 163、Gmail、iCloud、自建服务器'
    }
  ];

  if (CFG.oauthGeneric.clientId && CFG.oauthGeneric.authorizeUrl && CFG.oauthGeneric.imapHost) {
    list.push({
      id: 'oauth-generic',
      name: '企业邮（OAuth 2.0）',
      kind: 'oauth',
      authLabel: 'OAuth 2.0 授权登录',
      enabled: true,
      helpUrl: '',
      host: CFG.oauthGeneric.imapHost,
      port: CFG.oauthGeneric.imapPort,
      note: '由 MAIL_OAUTH_* 配置的自定义 OAuth 服务商'
    });
  }

  return list;
}

function getProvider(id) {
  return buildProviders().find(p => p.id === id) || null;
}

/** 公开给前端的精简信息（不含任何密钥） */
function publicProviders() {
  return buildProviders().map(p => ({
    id: p.id, name: p.name, kind: p.kind, authLabel: p.authLabel,
    enabled: p.enabled, disabledReason: p.disabledReason || '',
    helpUrl: p.helpUrl || '', host: p.host || '', port: p.port || 993,
    note: p.note || ''
  }));
}

/** 把「邮箱地址」推断成服务商 + IMAP 参数 */
function resolveImapTarget(providerId, email, host, port) {
  const p = getProvider(providerId);
  if (!p) return null;
  if (p.id === 'outlook') {
    return { host: 'outlook.office365.com', port: 993, secure: true };
  }
  if (p.id === 'oauth-generic') {
    return { host: CFG.oauthGeneric.imapHost, port: CFG.oauthGeneric.imapPort || 993, secure: true };
  }
  if (p.id === 'qq') {
    return { host: 'imap.qq.com', port: 993, secure: true };
  }
  // custom：优先手填，其次按域名猜
  const cleanHost = String(host || '').trim().toLowerCase();
  if (cleanHost && /^[a-z0-9.-]+\.[a-z]{2,}$/.test(cleanHost)) {
    const nPort = Number(port) || 993;
    return { host: cleanHost, port: nPort, secure: nPort !== 143 };
  }
  const domain = String(email || '').split('@')[1] || '';
  const guess = {
    'qq.com': 'imap.qq.com',
    'foxmail.com': 'imap.qq.com',
    '163.com': 'imap.163.com',
    '126.com': 'imap.126.com',
    'gmail.com': 'imap.gmail.com',
    'googlemail.com': 'imap.gmail.com',
    'icloud.com': 'imap.mail.me.com',
    'me.com': 'imap.mail.me.com',
    'sina.com': 'imap.sina.com',
    'sohu.com': 'imap.sohu.com',
    'aliyun.com': 'imap.aliyun.com',
    'outlook.com': 'outlook.office365.com',
    'hotmail.com': 'outlook.office365.com',
    'live.com': 'outlook.office365.com'
  }[domain];
  if (!guess) return null;
  return { host: guess, port: 993, secure: true };
}

module.exports = { publicProviders, getProvider, resolveImapTarget, PRESET_HOSTS };
