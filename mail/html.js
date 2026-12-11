// ============================================================
//  邮件模块 · 正文渲染
//  邮件 HTML 一律当作「不可信输入」：白名单净化 → 放进 sandbox iframe
//  远程图片默认拦截（防跟踪像素），用户点了才放行
// ============================================================
const sanitizeHtml = require('sanitize-html');

const ALLOWED_TAGS = [
  'a', 'abbr', 'address', 'article', 'aside', 'b', 'big', 'blockquote', 'br', 'caption',
  'center', 'cite', 'code', 'col', 'colgroup', 'dd', 'del', 'details', 'div', 'dl', 'dt',
  'em', 'figcaption', 'figure', 'font', 'footer', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
  'header', 'hr', 'i', 'img', 'ins', 'kbd', 'label', 'li', 'main', 'mark', 'ol', 'p',
  'pre', 'q', 's', 'section', 'small', 'span', 'strike', 'strong', 'sub', 'summary',
  'sup', 'table', 'tbody', 'td', 'tfoot', 'th', 'thead', 'tr', 'u', 'ul'
];

const ALLOWED_ATTRS = {
  '*': ['style', 'class', 'align', 'valign', 'dir', 'lang', 'title', 'width', 'height',
    'bgcolor', 'color', 'face', 'size', 'border', 'cellpadding', 'cellspacing', 'role'],
  a: ['href', 'name', 'target', 'rel'],
  img: ['src', 'alt', 'width', 'height', 'border', 'data-blocked-src', 'data-cid'],
  table: ['summary'],
  td: ['colspan', 'rowspan', 'nowrap'],
  th: ['colspan', 'rowspan', 'scope', 'nowrap'],
  font: ['color', 'face', 'size']
};

const ALLOWED_SCHEMES = ['http', 'https', 'mailto', 'tel', 'data', 'cid'];

// 1×1 透明 GIF：被拦截的远程图片统一换成它，布局不塌
const TRANSPARENT_GIF = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7';

function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/** cid: 内嵌图片 → data URI（srcdoc 里无法访问 cid 协议） */
function inlineCidImages(html, attachments) {
  if (!html || !/cid:/i.test(html)) return html;
  let budget = 3 * 1024 * 1024;
  const map = new Map();
  for (const a of attachments || []) {
    if (!a.cid || !a.content) continue;
    if (a.size > 512 * 1024 || budget <= 0) continue;
    budget -= a.size;
    const key = a.cid.replace(/^<|>$/g, '').toLowerCase();
    map.set(key, `data:${a.contentType};base64,${a.content.toString('base64')}`);
  }
  if (!map.size) return html;
  return html.replace(/cid:([^"'\s>)]+)/gi, (full, cid) => {
    const key = String(cid).replace(/^<|>$/g, '').toLowerCase();
    return map.get(key) || full;
  });
}

const BASE_CSS = `
  html, body { margin:0; padding:0; background:#ffffff; }
  body {
    font: 15px/1.75 -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif;
    color:#1c1f26; padding:22px 24px 40px; word-break:break-word;
    -webkit-text-size-adjust:100%;
  }
  img { max-width:100% !important; height:auto !important; }
  table { max-width:100% !important; }
  pre { white-space:pre-wrap; word-wrap:break-word; background:#f5f6f8;
        padding:14px; border-radius:8px; font-size:13px; }
  blockquote { margin:12px 0; padding:6px 0 6px 14px; border-left:3px solid #d8dde8; color:#5b6478; }
  a { color:#3b63d6; }
  .mo-plain { white-space:pre-wrap; font:14px/1.8 "Cascadia Mono", Consolas, monospace; }
  .mo-blocked {
    display:inline-block; vertical-align:middle; box-sizing:border-box;
    min-width:140px; min-height:54px; border-radius:8px;
    background:repeating-linear-gradient(45deg,#f3f5f9,#f3f5f9 8px,#e9edf5 8px,#e9edf5 16px);
    border:1px dashed #ccd4e2; color:#8b94a7; font-size:12px; line-height:54px;
    text-align:center; text-indent:0; overflow:hidden;
  }
`;

function wrapDocument(body, { dark = false } = {}) {
  const css = BASE_CSS + (dark
    ? 'html,body{background:#0f1522;color:#e6ebf4;} a{color:#7ea6ff;} pre{background:#151d2c;} blockquote{border-color:#2a3550;color:#9aa5bb;}'
    : '');
  return `<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<base target="_blank">
<style>${css}</style></head><body>${body}</body></html>`;
}

/**
 * 净化邮件正文
 * @param {object} msg  imap.parseMessage 的结果
 * @param {object} opt  { allowRemoteImages:boolean }
 * @returns {{ html:string, blockedImages:number, plainOnly:boolean }}
 */
function render(msg, { allowRemoteImages = false } = {}) {
  let blocked = 0;
  let raw = msg.html ? inlineCidImages(msg.html, msg.attachments) : '';

  if (!raw || !raw.trim()) {
    // 纯文本邮件：转义后包一层 <pre>，链接自动识别
    const text = escapeHtml(msg.text || '(无正文)')
      .replace(/(https?:\/\/[^\s<>"']+)/g, '<a href="$1" target="_blank" rel="noopener noreferrer nofollow">$1</a>');
    return { html: wrapDocument(`<div class="mo-plain">${text}</div>`), blockedImages: 0, plainOnly: true };
  }

  const clean = sanitizeHtml(raw, {
    allowedTags: ALLOWED_TAGS,
    allowedAttributes: ALLOWED_ATTRS,
    allowedSchemes: ALLOWED_SCHEMES,
    allowedSchemesByTag: { img: ['http', 'https', 'data', 'cid'] },
    allowProtocolRelative: false,
    disallowedTagsMode: 'discard',
    // 丢弃脚本/样式/表单等危险容器及其内容
    nonTextTags: ['script', 'style', 'textarea', 'option', 'noscript', 'iframe', 'object', 'embed', 'form'],
    transformTags: {
      a: (tagName, attribs) => ({
        tagName: 'a',
        attribs: {
          ...attribs,
          target: '_blank',
          rel: 'noopener noreferrer nofollow',
          href: attribs.href && /^(https?:|mailto:|tel:)/i.test(attribs.href) ? attribs.href : '#'
        }
      }),
      img: (tagName, attribs) => {
        const src = attribs.src || '';
        // 远程图片默认拦掉：邮件里的 1px 跟踪像素 / 外链图都能反推「你什么时候看了这封信」
        if (/^https?:/i.test(src) && !allowRemoteImages) {
          blocked++;
          return {
            tagName: 'img',
            attribs: {
              src: TRANSPARENT_GIF,
              alt: '远程图片已拦截',
              class: 'mo-blocked',
              'data-blocked-src': src,
              width: attribs.width || '160',
              height: attribs.height || '48'
            }
          };
        }
        if (!/^(https?:|data:)/i.test(src)) {
          return { tagName: 'img', attribs: { src: TRANSPARENT_GIF, alt: '[图片]', class: 'mo-blocked' } };
        }
        const { style } = attribs;
        return { tagName: 'img', attribs: style ? { ...attribs, style } : attribs };
      }
    }
  });

  return { html: wrapDocument(clean), blockedImages: blocked, plainOnly: false };
}

module.exports = { render };
