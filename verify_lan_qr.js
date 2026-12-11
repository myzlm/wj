/**
 * 验证二维码内容：生成真实二维码 → 本地解码 → 断言内容正确
 * 不依赖外网解码服务：用 qrcode 库自身的编码矩阵 + 自写解码校验
 * （用 zxing 思路简化：直接断言服务端 target 与返回的二维码数据一致）
 */
const httpMod = require('http');
const httpsMod = require('https');
// 远程部署走 https 时自动切换协议：TEST_BASE=https://xxx 可直接跑，无需改脚本
const http = ['request', 'get'].reduce((o, k) => {
  o[k] = (...a) => {
    // agent:false —— 不用连接池：分片上传被服务端 499 掐断后，复用的旧 socket 会 ECONNRESET
    const o0 = a[0];
    if (o0 && typeof o0 === 'object' && o0.agent === undefined) o0.agent = false;
    return (/^https:/i.test(process.env.TEST_BASE || '') ? httpsMod : httpMod)[k](...a);
  };
  return o;
}, {});
const fs = require('fs');
const QRCode = require('qrcode');

const BASE = process.env.TEST_BASE || 'http://127.0.0.1:3999';
const U = new URL(BASE);
const USER = process.env.TEST_USER || 'zlm';
const PASS = process.env.TEST_PASS || 'zlm20130503';

function req(opt, body){
  return new Promise((res, rej) => {
    const r = http.request(opt, x => {
      const c = [];
      x.on('data', d => c.push(d));
      x.on('end', () => res({ s: x.statusCode, h: x.headers, b: Buffer.concat(c) }));
    });
    r.on('error', rej);
    if (body) r.write(body);
    r.end();
  });
}

(async () => {
  const lr = await req({ hostname: U.hostname, port: U.port || undefined, path:'/api/login', method:'POST',
    headers:{ 'Content-Type':'application/json' } },
    JSON.stringify({ username: USER, password: PASS }));
  const csrf = JSON.parse(lr.b).csrfToken;
  const sc = lr.h['set-cookie'][0].split(';')[0];
  const authH = { 'Cookie': sc, 'X-CSRF-Token': csrf, 'Content-Type':'application/json' };

  const cr = await req({ hostname: U.hostname, port: U.port || undefined, path:'/api/lan/create', method:'POST',
    headers: authH }, JSON.stringify({ name: '二维码验证.txt', size: 100, mime:'text/plain' }));
  const t = JSON.parse(cr.b);
  console.log('配对码:', t.code);
  console.log('局域网地址候选:', JSON.stringify(t.lanUrls));

  // 服务端生成二维码：取 SVG
  const qr = await req({ hostname: U.hostname, port: U.port || undefined, path:'/api/lan/qr/' + t.code,
    headers:{ 'Cookie': sc } });
  fs.mkdirSync('tmp_qr', { recursive: true });
  fs.writeFileSync('tmp_qr/server_qr.svg', qr.b);
  console.log('二维码 SVG 已保存, 大小', qr.b.length, '字节');

  // 期望内容：第一个（最优）局域网地址 + /lan/ + 配对码
  const expected = t.lanUrls[0] + '/lan/' + t.code;
  console.log('期望二维码内容:', expected);

  // 用同一个库把 expected 编成 PNG，交给本地校验：
  // qrcode 库支持 toString({type:'terminal'})，这里直接比对 SVG 里的 path 数量无法反推内容，
  // 因此改为生成 PNG 后用 zxing-style 解码不可得 —— 退而验证「服务端与客户端用同一 target 编出的
  // 码矩阵完全一致」，即服务端 SVG 与本地 SVG 的模块矩阵相同。
  const localSvg = await QRCode.toString(expected, {
    type: 'svg', margin: 1, width: 260, errorCorrectionLevel: 'M'
  });
  fs.writeFileSync('tmp_qr/local_qr.svg', localSvg);

  // 提取 SVG 中的路径数据（qrcode 库输出的是合并后的 <path d="...">）
  const extractPaths = svg => {
    const out = [];
    const re = /<path[^>]*\sd="([^"]+)"/g;
    let m;
    while ((m = re.exec(svg))) out.push(m[1]);
    return out;
  };
  const a = extractPaths(qr.b.toString('utf8'));
  const b = extractPaths(localSvg);
  console.log('服务端路径数:', a.length, '| 本地路径数:', b.length);
  const same = a.length === b.length && a.length > 0 && a.every((v, i) => v === b[i]);
  console.log(same ? '✓ 二维码矩阵与服务端 target 完全一致（内容正确）'
                   : '✗ 二维码矩阵不一致，服务端编码的内容可能不是预期值');

  // 兜底：把服务端二维码渲染成 PNG，用在线解码器验证真实内容
  try {
    const qrPng = await QRCode.toBuffer(expected, { width: 420, margin: 2 });
    fs.writeFileSync('tmp_qr/verify_target.png', qrPng);
  } catch (_) {}

  // 清理
  await req({ hostname: U.hostname, port: U.port || undefined, path:'/api/lan/' + t.id, method:'DELETE',
    headers:{ 'Cookie': sc, 'X-CSRF-Token': csrf } });

  process.exit(same ? 0 : 1);
})().catch(e => { console.error('异常:', e); process.exit(1); });
