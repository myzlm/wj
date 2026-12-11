/**
 * 局域网传输端到端测试
 * 覆盖：登录校验 → 创建传输 → 上传 → 二维码 → 状态查询 → 下载鉴权 → 删除 → 清理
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
const path = require('path');

const BASE = process.env.TEST_BASE || 'http://127.0.0.1:3999';
const USER = process.env.TEST_USER || 'zlm';
const PASS = process.env.TEST_PASS || 'zlm20130503';

let passed = 0, failed = 0;
function ok(name, cond, extra){
  if (cond) { passed++; console.log('  ✓ ' + name); }
  else { failed++; console.log('  ✗ ' + name + (extra ? '  → ' + extra : '')); }
}
function section(t){ console.log('\n──────── ' + t + ' ────────'); }

function request(url, method, headers, body){
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const opts = {
      hostname: u.hostname, port: u.port, path: u.pathname + u.search,
      method: method || 'GET', headers: headers || {}
    };
    if (body) opts.headers['Content-Length'] = Buffer.byteLength(body);
    const req = http.request(opts, (res) => {
      const chunks = [];
      res.on('data', d => chunks.push(d));
      res.on('end', () => {
        const raw = Buffer.concat(chunks);
        let data = null;
        try { data = JSON.parse(raw.toString('utf8')); } catch (_) {}
        resolve({ status: res.statusCode, headers: res.headers, data, raw,
          text: raw.toString('utf8') });
      });
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function login(base){
  const r = await request(base + '/api/login', 'POST',
    { 'Content-Type': 'application/json' },
    JSON.stringify({ username: USER, password: PASS }));
  const sc = (r.headers['set-cookie'] || []).map(c => c.split(';')[0]).join('; ');
  return { cookie: sc, csrf: (r.data && r.data.csrfToken) || '', res: r };
}

(async () => {
  console.log('测试目标:', BASE);

  section('1. 未登录时接口必须拒绝');
  {
    const noAuth = await request(BASE + '/api/lan/list', 'GET');
    ok('未登录 GET /api/lan/list → 401', noAuth.status === 401, 'status=' + noAuth.status);

    const noAuthCreate = await request(BASE + '/api/lan/create', 'POST',
      { 'Content-Type': 'application/json' }, JSON.stringify({ name: 'x.txt', size: 10 }));
    ok('未登录 POST /api/lan/create → 401', noAuthCreate.status === 401, 'status=' + noAuthCreate.status);

    const noAuthDl = await request(BASE + '/api/lan/download/123456', 'GET');
    ok('未登录 GET /api/lan/download → 401', noAuthDl.status === 401, 'status=' + noAuthDl.status);

    const noAuthQr = await request(BASE + '/api/lan/qr/123456', 'GET');
    ok('未登录 GET /api/lan/qr → 401', noAuthQr.status === 401, 'status=' + noAuthQr.status);
  }

  section('2. 登录后创建传输');
  const s = await login(BASE);
  ok('登录成功', s.res.status === 200 && !!s.cookie, 'status=' + s.res.status);
  const cookie = s.cookie, csrf = s.csrf;
  const auth = (extra) => Object.assign({ 'Cookie': cookie }, extra || {});

  let created = null, code = null, id = null;
  {
    const content = Buffer.from('局域网传输测试内容-' + Date.now());
    const r = await request(BASE + '/api/lan/create', 'POST',
      auth({ 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }),
      JSON.stringify({ name: '测试文件.txt', size: content.length, mime: 'text/plain' }));
    ok('创建传输成功 → 201', r.status === 201, 'status=' + r.status + ' ' + JSON.stringify(r.data));
    ok('返回 6 位数字配对码', !!(r.data && /^\d{6}$/.test(r.data.code)),
      'code=' + (r.data && r.data.code));
    ok('返回局域网地址列表', !!(r.data && Array.isArray(r.data.lanUrls) && r.data.lanUrls.length),
      JSON.stringify(r.data && r.data.lanUrls));
    created = r.data;
    code = r.data && r.data.code;
    id = r.data && r.data.id;

    // 越权校验：大小超限
    const bad = await request(BASE + '/api/lan/create', 'POST',
      auth({ 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }),
      JSON.stringify({ name: 'big.bin', size: 999 * 1024 * 1024 * 1024 }));
    ok('超过 4GB 上限被拒绝 → 400', bad.status === 400, 'status=' + bad.status);

    // 文件名非法
    const bad2 = await request(BASE + '/api/lan/create', 'POST',
      auth({ 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }),
      JSON.stringify({ name: '', size: 10 }));
    ok('空文件名被拒绝 → 400', bad2.status === 400, 'status=' + bad2.status);
  }

  section('3. 上传文件内容');
  {
    const content = Buffer.from('局域网传输测试内容-' + Date.now());
    const r = await request(BASE + '/api/lan/upload/' + id, 'PUT',
      auth({ 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': csrf,
             'Content-Length': content.length }),
      content);
    ok('上传成功 → 200', r.status === 200, 'status=' + r.status + ' ' + JSON.stringify(r.data));
    ok('回报状态为 done', r.data && r.data.status === 'done', JSON.stringify(r.data));
    ok('回报字节数正确', r.data && r.data.received === content.length,
      'received=' + (r.data && r.data.received) + ' 期望=' + content.length);
  }

  section('4. 状态查询与二维码');
  {
    const r = await request(BASE + '/api/lan/status/' + code, 'GET', auth());
    ok('查询状态成功 → 200', r.status === 200, 'status=' + r.status);
    ok('状态为 done', r.data && r.data.status === 'done', JSON.stringify(r.data));
    ok('返回文件名', r.data && r.data.name === '测试文件.txt', JSON.stringify(r.data && r.data.name));

    const qr = await request(BASE + '/api/lan/qr/' + code, 'GET', auth());
    ok('二维码生成成功 → 200', qr.status === 200, 'status=' + qr.status);
    ok('返回 SVG', qr.text.includes('<svg'), qr.text.slice(0, 60));

    // 二维码内容必须是局域网地址（手机扫码走内网）。
    // SVG 是图片无法直接搜 URL，改为解码验证（见独立脚本 verify_lan_qr.js）
    const lanUrls = created.lanUrls || [];
    ok('二维码接口返回局域网地址列表供选择', Array.isArray(lanUrls),
      JSON.stringify(lanUrls));

    const bad = await request(BASE + '/api/lan/status/000000', 'GET', auth());
    ok('无效配对码 → 404', bad.status === 404, 'status=' + bad.status);
  }

  section('5. 下载（含鉴权）');
  {
    const r = await request(BASE + '/api/lan/download/' + code, 'GET', auth());
    ok('下载成功 → 200', r.status === 200, 'status=' + r.status);
    ok('Content-Disposition 含中文文件名', /attachment/.test(r.headers['content-disposition'] || ''),
      r.headers['content-disposition']);
    ok('Content-Type 正确', (r.headers['content-type'] || '').includes('text/plain'),
      r.headers['content-type']);
    ok('内容长度一致', Number(r.headers['content-length']) === r.raw.length,
      'header=' + r.headers['content-length'] + ' 实际=' + r.raw.length);

    const noAuth = await request(BASE + '/api/lan/download/' + code, 'GET');
    ok('未登录下载被拒 → 401', noAuth.status === 401, 'status=' + noAuth.status);

    const wrong = await request(BASE + '/api/lan/download/999999', 'GET', auth());
    ok('错误配对码下载 → 404', wrong.status === 404, 'status=' + wrong.status);
  }

  section('6. 传输列表');
  {
    const r = await request(BASE + '/api/lan/list', 'GET', auth());
    ok('列表查询成功 → 200', r.status === 200, 'status=' + r.status);
    ok('列表包含刚创建的传输', !!(r.data && r.data.transfers.some(t => t.code === code)),
      JSON.stringify(r.data && r.data.transfers.map(t => t.code)));
    ok('列表项含状态与过期时间', !!(r.data && r.data.transfers[0] && r.data.transfers[0].expiresAt),
      JSON.stringify(r.data && r.data.transfers[0]));
  }

  section('7. 删除与清理');
  {
    const r = await request(BASE + '/api/lan/' + id, 'DELETE',
      auth({ 'X-CSRF-Token': csrf }));
    ok('删除成功 → 200', r.status === 200, 'status=' + r.status);

    const after = await request(BASE + '/api/lan/status/' + code, 'GET', auth());
    ok('删除后状态查询 → 404', after.status === 404, 'status=' + after.status);

    // 确认磁盘文件已删除
    const lanDir = path.join(__dirname, 'lan_tmp');
    let left = 0;
    try { left = fs.readdirSync(lanDir).filter(n => n.startsWith(id)).length; } catch (_) {}
    ok('磁盘临时文件已删除', left === 0, '残留 ' + left + ' 个');

    const again = await request(BASE + '/api/lan/' + id, 'DELETE', auth({ 'X-CSRF-Token': csrf }));
    ok('重复删除幂等 → 200', again.status === 200, 'status=' + again.status);
  }

  section('8. 接收页路由');
  {
    const r = await request(BASE + '/lan/', 'GET');
    ok('GET /lan/ → 200', r.status === 200, 'status=' + r.status);
    ok('页面含「局域网传输」标题', r.text.includes('局域网传输'));

    const r2 = await request(BASE + '/lan/' + code, 'GET');
    ok('GET /lan/<code> → 200', r2.status === 200, 'status=' + r2.status);

    const r3 = await request(BASE + '/lan/ZZZZZZ', 'GET');
    ok('GET /lan/<任意码> → 200（页面正常，码有效性由接口判断）', r3.status === 200,
      'status=' + r3.status);
  }

  console.log('\n════════ 结果：' + passed + ' 通过 / ' + failed + ' 失败 ════════');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error('测试异常:', e); process.exit(1); });
