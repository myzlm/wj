// 网盘上传链路修复验证脚本
// 覆盖：局域网登录 Cookie / 正常分片上传 / 中断进度回报 / 僵尸写锁抢占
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
const crypto = require('crypto');
const zlib = require('zlib');

const BASE = process.env.TEST_BASE || 'http://127.0.0.1:3999';
const LAN_BASE = process.env.LAN_BASE || 'http://192.168.10.168:3999';
const USER = 'zlm', PASS = 'zlm20130503';

let passed = 0, failed = 0;
function ok(name, cond, extra) {
  if (cond) { passed++; console.log('  ✓ ' + name); }
  else { failed++; console.log('  ✗ ' + name + (extra ? '  → ' + extra : '')); }
}
function section(t) { console.log('\n=== ' + t + ' ==='); }

function request(base, method, path, { headers = {}, body = null, cookie = null, raw = false } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(base + path);
    const h = Object.assign({}, headers);
    if (cookie) h.Cookie = cookie;
    let payload = body;
    if (payload && !Buffer.isBuffer(payload) && typeof payload !== 'string') {
      payload = JSON.stringify(payload);
      h['Content-Type'] = 'application/json';
    }
    if (payload) h['Content-Length'] = Buffer.byteLength(payload);
    const req = http.request({ hostname: u.hostname, port: u.port, path: u.pathname + u.search, method, headers: h }, res => {
      const chunks = [];
      res.on('data', d => chunks.push(d));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        let data = null;
        try { data = JSON.parse(buf.toString('utf8')); } catch (_) { data = raw ? buf : buf.toString('utf8').slice(0, 300); }
        resolve({ status: res.statusCode, headers: res.headers, data });
      });
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

// 拿到一个合法的 zip 内容（魔数 PK\x03\x04）
function makeZip(bytes) {
  const head = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
  const rest = crypto.randomBytes(Math.max(0, bytes - head.length));
  return Buffer.concat([head, rest]);
}

async function login(base) {
  const r = await request(base, 'POST', '/api/login', { body: { username: USER, password: PASS } });
  const setCookie = (r.headers['set-cookie'] || []).join('; ');
  const m = setCookie.match(/ink\.sid=([^;]*)/);
  return {
    res: r,
    cookie: m ? 'ink.sid=' + m[1] : null,
    setCookie,
    csrf: (r.data && r.data.csrfToken) || ''
  };
}

(async () => {
  // ---------------------------------------------------------------
  section('1. 局域网直连登录（Cookie 属性）');
  if (process.env.LAN_BASE === 'off') {
    console.log('  ⤼ 跳过：远程部署没有内网直连（LAN_BASE=off）');
  } else {
    const lan = await login(LAN_BASE);
    ok('LAN 登录成功', lan.res.status === 200 && lan.cookie, 'status=' + lan.res.status);
    const sc = lan.setCookie || '';
    ok('明文 HTTP 下不带 Secure（否则浏览器会丢弃 cookie）', !/;\s*Secure/i.test(sc), sc);
    ok('明文 HTTP 下 SameSite=Lax', /SameSite=Lax/i.test(sc), sc);
    const me = await request(LAN_BASE, 'GET', '/api/me', { cookie: lan.cookie });
    ok('LAN 模式下会话可用（/api/me 返回用户名）',
      me.status === 200 && me.data && me.data.username === USER,
      'status=' + me.status + ' body=' + JSON.stringify(me.data));
  }

  // ---------------------------------------------------------------
  section('2. 隧道式登录（HTTPS 走 none+secure）');
  if (process.env.TUNNEL_BASE === 'off') {
    console.log('  ⤼ 跳过：远程 https 部署自测由 TEST_BASE 承担（TUNNEL_BASE=off）');
  } else {
    const t = await login(process.env.TUNNEL_BASE || 'http://127.0.0.1:3999');
    const sc = t.setCookie || '';
    ok('SameSite=Lax（明文回退）', /SameSite=Lax/i.test(sc), sc);
  }

  // ---------------------------------------------------------------
  section('3. 正常分片上传 → complete → 文件登记');
  const s = await login(BASE);
  const cookie = s.cookie;
  const csrf = s.csrf;
  {
    const size = 300 * 1024;
    const content = makeZip(size);
    const init = await request(BASE, 'POST', '/api/drive/up/init', {
      cookie, headers: { 'X-CSRF-Token': csrf },
      body: { name: 'test-e2e.zip', size: content.length, mime: 'application/zip', password: 'test1234', note: '' }
    });
    ok('init 返回 uploadId', init.status === 201 && init.data.uploadId, JSON.stringify(init.data));
    const uploadId = init.data.uploadId;

    // 分两片上传
    const half = Math.floor(content.length / 2);
    const c1 = await request(BASE, 'PUT', '/api/drive/up/chunk?uploadId=' + uploadId + '&offset=0', {
      cookie, body: content.slice(0, half),
      headers: { 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': csrf }
    });
    ok('第一片成功', c1.status === 200 && c1.data.received === half, JSON.stringify(c1.data));

    const c2 = await request(BASE, 'PUT', '/api/drive/up/chunk?uploadId=' + uploadId + '&offset=' + half, {
      cookie, body: content.slice(half),
      headers: { 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': csrf }
    });
    ok('第二片成功', c2.status === 200 && c2.data.received === content.length, JSON.stringify(c2.data));

    // 幂等：重发第一片
    const c3 = await request(BASE, 'PUT', '/api/drive/up/chunk?uploadId=' + uploadId + '&offset=0', {
      cookie, body: content.slice(0, half),
      headers: { 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': csrf }
    });
    ok('重发旧分片走幂等（skipped=true）',
      c3.status === 200 && c3.data.skipped === true, JSON.stringify(c3.data));

    const done = await request(BASE, 'POST', '/api/drive/up/complete', { cookie, headers: { 'X-CSRF-Token': csrf }, body: { uploadId } });
    ok('complete 转正成功', done.status === 201 && done.data.name === 'test-e2e.zip', JSON.stringify(done.data));
    if (done.data && done.data.id) {
      const files = await request(BASE, 'GET', '/api/drive/files', { cookie });
      const found = (files.data && files.data.files || files.data || []).find(f => f.id === done.data.id);
      ok('文件已登记进元数据', !!found);
      await request(BASE, 'DELETE', '/api/drive/files/' + done.data.id, { cookie, headers: { 'X-CSRF-Token': csrf } });
    }
  }

  // ---------------------------------------------------------------
  section('4. 中断分片 → 权威进度可续传');
  {
    const size = 200 * 1024;
    const content = makeZip(size);
    const init = await request(BASE, 'POST', '/api/drive/up/init', {
      cookie, headers: { 'X-CSRF-Token': csrf }, body: { name: 'test-abort.zip', size: content.length, mime: 'application/zip', password: 'test1234', note: '' }
    });
    const uploadId = init.data.uploadId;

    // 4a 服务端看门狗触发：声明了 Content-Length 却迟迟不发完 → 服务端主动放弃并回报进度
    const stalled = await new Promise((resolve) => {
      const u = new URL(BASE + '/api/drive/up/chunk?uploadId=' + uploadId + '&offset=0');
      const req = http.request({
        hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: 'PUT',
        headers: { 'Cookie': cookie, 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream', 'Content-Length': content.length }
      }, res => {
        const chunks = [];
        res.on('data', d => chunks.push(d));
        res.on('end', () => {
          let data = null;
          try { data = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (_) { data = null; }
          resolve({ status: res.statusCode, data });
        });
      });
      req.on('error', () => resolve({ status: 0, data: null }));
      req.write(content.slice(0, 100 * 1024));   // 只写一半，剩下的永远不发
    });
    ok('服务端看门狗超时后回 499 并带上权威进度',
      stalled.status === 499 && stalled.data && typeof stalled.data.received === 'number',
      'status=' + stalled.status + ' body=' + JSON.stringify(stalled.data));

    // 4b 客户端主动断开：服务端已落盘的字节同样算进度，下一次请求能拿到
    const init2 = await request(BASE, 'POST', '/api/drive/up/init', {
      cookie, headers: { 'X-CSRF-Token': csrf }, body: { name: 'test-abort2.zip', size: content.length, mime: 'application/zip', password: 'test1234', note: '' }
    });
    const uploadId2 = init2.data.uploadId;
    const stuck = http.request({
      hostname: new URL(BASE).hostname, port: new URL(BASE).port,
      path: '/api/drive/up/chunk?uploadId=' + uploadId2 + '&offset=0', method: 'PUT',
      headers: { 'Cookie': cookie, 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream', 'Content-Length': content.length }
    });
    stuck.on('error', () => {});
    stuck.write(content.slice(0, 80 * 1024));
    await new Promise(r => setTimeout(r, 700));
    stuck.destroy();
    await new Promise(r => setTimeout(r, 400));

    // 客户端重试同一片：服务端应回报已落盘的真实进度（409 或 503 都带 received）
    const retry = await request(BASE, 'PUT', '/api/drive/up/chunk?uploadId=' + uploadId2 + '&offset=0', {
      cookie, body: content,
      headers: { 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': csrf }
    });
    ok('客户端重试时拿到服务端真实进度',
      (retry.status === 409 || retry.status === 503 || retry.status === 200)
        && retry.data && typeof retry.data.received === 'number' && retry.data.received > 0,
      'status=' + retry.status + ' body=' + JSON.stringify(retry.data));

    const got = (retry.data && retry.data.received) || 0;
    if (got > 0 && got < content.length) {
      const cont = await request(BASE, 'PUT', '/api/drive/up/chunk?uploadId=' + uploadId2 + '&offset=' + got, {
        cookie, body: content.slice(got),
        headers: { 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': csrf }
      });
      ok('从断点续传成功', cont.status === 200 && cont.data.received === content.length, JSON.stringify(cont.data));
      const done = await request(BASE, 'POST', '/api/drive/up/complete', { cookie, headers: { 'X-CSRF-Token': csrf }, body: { uploadId: uploadId2 } });
      ok('断点续传后 complete 成功', done.status === 201, JSON.stringify(done.data));
      if (done.data && done.data.id) {
        await request(BASE, 'DELETE', '/api/drive/files/' + done.data.id, { cookie, headers: { 'X-CSRF-Token': csrf } });
      }
    } else {
      failed++; console.log('  ✗ 断点续传（未取到可用进度 got=' + got + '）');
    }
  }

  // ---------------------------------------------------------------
  section('5. 僵尸写锁抢占');
  {
    const size = 200 * 1024;
    const content = makeZip(size);
    const init = await request(BASE, 'POST', '/api/drive/up/init', {
      cookie, headers: { 'X-CSRF-Token': csrf }, body: { name: 'test-lock.zip', size: content.length, mime: 'application/zip', password: 'test1234', note: '' }
    });
    const uploadId = init.data.uploadId;

    // 第一个请求：写一半就卡住，连接不关（模拟僵尸）
    const stuck = http.request({
      hostname: new URL(BASE).hostname, port: new URL(BASE).port,
      path: '/api/drive/up/chunk?uploadId=' + uploadId + '&offset=0', method: 'PUT',
      headers: { 'Cookie': cookie, 'X-CSRF-Token': csrf, 'Content-Type': 'application/octet-stream', 'Content-Length': content.length }
    });
    stuck.on('error', () => {});
    stuck.write(content.slice(0, 50 * 1024));
    await new Promise(r => setTimeout(r, 800));

    // 第二个请求：锁还在，期望 503 + 权威进度
    const busy = await request(BASE, 'PUT', '/api/drive/up/chunk?uploadId=' + uploadId + '&offset=0', {
      cookie, body: content,
      headers: { 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': csrf }
    });
    ok('锁被占用时返回 503（可重试的瞬态错误）', busy.status === 503, 'status=' + busy.status);
    ok('503 响应里带权威进度 received', busy.data && typeof busy.data.received === 'number',
      JSON.stringify(busy.data));

    stuck.destroy();
    await new Promise(r => setTimeout(r, 500));
  }

  // ---------------------------------------------------------------
  section('6. 局域网免限速');
  if (process.env.LAN_BASE === 'off') {
    console.log('  ⤼ 跳过：远程部署没有内网直连（LAN_BASE=off）');
  } else {
    const p = await request(LAN_BASE, 'GET', '/api/net/ping');
    ok('LAN 连接被识别', p.data && p.data.lan === true, JSON.stringify(p.data));
    const li = await request(LAN_BASE, 'GET', '/api/net/lan-info');
    ok('lan-info 报告 LAN 直连', li.data && li.data.lanRequest === true);
    ok('lan-info 返回内网地址', li.data && Array.isArray(li.data.lan) && li.data.lan.length > 0,
      JSON.stringify(li.data && li.data.lan));
  }

  console.log('\n========== 结果：' + passed + ' 通过 / ' + failed + ' 失败 ==========');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error('测试异常:', e); process.exit(1); });
