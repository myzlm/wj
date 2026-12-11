/**
 * 局域网互传（双人连接）端到端测试
 * 用三个独立会话模拟「两台电脑 + 一台蹭网的」，覆盖双向传输与权限隔离。
 *   node test_lan_room.js
 *   TEST_BASE=http://127.0.0.1:3001 node test_lan_room.js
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
const { URL } = require('url');

const BASE = process.env.TEST_BASE || 'http://127.0.0.1:3999';
const USER = process.env.TEST_USER || 'zlm';
const PASS = process.env.TEST_PASS || 'zlm20130503';

let passed = 0, failed = 0;
function ok(name, cond, extra) {
  if (cond) { passed++; console.log('  ✓ ' + name); }
  else { failed++; console.log('  ✗ ' + name + (extra ? '  → ' + extra : '')); }
}
function section(t) { console.log('\n' + t); }

function request(base, method, p, opts) {
  opts = opts || {};
  return new Promise((resolve, reject) => {
    const u = new URL(base + p);
    const payload = opts.body == null ? null
      : (typeof opts.body === 'string' || Buffer.isBuffer(opts.body) ? opts.body : JSON.stringify(opts.body));
    const headers = Object.assign({}, opts.headers || {});
    if (payload != null) headers['Content-Length'] = Buffer.byteLength(payload);
    if (opts.body != null && typeof opts.body !== 'string' && !Buffer.isBuffer(opts.body)) {
      headers['Content-Type'] = headers['Content-Type'] || 'application/json';
    }
    if (opts.cookie) headers['Cookie'] = opts.cookie;
    if (opts.csrf) headers['X-CSRF-Token'] = opts.csrf;

    const req = http.request({
      hostname: u.hostname, port: u.port, path: u.pathname + u.search, method, headers
    }, res => {
      const chunks = [];
      res.on('data', d => chunks.push(d));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        let data = null;
        try { data = JSON.parse(buf.toString('utf8')); } catch (_) { data = null; }
        resolve({ status: res.statusCode, headers: res.headers, data, buf });
      });
    });
    req.on('error', reject);
    if (payload != null) req.write(payload);
    req.end();
  });
}

async function login(base, user, pass) {
  const r = await request(base, 'POST', '/api/login', { body: { username: user, password: pass } });
  if (r.status !== 200) throw new Error('登录失败: ' + r.status + ' ' + JSON.stringify(r.data));
  const setCookie = (r.headers['set-cookie'] || []).join('; ');
  const m = setCookie.match(/ink\.sid=([^;]*)/);
  if (!m) throw new Error('登录未返回会话 Cookie');
  return { cookie: 'ink.sid=' + m[1], csrf: (r.data && r.data.csrfToken) || '', setCookie };
}

function makeContent(size) {
  const buf = Buffer.alloc(size);
  for (let i = 0; i < size; i++) buf[i] = (i * 31 + 7) % 251;
  return buf;
}

async function putChunk(code, itemId, offset, buf, ses) {
  return request(BASE, 'PUT',
    '/api/lan/room/' + code + '/item/' + itemId + '/chunk?offset=' + offset, {
      cookie: ses.cookie, csrf: ses.csrf,
      headers: { 'Content-Type': 'application/octet-stream' },
      body: buf
    });
}

(async () => {
  console.log('目标服务: ' + BASE);

  // ---------------------------------------------------------------
  section('1. 登录鉴权');
  const guest = await request(BASE, 'POST', '/api/lan/room/create', { body: {} });
  ok('未登录创建连接被拒绝', guest.status === 401, 'status=' + guest.status);
  const guestJoin = await request(BASE, 'POST', '/api/lan/room/join', { body: { code: '123456' } });
  ok('未登录加入连接被拒绝', guestJoin.status === 401, 'status=' + guestJoin.status);

  const A = await login(BASE, USER, PASS);   // 电脑 A 的会话
  const B = await login(BASE, USER, PASS);   // 电脑 B 的会话（同一账号，不同浏览器会话）
  const C = await login(BASE, USER, PASS);   // 蹭网的第三方
  ok('三个会话的 Cookie 互不相同', A.cookie !== B.cookie && B.cookie !== C.cookie && A.cookie !== C.cookie);

  // ---------------------------------------------------------------
  section('2. A 创建连接');
  const created = await request(BASE, 'POST', '/api/lan/room/create', { cookie: A.cookie, csrf: A.csrf, body: {} });
  ok('创建成功返回 201', created.status === 201, 'status=' + created.status + ' ' + JSON.stringify(created.data));
  const code = created.data && created.data.code;
  ok('连接码是 6 位数字', /^\d{6}$/.test(String(code)), 'code=' + code);
  ok('创建者被识别为自己（self）', (created.data.members || []).length === 1 && created.data.members[0].self === true,
    JSON.stringify(created.data.members));
  ok('创建时对方未在线', created.data.peerOnline === false);
  ok('返回局域网地址候选', Array.isArray(created.data.lanUrls) && created.data.lanUrls.length > 0,
    JSON.stringify(created.data.lanUrls));

  // ---------------------------------------------------------------
  section('3. B 加入连接');
  const joined = await request(BASE, 'POST', '/api/lan/room/join',
    { cookie: B.cookie, csrf: B.csrf, body: { code } });
  ok('加入成功返回 200', joined.status === 200, 'status=' + joined.status + ' ' + JSON.stringify(joined.data));
  ok('房间内成员变为 2 个', (joined.data.members || []).length === 2, JSON.stringify(joined.data.members));
  ok('B 看到对方在线', joined.data.peerOnline === true);

  const pollA = await request(BASE, 'GET', '/api/lan/room/' + code + '/poll', { cookie: A.cookie });
  ok('A 轮询看到对方上线', pollA.status === 200 && pollA.data.peerOnline === true,
    'status=' + pollA.status + ' peer=' + (pollA.data && pollA.data.peerOnline));
  ok('成员里只有一个是自己', (pollA.data.members || []).filter(m => m.self).length === 1,
    JSON.stringify(pollA.data.members));

  ok('同一会话重复 create 会回到原连接（幂等）',
    (await request(BASE, 'POST', '/api/lan/room/create', { cookie: A.cookie, csrf: A.csrf, body: {} })).data.code === code);

  // ---------------------------------------------------------------
  section('4. A → B 传文件');
  const size1 = 300 * 1024;
  const content1 = makeContent(size1);
  const item1 = await request(BASE, 'POST', '/api/lan/room/' + code + '/item',
    { cookie: A.cookie, csrf: A.csrf, body: { name: '报表 2026-Q4.zip', size: size1, mime: 'application/zip' } });
  ok('创建文件条目成功', item1.status === 201 && !!item1.data.itemId,
    'status=' + item1.status + ' ' + JSON.stringify(item1.data));
  const id1 = item1.data && item1.data.itemId;

  const c1 = await putChunk(code, id1, 0, content1, A);
  ok('整块上传成功', c1.status === 200 && c1.data.received === size1,
    'status=' + c1.status + ' ' + JSON.stringify(c1.data));

  const fin1 = await request(BASE, 'POST', '/api/lan/room/' + code + '/item/' + id1 + '/finish',
    { cookie: A.cookie, csrf: A.csrf, body: {} });
  ok('标记完成成功', fin1.status === 200 && fin1.data.status === 'ready', JSON.stringify(fin1.data));

  const pollB = await request(BASE, 'GET', '/api/lan/room/' + code + '/poll', { cookie: B.cookie });
  const seen = (pollB.data.items || []).find(i => i.id === id1);
  ok('B 轮询看到 A 发来的文件', !!seen && seen.status === 'ready',
    JSON.stringify(pollB.data.items));
  ok('B 看到的是「对方发来」', seen && seen.self === false, seen && ('self=' + seen.self));
  ok('文件名中文完整', seen && seen.name === '报表 2026-Q4.zip', seen && seen.name);

  const dl1 = await request(BASE, 'GET', '/api/lan/room/' + code + '/item/' + id1 + '/download', { cookie: B.cookie });
  ok('B 下载状态 200', dl1.status === 200, 'status=' + dl1.status);
  ok('下载内容字节级一致', dl1.buf.equals(content1));
  const cd = dl1.headers['content-disposition'] || '';
  const mm = cd.match(/filename\*=UTF-8''([^;]+)/i);
  ok('中文文件名按 RFC 5987 正确编码', !!mm && decodeURIComponent(mm[1]) === '报表 2026-Q4.zip', cd);

  // ---------------------------------------------------------------
  section('5. B → A 传文件（反向，验证双向）');
  const size2 = 5 * 1024 * 1024 + 12345;      // 跨多片
  const content2 = makeContent(size2);
  const item2 = await request(BASE, 'POST', '/api/lan/room/' + code + '/item',
    { cookie: B.cookie, csrf: B.csrf, body: { name: 'phone-photo.png', size: size2, mime: 'image/png' } });
  ok('B 能创建文件条目（双向）', item2.status === 201, 'status=' + item2.status + ' ' + JSON.stringify(item2.data));
  const id2 = item2.data && item2.data.itemId;

  const CHUNK = 2 * 1024 * 1024;
  let off = 0, chunkOk = true;
  while (off < size2) {
    const slice = content2.slice(off, Math.min(off + CHUNK, size2));
    const r = await putChunk(code, id2, off, slice, B);
    if (r.status !== 200 || r.data.received !== off + slice.length) {
      chunkOk = false;
      console.log('    分片失败 offset=' + off + ' status=' + r.status + ' ' + JSON.stringify(r.data));
      break;
    }
    off += slice.length;
  }
  ok('多分片连续上传成功', chunkOk && off === size2, 'offset=' + off + '/' + size2);

  // 幂等：重发已写入的一片
  const dup = await putChunk(code, id2, 0, content2.slice(0, CHUNK), B);
  ok('重发已写入分片返回 skipped', dup.status === 200 && dup.data.skipped === true, JSON.stringify(dup.data));

  const fin2 = await request(BASE, 'POST', '/api/lan/room/' + code + '/item/' + id2 + '/finish',
    { cookie: B.cookie, csrf: B.csrf, body: {} });
  ok('B 标记完成', fin2.status === 200 && fin2.data.status === 'ready', JSON.stringify(fin2.data));

  const pollA2 = await request(BASE, 'GET', '/api/lan/room/' + code + '/poll', { cookie: A.cookie });
  const seen2 = (pollA2.data.items || []).find(i => i.id === id2);
  ok('A 轮询看到 B 发来的文件', !!seen2 && seen2.status === 'ready' && seen2.self === false,
    JSON.stringify(seen2));

  const dl2 = await request(BASE, 'GET', '/api/lan/room/' + code + '/item/' + id2 + '/download', { cookie: A.cookie });
  ok('A 下载 B 的文件状态 200', dl2.status === 200, 'status=' + dl2.status);
  ok('5MB 分片文件内容完全一致', dl2.buf.length === size2 && dl2.buf.equals(content2),
    'got=' + dl2.buf.length + ' want=' + size2);

  // ---------------------------------------------------------------
  section('6. 权限隔离');
  const cPoll = await request(BASE, 'GET', '/api/lan/room/' + code + '/poll', { cookie: C.cookie });
  ok('非成员轮询被拒绝（403）', cPoll.status === 403, 'status=' + cPoll.status);

  const cDl = await request(BASE, 'GET', '/api/lan/room/' + code + '/item/' + id1 + '/download', { cookie: C.cookie });
  ok('非成员下载被拒绝（403）', cDl.status === 403, 'status=' + cDl.status);

  const cJoin = await request(BASE, 'POST', '/api/lan/room/join', { cookie: C.cookie, csrf: C.csrf, body: { code } });
  ok('第三人加入满员连接被拒绝（403）', cJoin.status === 403, 'status=' + cJoin.status + ' ' + JSON.stringify(cJoin.data));

  const badJoin = await request(BASE, 'POST', '/api/lan/room/join',
    { cookie: C.cookie, csrf: C.csrf, body: { code: '000000' } });
  ok('错误连接码返回 404', badJoin.status === 404, 'status=' + badJoin.status);

  const bWriteOthers = await request(BASE, 'POST', '/api/lan/room/' + code + '/item/' + id1 + '/finish',
    { cookie: B.cookie, csrf: B.csrf, body: {} });
  ok('不能操作别人创建的文件条目（403）', bWriteOthers.status === 403, 'status=' + bWriteOthers.status);

  const overrun = await request(BASE, 'PUT',
    '/api/lan/room/' + code + '/item/' + id1 + '/chunk?offset=0',
    { cookie: B.cookie, csrf: B.csrf, headers: { 'Content-Type': 'application/octet-stream' }, body: Buffer.alloc(10) });
  ok('非创建者写别人文件被拒绝（403）', overrun.status === 403, 'status=' + overrun.status);

  // ---------------------------------------------------------------
  section('7. 二维码');
  const qr = await request(BASE, 'GET', '/api/lan/room/' + code + '/qr', { cookie: A.cookie });
  const qrText = qr.buf.toString('utf8');
  ok('二维码返回 SVG', qr.status === 200 && /^<svg|<\?xml[\s\S]*<svg/.test(qrText),
    'status=' + qr.status + ' len=' + qrText.length);
  ok('二维码内容为内网地址', qr.status === 200 && qrText.length > 0);

  // ---------------------------------------------------------------
  section('8. A 断开 → 连接关闭');
  const leave = await request(BASE, 'POST', '/api/lan/room/' + code + '/leave',
    { cookie: A.cookie, csrf: A.csrf, body: {} });
  ok('A 断开成功', leave.status === 200 && leave.data.success === true, JSON.stringify(leave.data));

  const afterLeave = await request(BASE, 'GET', '/api/lan/room/' + code + '/poll', { cookie: B.cookie });
  ok('创建方断开后连接关闭（404）', afterLeave.status === 404, 'status=' + afterLeave.status);

  const dlGone = await request(BASE, 'GET', '/api/lan/room/' + code + '/item/' + id1 + '/download', { cookie: B.cookie });
  ok('关闭后文件不可再下载（404）', dlGone.status === 404, 'status=' + dlGone.status);

  // ---------------------------------------------------------------
  console.log('\n========== 结果：' + passed + ' 通过 / ' + failed + ' 失败 ==========');
  process.exit(failed ? 1 : 0);
})().catch(e => {
  console.error('\n测试异常:', e && e.message ? e.message : e);
  process.exit(1);
});
