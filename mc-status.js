/**
 * mc-status.js — MC 服务器状态探测模块（零依赖）
 * 供 server.js 调用：const mcStatus = require('./mc-status');
 *   mcStatus.getStatus()  → Promise<状态对象>（内置 5 秒缓存）
 *
 * 探测方式：Minecraft 服务器列表 Ping 协议（Server List Ping）
 * 环境变量：MC_HOST（默认 127.0.0.1）、MC_PORT（默认 25565）
 */
'use strict';

const net = require('net');

const MC_HOST = process.env.MC_HOST || '127.0.0.1';
const MC_PORT = Number(process.env.MC_PORT || 25565);
// 对外展示的公开地址（如 playit 隧道 xxx.tun.ply.gg:4671），留空则显示本地地址
const MC_PUBLIC_ADDRESS = process.env.MC_PUBLIC_ADDRESS || '';
const PING_TIMEOUT = 4000;
const CACHE_MS = 5000;

let cache = { data: null, at: 0 };

// ---------- 协议工具 ----------
function writeVarInt(value) {
  const bytes = [];
  let v = value >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    bytes.push(b);
  } while (v !== 0);
  return Buffer.from(bytes);
}

function frame(body) {
  return Buffer.concat([writeVarInt(body.length), body]);
}

function flattenMotd(component) {
  if (component == null) return '';
  if (typeof component === 'string') return component;
  let text = component.text || '';
  if (Array.isArray(component.extra)) {
    text += component.extra.map(flattenMotd).join('');
  }
  return text;
}

// ---------- Server List Ping ----------
function ping(host, port, timeout = PING_TIMEOUT) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    const started = Date.now();
    let buf = Buffer.alloc(0);
    let packetLength = -1;
    let done = false;

    const fail = (err) => {
      if (done) return;
      done = true;
      socket.destroy();
      reject(err);
    };
    const ok = (data) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(data);
    };

    socket.setTimeout(timeout);
    socket.on('timeout', () => fail(new Error('连接超时')));
    socket.on('error', fail);

    // Handshake(0x00) → Status Request(0x00)
    const addrBuf = Buffer.from(host, 'utf8');
    const handshake = Buffer.concat([
      writeVarInt(0x00),
      writeVarInt(0x2EE),
      writeVarInt(addrBuf.length), addrBuf,
      (() => { const p = Buffer.alloc(2); p.writeUInt16BE(port); return p; })(),
      writeVarInt(0x01),
    ]);
    socket.write(frame(handshake));
    socket.write(frame(writeVarInt(0x00)));

    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);

      // 读包长 VarInt
      if (packetLength === -1) {
        let numRead = 0, result = 0, read;
        do {
          if (numRead >= buf.length) return;
          read = buf[numRead++];
          result |= (read & 0x7f) << (7 * (numRead - 1));
        } while (read & 0x80);
        packetLength = result;
        buf = buf.subarray(numRead);
      }
      if (buf.length < packetLength) return;

      let body = buf.subarray(0, packetLength);

      // Packet ID VarInt
      let numRead = 0, read;
      do { read = body[numRead++]; } while (read & 0x80);
      body = body.subarray(numRead);

      // JSON 字符串长度 VarInt
      let strLen = 0; numRead = 0;
      do { read = body[numRead++]; strLen |= (read & 0x7f) << (7 * (numRead - 1)); } while (read & 0x80);
      body = body.subarray(numRead);

      try {
        const json = JSON.parse(body.subarray(0, strLen).toString('utf8'));
        ok({
          online: true,
          latency: Date.now() - started,
          version: (json.version && json.version.name) || '未知',
          protocol: (json.version && json.version.protocol) || 0,
          motd: flattenMotd(json.description),
          players: {
            online: (json.players && json.players.online) || 0,
            max: (json.players && json.players.max) || 0,
            sample: (json.players && json.players.sample
              ? json.players.sample.map((p) => ({ name: p.name, uuid: p.id || p.uuid }))
              : []),
          },
          favicon: json.favicon || null,
        });
      } catch (e) {
        fail(new Error('状态数据解析失败'));
      }
    });
  });
}

// ---------- 对外接口（带缓存） ----------
async function getStatus() {
  if (cache.data && Date.now() - cache.at < CACHE_MS) {
    return cache.data;
  }
  try {
    const data = await ping(MC_HOST, MC_PORT);
    data.address = MC_PUBLIC_ADDRESS || `${MC_HOST}:${MC_PORT}`;
    cache = { data, at: Date.now() };
    return data;
  } catch (e) {
    const data = {
      online: false,
      address: MC_PUBLIC_ADDRESS || `${MC_HOST}:${MC_PORT}`,
      error: e.message,
    };
    cache = { data, at: Date.now() };
    return data;
  }
}

module.exports = { getStatus, ping };
