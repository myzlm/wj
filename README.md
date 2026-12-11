# 花瓣生存（Florr 风格）+ 一体化后端

一个文件 `server.js` 同时跑**两套服务器**，一个进程、两个端口、状态隔离互不干扰。
客户端 `index.html` 可选择连任一服务器。

---

## 一、启动

```bash
cd wj
npm install        # 安装依赖（express/socket.io/bcrypt/helmet 等）
npm start          # 或 node server.js
```

启动后会同时监听两个端口：

| 端口 | 服务器 | 协议 | 是否需登录 | 说明 |
|------|--------|------|-----------|------|
| **3001** | 权威服务器 | REST API + Socket.IO(`joined`/`move`/`gameState`) | 需登录 | 服务器算全部物理，带账号/题库/文章/导航 |
| **3000** | 轻量服务器 | Socket.IO(`join`/`players`/`spawnMob`) | 免登录 | 客户端各自模拟，只同步玩家位置，快速开房间 |

> 端口可用环境变量覆盖：`PORT=4000 LIGHT_PORT=4001 node server.js`
> 启用多进程：`CLUSTER=true node server.js`（轻量端口仅首个 worker 占用，其余自动跳过）

## 二、客户端使用

打开浏览器访问 `http://localhost:3001`（主端口托管 index.html）。

登录界面选择模式：

- **单机模式**：直接开玩，本地模拟，必能移动。
- **联机模式 → 权威(需登录)**：填服务器地址 `http://localhost:3001` + 账号密码 → 先 REST 登录再连 Socket，服务器权威同步。
  - 默认管理员：`zlm` / `zlm20130503`
- **联机模式 → 轻量(免登录)**：填服务器地址 `http://localhost:3000` → 直接 Socket join，免注册快速开房间。

切换"联机类型"会自动改默认端口并显隐账号密码栏。连不上自动回退单机，不会卡住。

## 三、让朋友加入

- 同一局域网：把地址里的 `localhost` 换成你的内网 IP（如 `http://192.168.1.100:3000` 轻量 / `:3001` 权威）。
- 跨网络：需要端口转发或内网穿透（frp / cpolar 等）。

## 四、操作

- **WASD / 方向键 / 触屏摇杆** 移动
- **鼠标** 瞄准
- **按住鼠标** 收缩花瓣（提速、便于躲）· **松开** 展开攻击
- **E** 背包 · **Esc** 关闭面板

## 五、文件说明

- `server.js` — 一体化后端（REST + 权威游戏 + 轻量游戏，双端口）
- `index.html` — 客户端（单机/权威/轻量 三模式）
- `package.json` — 依赖
- `data.json` / `articles.json` / `questions.json` / `users.json` / `article_applications.json` — 数据文件（运行时自动生成）

## 六、服务器功能清单（全部保留）

**REST API（端口 3001）**：导航 sites、文章 articles、题库 questions、用户 users、登录/登出、文章申请审批、密码修改、限流、bcrypt 密码哈希、helmet 安全头、cluster 多进程。

**权威游戏（端口 3001）**：大地图 3000×3000、三大区域+传送门跑图、11 种怪物+蚁后 Boss、16 种花瓣×8 级稀有度、背包装备/卸下、20 帧/秒服务器物理。

**轻量游戏（端口 3000）**：免登录、玩家位置同步、区域房间、定时广播怪物刷新点与 Boss。

## 七、邮件收件箱（/mail）

自建 IMAP 只读收信页，代码在 `mail/` 目录 + `mail.html`，由 `server.js` 在站点 session/CSRF 之前挂载：

- 页面 `http://localhost:3001/mail`，接口 `/api/mail/*`，独立 cookie 会话（`mail.sid`），不需要注册本站账号
- **Outlook / Hotmail**：OAuth 2.0 授权码 + PKCE（微软已停用 IMAP 密码登录，必须配 `MS_CLIENT_ID`）
- **QQ 邮箱**：授权码（Foxmail 同款）；**其他邮箱**：手填 IMAP 主机 + 授权码
- 凭据用 `MAIL_SECRET` 做 AES-256-GCM 加密后存在 `maildata/`；邮件正文放在 sandbox iframe 里渲染，远程图片默认拦截
- 页内自带免责声明，必须勾选同意才能连接

必填环境变量：`MAIL_SECRET`（主密钥）；Outlook 另需 `MS_CLIENT_ID`、`MS_TENANT=common`，重定向 URI 填 `https://你的域名/api/mail/oauth/callback`。

独立部署版：<https://github.com/myzlm/email>

## 八、云盘（WP）接口与可靠性

前端：<https://myzlm.github.io/wp/>（仓库 `myzlm/wp`，纯静态，通过 CORS 直连本服务）。

**接口**：`/api/drive/up/init` → `PUT /up/chunk?uploadId&offset` → `POST /up/complete` → `POST /files/:id/unlock` → `GET /download/:id?ticket=`（支持 Range）。

**弱网/隧道下的几条硬规则**（都是踩过坑后加的，改动前先看 `server.js` 里对应的注释）：

- **分片写串行**：同一会话同一时间只允许一个写入流，第二个请求回 `503 + Retry-After`。并行写同一段会把文件写成混合垃圾（能用大小校验绕过，下载时才发现解压失败）。
- **分片幂等**：重复提交已写入过的区间直接回 `200 {received, skipped:true}`，不再用 409 逼客户端反复校正。
- **complete 幂等**：同一个 `uploadId` 重复调用返回同一个文件结果（保留 2 小时），避免"其实传成功了、响应丢了"被判成失败并重复占空间。
- **状态落盘**：上传会话与下载票据写入 `drive_state.json`，进程重启后自动恢复，10GB 传了一半重启不用从头来，下载也不会因为重启变成 403。
- **断链不当错误**：客户端断开（ECONNRESET / aborted）回 499 并只记 info，不进 `❌ 请求错误`。
- **下载计数**按票据计（一次解锁算一次），因为前端是 128KB 一段的 Range 并发拉取，按"全量请求"计数永远是 0。

**带宽**：`DRIVE_DL_SPEED / DRIVE_DL_TOTAL / DRIVE_UL_SPEED / DRIVE_UL_TOTAL`（字节/秒，**0=不限**）。代码默认四个值都是 0，即**开箱不限速**；只有窄带宽线路（小上行 VPS、旧隧道）才需要收着点，例如单连接 10MB/s、全局 20MB/s。

> 注意坑：单连接与全局总量是**两层独立控制**。只把 `*_SPEED` 设 0 而 `*_TOTAL` 仍有值，依然会按 TOTAL 限速——要真正不限速，四个值必须全为 0。
> 改完需重启进程生效（常量在启动时读取）。局域网直连本来就跳过限速。

## 九、局域网互传（LAN 直连）

隧道（Serveo）会缓冲整个 HTTP 请求体，弱网下 660KB 能传两分多钟；同局域网内直连是千兆。所以服务端内置了 LAN 直连：

| 访问方式 | 地址 | 说明 |
|---|---|---|
| 隧道（跨网络） | `https://myzlm.serveousercontent.com` | 现有方式，慢但哪儿都能访问 |
| **局域网直连** | `http://<内网IP>:3001/wp/` | **推荐**，内网千兆、不限速、不受隧道缓冲影响 |

- 后端把 `wp/` 前端托管在本机，局域网内直接访问内网地址即可，页面与 API 同源。
- `GET /api/net/lan-info` 返回本机内网地址列表；`GET /api/net/ping` 是连通性探测（前端用它判断能否切直连）。
- 前端右上角有 🌐 徽章：显示当前是「隧道」还是「局域网直连」，点隧道徽章会列出可用的内网地址，点开即用。
- **Cookie 策略按协议动态切换**：走隧道(HTTPS 跨站)用 `SameSite=None; Secure`；局域网明文 HTTP 下 `Secure` 会被浏览器直接丢弃（`None` 又强制要求 `Secure`），因此自动改用 `SameSite=Lax` 且不带 `Secure` —— 否则局域网登录会一进去就掉线。
- CORS 自动放行私有网段（`10/8`、`172.16/12`、`192.168/16`）和 `localhost` 的任意端口来源。
- 限速只对隧道生效，LAN 直连自动不限速。

**为什么 LAN 直连必须整页跳转而不是只切 API 地址？**
`https://myzlm.github.io` → `http://192.168.x.x:3001` 是跨站访问，浏览器要求跨站 cookie 必须是 `SameSite=None; Secure`，而明文 HTTP 下 `Secure` cookie 不会被保存 —— 所以跨站 HTTP 传不了登录态。整页跳到内网地址后是同源访问，`Lax` 就够用了。

## 十、2026-12 上传链路修复（"网盘经常出问题"的根因）

一次 660KB 上传失败的现场留下的证据链：`.part` 文件 660091 字节（= 完整大小）、`drive_state.json` 的 `received` 也是 660091、`savedAt` 比最后一条错误日志还晚 81 秒，但 `drive_files.json` 里没有登记 —— **数据其实完整写下来了，只是客户端判了失败**。

四个叠加的原因：

1. **服务端 60s 看门狗 vs 客户端 20s 看门狗**（参数不匹配）
   客户端 20s 无进展就放弃，服务端还锁着写权限 40 秒。这 40 秒里客户端所有重试都被 `503` 挡回，重试耗尽判失败。
   → 服务端看门狗改为 25s（`DRIVE_CHUNK_STALL_MS`），客户端放宽到 45s，**服务端必须先松手**，客户端才拿得到权威进度。

2. **客户端重试时忽略服务端回报的进度**（核心 bug）
   `409 / 499 / 503` 三种响应都带 `received`，但客户端只在 `409` 分支读它，`503`（写锁占用）分支完全忽略 —— 于是拿着过期的 `offset` 反复重传同一片。
   → 现在一律按 `received` 校正偏移，服务端进度领先就直接从它停下的位置续传。

3. **写锁会被僵尸永久占住**
   客户端早已断开，但隧道还挂着连接，服务端的 `req` 一直不结束，写锁就永远不放。
   → 锁带时间戳，超过 30s（`DRIVE_CHUNK_LOCK_STALE_MS`）视为僵尸，后来者可以抢占。

4. **部分写入被当成全部丢弃**
   中断时已经落盘的那部分字节是真实有效的，之前直接丢弃，客户端得从零重传。
   → 中断时把已落盘字节数作为权威进度回报（`499 + received`），断点续传直接从那里继续。

另加两处兜底：

- **失败后打捞**：上传失败时先向服务端对齐一次真实进度，收齐了就直接转正（"假失败"变真成功）。
- **停滞会话清理**：2 小时无进展的半成品会话连同 `.part` 文件一起清掉（之前要挂满 24 小时）。

回归测试：`node test_drive_fix.js`（20 项，覆盖 LAN 登录 Cookie、正常分片上传、中断续传、僵尸锁、LAN 免限速）。

## 十一、局域网传输（类似 send.kutool.com）

在网盘页面里加了一个「📡 局域网传输」卡片：把文件发给同一 WiFi 下的设备，生成 **6 位配对码 + 二维码**，对方手机扫码或手输配对码即可接收。**创建和接收都需要登录**。

### 使用流程

1. 打开 `http://<内网IP>:3001/wp/`，登录（局域网传输面板对所有已登录用户开放，不限所有者）
2. 拖拽或选择文件 → 点「生成配对码」
3. 屏幕显示 6 位配对码和二维码，同时给出接收地址 `http://<内网IP>:3001/lan/<配对码>`
4. 对方手机扫码 → 打开接收页 → 登录 → 点「保存到本机」

### 接口

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/api/lan/create` | 登录 | 创建传输，返回 `id` / 6 位 `code` / `lanUrls` |
| PUT | `/api/lan/upload/:id` | 登录+创建者 | 上传文件内容（raw body），带进度 |
| GET | `/api/lan/status/:code` | 登录 | 查询传输状态、剩余有效期 |
| GET | `/api/lan/list` | 登录 | 我的传输列表（只返回自己创建的） |
| GET | `/api/lan/qr/:code` | 登录 | 生成二维码 SVG（二维码内容是局域网地址） |
| GET | `/api/lan/download/:code` | 登录 | 下载文件（配对码必须匹配） |
| DELETE | `/api/lan/:id` | 登录+创建者 | 取消 / 删除传输 |
| GET | `/lan/:code` | 公开 | 接收页面（登录后才能下载） |

### 实现要点

- **二维码由服务端本地生成**（`qrcode` 库 → SVG），不依赖任何外网 CDN —— 手机在内网扫码打开的页面，CDN 大概率不可达。
- **二维码内容是局域网地址**（`http://192.168.x.x:3001/lan/<code>`），手机扫码后走内网直连，不绕公网隧道。
- **虚拟网卡地址会被过滤**。本机 `192.168.56.1` 是 VMware 虚拟网卡，手机根本连不上；按网卡名与 MAC OUI 识别后排除，并给真实网卡（无线优先）打分排序，二维码取最优地址。
- **配对码 6 位随机数字**，有效期 2 小时（`LAN_TTL_MINUTES`），到期自动删文件与记录。
- 状态落盘到 `lan_state.json`，服务重启后配对码仍有效。

### 配置

| 环境变量 | 默认 | 说明 |
|---|---|---|
| `LAN_TTL_MINUTES` | 120 | 传输有效期（分钟），到期自动清理文件 |

回归测试：`node test_lan_transfer.js`（37 项，覆盖未登录拦截、上传、二维码、下载鉴权、中文文件名、过期清理）。

---

## 十二、局域网会话：电脑 ↔ 电脑 双向互传

第十一节是「一次性取件」：一方上传，另一方取走。但真实场景里两台电脑之间往往是**互发**——你发我一个，我也发你一个。所以新增了会话式互传，交互对标「创建连接 / 加入连接」的配对工具。

### 使用流程

```
电脑 A：网盘首页 → 局域网互传 → 创建连接 → 得到 6 位连接码 + 二维码
电脑 B：网盘首页 → 局域网互传 → 加入连接 → 输入连接码（或用手机扫码）
       ↓
双方都显示「已连接 · 对方在线」→ 各自把文件拖进发送区 → 对方列表里立刻出现 → 点「保存」
```

- 创建方须保持页面停留（页面关闭 / 断开即关闭会话）。
- 手机扫码直接进 `/room/<code>`，登录后自动加入，同样能收能发。
- 断线重连：只要会话没关，重新打开页面输入同一个码就能回到原会话（成员按浏览器会话识别，不会重复占位）。

### 接口

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/api/lan/room/create` | 登录 | 创建连接，返回连接码与内网地址 |
| POST | `/api/lan/room/join` | 登录 | 凭连接码加入（满员 2 人；掉线者会被顶替） |
| GET | `/api/lan/room/:code/poll` | 登录+成员 | 轮询：成员在线状态 + 文件列表（兼心跳） |
| POST | `/api/lan/room/:code/leave` | 登录+成员 | 离开；创建者离开则关闭会话并删文件 |
| POST | `/api/lan/room/:code/item` | 登录+成员 | 创建文件条目（name/size/mime） |
| PUT | `/api/lan/room/:code/item/:id/chunk?offset=` | 登录+成员 | 上传分片（raw body，8MB/片） |
| POST | `/api/lan/room/:code/item/:id/finish` | 登录+成员 | 标记完成 |
| GET | `/api/lan/room/:code/item/:id/download` | 登录+成员 | 下载（仅会话内两个成员可下） |
| GET | `/api/lan/room/:code/qr` | 登录+成员 | 会话二维码（SVG，内容为内网地址） |
| GET | `/room/:code` | 公开 | 会话页面（登录后才能加入） |

### 实现要点

- **成员按 `sessionID` 识别，不按用户名**。这是最关键的一点：两台电脑如果都用同一个账号登录，按用户名判断会被认成同一个人，永远"等不到对方"。改用浏览器会话后，同一账号在两台设备上就是两个成员。
- **双向对称**：任何一方都能创建文件条目、上传、被对方下载；服务端不区分发送方/接收方。
- **分片上传复用云盘的写锁语义**：写锁超 30 秒可抢占、部分写入回报真实进度、中断回 499 并带上已落盘字节数，客户端按权威进度续传。8MB/片，4GB 文件在隧道下也不至于一崩全废。
- **事件靠 1.5 秒短轮询**，不用 WebSocket。隧道会缓冲/掐断长连接，短轮询穿越隧道反而最稳；1.5 秒延迟对传文件完全够用。
- **权限收敛**：只有会话内的成员能轮询、上传、下载；第三人加入满员会话会被 403 拒绝；非成员下载直接 403（回归测试覆盖了这两种情况）。
- **二维码优先指向真实物理网卡**（复用第九节的网卡筛选），内容是 `http://192.168.x.x:3001/room/<code>`。
- **回收**：30 分钟无活动自动关闭并删目录；一小时没传完的半成品会被清理；状态落 `lan_rooms.json`，重启后会话仍在，成员等各自轮询时恢复在线。

### 配置

| 常量 | 值 | 说明 |
|---|---|---|
| `LAN_ROOM_MAX_MEMBERS` | 2 | 一对一；第三人需等原成员断开 |
| `LAN_ROOM_MEMBER_TTL` | 25s | 超过这个时间没轮询即视为掉线 |
| `LAN_ROOM_IDLE_MS` | 30min | 无活动自动回收 |
| `LAN_ROOM_MAX_SIZE` | 4GB | 单文件上限 |

回归测试：`node test_lan_room.js`（41 项，覆盖未登录拦截、创建/加入、双向传输、分片、幂等重发、权限隔离、满员拒绝、断开关房、文件删除）。


---

## 十三、代码仓库与备份

三个仓库，各管一段，互不重叠：

| 仓库 | 内容 | 本地位置 |
|---|---|---|
| `myzlm/wj` | **后端**：`server.js`、邮件模块、云盘/局域网接口、测试脚本 | `D:/wj`（根目录这些文件） |
| `myzlm/wp` | 网盘前端（`index.html`、`lan.html`、`room.html`） | `D:/wj/wp` |
| `myzlm/my` | 游戏前端（`index.html`、背景图） | `D:/wj`（根目录其余文件） |

> `D:/wj` 一个目录装着三个项目，靠 `.gitignore` 分工：根目录的 `index.html`、`bg-*.png` 属于 `my`，`wp/` 属于 `wp`，剩下的后端文件属于 `wj`。

### 同步后端

```bash
bash be-push.sh                      # 默认提交说明
bash be-push.sh "fix: 修了 XX"       # 自定义说明
```

这个脚本用**独立的临时索引**（`.git/be-index`）另建一条只含后端文件的提交历史，所以它不会碰工作区、不碰 HEAD、也不碰 `origin`（`myzlm/my`）的索引——三个仓库在同一个目录里和平共处。

要纳管的文件清单写在脚本里，**新增后端文件记得同步改白名单**：

```
.env.example .gitignore README.md server.js package.json package-lock.json
qqlogin.js mc-status.js mail/ mail.html mc.html logsite.html
test_drive_fix.js test_lan_transfer.js test_lan_room.js verify_lan_qr.js
serveo-loop.bat serveo-open.bat
```

入库校验（25 个文件 / 约 460 KB）：`.env`、`users.json`、`data.json`、`drive_files.json`、`lan_rooms.json`、`node_modules/`、`drive/`、`maildata/`、`cloudflared.exe`、背景图**全部排除**，源码里没有硬编码密钥（凭据一律走 `.env`）。

### 换机器部署

```bash
git clone https://github.com/myzlm/wj.git
cd wj
npm install
cp .env.example .env      # 填 SESSION_SECRET / OWNER_INIT_PASSWORD 等
npm start
```

首次启动会自动建所有者账户和空的数据文件；`index.html`（游戏页）与 `wp/`（网盘前端）不在此仓库，需另 clone `myzlm/my`、`myzlm/wp` 放到同级目录，否则 `/` 与 `/wp/` 会 404，但 API 正常。
