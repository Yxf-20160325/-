// 服务端整合验证：真正拉起 server.cjs，走 socket 协议发消息，再直接查 DB 确认落库
const { spawn } = require('child_process');
const path = require('path');
const net = require('net');
const mysql = require('mysql2/promise');
const { io } = require('socket.io-client');

const PORT = 9161;
const ROOT = __dirname;
const assert = (c, m) => { if (!c) { console.error('  ✗ FAIL:', m); process.exitCode = 1; } else console.log('  ✓', m); };
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

function waitPort(p, t = 8000) {
    return new Promise((res, rej) => {
        const dl = setTimeout(() => rej(new Error('端口超时')), t);
        const tryOnce = () => {
            const s = net.connect(p, '127.0.0.1');
            s.on('connect', () => { s.destroy(); clearTimeout(dl); res(); });
            s.on('error', () => { s.destroy(); setTimeout(tryOnce, 200); });
        };
        tryOnce();
    });
}

const DB = { host:'urljx5.h.filess.io', port:3307, user:'11_sunlightor',
  password:'0466cba860dfedb6354c0f44e70cd576221538e7', database:'11_sunlightor',
  charset:'utf8mb4', connectionLimit:1, connectTimeout:10000 };

(async () => {
    console.log('[1] 启动 server.cjs (PORT=' + PORT + ', USE_DB 默认开启)...');
    const child = spawn(process.execPath, ['server.cjs'], {
        cwd: ROOT, env: { ...process.env, PORT: String(PORT), USE_DB: '1' },
        stdio: ['ignore', 'pipe', 'pipe']
    });
    let bootLog = '';
    child.stdout.on('data', d => { bootLog += d.toString(); });
    child.stderr.on('data', d => { bootLog += d.toString(); });

    try {
        await waitPort(PORT);
        await sleep(2500); // 等待 DB 初始化 + loadAllRooms + loadBannedIps
    } catch (e) {
        console.error('服务器未就绪:', e.message);
        console.error(bootLog);
        child.kill('SIGTERM'); process.exit(1);
    }

    console.log('[2] 校验启动日志（DB 启动加载无异常）');
    assert(/连接池已建立/.test(bootLog), 'DB 连接池已建立');
    assert(/聊天室服务器已启动/.test(bootLog), 'HTTP 服务已 listen');
    assert(!/加载房间失败/.test(bootLog) && !/room is not defined/.test(bootLog), 'loadAllRooms 未抛 room is not defined');
    // loadAllRooms 的日志可能在端口就绪后才异步刷出，轮询等待
    let loaded = false;
    for (let i = 0; i < 30; i++) {
        if (/已从数据库加载 \d+ 个房间/.test(bootLog)) { loaded = true; break; }
        await sleep(300);
    }
    assert(loaded, '房间已从 DB 加载（启动恢复生效）');

    console.log('[3] 通过 socket 加入 main 房间并发送房间消息');
    const ts = Date.now();
    const uname = 'itest_' + ts;
    const msgText = 'itest-hello-' + ts;
    const client = io('http://127.0.0.1:' + PORT, { transports: ['websocket'], forceNew: true });

    await new Promise((res, rej) => {
        client.on('connect', () => {
            client.emit('join', { username: uname, roomName: 'main' });
            setTimeout(() => {
                client.emit('message', { type: 'text', message: msgText });
                setTimeout(res, 1500); // 等 socket.io 广播 + db.insertMessage fire
            }, 800);
        });
        client.on('connect_error', rej);
        setTimeout(() => rej(new Error('socket 连接超时')), 6000);
    });

    console.log('[4] 直接查 DB，确认 server.cjs 真的把消息和用户写进去了');
    const dbpool = mysql.createPool(DB);
    const c2 = await dbpool.getConnection();
    const [mrows] = await c2.query('SELECT id, sender, content FROM messages WHERE content = ? ORDER BY created_at DESC LIMIT 1', [msgText]);
    assert(mrows && mrows.length === 1, 'messages 表中存在该房间消息: ' + (mrows[0] && mrows[0].content));
    assert(mrows[0] && mrows[0].sender === uname, '消息 sender 为 socket 用户名: ' + (mrows[0] && mrows[0].sender));
    // upsertUser 是 fire-and-forget，轮询等待落库
    let urows = [];
    for (let i = 0; i < 20; i++) {
        [urows] = await c2.query('SELECT username FROM users WHERE username = ?', [uname]);
        if (urows.length === 1) break;
        await sleep(200);
    }
    assert(urows && urows.length === 1, 'users 表中存在该用户（join 时 upsert）');
    c2.release();
    await dbpool.end();

    console.log('[5] 清理：断开客户端并关闭服务器');
    client.close();
    child.kill('SIGTERM');
    await sleep(500);

    console.log('\n==== 服务端整合验证结束 ====');
    console.log(process.exitCode ? '存在失败项 ❌' : '全部通过 ✅');
    process.exit(process.exitCode || 0);
})().catch(e => { console.error('测试异常:', e); process.exit(1); });
