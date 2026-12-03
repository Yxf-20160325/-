// 数据层单元验证：直接驱动 db.js，覆盖模块 1/2/4/5 的持久化与恢复
// 不依赖 socket 协议，独立验证字段正确性（尤其是 private_messages 的 to_user 与 id）。
const db = require('./db/db.js');

const assert = (cond, msg) => {
    if (!cond) { console.error('  ✗ FAIL:', msg); process.exitCode = 1; }
    else console.log('  ✓', msg);
};

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

async function main() {
    const ok = await db.init();
    console.log('[init]', ok ? 'DB 已连接' : 'DB 不可用（将报告失败）');
    if (!ok) process.exit(1);

    const ts = Date.now();
    const U1 = 'ut_alice_' + ts;
    const U2 = 'ut_bob_' + ts;

    console.log('\n[模块4] 用户 upsert / last_seen');
    await db.upsertUser({ username: U1, profile: { nickname: 'Alice', avatar: 'a.png' }, ip: '1.1.1.1', role: 'user', experience: 5 });
    await db.upsertUser({ username: U2, profile: { nickname: 'Bob' }, ip: '2.2.2.2', role: 'user', experience: 0 });
    await db.touchUserLastSeen(U1);
    // fire-and-forget 写入是异步的，轮询直到两行都落库（避免 filess.io 延迟导致的误判）
    let rows = [];
    for (let i = 0; i < 20; i++) {
        rows = await db.query('SELECT username, nickname, role, experience FROM users WHERE username IN (?,?) ORDER BY username', [U1, U2]);
        if (rows && rows.length === 2) break;
        await sleep(200);
    }
    assert(rows && rows.length === 2, 'users 表写入 2 行');
    assert(rows[0].nickname === 'Alice', 'nickname 正确持久化');

    console.log('\n[模块1] 房间消息 写入 + 重载（字符串 id 不被截断）');
    const msgId = ts + '-' + Math.random().toString(36).slice(2, 11);
    db.insertMessage('main', {
        id: msgId, username: U1, type: 'text', message: 'hello-room-' + ts,
        timestamp: Date.now()
    });
    await sleep(400);
    let m = await db.query('SELECT id, sender, content FROM messages WHERE id=?', [msgId]);
    assert(m && m.length === 1, 'messages 表按字符串 id 命中 1 行');
    assert(m[0].id === msgId, 'id 完整保留（无截断）: ' + m[0].id);
    let recent = await db.getRecentMessages('main', 5);
    assert(Array.isArray(recent) && recent.some(x => x.id === msgId), 'getRecentMessages 能回读该消息');

    console.log('\n[模块5] 私聊消息 写入 + to_user 必须是用户名（非 socket.id）');
    const chatId = [U1, U2].sort().join('__');
    const pmId = ts + '-' + Math.random().toString(36).slice(2, 11);
    db.insertPrivateMessage(chatId, {
        id: pmId, fromUsername: U1, toSocketId: 'SOME_SOCKET_ID_SHOULD_NOT_APPEAR',
        type: 'text', message: 'hi-bob', timestamp: Date.now()
    });
    await sleep(400);
    let pm = await db.query('SELECT id, chat_id, from_user, to_user, content FROM private_messages WHERE id=?', [pmId]);
    assert(pm && pm.length === 1, 'private_messages 按字符串 id 命中 1 行');
    assert(pm[0].id === pmId, 'pm id 完整保留（无截断）: ' + pm[0].id);
    assert(pm[0].from_user === U1, 'from_user 是发送者用户名');
    assert(pm[0].to_user === U2, 'to_user 是接收者用户名，而非 socket.id -> ' + pm[0].to_user);
    let pmHistory = await db.getPrivateMessages(chatId, 10);
    assert(Array.isArray(pmHistory) && pmHistory.some(x => x.id === pmId), 'getPrivateMessages 能跨重启回读');

    console.log('\n[模块5] 好友关系 写入 + 双向读取');
    db.addFriendship(U1, U2);
    let friends = [];
    for (let i = 0; i < 20; i++) {
        friends = await db.getFriendUsernames(U1);
        if (friends.includes(U2)) break;
        await sleep(200);
    }
    assert(Array.isArray(friends) && friends.includes(U2), 'getFriendUsernames 返回好友: ' + JSON.stringify(friends));
    db.removeFriendship(U1, U2);
    let friends2 = [];
    for (let i = 0; i < 20; i++) {
        friends2 = await db.getFriendUsernames(U1);
        if (!friends2.includes(U2)) break;
        await sleep(200);
    }
    assert(!friends2.includes(U2), 'removeFriendship 后不再包含');
    db.addFriendship(U1, U2); // 复原以便后续

    console.log('\n[模块5] 禁言 写入 + 读取（含永久 -1）');
    db.muteUser(U1, -1, 'test-permanent', 'admin'); // 永久
    db.muteUser(U2, Date.now() + 3600 * 1000, 'test-timeout', 'admin'); // 1 小时
    let mute1 = null;
    for (let i = 0; i < 20; i++) { mute1 = await db.getMute(U1); if (mute1) break; await sleep(200); }
    assert(mute1 && mute1.endTime === -1, '永久禁言 endTime=-1');
    let mute2 = null;
    for (let i = 0; i < 20; i++) { mute2 = await db.getMute(U2); if (mute2) break; await sleep(200); }
    assert(mute2 && mute2.endTime > Date.now(), '限时禁言 endTime 在未来');
    db.unmuteUser(U1);

    console.log('\n[模块5] 黑名单 IP 写入 + 读取 + 启动加载');
    db.banIp('9.9.9.9', 'unit-test', 'admin');
    await sleep(300);
    assert(await db.isIpBanned('9.9.9.9'), 'isIpBanned 命中');
    const bannedSet = new Set();
    const n = await db.loadBannedIps(bannedSet);
    assert(bannedSet.has('9.9.9.9'), 'loadBannedIps 加载进 Set（n=' + n + '）');
    db.unbanIp('9.9.9.9');

    console.log('\n[模块2] 房间 保存 + 启动加载（loadAllRooms 不再抛 room is not defined）');
    const R = 'ut_room_' + ts;
    await db.saveRoom({
        roomName: R, password: null, creator: U1,
        stats: { totalMessages: 3, totalUsers: 2, peakUsers: 2 },
        theme: { background: 'default', colorScheme: 'dark', customCSS: '' },
        settings: { maxUsers: 50, allowPublicAccess: true, allowMessages: true, allowFiles: true,
                    allowAudio: true, allowVideo: false, allowCalls: false, allowWhiteboard: true,
                    allowPolls: true, allowGames: false }
    });
    await sleep(400);
    const roomsMap = new Map();
    const loaded = await db.loadAllRooms(roomsMap);
    assert(roomsMap.has(R), 'loadAllRooms 成功加载新建房间（无异常）');
    assert(roomsMap.get(R).settings.maxUsers === 50, '房间 settings 正确恢复');
    assert(roomsMap.get(R).theme.colorScheme === 'dark', '房间 theme 正确恢复');
    db.deleteRoom(R); // 软删除

    console.log('\n==== 数据层验证结束 ====');
    if (process.exitCode === 1) console.log('存在失败项 ❌');
    else console.log('全部通过 ✅');
    process.exit(process.exitCode || 0);
}

main().catch(e => { console.error('测试异常:', e); process.exit(1); });
