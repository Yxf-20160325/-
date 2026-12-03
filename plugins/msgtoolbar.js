// 消息工具条：完全在你的浏览器本地运行（不上传服务器）。
// 不弹大面板——直接在每条消息旁边加一排小按钮。
var decoratedIds = {};

function decorate(m) {
    if (!m || !m.id || decoratedIds[m.id]) return;
    decoratedIds[m.id] = true;
    var who = m.username || '某人';
    api.UI.decorateMessage(m.id, {
        buttons: [
            { label: '👍', title: '点赞', onClick: function () {
                api.sendMessage({ text: '👍 赞了 ' + who + ' 的消息', type: 'text', color: '#4caf50' });
            } },
            { label: '📋', title: '复制内容', onClick: function () {
                api.copyToClipboard(m.text || m.message || '');
                api.notify('已复制消息内容');
            } },
            { label: '💬', title: '私聊 ' + who, onClick: function () {
                api.prompt('私聊 ' + who + '：').then(function (text) {
                    if (text && text.trim()) api.sendPrivateMessage(who, text.trim());
                });
            } },
            { label: '👤', title: '查看 ' + who + ' 资料', onClick: function () {
                var p = api.getMemberProfile(who);
                if (p) api.notify(who + '：状态 ' + (p.status || '在线') + '，好友 ' + (p.isFriend ? '是' : '否'));
                else api.notify('已取消或找不到 ' + who);
            } }
        ]
    });
}

function decorateAll() {
    var msgs = api.getMessages() || [];
    for (var i = 0; i < msgs.length; i++) decorate(msgs[i]);
}

api.onEnable(function () { api.log('消息工具条已启用'); decorateAll(); });
api.onMessage(function (m) { decorate(m); });
api.onUserJoin(function (info) { api.notify('👋 ' + info.username + ' 加入（共 ' + info.userCount + ' 人）'); });
api.log('消息工具条已加载：每条消息旁边都有 点赞/复制/私聊/资料 按钮');
