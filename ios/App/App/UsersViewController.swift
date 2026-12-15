import UIKit

/// 用户管理（完整 CRUD，参数严格对齐服务端）
class UsersViewController: UITableViewController {

    private var users: [[String: Any]] = []
    private var mutedMap: [String: [String: Any]] = [:]

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "用户管理"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let rc = UIRefreshControl()
        rc.addTarget(self, action: #selector(loadAll), for: .valueChanged)
        tableView.refreshControl = rc

        AdminSocket.shared.on("user-joined") { [weak self] data in
            DispatchQueue.main.async {
                guard let self = self, let d = data as? [String: Any],
                      let list = d["users"] as? [[String: Any]] else { return }
                self.users = list
                self.tableView.reloadData()
                self.tableView.refreshControl?.endRefreshing()
            }
        }

        AdminSocket.shared.on("admin-muted-users") { [weak self] data in
            DispatchQueue.main.async {
                guard let self = self, let arr = data as? [[String: Any]] else { return }
                var map: [String: [String: Any]] = [:]
                for m in arr {
                    if let sid = m["socketId"] as? String { map[sid] = m }
                }
                self.mutedMap = map
                self.tableView.reloadData()
            }
        }

        AdminSocket.shared.on("user-left") { [weak self] _ in self?.loadAll() }
        loadAll()
    }

    @objc private func loadAll() {
        AdminSocket.shared.emit("admin-get-users")
        AdminSocket.shared.emit("admin-get-muted-users")
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return users.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let u = users[indexPath.row]
        let username = u["username"] as? String ?? "?"
        let role = u["role"] as? String ?? "user"
        let room = u["roomName"] as? String ?? "-"
        let ip = u["ip"] as? String ?? "-"
        let sid = u["socketId"] as? String ?? ""
        let isMuted = mutedMap[sid] != nil

        var c = cell.defaultContentConfiguration()
        c.text = username + (isMuted ? "  🔇" : "") + "  [\(role)]"
        c.secondaryText = "房间 \(room) · IP \(ip)"
        cell.contentConfiguration = c
        cell.accessoryType = .disclosureIndicator
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let u = users[indexPath.row]
        let sid = u["socketId"] as? String ?? ""
        let name = u["username"] as? String ?? "?"
        let isMuted = mutedMap[sid] != nil

        // 用分组表单替代 actionSheet，避免项目过多超出屏幕
        let menu = UserActionMenuViewController(
            user: u,
            socketId: sid,
            username: name,
            isMuted: isMuted,
            host: self)
        navigationController?.pushViewController(menu, animated: true)
        return
        
    }

    // MARK: - 操作

    /// 改名：服务端参数是 newName
    private func showRename(socketId: String, current: String) {
        let a = UIAlertController(title: "修改用户名", message: "当前：\(current)", preferredStyle: .alert)
        a.addTextField { $0.text = current; $0.placeholder = "新用户名" }
        a.addAction(UIAlertAction(title: "确定", style: .default) { [weak self] _ in
            guard let n = a.textFields?.first?.text, !n.isEmpty else { return }
            AdminSocket.shared.emit("admin-rename-user", ["socketId": socketId, "newName": n])
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { self?.loadAll() }
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    /// 禁言：{ socketId, duration, reason }
    private func showMute(socketId: String, username: String) {
        let a = UIAlertController(title: "禁言 \(username)", message: "选择时长", preferredStyle: .actionSheet)
        let opts: [(String, Int)] = [("1 分钟", 60), ("10 分钟", 600), ("1 小时", 3600), ("永久", -1)]
        for (label, sec) in opts {
            a.addAction(UIAlertAction(title: label, style: .default) { [weak self] _ in
                AdminSocket.shared.emit("admin-mute-user", [
                    "socketId": socketId, "duration": sec, "reason": "管理员操作"
                ])
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { self?.loadAll() }
            })
        }
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        if let p = a.popoverPresentationController { p.sourceView = view; p.sourceRect = view.bounds }
        present(a, animated: true)
    }

    /// 权限：{ socketId, permissions }
    private func openPermissions(user: [String: Any]) {
        let sid = user["socketId"] as? String ?? ""
        let name = user["username"] as? String ?? "?"
        let perms = user["permissions"] as? [String: Any] ?? [:]
        navigationController?.pushViewController(
            PermissionsViewController(socketId: sid, username: name, current: perms), animated: true)
    }

    /// 角色：{ socketId, role }
    private func showSetRole(socketId: String, current: String) {
        let a = UIAlertController(title: "设置角色", message: "当前：\(current)", preferredStyle: .actionSheet)
        for role in ["user", "admin", "superadmin"] {
            a.addAction(UIAlertAction(title: role, style: .default) { [weak self] _ in
                AdminSocket.shared.emit("admin-set-role", ["socketId": socketId, "role": role])
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { self?.loadAll() }
            })
        }
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        if let p = a.popoverPresentationController { p.sourceView = view; p.sourceRect = view.bounds }
        present(a, animated: true)
    }

    /// 私信：服务端参数是 targetSocketId
    private func showPrivateMessage(targetSocketId: String, username: String) {
        let a = UIAlertController(title: "发给 \(username)", message: nil, preferredStyle: .alert)
        a.addTextField { $0.placeholder = "消息内容" }
        a.addAction(UIAlertAction(title: "发送", style: .default) { [weak self] _ in
            guard let m = a.textFields?.first?.text, !m.isEmpty else { return }
            AdminSocket.shared.emit("admin-private-message", [
                "targetSocketId": targetSocketId, "message": m, "type": "text"
            ])
            self?.toast("已发送")
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    private func confirm(_ msg: String, action: @escaping () -> Void) {
        let a = UIAlertController(title: nil, message: msg, preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "确认", style: .destructive) { _ in action() })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    private func toast(_ msg: String) {
        let a = UIAlertController(title: nil, message: msg, preferredStyle: .alert)
        present(a, animated: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { a.dismiss(animated: true) }
    }
}

// MARK: - 权限编辑（13 项）

class PermissionsViewController: UITableViewController {

    private let socketId: String
    private var perms: [String: Bool] = [:]
    private let keys: [(String, String)] = [
        ("allowAudio", "语音"),
        ("allowImage", "图片"),
        ("allowFile", "文件"),
        ("allowSendMessages", "发送消息"),
        ("allowViewMessages", "查看消息"),
        ("allowCall", "通话"),
        ("allowAIChat", "AI 聊天"),
        ("allowAddFriends", "添加好友"),
        ("allowViewUsers", "查看用户列表"),
        ("allowPrivateChat", "私聊"),
        ("allowOpenFriendsPage", "打开好友页"),
        ("allowRecallMessage", "撤回消息"),
    ]

    init(socketId: String, username: String, current: [String: Any]) {
        self.socketId = socketId
        super.init(style: .insetGrouped)
        title = "权限 · \(username)"
        for (k, _) in keys { perms[k] = current[k] as? Bool ?? true }
    }
    required init?(coder: NSCoder) { fatalError() }

    override func viewDidLoad() {
        super.viewDidLoad()
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        navigationItem.rightBarButtonItem = UIBarButtonItem(
            title: "保存", style: .done, target: self, action: #selector(save))
    }

    override func numberOfSections(in tableView: UITableView) -> Int { 1 }
    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { keys.count }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let (k, label) = keys[indexPath.row]
        var c = cell.defaultContentConfiguration()
        c.text = label
        cell.contentConfiguration = c
        cell.accessoryType = (perms[k] ?? true) ? .checkmark : .none
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let (k, _) = keys[indexPath.row]
        perms[k] = !(perms[k] ?? true)
        tableView.reloadRows(at: [indexPath], with: .automatic)
    }

    @objc private func save() {
        var p: [String: Bool] = [:]
        for (k, _) in keys { p[k] = perms[k] ?? true }
        // 服务端：{ socketId, permissions }
        AdminSocket.shared.emit("admin-set-permissions", [
            "socketId": socketId, "permissions": p
        ])
        navigationController?.popViewController(animated: true)
    }
}
