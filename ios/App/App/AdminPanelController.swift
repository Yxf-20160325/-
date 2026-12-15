import UIKit

/// 原生管理面板主页
class AdminPanelController: UITableViewController {

    private struct Item {
        let icon: String
        let title: String
        let action: (AdminPanelController) -> Void
    }

    private var sections: [(String, [Item])] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "管理面板"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        tableView.tableFooterView = UIView()

        navigationItem.rightBarButtonItem = UIBarButtonItem(
            title: "退出", style: .plain, target: self, action: #selector(logout))

        buildMenu()
    }

    private func buildMenu() {
        sections = [
            ("核心管理", [
                Item(icon: "👥", title: "用户管理") { $0.push(UsersViewController(style: .insetGrouped)) },
                Item(icon: "🏠", title: "房间管理") { $0.push(RoomsViewController(style: .insetGrouped)) },
                Item(icon: "🤝", title: "好友管理") { $0.push(FriendsViewController(style: .insetGrouped)) },
                Item(icon: "🎭", title: "伪装发消息") { $0.push(ImpersonateViewController(style: .insetGrouped)) },
                Item(icon: "💬", title: "消息管理") { $0.push(MessagesViewController(style: .insetGrouped)) },
                Item(icon: "🔇", title: "禁言管理") { $0.push(MutedUsersViewController(style: .insetGrouped)) },
            ]),
            ("APP 与证书", [
                Item(icon: "📱", title: "APP 管理") { $0.push(AppsViewController(style: .insetGrouped)) },
                Item(icon: "🔐", title: "证书管理") { $0.push(CertsViewController(style: .insetGrouped)) },
                Item(icon: "🎮", title: "AI 游戏") { $0.push(AIGamesViewController(style: .insetGrouped)) },
                Item(icon: "🚀", title: "发布更新") { $0.push(PublishUpdateViewController(style: .insetGrouped)) },
            ]),
            ("监控", [
                Item(icon: "📊", title: "系统状态") { $0.push(SimpleListViewController(apiKey: "status", title: "系统状态")) },
                Item(icon: "📈", title: "行为分析") { $0.push(SimpleListViewController(apiKey: "analytics", title: "行为分析")) },
                Item(icon: "📋", title: "系统日志") { $0.push(SimpleListViewController(apiKey: "logs", title: "系统日志")) },
                Item(icon: "⚠️", title: "威胁日志") { $0.push(SimpleListViewController(apiKey: "threat", title: "威胁日志")) },
                Item(icon: "📞", title: "通话管理") { $0.push(CallsViewController(style: .insetGrouped)) },
                Item(icon: "💡", title: "用户反馈") { $0.push(SimpleListViewController(apiKey: "feedback", title: "用户反馈")) },
            ]),
            ("针对用户", [
                Item(icon: "💬", title: "发私信给用户") { $0.msgUser() },
                Item(icon: "📳", title: "震动提醒用户") { $0.vibrateUser() },
                Item(icon: "📢", title: "向用户弹窗") { $0.popup() },
                Item(icon: "🏷️", title: "改用户页面标题") { $0.changeTitle() },
                Item(icon: "📍", title: "请求用户位置") { $0.requestLocation() },
                Item(icon: "🔧", title: "授予开发者模式") { $0.grantDevMode() },
            ]),
            ("全局操作", [
                Item(icon: "📢", title: "全体广播") { $0.broadcast() },
                Item(icon: "🔑", title: "修改管理员密码") { $0.changePassword() },
            ]),
        ]
    }

    private func push(_ vc: UIViewController) {
        navigationController?.pushViewController(vc, animated: true)
    }

    @objc private func logout() {
        AdminSocket.shared.disconnect()
        AdminAPI.shared.setToken("")
        navigationController?.popToRootViewController(animated: true)
    }

    // MARK: - 全局操作（参数严格对齐服务端）

    /// admin-system-message 接收纯字符串
    private func broadcast() {
        let a = UIAlertController(title: "全体广播", message: "发送给所有在线用户", preferredStyle: .alert)
        a.addTextField { $0.placeholder = "广播内容" }
        a.addAction(UIAlertAction(title: "发送", style: .default) { [weak self] _ in
            guard let m = a.textFields?.first?.text, !m.isEmpty else { return }
            AdminSocket.shared.emit("admin-system-message", m)
            self?.toast("已发送广播")
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    /// admin-popup 需要 { socketId, message }，从在线用户点选
    private func popup() {
        UserPicker.present(from: self, title: "弹窗目标用户") { [weak self] sid, name in
            guard let self = self else { return }
            let a = UIAlertController(title: "向 \(name) 弹窗", message: nil, preferredStyle: .alert)
            a.addTextField { $0.placeholder = "弹窗内容" }
            a.addAction(UIAlertAction(title: "发送", style: .default) { _ in
                guard let msg = a.textFields?.first?.text, !msg.isEmpty else { return }
                AdminSocket.shared.emit("admin-popup", ["socketId": sid, "message": msg])
                self.toast("已发送弹窗给 \(name)")
            })
            a.addAction(UIAlertAction(title: "取消", style: .cancel))
            self.present(a, animated: true)
        }
    }

    /// admin-change-title { socketId, title }，从在线用户点选
    private func changeTitle() {
        UserPicker.present(from: self, title: "修改哪个用户的标题") { [weak self] sid, name in
            guard let self = self else { return }
            let a = UIAlertController(title: "\(name) 的页面标题", message: nil, preferredStyle: .alert)
            a.addTextField { $0.placeholder = "新标题" }
            a.addAction(UIAlertAction(title: "修改", style: .default) { _ in
                guard let t = a.textFields?.first?.text, !t.isEmpty else { return }
                AdminSocket.shared.emit("admin-change-title", ["socketId": sid, "title": t])
                self.toast("已修改 \(name) 的标题")
            })
            a.addAction(UIAlertAction(title: "取消", style: .cancel))
            self.present(a, animated: true)
        }
    }

    /// admin-change-password { oldPassword, newPassword }
    private func changePassword() {
        let a = UIAlertController(title: "修改管理员密码", message: nil, preferredStyle: .alert)
        a.addTextField { $0.placeholder = "当前密码"; $0.isSecureTextEntry = true }
        a.addTextField { $0.placeholder = "新密码"; $0.isSecureTextEntry = true }
        a.addAction(UIAlertAction(title: "修改", style: .default) { [weak self] _ in
            guard let old = a.textFields?.first?.text, !old.isEmpty,
                  let new = a.textFields?[1].text, !new.isEmpty else { return }
            AdminSocket.shared.emit("admin-change-password", [
                "oldPassword": old, "newPassword": new
            ])
            self?.toast("已提交修改")
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    /// 发私信：点选用户
    private func msgUser() {
        UserPicker.present(from: self, title: "发给哪个用户") { [weak self] sid, name in
            guard let self = self else { return }
            let a = UIAlertController(title: "发给 \(name)", message: nil, preferredStyle: .alert)
            a.addTextField { $0.placeholder = "消息内容" }
            a.addAction(UIAlertAction(title: "发送", style: .default) { _ in
                guard let m = a.textFields?.first?.text, !m.isEmpty else { return }
                AdminSocket.shared.emit("admin-private-message", [
                    "targetSocketId": sid, "message": m, "type": "text"
                ])
                self.toast("已发送给 \(name)")
            })
            a.addAction(UIAlertAction(title: "取消", style: .cancel))
            self.present(a, animated: true)
        }
    }

    /// 震动提醒：点选用户
    private func vibrateUser() {
        UserPicker.present(from: self, title: "震动哪个用户") { [weak self] sid, name in
            guard let self = self else { return }
            AdminSocket.shared.emit("admin-vibrate-user", [
                "socketId": sid, "duration": 1000, "intensity": 1.0
            ])
            self.toast("已向 \(name) 发送震动")
        }
    }

    /// 请求位置：点选用户
    private func requestLocation() {
        UserPicker.present(from: self, title: "请求哪个用户的位置") { [weak self] sid, name in
            guard let self = self else { return }
            AdminSocket.shared.emit("admin-request-location", ["targetSocketId": sid])
            self.toast("已向 \(name) 请求位置")
        }
    }

    /// 授予开发者模式：点选用户
    private func grantDevMode() {
        UserPicker.present(from: self, title: "授予开发者模式") { [weak self] sid, name in
            guard let self = self else { return }
            AdminSocket.shared.emit("admin-grant-dev-mode", ["username": name])
            self.toast("已授予 \(name) 开发者模式")
        }
    }

    private func toast(_ s: String) {
        let a = UIAlertController(title: nil, message: s, preferredStyle: .alert)
        present(a, animated: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.9) { a.dismiss(animated: true) }
    }

    // MARK: - TableView

    override func numberOfSections(in tableView: UITableView) -> Int { sections.count }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        return sections[section].0
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return sections[section].1.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let item = sections[indexPath.section].1[indexPath.row]
        var c = cell.defaultContentConfiguration()
        c.text = "\(item.icon)  \(item.title)"
        c.textProperties.font = .systemFont(ofSize: 16)
        cell.contentConfiguration = c
        cell.accessoryType = .disclosureIndicator
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        sections[indexPath.section].1[indexPath.row].action(self)
    }
}
