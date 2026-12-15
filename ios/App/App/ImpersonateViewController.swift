import UIKit

/// 伪装用户向聊天室发消息
/// 服务端事件：admin-room-send-message
/// 参数：{ roomName, username, message, color, type }
class ImpersonateViewController: UITableViewController {

    private var rooms: [[String: Any]] = []
    private var onlineUsers: [[String: Any]] = []

    // 表单状态
    private var selectedRoom: String = ""
    private var selectedUsername: String = ""
    private var messageColor: String = "#5865F2"
    private var messageType: String = "text"

    private let colors = [
        "#5865F2", "#ED4245", "#57F287", "#FEE75C",
        "#EB459E", "#00B0F4", "#FF7043", "#9C27B0"
    ]

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "伪装发消息"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r

        navigationItem.rightBarButtonItem = UIBarButtonItem(
            title: "发送", style: .done, target: self, action: #selector(send))

        AdminSocket.shared.on("admin-rooms") { [weak self] data in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let arr = data as? [[String: Any]] {
                    self.rooms = arr
                    if self.selectedRoom.isEmpty, let first = arr.first {
                        self.selectedRoom = first["name"] as? String ?? first["roomName"] as? String ?? ""
                    }
                }
                self.tableView.reloadData()
                self.tableView.refreshControl?.endRefreshing()
            }
        }

        AdminSocket.shared.on("user-joined") { [weak self] data in
            DispatchQueue.main.async {
                guard let self = self, let d = data as? [String: Any],
                      let list = d["users"] as? [[String: Any]] else { return }
                self.onlineUsers = list
                self.tableView.reloadData()
            }
        }

        load()
    }

    @objc private func load() {
        AdminSocket.shared.ensureConnected()
        AdminSocket.shared.emit("admin-get-rooms")
        AdminSocket.shared.emit("admin-get-users")
    }

    // MARK: - 发送

    @objc private func send() {
        guard !selectedRoom.isEmpty else { toast("请先选择房间"); return }
        guard !selectedUsername.isEmpty else { toast("请先选择要伪装的身份"); return }

        let a = UIAlertController(title: "以「\(selectedUsername)」身份发送",
                                  message: "房间：\(selectedRoom)",
                                  preferredStyle: .alert)
        a.addTextField { $0.placeholder = "消息内容" }
        a.addAction(UIAlertAction(title: "发送", style: .default) { [weak self] _ in
            guard let self = self,
                  let text = a.textFields?.first?.text, !text.isEmpty else { return }
            // 服务端：admin-room-send-message { roomName, username, message, color, type }
            AdminSocket.shared.emit("admin-room-send-message", [
                "roomName": self.selectedRoom,
                "username": self.selectedUsername,
                "message": text,
                "color": self.messageColor,
                "type": self.messageType
            ])
            self.toast("已以「\(self.selectedUsername)」身份发出")
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    // MARK: - TableView

    override func numberOfSections(in tableView: UITableView) -> Int { 4 }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        switch section {
        case 0: return "目标房间"
        case 1: return "伪装身份（点选在线用户，或自定义）"
        case 2: return "昵称颜色"
        default: return "消息类型"
        }
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        switch section {
        case 0: return max(rooms.count, 1)
        case 1: return onlineUsers.count + 1   // +1 自定义
        case 2: return colors.count
        default: return 2
        }
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        var c = cell.defaultContentConfiguration()
        c.secondaryText = ""
        cell.accessoryType = .none

        switch indexPath.section {
        case 0:
            if rooms.isEmpty {
                c.text = "暂无房间（下拉刷新）"
            } else {
                let r = rooms[indexPath.row]
                let name = r["name"] as? String ?? r["roomName"] as? String ?? "?"
                let cnt = (r["users"] as? [Any])?.count ?? 0
                c.text = name
                c.secondaryText = "\(cnt) 人在线"
                cell.accessoryType = (name == selectedRoom) ? .checkmark : .none
            }

        case 1:
            if indexPath.row < onlineUsers.count {
                let u = onlineUsers[indexPath.row]
                let name = u["username"] as? String ?? "?"
                let role = u["role"] as? String ?? "user"
                c.text = name
                c.secondaryText = "真实用户 · [\(role)]"
                cell.accessoryType = (name == selectedUsername) ? .checkmark : .none
            } else {
                c.text = "✏️ 自定义身份"
                c.secondaryText = selectedUsername.isEmpty ? "点此输入任意昵称" : "当前：\(selectedUsername)"
                cell.accessoryType = .disclosureIndicator
            }

        case 2:
            let hex = colors[indexPath.row]
            c.text = "● \(hex)"
            c.textProperties.color = UIColor(hexString: hex)
            cell.accessoryType = (hex == messageColor) ? .checkmark : .none

        default:
            c.text = indexPath.row == 0 ? "普通消息" : "系统消息样式"
            cell.accessoryType = (indexPath.row == 0 ? "text" : "system") == messageType ? .checkmark : .none
        }

        cell.contentConfiguration = c
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)

        switch indexPath.section {
        case 0:
            guard indexPath.row < rooms.count else { return }
            let r = rooms[indexPath.row]
            selectedRoom = r["name"] as? String ?? r["roomName"] as? String ?? ""

        case 1:
            if indexPath.row < onlineUsers.count {
                selectedUsername = onlineUsers[indexPath.row]["username"] as? String ?? ""
            } else {
                customName()
                return
            }

        case 2:
            messageColor = colors[indexPath.row]

        default:
            messageType = indexPath.row == 0 ? "text" : "system"
        }

        tableView.reloadData()
    }

    private func customName() {
        let a = UIAlertController(title: "自定义身份", message: "输入任意昵称（会显示为真实用户）", preferredStyle: .alert)
        a.addTextField {
            $0.placeholder = "例如：管理员小助手"
            $0.text = self.selectedUsername
        }
        a.addAction(UIAlertAction(title: "确定", style: .default) { [weak self] _ in
            guard let self = self else { return }
            if let n = a.textFields?.first?.text, !n.isEmpty {
                self.selectedUsername = n
                self.tableView.reloadData()
            }
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    private func toast(_ s: String) {
        let a = UIAlertController(title: nil, message: s, preferredStyle: .alert)
        present(a, animated: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { a.dismiss(animated: true) }
    }
}

// MARK: - 颜色扩展

extension UIColor {
    convenience init(hexString: String) {
        var hex = hexString.trimmingCharacters(in: .whitespacesAndNewlines)
        if hex.hasPrefix("#") { hex.removeFirst() }
        var rgb: UInt64 = 0
        Scanner(string: hex).scanHexInt64(&rgb)
        self.init(
            red: CGFloat((rgb & 0xFF0000) >> 16) / 255.0,
            green: CGFloat((rgb & 0x00FF00) >> 8) / 255.0,
            blue: CGFloat(rgb & 0x0000FF) / 255.0,
            alpha: 1.0
        )
    }
}
