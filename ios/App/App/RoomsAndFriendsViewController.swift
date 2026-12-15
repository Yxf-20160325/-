import UIKit

// MARK: - 房间管理（完整 CRUD）

class RoomsViewController: UITableViewController {

    private var rooms: [[String: Any]] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "房间管理"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r

        navigationItem.rightBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .add, target: self, action: #selector(createRoom))

        // 服务端响应事件是 admin-rooms
        AdminSocket.shared.on("admin-rooms") { [weak self] data in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let arr = data as? [[String: Any]] {
                    self.rooms = arr
                } else if let dict = data as? [String: Any],
                          let arr = dict["rooms"] as? [[String: Any]] {
                    self.rooms = arr
                }
                self.tableView.reloadData()
                self.tableView.refreshControl?.endRefreshing()
            }
        }
        load()
    }

    @objc private func load() {
        AdminSocket.shared.emit("admin-get-rooms")
    }

    // 新增房间
    @objc private func createRoom() {
        let alert = UIAlertController(title: "新建房间", message: nil, preferredStyle: .alert)
        alert.addTextField { $0.placeholder = "房间名称" }
        alert.addTextField { $0.placeholder = "密码（可留空）"; $0.isSecureTextEntry = true }
        alert.addAction(UIAlertAction(title: "创建", style: .default) { [weak self] _ in
            guard let name = alert.textFields?.first?.text, !name.isEmpty else { return }
            let pwd = alert.textFields?[1].text ?? ""
            AdminSocket.shared.emit("admin-create-room", [
                "roomName": name,
                "password": pwd,
                "settings": [
                    "maxUsers": 50,
                    "allowPublicAccess": true,
                    "allowMessages": true,
                    "allowFiles": true,
                    "allowAudio": true,
                    "allowVideo": true,
                    "allowCalls": true,
                    "allowWhiteboard": true,
                    "allowPolls": true,
                    "allowGames": true
                ]
            ])
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { self?.load() }
        })
        alert.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(alert, animated: true)
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return rooms.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let r = rooms[indexPath.row]
        let name = r["name"] as? String ?? r["roomName"] as? String ?? "?"
        let users = r["users"] as? [Any] ?? []
        let msgs = r["messages"] as? [Any] ?? []
        let stats = r["stats"] as? [String: Any] ?? [:]
        let peak = stats["peakUsers"] as? Int ?? 0

        var c = cell.defaultContentConfiguration()
        c.text = name
        c.secondaryText = "在线 \(users.count)  |  消息 \(msgs.count)  |  峰值 \(peak)"
        cell.contentConfiguration = c
        cell.accessoryType = .disclosureIndicator
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let room = rooms[indexPath.row]
        let name = room["name"] as? String ?? room["roomName"] as? String ?? ""

        let sheet = UIAlertController(title: name, message: "房间操作", preferredStyle: .actionSheet)

        sheet.addAction(UIAlertAction(title: "修改房间设置", style: .default) { [weak self] _ in
            self?.editRoom(name: name, room: room)
        })
        sheet.addAction(UIAlertAction(title: "发送房间公告", style: .default) { [weak self] _ in
            self?.sendRoomNotice(name: name)
        })
        sheet.addAction(UIAlertAction(title: "向房间发消息", style: .default) { [weak self] _ in
            self?.sendRoomMessage(name: name)
        })
        sheet.addAction(UIAlertAction(title: "删除房间", style: .destructive) { [weak self] _ in
            let confirm = UIAlertController(title: "确认删除 \(name)？", message: "此操作不可恢复", preferredStyle: .alert)
            confirm.addAction(UIAlertAction(title: "删除", style: .destructive) { _ in
                AdminSocket.shared.emit("admin-delete-room", name)
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { self?.load() }
            })
            confirm.addAction(UIAlertAction(title: "取消", style: .cancel))
            self?.present(confirm, animated: true)
        })
        sheet.addAction(UIAlertAction(title: "取消", style: .cancel))

        if let p = sheet.popoverPresentationController {
            p.sourceView = tableView
            p.sourceRect = tableView.rectForRow(at: indexPath)
        }
        present(sheet, animated: true)
    }

    // 修改房间设置
    private func editRoom(name: String, room: [String: Any]) {
        let settings = room["settings"] as? [String: Any] ?? [:]
        let vc = RoomSettingsViewController(roomName: name, settings: settings)
        navigationController?.pushViewController(vc, animated: true)
    }

    private func sendRoomNotice(name: String) {
        let a = UIAlertController(title: "房间公告", message: name, preferredStyle: .alert)
        a.addTextField { $0.placeholder = "公告内容" }
        a.addAction(UIAlertAction(title: "发送", style: .default) { _ in
            if let m = a.textFields?.first?.text, !m.isEmpty {
                AdminSocket.shared.emit("admin-room-system-message", ["roomName": name, "message": m])
            }
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    private func sendRoomMessage(name: String) {
        let a = UIAlertController(title: "向 \(name) 发消息", message: nil, preferredStyle: .alert)
        a.addTextField { $0.placeholder = "消息内容" }
        a.addAction(UIAlertAction(title: "发送", style: .default) { _ in
            if let m = a.textFields?.first?.text, !m.isEmpty {
                AdminSocket.shared.emit("admin-room-send-message", ["roomName": name, "message": m])
            }
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }
}

// MARK: - 房间设置编辑

class RoomSettingsViewController: UITableViewController {

    private let roomName: String
    private var flags: [(key: String, label: String, value: Bool)] = []
    private var maxUsers: Int

    init(roomName: String, settings: [String: Any]) {
        self.roomName = roomName
        self.maxUsers = settings["maxUsers"] as? Int ?? 50
        super.init(style: .insetGrouped)
        self.title = "设置 - \(roomName)"

        let boolKeys: [(String, String)] = [
            ("allowPublicAccess", "公开访问"),
            ("allowMessages", "允许消息"),
            ("allowFiles", "允许文件"),
            ("allowAudio", "允许语音"),
            ("allowVideo", "允许视频"),
            ("allowCalls", "允许通话"),
            ("allowWhiteboard", "允许白板"),
            ("allowPolls", "允许投票"),
            ("allowGames", "允许游戏"),
        ]
        for (k, label) in boolKeys {
            flags.append((k, label, settings[k] as? Bool ?? true))
        }
    }
    required init?(coder: NSCoder) { fatalError() }

    override func viewDidLoad() {
        super.viewDidLoad()
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        navigationItem.rightBarButtonItem = UIBarButtonItem(
            title: "保存", style: .done, target: self, action: #selector(save))
    }

    override func numberOfSections(in tableView: UITableView) -> Int { 2 }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        return section == 0 ? "人数上限" : "功能开关"
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return section == 0 ? 1 : flags.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        var c = cell.defaultContentConfiguration()
        if indexPath.section == 0 {
            c.text = "最大用户数"
            c.secondaryText = "\(maxUsers)"
            cell.accessoryType = .disclosureIndicator
        } else {
            let f = flags[indexPath.row]
            c.text = f.label
            cell.accessoryType = f.value ? .checkmark : .none
        }
        cell.contentConfiguration = c
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        if indexPath.section == 0 {
            let a = UIAlertController(title: "最大用户数", message: nil, preferredStyle: .alert)
            a.addTextField {
                $0.text = "\(self.maxUsers)"
                $0.keyboardType = .numberPad
            }
            a.addAction(UIAlertAction(title: "确定", style: .default) { _ in
                if let t = a.textFields?.first?.text, let n = Int(t) { self.maxUsers = n }
                self.tableView.reloadData()
            })
            a.addAction(UIAlertAction(title: "取消", style: .cancel))
            present(a, animated: true)
        } else {
            flags[indexPath.row].value.toggle()
            tableView.reloadRows(at: [indexPath], with: .automatic)
        }
    }

    @objc private func save() {
        var settings: [String: Any] = ["maxUsers": maxUsers]
        for f in flags { settings[f.key] = f.value }
        AdminSocket.shared.emit("admin-update-room", [
            "roomName": roomName,
            "updates": ["settings": settings]
        ])
        navigationController?.popViewController(animated: true)
    }
}

// MARK: - 好友管理（增删）

class FriendsViewController: UITableViewController {

    private var friendships: [[String: Any]] = []
    private var onlineUsers: [[String: Any]] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "好友管理"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r

        navigationItem.rightBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .add, target: self, action: #selector(addFriend))

        AdminSocket.shared.on("admin-friends-list") { [weak self] data in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let arr = data as? [[String: Any]] {
                    self.friendships = arr
                    self.tableView.reloadData()
                    self.tableView.refreshControl?.endRefreshing()
                }
            }
        }
        AdminSocket.shared.on("user-joined") { [weak self] data in
            DispatchQueue.main.async {
                guard let self = self, let d = data as? [String: Any],
                      let list = d["users"] as? [[String: Any]] else { return }
                self.onlineUsers = list
            }
        }
        load()
    }

    @objc private func load() {
        AdminSocket.shared.emit("admin-get-friends")
        AdminSocket.shared.emit("admin-get-users")
    }

    // 新增好友关系
    @objc private func addFriend() {
        AdminSocket.shared.emit("admin-get-users")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in
            guard let self = self else { return }
            let users = self.onlineUsers
            guard users.count >= 2 else {
                let a = UIAlertController(title: "至少需要 2 个在线用户", message: "当前在线 \(users.count) 人", preferredStyle: .alert)
                a.addAction(UIAlertAction(title: "确定", style: .default))
                self.present(a, animated: true)
                return
            }

            let pick = UIAlertController(title: "选择用户A", message: nil, preferredStyle: .actionSheet)
            for u in users {
                let name = u["username"] as? String ?? "?"
                pick.addAction(UIAlertAction(title: name, style: .default) { _ in
                    self.pickFriend(userA: u, allUsers: users)
                })
            }
            pick.addAction(UIAlertAction(title: "取消", style: .cancel))
            if let p = pick.popoverPresentationController {
                p.sourceView = self.view; p.sourceRect = self.view.bounds
            }
            self.present(pick, animated: true)
        }
    }

    private func pickFriend(userA: [String: Any], allUsers: [[String: Any]]) {
        let aName = userA["username"] as? String ?? "?"
        let pick = UIAlertController(title: "为 \(aName) 选择好友", message: nil, preferredStyle: .actionSheet)
        for u in allUsers {
            guard (u["socketId"] as? String) != (userA["socketId"] as? String) else { continue }
            let name = u["username"] as? String ?? "?"
            pick.addAction(UIAlertAction(title: name, style: .default) { [weak self] _ in
                AdminSocket.shared.emit("admin-add-friendship", [
                    "userSocketId": userA["socketId"] as? String ?? "",
                    "friendSocketId": u["socketId"] as? String ?? ""
                ])
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { self?.load() }
            })
        }
        pick.addAction(UIAlertAction(title: "取消", style: .cancel))
        if let p = pick.popoverPresentationController {
            p.sourceView = view; p.sourceRect = view.bounds
        }
        present(pick, animated: true)
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return friendships.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let f = friendships[indexPath.row]
        let u = f["username"] as? String ?? "?"
        let fu = f["friendUsername"] as? String ?? "?"
        var c = cell.defaultContentConfiguration()
        c.text = "\(u) → \(fu)"
        c.secondaryText = "点击删除好友关系"
        cell.contentConfiguration = c
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let f = friendships[indexPath.row]
        let u = f["username"] as? String ?? "?"
        let fu = f["friendUsername"] as? String ?? "?"

        let a = UIAlertController(title: "删除好友关系", message: "\(u) ↔ \(fu)", preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "删除", style: .destructive) { [weak self] _ in
            AdminSocket.shared.emit("admin-delete-friendship", [
                "userSocketId": f["userSocketId"] as? String ?? "",
                "friendSocketId": f["friendSocketId"] as? String ?? ""
            ])
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { self?.load() }
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }
}
