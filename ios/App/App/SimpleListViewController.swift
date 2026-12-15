import UIKit

// MARK: - 通用 REST 列表页

class SimpleListViewController: UITableViewController {

    private let apiKey: String
    private var rows: [(String, String)] = []

    init(apiKey: String, title: String) {
        self.apiKey = apiKey
        super.init(style: .insetGrouped)
        self.title = title
    }
    required init?(coder: NSCoder) { fatalError() }

    private var apiPath: String {
        switch apiKey {
        case "status": return "/api/admin/system-status"
        case "analytics": return "/api/admin/user-analytics"
        case "apps": return "/api/admin/apps/list"
        case "certs": return "/api/admin/certs/list"
        case "calls": return "/api/admin/calls"
        case "feedback": return "/api/admin/feedback"
        case "logs": return "/api/admin/system-logs"
        case "threat": return "/api/admin/threat-log"
        default: return ""
        }
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r
        load()
    }

    @objc private func load() {
        AdminAPI.shared.get(apiPath) { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self else { return }
                switch result {
                case .success(let json):
                    self.rows = self.parse(json)
                case .failure(let e):
                    self.rows = [("错误", e.localizedDescription)]
                }
                self.tableView.reloadData()
                self.tableView.refreshControl?.endRefreshing()
            }
        }
    }

    private func parse(_ json: [String: Any]) -> [(String, String)] {
        var out: [(String, String)] = []
        for (k, v) in json.sorted(by: { $0.key < $1.key }) {
            if let n = v as? NSNumber { out.append((k, "\(n)")) }
            else if let s = v as? String { out.append((k, s)) }
            else if let arr = v as? [[String: Any]] {
                out.append(("\(k)（\(arr.count) 条）", ""))
                for (i, item) in arr.prefix(30).enumerated() {
                    let s = item.compactMap { kk, vv -> String? in
                        if let x = vv as? String, !x.isEmpty { return "\(kk)=\(x)" }
                        if let x = vv as? NSNumber { return "\(kk)=\(x)" }
                        return nil
                    }.prefix(3).joined(separator: " · ")
                    out.append(("  #\(i+1)", s))
                }
            } else if let d = v as? [String: Any] {
                for (kk, vv) in d { out.append(("\(k).\(kk)", "\(vv)")) }
            }
        }
        return out
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return rows.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let (k, v) = rows[indexPath.row]
        var c = cell.defaultContentConfiguration()
        c.text = k
        c.secondaryText = v
        c.secondaryTextProperties.numberOfLines = 3
        c.secondaryTextProperties.color = .secondaryLabel
        cell.contentConfiguration = c
        return cell
    }
}

// MARK: - 消息管理

class MessagesViewController: UITableViewController {

    private var messages: [[String: Any]] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "消息管理"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r

        navigationItem.rightBarButtonItem = UIBarButtonItem(
            title: "清空", style: .plain, target: self, action: #selector(clearAll))

        AdminSocket.shared.on("admin-messages") { [weak self] data in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let arr = data as? [[String: Any]] {
                    self.messages = arr
                } else if let d = data as? [String: Any], let arr = d["messages"] as? [[String: Any]] {
                    self.messages = arr
                }
                self.tableView.reloadData()
                self.tableView.refreshControl?.endRefreshing()
            }
        }
        load()
    }

    @objc private func load() {
        AdminSocket.shared.emit("admin-get-messages")
    }

    @objc private func clearAll() {
        let a = UIAlertController(title: "清空消息", message: "将清空所有房间的消息，不可恢复", preferredStyle: .alert)
        a.addTextField { $0.placeholder = "房间名（留空=全部）" }
        a.addAction(UIAlertAction(title: "清空", style: .destructive) { [weak self] _ in
            let room = a.textFields?.first?.text ?? ""
            // 服务端：admin-clear-messages
            AdminSocket.shared.emit("admin-clear-messages", room.isEmpty ? [:] : ["roomName": room])
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { self?.load() }
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return messages.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let m = messages[indexPath.row]
        let user = m["username"] as? String ?? "?"
        let text = m["message"] as? String ?? ""
        let room = m["roomName"] as? String ?? "-"
        var c = cell.defaultContentConfiguration()
        c.text = "\(user)  ·  \(room)"
        c.secondaryText = text
        c.secondaryTextProperties.numberOfLines = 3
        cell.contentConfiguration = c
        return cell
    }
}

// MARK: - 禁言管理

class MutedUsersViewController: UITableViewController {

    private var muted: [[String: Any]] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "禁言管理"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r

        AdminSocket.shared.on("admin-muted-users") { [weak self] data in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let arr = data as? [[String: Any]] { self.muted = arr }
                self.tableView.reloadData()
                self.tableView.refreshControl?.endRefreshing()
            }
        }
        load()
    }

    @objc private func load() {
        AdminSocket.shared.emit("admin-get-muted-users")
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return muted.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let m = muted[indexPath.row]
        let name = m["username"] as? String ?? "?"
        let end = m["endTime"] as? Int ?? 0
        let reason = m["reason"] as? String ?? ""
        let expire: String
        if end == -1 { expire = "永久" }
        else {
            let d = Date(timeIntervalSince1970: TimeInterval(end) / 1000)
            let f = DateFormatter(); f.dateFormat = "MM-dd HH:mm"
            expire = f.string(from: d)
        }
        var c = cell.defaultContentConfiguration()
        c.text = name
        c.secondaryText = "到期 \(expire) · \(reason)"
        cell.contentConfiguration = c
        cell.accessoryType = .disclosureIndicator
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let m = muted[indexPath.row]
        let sid = m["socketId"] as? String ?? ""
        let name = m["username"] as? String ?? "?"
        let a = UIAlertController(title: "解除 \(name) 的禁言？", message: nil, preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "解除", style: .destructive) { [weak self] _ in
            // 服务端：admin-unmute-user 接收 socketId 字符串
            AdminSocket.shared.emit("admin-unmute-user", sid)
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { self?.load() }
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }
}

// MARK: - 发布更新

class PublishUpdateViewController: UITableViewController {

    private var apps: [[String: Any]] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "发布更新"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        AdminAPI.shared.get("/api/admin/apps/list") { [weak self] res in
            DispatchQueue.main.async {
                if case .success(let j) = res, let arr = j["apps"] as? [[String: Any]] {
                    self?.apps = arr
                    self?.tableView.reloadData()
                }
            }
        }
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return apps.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let a = apps[indexPath.row]
        var c = cell.defaultContentConfiguration()
        c.text = (a["name"] as? String ?? "?") + "  v" + (a["version"] as? String ?? "?")
        c.secondaryText = "点击推送更新"
        cell.contentConfiguration = c
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let a = apps[indexPath.row]
        let name = a["name"] as? String ?? "APP"
        let ver = a["version"] as? String ?? ""
        // 服务端：admin-publish-update { version, content, forceUpdate, target, probability, specificUsers }
        let alert = UIAlertController(title: "推送 \(name)", message: "版本 \(ver)", preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "推送给全体", style: .default) { [weak self] _ in
            AdminSocket.shared.emit("admin-publish-update", [
                "version": ver,
                "content": "\(name) v\(ver) 已发布",
                "forceUpdate": false,
                "target": "all"
            ])
            self?.toast("已推送")
        })
        alert.addAction(UIAlertAction(title: "强制更新", style: .destructive) { [weak self] _ in
            AdminSocket.shared.emit("admin-publish-update", [
                "version": ver,
                "content": "\(name) v\(ver) 已发布（必须更新）",
                "forceUpdate": true,
                "target": "all"
            ])
            self?.toast("已强制推送")
        })
        alert.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(alert, animated: true)
    }

    private func toast(_ s: String) {
        let a = UIAlertController(title: nil, message: s, preferredStyle: .alert)
        present(a, animated: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { a.dismiss(animated: true) }
    }
}
