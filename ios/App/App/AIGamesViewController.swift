import UIKit

// MARK: - AI 游戏管理

class AIGamesViewController: UITableViewController {

    private var games: [[String: Any]] = []
    private var thoughts: [[String: Any]] = []
    private var enabled: Bool = false

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "AI 游戏"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r
        load()
    }

    @objc private func load() {
        AdminAPI.shared.get("/api/admin/ai-games/status") { [weak self] res in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if case .success(let j) = res {
                    self.enabled = (j["enabled"] as? Bool) ?? false
                    self.games = j["games"] as? [[String: Any]] ?? []
                    self.thoughts = j["thoughts"] as? [[String: Any]] ?? []
                }
                self.tableView.reloadData()
                self.tableView.refreshControl?.endRefreshing()
            }
        }
    }

    override func numberOfSections(in tableView: UITableView) -> Int { 3 }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        switch section {
        case 0: return "AI 游戏总开关"
        case 1: return "进行中的游戏（\(games.count)）"
        default: return "AI 思考日志（最近 \(min(thoughts.count, 20)) 条）"
        }
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        switch section {
        case 0: return 1
        case 1: return games.count
        default: return min(thoughts.count, 20)
        }
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        var c = cell.defaultContentConfiguration()

        switch indexPath.section {
        case 0:
            c.text = enabled ? "✅ AI 游戏已启用" : "⚫️ AI 游戏已禁用"
            c.secondaryText = "点击切换"
            cell.accessoryType = .none

        case 1:
            let g = games[indexPath.row]
            let type = g["type"] as? String ?? "?"
            let status = g["status"] as? String ?? "?"
            let players = (g["players"] as? [[String: Any]] ?? [])
                .compactMap { $0["username"] as? String }
                .joined(separator: " vs ")
            let icon: String
            switch type {
            case "guess-number": icon = "🔢"
            case "gomoku": icon = "⚫️"
            case "go": icon = "♟"
            case "rps": icon = "✊"
            case "bomb": icon = "💣"
            case "snake": icon = "🐍"
            case "pictionary": icon = "🎨"
            default: icon = "🎮"
            }
            c.text = "\(icon) \(typeLabel(type))  · \(status == "playing" ? "进行中" : status)"
            c.secondaryText = players
            cell.accessoryType = .disclosureIndicator

        default:
            let t = thoughts[indexPath.row]
            c.text = t["action"] as? String ?? t["type"] as? String ?? "?"
            c.secondaryText = t["detail"] as? String ?? t["thought"] as? String ?? ""
            c.secondaryTextProperties.numberOfLines = 3
            cell.accessoryType = .none
        }

        cell.contentConfiguration = c
        return cell
    }

    private func typeLabel(_ t: String) -> String {
        switch t {
        case "guess-number": return "猜数字"
        case "gomoku": return "五子棋"
        case "go": return "围棋"
        case "rps": return "石头剪刀布"
        case "bomb": return "拆炸弹"
        case "snake": return "贪吃蛇"
        case "pictionary": return "你画我猜"
        default: return t
        }
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)

        if indexPath.section == 0 {
            // POST /api/admin/ai-games/toggle { enabled }
            // 关键：服务端读取 req.body.enabled，必须显式传当前状态的取反值
            let target = !enabled
            AdminAPI.shared.post("/api/admin/ai-games/toggle", body: ["enabled": target]) { [weak self] res in
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    switch res {
                    case .success(let j):
                        let en = (j["enabled"] as? Bool) ?? target
                        self.enabled = en
                        self.toast(en ? "✅ AI 游戏已启用" : "⛔️ AI 游戏已禁用（进行中的游戏已结束）")
                    case .failure(let e):
                        self.toast("操作失败：\(e.localizedDescription)")
                    }
                    self.load()
                }
            }
            return
        }

        guard indexPath.section == 1 else { return }
        let g = games[indexPath.row]
        let gameId = g["id"] as? String ?? ""
        let type = g["type"] as? String ?? ""
        let vc = GameDetailViewController(gameId: gameId, gameType: type, typeName: typeLabel(type))
        navigationController?.pushViewController(vc, animated: true)
    }

    private func toast(_ s: String) {
        let a = UIAlertController(title: nil, message: s, preferredStyle: .alert)
        present(a, animated: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { a.dismiss(animated: true) }
    }
}

// MARK: - 游戏详情（可看秘密数字、结束游戏）

class GameDetailViewController: UITableViewController {

    private let gameId: String
    private let gameType: String
    private var game: [String: Any] = [:]
    private var rows: [(String, String)] = []
    private var guessRows: [(String, String)] = []

    init(gameId: String, gameType: String, typeName: String) {
        self.gameId = gameId
        self.gameType = gameType
        super.init(style: .insetGrouped)
        title = typeName
    }
    required init?(coder: NSCoder) { fatalError() }

    override func viewDidLoad() {
        super.viewDidLoad()
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r

        navigationItem.rightBarButtonItem = UIBarButtonItem(
            title: "结束游戏", style: .plain, target: self, action: #selector(endGame))

        load()
    }

    @objc private func load() {
        AdminAPI.shared.get("/api/admin/ai-games/details?gameId=\(gameId)") { [weak self] res in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if case .success(let j) = res, let g = j["game"] as? [String: Any] {
                    self.game = g
                    self.buildRows()
                    self.tableView.reloadData()
                }
                self.tableView.refreshControl?.endRefreshing()
            }
        }
    }

    private func buildRows() {
        rows = []
        guessRows = []

        let status = game["status"] as? String ?? "?"
        let room = game["roomName"] as? String ?? "-"
        let start = game["startTime"] as? String ?? ""
        let end = game["endTime"] as? String ?? "-"
        let players = (game["players"] as? [[String: Any]] ?? [])
            .compactMap { $0["username"] as? String }
            .joined(separator: " vs ")

        rows.append(("状态", status == "playing" ? "进行中" : (status == "ended" ? "已结束" : status)))
        rows.append(("房间", room))
        rows.append(("玩家", players.isEmpty ? "-" : players))
        if !start.isEmpty { rows.append(("开始时间", String(start.prefix(19)))) }
        if !end.isEmpty && end != "-" { rows.append(("结束时间", String(end.prefix(19)))) }

        // 🔑 猜数字：秘密数字（兼容 guess-number / guessnumber 两种写法）
        let isGuessNumber = (gameType == "guess-number" || gameType == "guessnumber")
        if isGuessNumber {
            if let secret = game["secret"] as? Int {
                rows.append(("🔑 秘密数字", "\(secret)"))
            } else if let secretStr = game["secret"] as? String, let n = Int(secretStr) {
                rows.append(("🔑 秘密数字", "\(n)"))
            } else {
                rows.append(("🔑 秘密数字", "未返回（服务端需部署新版）"))
            }
        }

        // 赢家
        if let winner = game["winner"] as? String, !winner.isEmpty {
            let wname = game["players"] as? [[String: Any]]
            let name = wname?.first(where: { ($0["socketId"] as? String) == winner })?["username"] as? String
            rows.append(("🏆 获胜者", name ?? winner))
        }

        // 猜测历史
        if let guesses = game["guesses"] as? [String: Any] {
            for (player, list) in guesses {
                guard let arr = list as? [[String: Any]] else { continue }
                for (i, g) in arr.enumerated() {
                    let guess = g["guess"] as? Int ?? 0
                    let result = g["result"] as? String ?? ""
                    let icon: String
                    switch result {
                    case "low": icon = "⬆️ 太小"
                    case "high": icon = "⬇️ 太大"
                    case "correct": icon = "✅ 正确"
                    default: icon = result
                    }
                    guessRows.append(("\(player) #\(i+1)", "猜 \(guess) → \(icon)"))
                }
            }
        }

        // 猜数字次数统计
        if let counts = game["guessCounts"] as? [String: Any] {
            var s: [String] = []
            for (p, n) in counts {
                s.append("\(p): \(n) 次")
            }
            if !s.isEmpty { rows.append(("猜测次数", s.joined(separator: " · "))) }
        }
    }

    @objc private func endGame() {
        let a = UIAlertController(title: "结束游戏", message: "强制结束这局？", preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "结束", style: .destructive) { [weak self] _ in
            guard let self = self else { return }
            // POST /api/admin/ai-games/end { gameId }
            AdminAPI.shared.post("/api/admin/ai-games/end", body: ["gameId": self.gameId]) { res in
                DispatchQueue.main.async {
                    switch res {
                    case .success(let j):
                        let ok = (j["success"] as? Bool) ?? false
                        self.toast(ok ? "游戏已结束" : "失败：\(j["error"] as? String ?? "")")
                        if ok { self.load() }
                    case .failure(let e):
                        self.toast("失败：\(e.localizedDescription)")
                    }
                }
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

    override func numberOfSections(in tableView: UITableView) -> Int { guessRows.isEmpty ? 1 : 2 }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        if section == 0 { return "游戏信息" }
        return "猜测历史（\(guessRows.count)）"
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return section == 0 ? rows.count : guessRows.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let pair = indexPath.section == 0 ? rows[indexPath.row] : guessRows[indexPath.row]
        var c = cell.defaultContentConfiguration()
        c.text = pair.0
        c.secondaryText = pair.1
        c.secondaryTextProperties.numberOfLines = 3

        // 秘密数字高亮
        if pair.0.contains("秘密数字") {
            c.textProperties.color = .systemRed
            c.textProperties.font = .boldSystemFont(ofSize: 17)
            c.secondaryTextProperties.color = .systemRed
            c.secondaryTextProperties.font = .boldSystemFont(ofSize: 20)
        }

        cell.contentConfiguration = c
        return cell
    }
}
