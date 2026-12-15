import UIKit
import UniformTypeIdentifiers

// MARK: - 证书管理（增删查）

class CertsViewController: UITableViewController {

    private var certs: [[String: Any]] = []
    private var pendingP12: Data?
    private var pendingP12Name: String = ""
    private var pendingProv: Data?
    private var pendingProvName: String = ""

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "证书管理"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r

        navigationItem.rightBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .add, target: self, action: #selector(pickP12))

        load()
    }

    @objc private func load() {
        AdminAPI.shared.get("/api/admin/certs/list") { [weak self] res in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if case .success(let j) = res, let arr = j["certs"] as? [[String: Any]] {
                    self.certs = arr
                }
                self.tableView.reloadData()
                self.tableView.refreshControl?.endRefreshing()
            }
        }
    }

    // MARK: 上传（新增）—— 两步：先选 p12，再选 mobileprovision

    @objc private func pickP12() {
        let picker = UIDocumentPickerViewController(
            forOpeningContentTypes: [UTType(filenameExtension: "p12") ?? .data, .data],
            asCopy: true)
        picker.delegate = self
        picker.accessibilityHint = "p12"
        picker.allowsMultipleSelection = false
        present(picker, animated: true)
    }

    private func pickProvision() {
        let picker = UIDocumentPickerViewController(
            forOpeningContentTypes: [UTType(filenameExtension: "mobileprovision") ?? .data, .data],
            asCopy: true)
        picker.delegate = self
        picker.accessibilityHint = "prov"
        picker.allowsMultipleSelection = false
        present(picker, animated: true)
    }

    private func askCertInfo() {
        let a = UIAlertController(title: "上传证书", message: "已选 p12 + mobileprovision", preferredStyle: .alert)
        a.addTextField { $0.placeholder = "证书名称（如：企业分发证书）" }
        a.addTextField { $0.placeholder = "p12 密码"; $0.isSecureTextEntry = true }
        a.addAction(UIAlertAction(title: "上传", style: .default) { [weak self] _ in
            guard let self = self,
                  let name = a.textFields?[0].text, !name.isEmpty,
                  let pwd = a.textFields?[1].text,
                  let p12 = self.pendingP12, let prov = self.pendingProv else {
                self?.toast("请填写名称和密码"); return
            }
            self.doUpload(name: name, password: pwd, p12: p12, prov: prov)
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel) { [weak self] _ in
            self?.resetPending()
        })
        present(a, animated: true)
    }

    private func doUpload(name: String, password: String, p12: Data, prov: Data) {
        let hud = UIAlertController(title: nil, message: "上传中…", preferredStyle: .alert)
        present(hud, animated: true)

        AdminAPI.shared.upload(
            "/api/admin/certs/upload",
            files: [
                (name: "p12File", filename: pendingP12Name.isEmpty ? "cert.p12" : pendingP12Name,
                 data: p12, mime: "application/octet-stream"),
                (name: "mobileprovisionFile",
                 filename: pendingProvName.isEmpty ? "profile.mobileprovision" : pendingProvName,
                 data: prov, mime: "application/octet-stream")
            ],
            fields: ["name": name, "password": password]
        ) { [weak self] res in
            DispatchQueue.main.async {
                hud.dismiss(animated: true)
                switch res {
                case .success(let j):
                    let ok = (j["success"] as? Bool) ?? false
                    let msg = ok ? "证书上传成功" :
                        "失败：\(j["error"] as? String ?? (j["cert"] as? [String: Any])?["statusMsg"] as? String ?? "未知")"
                    self?.toast(msg)
                    if ok { self?.load() }
                case .failure(let e):
                    self?.toast("失败：\(e.localizedDescription)")
                }
                self?.resetPending()
            }
        }
    }

    private func resetPending() {
        pendingP12 = nil; pendingProv = nil
        pendingP12Name = ""; pendingProvName = ""
    }

    private func toast(_ s: String) {
        let a = UIAlertController(title: nil, message: s, preferredStyle: .alert)
        present(a, animated: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { a.dismiss(animated: true) }
    }

    // MARK: TableView

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return certs.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let c = certs[indexPath.row]
        let name = c["name"] as? String ?? "?"
        let status = c["status"] as? String ?? "?"
        let bundleId = c["bundleId"] as? String ?? ""
        let teamName = c["teamName"] as? String ?? ""
        let exp = c["expirationDate"] as? String ?? ""
        let statusMsg = c["statusMsg"] as? String ?? ""

        var cfg = cell.defaultContentConfiguration()
        cfg.text = "\(status == "ok" ? "✅" : "❌") \(name)"
        var sub = ""
        if !bundleId.isEmpty { sub += "Bundle: \(bundleId)\n" }
        if !teamName.isEmpty { sub += "团队: \(teamName)\n" }
        if !exp.isEmpty { sub += "过期: \(exp.prefix(10))" }
        if !statusMsg.isEmpty { sub += "\n⚠️ \(statusMsg)" }
        cfg.secondaryText = sub
        cfg.secondaryTextProperties.numberOfLines = 5
        cfg.secondaryTextProperties.color = .secondaryLabel
        cell.contentConfiguration = cfg
        cell.accessoryType = .disclosureIndicator
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let c = certs[indexPath.row]
        let id = c["id"] as? String ?? ""
        let name = c["name"] as? String ?? "?"

        let sheet = UIAlertController(title: name, message: "证书操作", preferredStyle: .actionSheet)
        sheet.addAction(UIAlertAction(title: "🗑 删除证书", style: .destructive) { [weak self] _ in
            let confirm = UIAlertController(title: "删除 \(name)？", message: "p12 和描述文件将被删除", preferredStyle: .alert)
            confirm.addAction(UIAlertAction(title: "删除", style: .destructive) { _ in
                // DELETE /api/admin/certs/:id
                AdminAPI.shared.delete("/api/admin/certs/\(id)") { _ in
                    DispatchQueue.main.async {
                        self?.toast("已删除")
                        self?.load()
                    }
                }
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
}

extension CertsViewController: UIDocumentPickerDelegate {
    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        guard let url = urls.first, let data = try? Data(contentsOf: url) else {
            toast("读取文件失败"); return
        }
        if controller.accessibilityHint == "p12" {
            pendingP12 = data
            pendingP12Name = url.lastPathComponent
            pickProvision()   // 继续选描述文件
        } else {
            pendingProv = data
            pendingProvName = url.lastPathComponent
            askCertInfo()     // 填名称和密码
        }
    }
}

// MARK: - 通话管理（查、结束、控制）

class CallsViewController: UITableViewController {

    private var calls: [[String: Any]] = []
    private var stats: [String: Any] = [:]

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "通话管理"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r

        navigationItem.rightBarButtonItem = UIBarButtonItem(
            title: "结束全部", style: .plain, target: self, action: #selector(endAll))

        load()
    }

    @objc private func load() {
        AdminAPI.shared.get("/api/admin/calls/stats") { [weak self] res in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if case .success(let j) = res {
                    self.stats = j
                    self.tableView.reloadSections(IndexSet(integer: 0), with: .automatic)
                }
            }
        }
        AdminAPI.shared.get("/api/admin/calls") { [weak self] res in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if case .success(let j) = res {
                    self.calls = j["calls"] as? [[String: Any]] ?? []
                }
                self.tableView.reloadData()
                self.tableView.refreshControl?.endRefreshing()
            }
        }
    }

    // 结束全部通话
    @objc private func endAll() {
        let a = UIAlertController(title: "结束全部通话", message: "所有进行中的通话将被强制结束", preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "结束", style: .destructive) { [weak self] _ in
            // POST /api/admin/calls/end-all
            AdminAPI.shared.post("/api/admin/calls/end-all", body: [:]) { _ in
                DispatchQueue.main.async {
                    self?.toast("已结束全部通话")
                    self?.load()
                }
            }
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    override func numberOfSections(in tableView: UITableView) -> Int { 2 }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        if section == 0 { return "通话统计" }
        return "进行中的通话（\(calls.count)）"
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return section == 0 ? 3 : calls.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        var c = cell.defaultContentConfiguration()

        if indexPath.section == 0 {
            let items: [(String, String)] = [
                ("进行中", "\(stats["ongoingCount"] as? Int ?? 0)"),
                ("今日通话", "\(stats["todayCount"] as? Int ?? 0)"),
                ("在线用户", "\(stats["onlineUsers"] as? Int ?? 0)")
            ]
            let (k, v) = items[indexPath.row]
            c.text = k
            c.secondaryText = v
            cell.accessoryType = .none
        } else {
            let call = calls[indexPath.row]
            let initiator = call["initiatorUsername"] as? String
                ?? call["initiator"] as? String ?? "?"
            let recipient = call["recipientUsername"] as? String
                ?? call["recipient"] as? String ?? "?"
            let type = call["callType"] as? String ?? call["type"] as? String ?? "audio"
            let start = call["startTime"] as? String ?? ""

            c.text = "\(type == "video" ? "📹" : "📞") \(initiator) ↔ \(recipient)"
            c.secondaryText = "开始：\(start.prefix(19))"
            cell.accessoryType = .disclosureIndicator
        }
        cell.contentConfiguration = c
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        guard indexPath.section == 1 else { return }
        let call = calls[indexPath.row]
        let callId = call["callId"] as? String ?? call["id"] as? String ?? ""
        let initiator = call["initiatorUsername"] as? String ?? "?"

        let sheet = UIAlertController(title: "通话 \(initiator)", message: callId, preferredStyle: .actionSheet)

        sheet.addAction(UIAlertAction(title: "🔇 静音", style: .default) { [weak self] _ in
            self?.control(callId: callId, type: "mute", enabled: true)
        })
        sheet.addAction(UIAlertAction(title: "🔊 取消静音", style: .default) { [weak self] _ in
            self?.control(callId: callId, type: "mute", enabled: false)
        })
        sheet.addAction(UIAlertAction(title: "📷 关闭摄像头", style: .default) { [weak self] _ in
            self?.control(callId: callId, type: "video", enabled: false)
        })
        sheet.addAction(UIAlertAction(title: "📷 开启摄像头", style: .default) { [weak self] _ in
            self?.control(callId: callId, type: "video", enabled: true)
        })
        sheet.addAction(UIAlertAction(title: "⛔️ 结束此通话", style: .destructive) { [weak self] _ in
            // POST /api/admin/calls/:callId/end
            AdminAPI.shared.post("/api/admin/calls/\(callId)/end", body: [:]) { _ in
                DispatchQueue.main.async {
                    self?.toast("通话已结束")
                    self?.load()
                }
            }
        })
        sheet.addAction(UIAlertAction(title: "取消", style: .cancel))

        if let p = sheet.popoverPresentationController {
            p.sourceView = tableView
            p.sourceRect = tableView.rectForRow(at: indexPath)
        }
        present(sheet, animated: true)
    }

    /// POST /api/admin/calls/:callId/control { type, enabled }
    private func control(callId: String, type: String, enabled: Bool) {
        AdminAPI.shared.post("/api/admin/calls/\(callId)/control",
                             body: ["type": type, "enabled": enabled]) { [weak self] res in
            DispatchQueue.main.async {
                switch res {
                case .success(let j):
                    let ok = (j["success"] as? Bool) ?? false
                    self?.toast(ok ? "已\(enabled ? "启用" : "关闭")\(type)" : "操作失败")
                case .failure(let e):
                    self?.toast("失败：\(e.localizedDescription)")
                }
            }
        }
    }

    private func toast(_ s: String) {
        let a = UIAlertController(title: nil, message: s, preferredStyle: .alert)
        present(a, animated: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { a.dismiss(animated: true) }
    }
}
