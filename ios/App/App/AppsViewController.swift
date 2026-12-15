import UIKit
import UniformTypeIdentifiers

// MARK: - APP 管理（增删改）

class AppsViewController: UITableViewController {

    private var apps: [[String: Any]] = []
    private var pushHistory: [[String: Any]] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "APP 管理"
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r

        navigationItem.rightBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .add, target: self, action: #selector(uploadApp))

        load()
    }

    @objc private func load() {
        AdminAPI.shared.get("/api/admin/apps/list") { [weak self] res in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if case .success(let j) = res {
                    self.apps = j["apps"] as? [[String: Any]] ?? []
                    self.pushHistory = j["pushHistory"] as? [[String: Any]] ?? []
                }
                self.tableView.reloadData()
                self.tableView.refreshControl?.endRefreshing()
            }
        }
    }

    // MARK: 上传（新增）

    @objc private func uploadApp() {
        let picker = UIDocumentPickerViewController(
            forOpeningContentTypes: [UTType(filenameExtension: "ipa") ?? .data,
                                     UTType(filenameExtension: "apk") ?? .data,
                                     .data], asCopy: true)
        picker.delegate = self
        picker.allowsMultipleSelection = false
        present(picker, animated: true)
    }

    private func askAppInfo(fileURL: URL) {
        let ext = fileURL.pathExtension.lowercased()
        let a = UIAlertController(title: "上传 APP", message: "文件：\(fileURL.lastPathComponent)\n格式：\(ext)", preferredStyle: .alert)
        a.addTextField { $0.placeholder = "APP 名称（必填）" }
        a.addTextField { $0.placeholder = "版本号（必填，如 1.0.0）" }
        a.addTextField { $0.placeholder = "包名（可选）" }
        a.addTextField { $0.placeholder = "Bundle ID（iOS 可选）" }
        a.addTextField { $0.placeholder = "描述（可选）" }
        a.addAction(UIAlertAction(title: "上传", style: .default) { [weak self] _ in
            guard let name = a.textFields?[0].text, !name.isEmpty,
                  let ver = a.textFields?[1].text, !ver.isEmpty else {
                self?.toast("名称和版本号必填"); return
            }
            guard let data = try? Data(contentsOf: fileURL) else {
                self?.toast("读取文件失败"); return
            }
            self?.performUpload(
                name: name, version: ver,
                packageName: a.textFields?[2].text ?? "",
                bundleId: a.textFields?[3].text ?? "",
                desc: a.textFields?[4].text ?? "",
                filename: fileURL.lastPathComponent,
                data: data)
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    private func performUpload(name: String, version: String, packageName: String,
                               bundleId: String, desc: String,
                               filename: String, data: Data) {
        let hud = showHUD("上传中…")
        let mime = filename.lowercased().hasSuffix(".apk")
            ? "application/vnd.android.package-archive"
            : "application/octet-stream"
        AdminAPI.shared.upload(
            "/api/admin/apps/upload",
            files: [(name: "appFile", filename: filename, data: data, mime: mime)],
            fields: ["name": name, "version": version,
                     "packageName": packageName, "bundleId": bundleId,
                     "description": desc]
        ) { [weak self] res in
            DispatchQueue.main.async {
                hud.dismiss(animated: true)
                switch res {
                case .success(let j):
                    if (j["success"] as? Bool) == true {
                        self?.toast("上传成功")
                        self?.load()
                    } else {
                        self?.toast("失败：\(j["error"] as? String ?? "未知")")
                    }
                case .failure(let e):
                    self?.toast("失败：\(e.localizedDescription)")
                }
            }
        }
    }

    // MARK: TableView

    override func numberOfSections(in tableView: UITableView) -> Int { 2 }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        return section == 0 ? "APP 列表（\(apps.count)）" : "推送历史"
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return section == 0 ? apps.count : min(pushHistory.count, 20)
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        var c = cell.defaultContentConfiguration()

        if indexPath.section == 0 {
            let a = apps[indexPath.row]
            let name = a["name"] as? String ?? "?"
            let ver = a["version"] as? String ?? "?"
            let active = a["isActive"] as? Bool ?? false
            let signed = a["isSigned"] as? Bool ?? false
            let size = a["size"] as? Int ?? 0
            let dl = a["downloadCount"] as? Int ?? 0

            c.text = "\(active ? "🟢" : "⚫️") \(name)  v\(ver)" + (signed ? "  ✅已签" : "")
            c.secondaryText = "\(size / 1024 / 1024)MB · 下载 \(dl) 次 · \(active ? "已启用" : "已禁用")"
            cell.accessoryType = .disclosureIndicator
        } else {
            let p = pushHistory[indexPath.row]
            c.text = p["title"] as? String ?? "推送"
            let t = p["pushTime"] as? String ?? ""
            c.secondaryText = "\(p["appName"] as? String ?? "") \(t.prefix(10))"
        }
        cell.contentConfiguration = c
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        guard indexPath.section == 0 else { return }
        let app = apps[indexPath.row]
        let id = app["id"] as? String ?? ""
        let name = app["name"] as? String ?? "?"
        let ver = app["version"] as? String ?? "?"
        let active = app["isActive"] as? Bool ?? false
        let isIPA = (app["originalName"] as? String ?? "").lowercased().hasSuffix(".ipa")

        let sheet = UIAlertController(title: "\(name) v\(ver)", message: "APP 操作", preferredStyle: .actionSheet)

        sheet.addAction(UIAlertAction(title: active ? "⏸ 禁用此 APP" : "▶️ 启用此 APP", style: .default) { [weak self] _ in
            // POST /api/admin/apps/:id/toggle { isActive }
            AdminAPI.shared.post("/api/admin/apps/\(id)/toggle",
                                 body: ["isActive": !active]) { _ in
                DispatchQueue.main.async {
                    self?.toast(active ? "已禁用" : "已启用")
                    self?.load()
                }
            }
        })

        sheet.addAction(UIAlertAction(title: "🚀 推送更新", style: .default) { [weak self] _ in
            self?.pushUpdate(app: app)
        })

        if isIPA {
            sheet.addAction(UIAlertAction(title: "🔐 重签名", style: .default) { [weak self] _ in
                self?.resignApp(id: id, name: name)
            })
sheet.addAction(UIAlertAction(title: "📥 远程安装", style: .default) { [weak self] _ in
    guard let self = self else { return }
    let baseUrl = AdminAPI.shared.serverBaseURL
    let itmsUrl = "itms-services://?action=download-manifest&url=\(baseUrl)/apps/install/\(id)"
    guard let url = URL(string: itmsUrl.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? itmsUrl) else { return }
    UIApplication.shared.open(url, options: [:], completionHandler: nil)
})
        }

        sheet.addAction(UIAlertAction(title: "🗑 删除 APP", style: .destructive) { [weak self] _ in
            let confirm = UIAlertController(title: "删除 \(name)？", message: "文件将被删除，不可恢复", preferredStyle: .alert)
            confirm.addAction(UIAlertAction(title: "删除", style: .destructive) { _ in
                // DELETE /api/admin/apps/:id
                AdminAPI.shared.delete("/api/admin/apps/\(id)") { _ in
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

    // MARK: 推送

    private func pushUpdate(app: [String: Any]) {
        let id = app["id"] as? String ?? ""
        let name = app["name"] as? String ?? "?"
        let ver = app["version"] as? String ?? "?"

        let a = UIAlertController(title: "推送 \(name)", message: "版本 \(ver)", preferredStyle: .alert)
        a.addTextField { $0.text = "\(name) 有新版本" ; $0.placeholder = "标题" }
        a.addTextField { $0.text = "版本 \(ver) 可用"; $0.placeholder = "内容" }
        a.addAction(UIAlertAction(title: "全体用户", style: .default) { [weak self] _ in
            self?.doPush(appId: id, title: a.textFields?[0].text ?? "", content: a.textFields?[1].text ?? "", target: "all", force: false)
        })
        a.addAction(UIAlertAction(title: "强制更新", style: .destructive) { [weak self] _ in
            self?.doPush(appId: id, title: a.textFields?[0].text ?? "", content: a.textFields?[1].text ?? "", target: "all", force: true)
        })
        a.addAction(UIAlertAction(title: "取消", style: .cancel))
        present(a, animated: true)
    }

    private func doPush(appId: String, title: String, content: String, target: String, force: Bool) {
        // POST /api/admin/apps/push { appId, title, content, target, forceUpdate }
        AdminAPI.shared.post("/api/admin/apps/push", body: [
            "appId": appId, "title": title, "content": content,
            "target": target, "forceUpdate": force
        ]) { [weak self] res in
            DispatchQueue.main.async {
                switch res {
                case .success(let j):
                    let ok = (j["success"] as? Bool) ?? false
                    let delivered = j["delivered"] as? Int ?? 0
                    self?.toast(ok ? "推送成功（\(delivered) 人在线）" : "推送失败")
                    if ok { self?.load() }
                case .failure(let e):
                    self?.toast("失败：\(e.localizedDescription)")
                }
            }
        }
    }

    // MARK: 重签名

    private func resignApp(id: String, name: String) {
        AdminAPI.shared.get("/api/admin/certs/list") { [weak self] res in
            DispatchQueue.main.async {
                guard let self = self else { return }
                guard case .success(let j) = res,
                      let certs = j["certs"] as? [[String: Any]] else {
                    self.toast("获取证书失败"); return
                }
                let valid = certs.filter { ($0["status"] as? String) == "ok" }
                guard !valid.isEmpty else {
                    self.toast("没有可用证书，请先上传证书"); return
                }
                let pick = UIAlertController(title: "选择签名证书", message: name, preferredStyle: .actionSheet)
                for c in valid {
                    let cn = c["name"] as? String ?? "?"
                    let cid = c["id"] as? String ?? ""
                    pick.addAction(UIAlertAction(title: cn, style: .default) { _ in
                        AdminAPI.shared.post("/api/admin/apps/\(id)/resign",
                                             body: ["certId": cid]) { r in
                            DispatchQueue.main.async {
                                switch r {
                                case .success(let x):
                                    let ok = (x["success"] as? Bool) ?? false
                                    self.toast(ok ? "重签名成功" : "失败：\(x["error"] as? String ?? "")")
                                    if ok { self.load() }
                                case .failure(let e):
                                    self.toast("失败：\(e.localizedDescription)")
                                }
                            }
                        }
                    })
                }
                pick.addAction(UIAlertAction(title: "取消", style: .cancel))
                if let p = pick.popoverPresentationController {
                    p.sourceView = self.view; p.sourceRect = self.view.bounds
                }
                self.present(pick, animated: true)
            }
        }
    }

    // MARK: 工具

    private func showHUD(_ text: String) -> UIAlertController {
        let a = UIAlertController(title: nil, message: text, preferredStyle: .alert)
        present(a, animated: true)
        return a
    }

    private func toast(_ s: String) {
        let a = UIAlertController(title: nil, message: s, preferredStyle: .alert)
        present(a, animated: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { a.dismiss(animated: true) }
    }
}

extension AppsViewController: UIDocumentPickerDelegate {
    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        guard let url = urls.first else { return }
        askAppInfo(fileURL: url)
    }
}
