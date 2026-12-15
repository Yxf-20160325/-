import UIKit

/// 在线用户选择器：可滚动的列表（解决 actionSheet 按钮过多超出屏幕的问题）
class UserPickerViewController: UITableViewController {

    private var users: [[String: Any]] = []
    private var onPick: ((String, String) -> Void)?
    private let pickerTitle: String

    init(title: String, onPick: @escaping (String, String) -> Void) {
        self.pickerTitle = title
        self.onPick = onPick
        super.init(style: .insetGrouped)
        self.title = title
    }
    required init?(coder: NSCoder) { fatalError() }

    override func viewDidLoad() {
        super.viewDidLoad()
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")

        navigationItem.leftBarButtonItem = UIBarButtonItem(
            title: "取消", style: .plain, target: self, action: #selector(cancel))

        let r = UIRefreshControl()
        r.addTarget(self, action: #selector(load), for: .valueChanged)
        tableView.refreshControl = r

        AdminSocket.shared.on("user-joined") { [weak self] data in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let d = data as? [String: Any],
                   let list = d["users"] as? [[String: Any]] {
                    self.users = list.filter { !(($0["socketId"] as? String) ?? "").isEmpty }
                }
                self.tableView.reloadData()
                self.tableView.refreshControl?.endRefreshing()
            }
        }

        load()
    }

    @objc private func load() {
        AdminSocket.shared.ensureConnected()
        AdminSocket.shared.emit("admin-get-users")
    }

    @objc private func cancel() {
        dismiss(animated: true)
    }

    override func numberOfSections(in tableView: UITableView) -> Int { 1 }

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        return users.isEmpty ? "暂无在线用户" : "\(users.count) 人在线"
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return users.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let u = users[indexPath.row]
        let name = u["username"] as? String ?? "?"
        let role = u["role"] as? String ?? "user"
        let room = u["roomName"] as? String ?? "-"
        var c = cell.defaultContentConfiguration()
        c.text = name
        c.secondaryText = "[\(role)] · \(room)"
        cell.contentConfiguration = c
        cell.accessoryType = .disclosureIndicator
        return cell
    }

    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let u = users[indexPath.row]
        guard let sid = u["socketId"] as? String, !sid.isEmpty else { return }
        let name = u["username"] as? String ?? "?"
        let cb = onPick
        dismiss(animated: true) {
            cb?(sid, name)
        }
    }
}

/// 兼容旧调用方式的入口
class UserPicker: NSObject {

    /// 以可滚动列表形式弹出用户选择器
    static func present(from host: UIViewController,
                        title: String = "选择用户",
                        onPick: @escaping (String, String) -> Void) {
        AdminSocket.shared.ensureConnected()
        let vc = UserPickerViewController(title: title, onPick: onPick)
        let nav = UINavigationController(rootViewController: vc)
        nav.modalPresentationStyle = .formSheet
        // iPad / 大屏适配
        if let sheet = nav.sheetPresentationController {
            sheet.detents = [.medium(), .large()]
            sheet.prefersGrabberVisible = true
        }
        host.present(nav, animated: true)
    }
}
