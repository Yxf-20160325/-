import UIKit

/// 详情页：展示某个 API 的数据
class DetailViewController: UITableViewController {

    private let apiKey: String
    private var rows: [(key: String, value: String)] = []
    private var rawJSON: [String: Any]?

    init(apiKey: String, title: String) {
        self.apiKey = apiKey
        super.init(style: .plain)
        self.title = title
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "cell")
        tableView.tableFooterView = UIView()
        loadData()
    }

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

    private func loadData() {
        let spinner = UIActivityIndicatorView(style: .medium)
        spinner.startAnimating()
        navigationItem.rightBarButtonItem = UIBarButtonItem(customView: spinner)

        AdminAPI.shared.get(apiPath) { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.navigationItem.rightBarButtonItem = nil
                switch result {
                case .success(let json):
                    self.rawJSON = json
                    self.rows = self.parseJSON(json)
                    self.tableView.reloadData()
                case .failure(let error):
                    self.rows = [("错误", error.localizedDescription)]
                    self.tableView.reloadData()
                }
            }
        }
    }

    /// 把 JSON 转成可展示的 key-value
    private func parseJSON(_ json: [String: Any]) -> [(key: String, value: String)] {
        var result: [(String, String)] = []

        for (key, value) in json {
            if let num = value as? NSNumber {
                result.append((key, "\(num)"))
            } else if let str = value as? String {
                result.append((key, str))
            } else if let arr = value as? [[String: Any]] {
                // 数组：展示数量 + 前几条摘要
                result.append(("\(key)（共\(arr.count)条）", ""))
                for (i, item) in arr.prefix(20).enumerated() {
                    let summary = item.compactMap { k, v -> String? in
                        if let s = v as? String { return "\(k)=\(s)" }
                        if let n = v as? NSNumber { return "\(k)=\(n)" }
                        return nil
                    }.prefix(3).joined(separator: ", ")
                    result.append(("  #\(i + 1)", summary))
                }
            } else if let dict = value as? [String: Any] {
                result.append(("\(key)", ""))
                for (k, v) in dict {
                    result.append(("  \(k)", "\(v)"))
                }
            }
        }
        return result
    }

    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        return rows.count
    }

    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell", for: indexPath)
        let row = rows[indexPath.row]
        var config = cell.defaultContentConfiguration()
        config.text = row.key
        config.secondaryText = row.value
        config.secondaryTextProperties.color = .secondaryLabel
        config.secondaryTextProperties.numberOfLines = 2
        cell.contentConfiguration = config
        return cell
    }
}
