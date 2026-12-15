import UIKit
import WebKit

class AdminWKViewController: UIViewController, WKNavigationDelegate {

    private var webView: WKWebView!
    private let adminPassword = "Yxf20160325"
    private var isAuthenticated = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground

        setupLoginUI()
        setupWebView()
        showLogin()

        print("[Admin] AdminWKViewController loaded")
    }

    private func setupLoginUI() {
        let container = UIView()
        container.backgroundColor = .systemGroupedBackground
        container.layer.cornerRadius = 16
        container.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(container)

        let titleLabel = UILabel()
        titleLabel.text = "ChatRoom Admin"
        titleLabel.font = .boldSystemFont(ofSize: 24)
        titleLabel.textAlignment = .center
        titleLabel.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(titleLabel)

        let subtitleLabel = UILabel()
        subtitleLabel.text = "管理员后台面板"
        subtitleLabel.font = .systemFont(ofSize: 16)
        subtitleLabel.textColor = .secondaryLabel
        subtitleLabel.textAlignment = .center
        subtitleLabel.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(subtitleLabel)

        let passwordField = UITextField()
        passwordField.placeholder = "输入管理员密码"
        passwordField.isSecureTextEntry = true
        passwordField.borderStyle = .roundedRect
        passwordField.font = .systemFont(ofSize: 16)
        passwordField.translatesAutoresizingMaskIntoConstraints = false
        passwordField.addTarget(self, action: #selector(passwordChanged), for: .editingChanged)
        container.addSubview(passwordField)

        let loginButton = UIButton(type: .system)
        loginButton.setTitle("登录", for: .normal)
        loginButton.titleLabel?.font = .boldSystemFont(ofSize: 16)
        loginButton.backgroundColor = .systemBlue
        loginButton.setTitleColor(.white, for: .normal)
        loginButton.layer.cornerRadius = 8
        loginButton.isEnabled = false
        loginButton.addTarget(self, action: #selector(loginTapped), for: .touchUpInside)
        loginButton.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(loginButton)

        let errorLabel = UILabel()
        errorLabel.textColor = .systemRed
        errorLabel.font = .systemFont(ofSize: 14)
        errorLabel.textAlignment = .center
        errorLabel.numberOfLines = 0
        errorLabel.isHidden = true
        errorLabel.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(errorLabel)

        NSLayoutConstraint.activate([
            container.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            container.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            container.widthAnchor.constraint(equalTo: view.widthAnchor, multiplier: 0.85),
            titleLabel.topAnchor.constraint(equalTo: container.topAnchor, constant: 30),
            titleLabel.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 20),
            titleLabel.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -20),
            subtitleLabel.topAnchor.constraint(equalTo: titleLabel.bottomAnchor, constant: 8),
            subtitleLabel.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 20),
            subtitleLabel.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -20),
            passwordField.topAnchor.constraint(equalTo: subtitleLabel.bottomAnchor, constant: 24),
            passwordField.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 20),
            passwordField.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -20),
            passwordField.heightAnchor.constraint(equalToConstant: 44),
            loginButton.topAnchor.constraint(equalTo: passwordField.bottomAnchor, constant: 16),
            loginButton.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 20),
            loginButton.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -20),
            loginButton.heightAnchor.constraint(equalToConstant: 44),
            errorLabel.topAnchor.constraint(equalTo: loginButton.bottomAnchor, constant: 12),
            errorLabel.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 20),
            errorLabel.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -20),
            errorLabel.bottomAnchor.constraint(lessThanOrEqualTo: container.bottomAnchor, constant: -20),
        ])

        // 保存引用供后续使用
        self.passwordField = passwordField
        self.loginButton = loginButton
        self.errorLabel = errorLabel
        self.loginContainer = container
    }

    private var passwordField: UITextField!
    private var loginButton: UIButton!
    private var errorLabel: UILabel!
    private var loginContainer: UIView!

    private func setupWebView() {
        let config = WKWebViewConfiguration()
        config.preferences.javaScriptEnabled = true
        webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = self
        webView.translatesAutoresizingMaskIntoConstraints = false
        webView.isHidden = true
        view.addSubview(webView)

        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: view.topAnchor),
            webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            webView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])

        loadAdminHTML()
    }

    private func loadAdminHTML() {
        // 尝试多种方式加载 admin.html
        var htmlURL: URL? = nil

        // 方式1: Bundle 中的 public/admin.html
        if let path = Bundle.main.path(forResource: "admin", ofType: "html", inDirectory: "public") {
            htmlURL = URL(fileURLWithPath: path)
            print("[Admin] Found admin.html: \(path)")
        }

        // 方式2: Bundle 根目录
        if htmlURL == nil, let path = Bundle.main.path(forResource: "admin", ofType: "html") {
            htmlURL = URL(fileURLWithPath: path)
            print("[Admin] Found admin.html at root: \(path)")
        }

        // 方式3: 直接拼接
        if htmlURL == nil, let bundlePath = Bundle.main.bundlePath as NSString? {
            let p = bundlePath.appendingPathComponent("public/admin.html")
            if FileManager.default.fileExists(atPath: p) {
                htmlURL = URL(fileURLWithPath: p)
                print("[Admin] Found admin.html at: \(p)")
            }
        }

        guard let url = htmlURL else {
            print("[Admin] ERROR: admin.html not found in bundle!")
            let alert = UIAlertController(
                title: "资源未找到",
                message: "请在 Xcode 中将 AdminApp/public/ 文件夹作为 \"Folder Reference\" 添加到项目。",
                preferredStyle: .alert
            )
            alert.addAction(UIAlertAction(title: "确定", style: .default))
            present(alert, animated: true)
            return
        }

        let baseURL = url.deletingLastPathComponent()
        webView.loadFileURL(url, allowingReadAccessTo: baseURL)
    }

    private func showLogin() {
        webView.isHidden = true
        loginContainer.isHidden = false
        errorLabel.isHidden = true
        passwordField.text = nil
        loginButton.isEnabled = false
    }

    @objc private func passwordChanged() {
        loginButton.isEnabled = !(passwordField.text?.isEmpty ?? true)
    }

    @objc private func loginTapped() {
        guard let password = passwordField.text, !password.isEmpty else { return }

        if password == adminPassword {
            isAuthenticated = true
            errorLabel.isHidden = true
            loginContainer.isHidden = true
            webView.isHidden = false
            print("[Admin] Login successful")
        } else {
            errorLabel.text = "密码错误，请重试"
            errorLabel.isHidden = false
            passwordField.text = nil
            loginButton.isEnabled = false
        }
    }

    // MARK: - WKNavigationDelegate

    func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
        print("[Admin] WebView started loading")
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        print("[Admin] WebView finished loading")
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        print("[Admin] WebView failed: \(error.localizedDescription)")
        let alert = UIAlertController(title: "加载失败", message: error.localizedDescription, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "重试", style: .default) { _ in self.loadAdminHTML() })
        present(alert, animated: true)
    }
}
