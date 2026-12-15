import UIKit

/// 原生登录界面
class LoginViewController: UIViewController, UITextFieldDelegate {

    private let passwordField = UITextField()
    private let loginButton = UIButton(type: .system)
    private let errorLabel = UILabel()
    private let statusLabel = UILabel()
    private let spinner = UIActivityIndicatorView(style: .medium)
    private var socketLogin: SocketIOLogin?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 0.4, green: 0.49, blue: 0.92, alpha: 1.0)
        title = "管理后台"

        setupUI()
    }

    private func setupUI() {
        let titleLabel = UILabel()
        titleLabel.text = "ChatRoom Admin"
        titleLabel.font = .boldSystemFont(ofSize: 28)
        titleLabel.textColor = .white
        titleLabel.textAlignment = .center

        let subtitleLabel = UILabel()
        subtitleLabel.text = "管理员后台面板"
        subtitleLabel.font = .systemFont(ofSize: 15)
        subtitleLabel.textColor = UIColor(white: 1, alpha: 0.8)
        subtitleLabel.textAlignment = .center

        passwordField.placeholder = "请输入管理员密码"
        passwordField.isSecureTextEntry = true
        passwordField.borderStyle = .none
        passwordField.font = .systemFont(ofSize: 16)
        passwordField.backgroundColor = .white
        passwordField.layer.cornerRadius = 8
        passwordField.clipsToBounds = true
        passwordField.textAlignment = .center
        passwordField.heightAnchor.constraint(equalToConstant: 48).isActive = true
        passwordField.delegate = self
        passwordField.returnKeyType = .go

        loginButton.setTitle("登  录", for: .normal)
        loginButton.titleLabel?.font = .boldSystemFont(ofSize: 18)
        loginButton.backgroundColor = .white
        loginButton.setTitleColor(UIColor(red: 0.4, green: 0.49, blue: 0.92, alpha: 1.0), for: .normal)
        loginButton.layer.cornerRadius = 8
        loginButton.heightAnchor.constraint(equalToConstant: 48).isActive = true
        loginButton.addTarget(self, action: #selector(loginTapped), for: .touchUpInside)

        errorLabel.textColor = UIColor(red: 1, green: 0.85, blue: 0.85, alpha: 1)
        errorLabel.font = .systemFont(ofSize: 14)
        errorLabel.textAlignment = .center
        errorLabel.numberOfLines = 0
        errorLabel.isHidden = true

        statusLabel.textColor = .white
        statusLabel.font = .systemFont(ofSize: 14)
        statusLabel.textAlignment = .center

        spinner.color = .white
        spinner.hidesWhenStopped = true

        let stack = UIStackView(arrangedSubviews: [
            titleLabel, subtitleLabel, passwordField, loginButton, errorLabel, statusLabel, spinner
        ])
        stack.axis = .vertical
        stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)

        NSLayoutConstraint.activate([
            stack.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            stack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            stack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 40),
            stack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -40),
        ])
    }

    @objc private func loginTapped() {
        let password = passwordField.text ?? ""
        guard !password.isEmpty else {
            errorLabel.text = "请输入密码"
            errorLabel.isHidden = false
            return
        }

        errorLabel.isHidden = true
        loginButton.isEnabled = false
        spinner.startAnimating()
        statusLabel.text = "正在连接服务器…"
        passwordField.resignFirstResponder()

        // 使用完整 socket 客户端登录（保持连接供后续管理操作）
        AdminSocket.shared.connect(password: password) { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.spinner.stopAnimating()
                self.loginButton.isEnabled = true

                switch result {
                case .success(let token):
                    self.statusLabel.text = "登录成功"
                    AdminAPI.shared.setToken(token)
                    let panel = AdminPanelController(style: .insetGrouped)
                    self.navigationController?.pushViewController(panel, animated: true)
                case .failure(let error):
                    self.statusLabel.text = ""
                    self.errorLabel.text = "登录失败：\(error.localizedDescription)"
                    self.errorLabel.isHidden = false
                }
            }
        }
    }

    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        loginTapped()
        return true
    }
}
