import Foundation

/// 极简 Socket.IO 客户端（仅实现 admin 登录所需：Engine.IO polling + Socket.IO packet）
/// 用于原生 App 登录管理后台，拿到 adminApiToken
class SocketIOLogin {
    private let serverURL: String
    private var sid: String = ""

    init(serverURL: String) {
        self.serverURL = serverURL
    }

    /// 登录并返回 admin token
    func login(password: String, completion: @escaping (Result<String, Error>) -> Void) {
        // Step 1: Engine.IO 握手拿 sid
        handshake { result in
            switch result {
            case .failure(let err):
                completion(.failure(err))
                return
            case .success(let sid):
                self.sid = sid
                // Step 2: 发送 Socket.IO CONNECT 包
                self.sendPacket("40") { _ in
                    // Step 3: 发送 admin-login 事件
                    // 42["admin-login",{"password":"..."}]
                    let escaped = password
                        .replacingOccurrences(of: "\\", with: "\\\\")
                        .replacingOccurrences(of: "\"", with: "\\\"")
                    let event = "42[\"admin-login\",{\"password\":\"\(escaped)\"}]"
                    self.sendPacket(event) { _ in
                        // Step 4: 轮询读取响应，解析 admin-login-success 拿 token
                        self.pollForToken(completion: completion)
                    }
                }
            }
        }
    }

    private func endpoint() -> String {
        return "\(serverURL)/socket.io/?EIO=4&transport=polling"
    }

    /// Engine.IO 握手：GET 返回 0{"sid":"...",...}
    private func handshake(completion: @escaping (Result<String, Error>) -> Void) {
        guard let url = URL(string: endpoint()) else {
            completion(.failure(NSError(domain: "SocketIOLogin", code: -1, userInfo: [NSLocalizedDescriptionKey: "无效URL"])))
            return
        }
        URLSession.shared.dataTask(with: url) { data, _, error in
            if let error = error {
                completion(.failure(error))
                return
            }
            guard let data = data, let text = String(data: data, encoding: .utf8) else {
                completion(.failure(NSError(domain: "SocketIOLogin", code: -2, userInfo: [NSLocalizedDescriptionKey: "握手无响应"])))
                return
            }
            // 响应格式: 0{"sid":"xxx",...}
            guard let jsonStart = text.firstIndex(of: "{"),
                  let jsonData = String(text[jsonStart...]).data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any],
                  let sid = obj["sid"] as? String else {
                completion(.failure(NSError(domain: "SocketIOLogin", code: -3, userInfo: [NSLocalizedDescriptionKey: "解析sid失败: \(text)"])))
                return
            }
            completion(.success(sid))
        }.resume()
    }

    /// 发送 Engine.IO message 包：POST body = 携带 packet
    private func sendPacket(_ packet: String, completion: @escaping (Bool) -> Void) {
        guard let url = URL(string: "\(endpoint())&sid=\(sid)") else {
            completion(false)
            return
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("text/plain;charset=UTF-8", forHTTPHeaderField: "Content-Type")
        request.httpBody = packet.data(using: .utf8)
        URLSession.shared.dataTask(with: request) { _, _, _ in
            completion(true)
        }.resume()
    }

    /// 轮询 GET 读取服务器消息，解析 admin-login-success 中的 token
    private func pollForToken(completion: @escaping (Result<String, Error>) -> Void, attempts: Int = 0) {
        guard attempts < 15 else {
            completion(.failure(NSError(domain: "SocketIOLogin", code: -4, userInfo: [NSLocalizedDescriptionKey: "登录超时"])))
            return
        }
        guard let url = URL(string: "\(endpoint())&sid=\(sid)") else {
            completion(.failure(NSError(domain: "SocketIOLogin", code: -5, userInfo: [NSLocalizedDescriptionKey: "无效URL"])))
            return
        }
        URLSession.shared.dataTask(with: url) { data, _, error in
            if let error = error {
                completion(.failure(error))
                return
            }
            if let data = data, let text = String(data: data, encoding: .utf8) {
                // 响应可能包含多包，用 \u{1e} (RS) 分隔
                let packets = text.components(separatedBy: "\u{1e}")
                for packet in packets {
                    // 查找 admin-login-success: 42["admin-login-success",{...}]
                    if packet.contains("admin-login-success"),
                       let token = self.extractToken(from: packet) {
                        completion(.success(token))
                        return
                    }
                    if packet.contains("admin-login-error") {
                        // 提取服务器返回的真实错误信息（可能是"密码错误"或"登录已被锁定"）
                        let message = self.extractErrorMessage(from: packet) ?? "密码错误"
                        completion(.failure(NSError(domain: "SocketIOLogin", code: -6, userInfo: [NSLocalizedDescriptionKey: message])))
                        return
                    }
                }
            }
            // 延迟后继续轮询
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) {
                self.pollForToken(completion: completion, attempts: attempts + 1)
            }
        }.resume()
    }

    /// 从 packet 中提取 token
    private func extractToken(from packet: String) -> String? {
        // packet 形如: 42["admin-login-success",{"token":"xxx","expiresIn":3600000}]
        guard let data = packet.data(using: .utf8) else { return nil }
        // 去掉 "42" 前缀，取 JSON 数组部分
        guard let arrStart = packet.firstIndex(of: "["),
              let arrData = String(packet[arrStart...]).data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: arrData) as? [Any],
              arr.count >= 2,
              let info = arr[1] as? [String: Any],
              let token = info["token"] as? String else {
            // 备用：正则提取 "token":"..."
            if let range = packet.range(of: "\"token\":\"") {
                let rest = String(packet[range.upperBound...])
                if let end = rest.firstIndex(of: "\"") {
                    return String(rest[..<end])
                }
            }
            return nil
        }
        return token
    }
    /// 从错误 packet 中提取 message 字段
    private func extractErrorMessage(from packet: String) -> String? {
        // packet 形如: 42["admin-login-error",{"message":"登录已被锁定，请 770 秒后再试"}]
        guard let arrStart = packet.firstIndex(of: "["),
              let arrData = String(packet[arrStart...]).data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: arrData) as? [Any],
              arr.count >= 2,
              let info = arr[1] as? [String: Any],
              let message = info["message"] as? String else {
            // 备用：正则提取 "message":"..."
            if let range = packet.range(of: "\"message\":\"") {
                let rest = String(packet[range.upperBound...])
                if let end = rest.firstIndex(of: "\"") {
                    return String(rest[..<end])
                }
            }
            return nil
        }
        return message
    }
}
