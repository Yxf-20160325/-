import Foundation

/// 完整的 Socket.IO 客户端（Engine.IO polling 实现，支持收发事件）
/// 关键设计：
/// 1. 事件队列串行发送，避免 POST 竞态
/// 2. 轮询失败自动重连，不会静默死亡
/// 3. ping/pong 保活，网络恢复后自动续上
class AdminSocket {
    static let shared = AdminSocket()

    private let baseURL: String
    private var sid: String?
    private var token: String?
    private var pollTask: URLSessionDataTask?
    private var isPolling = false
    private var isConnecting = false
    private var handlers: [String: [(Any) -> Void]] = [:]
    private var onceHandlers: [String: [(Any) -> Void]] = [:]
    private let queue = DispatchQueue(label: "admin.socket.queue")
    private let sendQueue = DispatchQueue(label: "admin.socket.send")
    private var failCount = 0
    private var password: String?
    private var reconnectTimer: Timer?

    var isAlive: Bool { isPolling && sid != nil }

    init(baseURL: String = "https://liaotianshi.onrender.com") {
        self.baseURL = baseURL
    }

    // MARK: - 连接

    /// 登录并建立连接
    func connect(password: String, completion: @escaping (Result<String, Error>) -> Void) {
        self.password = password
        isConnecting = true

        handshake { [weak self] result in
            guard let self = self else { return }
            self.isConnecting = false

            switch result {
            case .failure(let err):
                completion(.failure(err))

            case .success(let sid):
                self.sid = sid
                self.failCount = 0

                self.sendRaw("40") { _ in
                    self.startPolling()

                    // 登录成功后等待 token
                    var done = false
                    self.onceHandlers["admin-login-success", default: []].append { data in
                        guard !done else { return }
                        done = true
                        var tk = ""
                        if let d = data as? [String: Any], let t = d["token"] as? String { tk = t }
                        self.token = tk
                        completion(.success(tk))
                    }
                    self.onceHandlers["admin-login-error", default: []].append { data in
                        guard !done else { return }
                        done = true
                        var msg = "密码错误"
                        if let d = data as? [String: Any], let m = d["message"] as? String { msg = m }
                        completion(.failure(NSError(domain: "AdminSocket", code: -1,
                            userInfo: [NSLocalizedDescriptionKey: msg])))
                    }

                    // 稍等轮询起来再发登录，避免竞态
                    DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) {
                        self.sendRaw("42" + self.jsonString(["admin-login", ["password": password]])) { _ in }
                    }
                }
            }
        }
    }

    /// 确保连接活着，断了就重连
    func ensureConnected() {
        guard !isAlive && !isConnecting, let pwd = password else { return }
        NSLog("[AdminSocket] 检测到连接失效，尝试重连")
        connect(password: pwd) { result in
            if case .failure(let e) = result {
                NSLog("[AdminSocket] 重连失败: \(e.localizedDescription)")
            } else {
                NSLog("[AdminSocket] 重连成功")
            }
        }
    }

    func disconnect() {
        isPolling = false
        pollTask?.cancel()
        pollTask = nil
        reconnectTimer?.invalidate()
        reconnectTimer = nil
        sid = nil
        token = nil
        queue.sync {
            handlers.removeAll()
            onceHandlers.removeAll()
        }
    }

    // MARK: - 事件收发

    func on(_ event: String, handler: @escaping (Any) -> Void) {
        queue.sync {
            handlers[event, default: []].append(handler)
        }
    }

    func off(_ event: String) {
        queue.sync {
            handlers.removeValue(forKey: event)
        }
    }

    /// 发送事件（带连接检查）
    func emit(_ event: String, _ data: Any? = nil, completion: ((Bool) -> Void)? = nil) {
        guard let sid = sid, !sid.isEmpty else {
            NSLog("[AdminSocket] emit 失败：未连接 (\(event))")
            completion?(false)
            return
        }
        let payload: Any = data ?? [:]
        let packet = "42" + jsonString([event, payload])
        sendRaw(packet) { ok in
            completion?(ok)
        }
    }

    // MARK: - Engine.IO 底层

    private func endpoint() -> String {
        return "\(baseURL)/socket.io/?EIO=4&transport=polling"
    }

    private func jsonString(_ obj: Any) -> String {
        guard let d = try? JSONSerialization.data(withJSONObject: obj),
              let s = String(data: d, encoding: .utf8) else { return "[]" }
        return s
    }

    private func handshake(completion: @escaping (Result<String, Error>) -> Void) {
        guard let url = URL(string: endpoint()) else {
            completion(.failure(NSError(domain: "AdminSocket", code: -1,
                userInfo: [NSLocalizedDescriptionKey: "无效URL"])))
            return
        }
        var req = URLRequest(url: url)
        req.timeoutInterval = 20

        URLSession.shared.dataTask(with: req) { data, _, error in
            if let error = error {
                completion(.failure(error)); return
            }
            guard let data = data, let text = String(data: data, encoding: .utf8),
                  let start = text.firstIndex(of: "{"),
                  let jd = String(text[start...]).data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: jd) as? [String: Any],
                  let sid = obj["sid"] as? String else {
                completion(.failure(NSError(domain: "AdminSocket", code: -2,
                    userInfo: [NSLocalizedDescriptionKey: "握手失败"])))
                return
            }
            completion(.success(sid))
        }.resume()
    }

    /// 发送原始包（串行，避免并发写乱序）
    private func sendRaw(_ packet: String, completion: @escaping (Bool) -> Void) {
        sendQueue.async { [weak self] in
            guard let self = self, let sid = self.sid,
                  let url = URL(string: "\(self.endpoint())&sid=\(sid)") else {
                completion(false); return
            }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("text/plain;charset=UTF-8", forHTTPHeaderField: "Content-Type")
            req.httpBody = packet.data(using: .utf8)
            req.timeoutInterval = 20

            URLSession.shared.dataTask(with: req) { _, _, _ in
                completion(true)
            }.resume()
        }
    }

    private func startPolling() {
        guard !isPolling else { return }
        isPolling = true
        pollLoop()
    }

    private func pollLoop() {
        guard isPolling, let sid = sid, !sid.isEmpty,
              let url = URL(string: "\(endpoint())&sid=\(sid)") else { return }

        var req = URLRequest(url: url)
        req.timeoutInterval = 30

        pollTask = URLSession.shared.dataTask(with: req) { [weak self] data, _, error in
            guard let self = self else { return }
            guard self.isPolling else { return }

            if let error = error {
                self.failCount += 1
                NSLog("[AdminSocket] 轮询错误 #\(self.failCount): \(error.localizedDescription)")

                // 连续失败多次 → 判定连接死亡，走重连
                if self.failCount >= 3 {
                    self.isPolling = false
                    NSLog("[AdminSocket] 连接已死，触发重连")
                    self.ensureConnected()
                    return
                }
                // 短暂退避后重试
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.8) {
                    self.pollLoop()
                }
                return
            }

            // 成功收到数据 → 重置失败计数
            self.failCount = 0

            if let data = data, let text = String(data: data, encoding: .utf8) {
                self.handlePackets(text)
            }

            // 继续下一轮
            if self.isPolling {
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.1) {
                    self.pollLoop()
                }
            }
        }
        pollTask?.resume()
    }

    private func handlePackets(_ text: String) {
        let packets = text.components(separatedBy: "\u{1e}")
        for packet in packets {
            guard !packet.isEmpty else { continue }

            // 2 = ping，必须回 3 pong
            if packet.hasPrefix("2") {
                sendRaw("3") { _ in }
                continue
            }

            // 1 = 服务端关闭
            if packet.hasPrefix("1") {
                NSLog("[AdminSocket] 服务端要求关闭，准备重连")
                isPolling = false
                ensureConnected()
                continue
            }

            // 40 = namespace 连接成功
            if packet.hasPrefix("40") { continue }

            // 42 = 事件
            if packet.hasPrefix("42") {
                let jsonPart = String(packet.dropFirst(2))
                guard let d = jsonPart.data(using: .utf8),
                      let arr = try? JSONSerialization.jsonObject(with: d) as? [Any],
                      let event = arr.first as? String else { continue }
                let payload: Any = arr.count >= 2 ? arr[1] : [:]

                // 收集要触发的 handler
                var toFire: [(Any) -> Void] = []
                queue.sync {
                    if let list = handlers[event] { toFire.append(contentsOf: list) }
                    if let list = onceHandlers[event] {
                        toFire.append(contentsOf: list)
                        onceHandlers.removeValue(forKey: event)
                    }
                }
                for h in toFire {
                    DispatchQueue.main.async { h(payload) }
                }
            }
        }
    }
}
