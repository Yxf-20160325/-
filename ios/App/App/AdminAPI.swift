import Foundation

/// 管理后台 API 客户端
class AdminAPI {
    static let shared = AdminAPI()

    private let baseURL = "https://liaotianshi.onrender.com"
    private var token: String?

    func setToken(_ t: String) { token = t }
    func getToken() -> String? { token }
var serverBaseURL: String { baseURL }

    // MARK: - GET

    func get(_ path: String, completion: @escaping (Result<[String: Any], Error>) -> Void) {
        guard let token = token, let url = URL(string: baseURL + path) else {
            completion(.failure(err("未登录"))); return
        }
        var req = URLRequest(url: url)
        req.setValue(token, forHTTPHeaderField: "x-admin-token")
        URLSession.shared.dataTask(with: req) { d, resp, e in
            self.handle(d, resp, e, completion)
        }.resume()
    }

    // MARK: - POST JSON

    func post(_ path: String, body: [String: Any],
              completion: @escaping (Result<[String: Any], Error>) -> Void) {
        guard let token = token, let url = URL(string: baseURL + path) else {
            completion(.failure(err("未登录"))); return
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(token, forHTTPHeaderField: "x-admin-token")
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        URLSession.shared.dataTask(with: req) { d, resp, e in
            self.handle(d, resp, e, completion)
        }.resume()
    }

    // MARK: - DELETE

    func delete(_ path: String, completion: @escaping (Result<[String: Any], Error>) -> Void) {
        guard let token = token, let url = URL(string: baseURL + path) else {
            completion(.failure(err("未登录"))); return
        }
        var req = URLRequest(url: url)
        req.httpMethod = "DELETE"
        req.setValue(token, forHTTPHeaderField: "x-admin-token")
        URLSession.shared.dataTask(with: req) { d, resp, e in
            self.handle(d, resp, e, completion)
        }.resume()
    }

    // MARK: - 文件上传（multipart）

    func upload(_ path: String,
                files: [(name: String, filename: String, data: Data, mime: String)],
                fields: [String: String],
                completion: @escaping (Result<[String: Any], Error>) -> Void) {
        guard let token = token, let url = URL(string: baseURL + path) else {
            completion(.failure(err("未登录"))); return
        }
        let boundary = "Boundary-\(UUID().uuidString)"
        var body = Data()

        // 普通字段
        for (k, v) in fields {
            body.append("--\(boundary)\r\n".data(using: .utf8)!)
            body.append("Content-Disposition: form-data; name=\"\(k)\"\r\n\r\n".data(using: .utf8)!)
            body.append("\(v)\r\n".data(using: .utf8)!)
        }
        // 文件
        for f in files {
            body.append("--\(boundary)\r\n".data(using: .utf8)!)
            body.append("Content-Disposition: form-data; name=\"\(f.name)\"; filename=\"\(f.filename)\"\r\n".data(using: .utf8)!)
            body.append("Content-Type: \(f.mime)\r\n\r\n".data(using: .utf8)!)
            body.append(f.data)
            body.append("\r\n".data(using: .utf8)!)
        }
        body.append("--\(boundary)--\r\n".data(using: .utf8)!)

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        req.setValue(token, forHTTPHeaderField: "x-admin-token")
        req.httpBody = body
        req.timeoutInterval = 300
        URLSession.shared.dataTask(with: req) { d, resp, e in
            self.handle(d, resp, e, completion)
        }.resume()
    }

    // MARK: - 通用处理

    private func handle(_ d: Data?, _ resp: URLResponse?, _ e: Error?,
                        _ completion: @escaping (Result<[String: Any], Error>) -> Void) {
        if let e = e { completion(.failure(e)); return }
        guard let d = d,
              let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else {
            completion(.failure(err("解析失败"))); return
        }
        if let h = resp as? HTTPURLResponse, h.statusCode == 401 {
            completion(.failure(err("登录已过期"))); return
        }
        completion(.success(j))
    }

    private func err(_ m: String) -> NSError {
        NSError(domain: "AdminAPI", code: -1, userInfo: [NSLocalizedDescriptionKey: m])
    }
}
