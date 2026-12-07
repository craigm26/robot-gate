import Foundation

/// Where a bench's sensor bridge lives and the token it expects.
public struct BridgeEndpoint: Equatable, Sendable {
    /// scheme://host:port with no path, e.g. http://192.168.68.98:8788
    public var baseURL: URL
    /// Value for the X-Graft-Sensor-Token header. Empty when the link carried none.
    public var token: String

    public init(baseURL: URL, token: String) {
        self.baseURL = baseURL
        self.token = token
    }

    public func url(_ path: String) -> URL {
        let trimmed = path.hasPrefix("/") ? String(path.dropFirst()) : path
        return baseURL.appendingPathComponent(trimmed)
    }

    /// The link `lidar-sensor-bridge.mjs` prints, so a paired phone can share it on.
    public var pairingLink: String {
        var c = URLComponents()
        c.scheme = Pairing.scheme
        c.host = "pair"
        c.queryItems = [
            URLQueryItem(name: "url", value: baseURL.absoluteString),
            URLQueryItem(name: "token", value: token),
        ]
        return c.string ?? ""
    }
}

public enum PairingError: Error, Equatable, Sendable {
    case empty
    case unsupported(String)
    case missingURL
    case invalidURL(String)
    case missingToken

    public var message: String {
        switch self {
        case .empty: return "The code was empty."
        case .unsupported(let s): return "Not a Graft bench code: \(s.prefix(40))"
        case .missingURL: return "The pairing link has no bridge address."
        case .invalidURL(let s): return "Bad bridge address: \(s.prefix(60))"
        case .missingToken: return "The link has no sensor token. Scan the QR the bridge prints instead."
        }
    }
}

/// Parses what a bench gives you to pair with:
///  - `graft-lidar://pair?url=http://host:8788&token=...` (QR the bridge prints)
///  - `https://host:8789/?token=...` (the Safari link the bridge prints)
///  - `http://host:8788` plus a token typed separately (`requireToken: false`)
public enum Pairing {
    public static let scheme = "graft-lidar"

    public static func parse(_ raw: String, requireToken: Bool = true) -> Result<BridgeEndpoint, PairingError> {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return .failure(.empty) }
        // A typed bare address ("robot.local:8788", "192.168.1.20") would otherwise parse
        // with the host as its URL scheme.
        if text.range(of: #"^[A-Za-z0-9.\-]+(:[0-9]{1,5})?/?$"#, options: .regularExpression) != nil {
            guard let base = baseURL(from: text) else { return .failure(.invalidURL(text)) }
            return requireToken ? .failure(.missingToken) : .success(BridgeEndpoint(baseURL: base, token: ""))
        }
        guard let comps = URLComponents(string: text), let scheme = comps.scheme?.lowercased() else {
            return .failure(.unsupported(text))
        }
        let items = comps.queryItems ?? []
        func item(_ name: String) -> String? {
            items.first(where: { $0.name == name })?.value?.trimmingCharacters(in: .whitespaces)
        }

        let addressText: String
        if scheme == Pairing.scheme {
            guard let u = item("url"), !u.isEmpty else { return .failure(.missingURL) }
            addressText = u
        } else if scheme == "http" || scheme == "https" {
            addressText = text
        } else {
            return .failure(.unsupported(text))
        }

        guard let base = baseURL(from: addressText) else { return .failure(.invalidURL(addressText)) }
        let token = item("token") ?? ""
        if requireToken && token.isEmpty { return .failure(.missingToken) }
        return .success(BridgeEndpoint(baseURL: base, token: token))
    }

    /// Reduces any http(s) URL to scheme://host[:port]. Adds http:// when the user typed a bare host.
    public static func baseURL(from text: String) -> URL? {
        var t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if !t.contains("://") { t = "http://" + t }
        guard let c = URLComponents(string: t),
              let scheme = c.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = c.host, !host.isEmpty else { return nil }
        var out = URLComponents()
        out.scheme = scheme
        out.host = host
        out.port = c.port
        return out.url
    }
}
