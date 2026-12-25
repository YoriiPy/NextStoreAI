import Foundation
import CryptoKit
import Compression

struct IPAInfo {
    var sizeBytes: Int64
    var sha256: String
    var bundleID = "—"; var displayName = "—"; var version = "—"
    var build = "—"; var minOS = "—"; var executable = "—"
    var entryCount = 0
    var hasProvisioningProfile = false
    var hasCodeSignature = false
    var frameworks: [String] = []
    var extensions: [String] = []
    var warnings: [String] = []
    var iconData: Data? = nil
}

enum IPAInspector {
    struct Entry { var name: String; var method: UInt16; var comp: Int; var uncomp: Int; var local: Int }

    static func inspect(url: URL) throws -> IPAInfo {
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        var info = IPAInfo(sizeBytes: Int64(data.count),
            sha256: SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined())
        let entries = try centralDirectory(data)
        info.entryCount = entries.count
        info.hasProvisioningProfile = entries.contains { $0.name.hasSuffix("embedded.mobileprovision") }
        info.hasCodeSignature = entries.contains { $0.name.contains("_CodeSignature/CodeResources") }
        info.frameworks = Array(Set(entries.filter { $0.name.contains(".framework/Info.plist") }
            .map { (($0.name as NSString).deletingLastPathComponent as NSString).lastPathComponent })).sorted()
        info.extensions = Array(Set(entries.filter { $0.name.contains(".appex/Info.plist") }
            .map { (($0.name as NSString).deletingLastPathComponent as NSString).lastPathComponent })).sorted()
        if !info.extensions.isEmpty {
            info.warnings.append("Есть расширения \(info.extensions.joined(separator: ", ")) — в LiveContainer они не зарегистрируются")
        }
        let plists = entries.filter { $0.name.hasPrefix("Payload/") && $0.name.hasSuffix(".app/Info.plist") }
            .sorted { $0.name.count < $1.name.count }
        guard let entry = plists.first else {
            info.warnings.append("Нет Payload/*.app/Info.plist — это не обычная IPA")
            return info
        }
        let plistData = try extract(data, entry)
        let plist = try PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any] ?? [:]
        info.bundleID = plist["CFBundleIdentifier"] as? String ?? "—"
        info.displayName = (plist["CFBundleDisplayName"] as? String) ?? (plist["CFBundleName"] as? String) ?? "—"
        info.version = plist["CFBundleShortVersionString"] as? String ?? "—"
        info.build = plist["CFBundleVersion"] as? String ?? "—"
        info.minOS = plist["MinimumOSVersion"] as? String ?? "—"
        info.executable = plist["CFBundleExecutable"] as? String ?? "—"
        if !info.hasProvisioningProfile {
            info.warnings.append("Нет embedded.mobileprovision — LiveContainer подпишет своим сертификатом или нужен JIT")
        }
        if info.bundleID == "—" { info.warnings.append("Нет CFBundleIdentifier") }
        // Иконка для ярлыка: самая большая AppIcon*.png внутри .app.
        // В IPA иконки CgBI-оптимизированы, iOS для WebClip обычно их принимает.
        let appDir = (entry.name as NSString).deletingLastPathComponent
        let icons = entries.filter {
            $0.name.hasPrefix(appDir + "/") && $0.name.hasSuffix(".png")
                && ($0.name as NSString).lastPathComponent.lowercased().contains("icon")
                && $0.uncomp > 0 && $0.uncomp < 2_000_000
        }.sorted { $0.uncomp > $1.uncomp }
        if let icon = icons.first { info.iconData = try? extract(data, icon) }
        return info
    }

    static func centralDirectory(_ data: Data) throws -> [Entry] {
        let scanStart = max(0, data.count - 65557)
        var eocd = -1; var i = data.count - 22
        while i >= scanStart {
            if u32(data, i) == 0x06054b50 { eocd = i; break }
            i -= 1
        }
        guard eocd >= 0 else { throw err("Не ZIP/IPA: нет центрального каталога") }
        let count = Int(u16(data, eocd + 10))
        var offset = Int(u32(data, eocd + 16))
        var out: [Entry] = []
        for _ in 0..<count {
            guard offset + 46 <= data.count, u32(data, offset) == 0x02014b50 else { break }
            let nameLen = Int(u16(data, offset + 28))
            let extraLen = Int(u16(data, offset + 30))
            let commentLen = Int(u16(data, offset + 32))
            guard offset + 46 + nameLen <= data.count else { break }
            let name = String(data: data.subdata(in: (offset + 46)..<(offset + 46 + nameLen)), encoding: .utf8) ?? ""
            out.append(Entry(name: name, method: u16(data, offset + 10),
                comp: Int(u32(data, offset + 20)), uncomp: Int(u32(data, offset + 24)),
                local: Int(u32(data, offset + 42))))
            offset += 46 + nameLen + extraLen + commentLen
        }
        return out
    }

    static func extract(_ data: Data, _ entry: Entry) throws -> Data {
        let o = entry.local
        guard o + 30 <= data.count, u32(data, o) == 0x04034b50 else { throw err("Битый local header") }
        let start = o + 30 + Int(u16(data, o + 26)) + Int(u16(data, o + 28))
        let end = start + entry.comp
        guard end <= data.count else { throw err("Файл обрезан") }
        let raw = data.subdata(in: start..<end)
        if entry.method == 0 { return raw }
        guard entry.method == 8 else { throw err("Неподдерживаемое сжатие \(entry.method)") }
        var out = Data(count: entry.uncomp)
        let written: Int = out.withUnsafeMutableBytes { dst in
            raw.withUnsafeBytes { src in
                compression_decode_buffer(dst.baseAddress!.assumingMemoryBound(to: UInt8.self), entry.uncomp,
                    src.baseAddress!.assumingMemoryBound(to: UInt8.self), raw.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard written == entry.uncomp else { throw err("Inflate не удался") }
        return out
    }
    private static func u16(_ d: Data, _ o: Int) -> UInt16 { UInt16(d[o]) | (UInt16(d[o + 1]) << 8) }
    private static func u32(_ d: Data, _ o: Int) -> UInt32 {
        UInt32(d[o]) | (UInt32(d[o + 1]) << 8) | (UInt32(d[o + 2]) << 16) | (UInt32(d[o + 3]) << 24)
    }
    private static func err(_ s: String) -> NSError {
        NSError(domain: "IPAInspector", code: 1, userInfo: [NSLocalizedDescriptionKey: s])
    }
}
