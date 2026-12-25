import UniformTypeIdentifiers

// iOS показывает серым файл с нестандартным расширением, если в
// allowedContentTypes только [.data]: .mobiledevicepairing, .p12 и .ipa
// не входят в системные типы. .item — любой файл, динамический UTType
// по расширению дополнительно помечает нужный тип. Содержимое после
// выбора всё равно проверяется кодом (plist pairing, PKCS#12, ZIP IPA),
// поэтому широкий picker не ослабляет проверку.
enum PickerTypes {
    private static func types(_ ext: String) -> [UTType] {
        var result: [UTType] = [.data, .item]
        if let dynamic = UTType(filenameExtension: ext) { result.append(dynamic) }
        return result
    }
    static var ipa: [UTType] { types("ipa") }
    static var pairing: [UTType] { types("mobiledevicepairing") }
    static var p12: [UTType] { types("p12") }
}
