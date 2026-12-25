import UniformTypeIdentifiers

// v1.0.2: только [.item] — любой файл. [.data] и динамический UTType по
// расширению в v1.0.1 всё равно оставляли .mobiledevicepairing серым в
// Файлах на iPhone Гасана (LiveContainer). Содержимое после выбора
// проверяется кодом (plist pairing, PKCS#12, ZIP IPA), широкий picker
// проверку не ослабляет.
enum PickerTypes {
    static var ipa: [UTType] { [.item] }
    static var pairing: [UTType] { [.item] }
    static var p12: [UTType] { [.item] }
}
