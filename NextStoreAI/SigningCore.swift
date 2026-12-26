import Foundation
import CryptoKit
import Security

// Первый цикл форка SideStore (AGPL-3.0, NOTICE.md): ядро входа Apple ID
// по модели AltSign/SideStore — GrandSlam SRP-6a. Код написан для
// NextStore по публичному RFC 5054, upstream-код не копировался построчно.
// Честный потолок цикла: SRP-математика, экран входа, гейты готовности.
// Транспорт gsa.apple.com, developer services, minimuxer-установка —
// следующие циклы; подпись здесь не имитируется, пароль никуда не уходит.

// MARK: - BigUInt (минимум для SRP: mul, divmod Knuth D, modpow)

struct BigUInt: Equatable, Comparable {
    private(set) var limbs: [UInt32] // little-endian, без старших нулей; [] == 0

    init(limbs: [UInt32]) {
        var l = limbs
        while l.last == 0 { l.removeLast() }
        self.limbs = l
    }
    init(_ v: UInt32) { self.init(limbs: v == 0 ? [] : [v]) }
    init(bigEndian data: Data) {
        var l: [UInt32] = []
        var i = data.count
        while i > 0 {
            var limb: UInt32 = 0
            let start = max(0, i - 4)
            for j in start..<i { limb = (limb << 8) | UInt32(data[j]) }
            l.append(limb)
            i = start
        }
        self.init(limbs: l)
    }
    init?(hex: String) {
        let clean = hex.filter { !$0.isWhitespace }
        guard clean.count % 2 == 0 else { return nil }
        var bytes: [UInt8] = []
        var idx = clean.startIndex
        while idx < clean.endIndex {
            let next = clean.index(idx, offsetBy: 2)
            guard let b = UInt8(clean[idx..<next], radix: 16) else { return nil }
            bytes.append(b)
            idx = next
        }
        self.init(bigEndian: Data(bytes))
    }

    var isZero: Bool { limbs.isEmpty }
    var bitWidth: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }
    func bit(_ i: Int) -> Bool {
        let limb = i / 32
        guard limb < limbs.count else { return false }
        return (limbs[limb] >> UInt32(i % 32)) & 1 == 1
    }
    func data(paddedTo length: Int) -> Data {
        var out = Data(count: length)
        for (i, limb) in limbs.enumerated() {
            for k in 0..<4 {
                let pos = length - 1 - (i * 4 + k)
                if pos >= 0 { out[pos] = UInt8((limb >> UInt32(k * 8)) & 0xff) }
            }
        }
        return out
    }
    var hexString: String {
        let bytes = data(paddedTo: max(1, (bitWidth + 7) / 8))
        return bytes.map { String(format: "%02X", $0) }.joined()
    }

    static func < (a: BigUInt, b: BigUInt) -> Bool {
        if a.limbs.count != b.limbs.count { return a.limbs.count < b.limbs.count }
        for i in stride(from: a.limbs.count - 1, through: 0, by: -1) where a.limbs[i] != b.limbs[i] {
            return a.limbs[i] < b.limbs[i]
        }
        return false
    }

    static func + (a: BigUInt, b: BigUInt) -> BigUInt {
        var out: [UInt32] = []
        var carry: UInt64 = 0
        for i in 0..<max(a.limbs.count, b.limbs.count) {
            let x = i < a.limbs.count ? UInt64(a.limbs[i]) : 0
            let y = i < b.limbs.count ? UInt64(b.limbs[i]) : 0
            let s = x + y + carry
            out.append(UInt32(s & 0xffff_ffff))
            carry = s >> 32
        }
        if carry > 0 { out.append(UInt32(carry)) }
        return BigUInt(limbs: out)
    }

    // Требует a >= b.
    static func - (a: BigUInt, b: BigUInt) -> BigUInt {
        var out: [UInt32] = []
        var borrow: Int64 = 0
        for i in 0..<a.limbs.count {
            let x = Int64(a.limbs[i])
            let y = i < b.limbs.count ? Int64(b.limbs[i]) : 0
            var d = x - y - borrow
            if d < 0 { d += 1 << 32; borrow = 1 } else { borrow = 0 }
            out.append(UInt32(d))
        }
        return BigUInt(limbs: out)
    }

    static func * (a: BigUInt, b: BigUInt) -> BigUInt {
        if a.isZero || b.isZero { return BigUInt(0) }
        var out = [UInt32](repeating: 0, count: a.limbs.count + b.limbs.count)
        for i in 0..<a.limbs.count {
            var carry: UInt64 = 0
            for j in 0..<b.limbs.count {
                let t = UInt64(a.limbs[i]) * UInt64(b.limbs[j]) + UInt64(out[i + j]) + carry
                out[i + j] = UInt32(t & 0xffff_ffff)
                carry = t >> 32
            }
            var k = i + b.limbs.count
            while carry > 0 {
                let t = UInt64(out[k]) + carry
                out[k] = UInt32(t & 0xffff_ffff)
                carry = t >> 32
                k += 1
            }
        }
        return BigUInt(limbs: out)
    }

    func shiftedLeft(bits: Int) -> BigUInt {
        if isZero { return self }
        let limbShift = bits / 32, bitShift = bits % 32
        var out = [UInt32](repeating: 0, count: limbShift)
        if bitShift == 0 {
            out += limbs
        } else {
            var carry: UInt32 = 0
            for limb in limbs {
                out.append((limb << UInt32(bitShift)) | carry)
                carry = limb >> UInt32(32 - bitShift)
            }
            if carry > 0 { out.append(carry) }
        }
        return BigUInt(limbs: out)
    }
    func shiftedRight(bits: Int) -> BigUInt {
        let limbShift = bits / 32, bitShift = bits % 32
        guard limbShift < limbs.count else { return BigUInt(0) }
        var out: [UInt32] = []
        for i in limbShift..<limbs.count {
            var v = limbs[i] >> UInt32(bitShift)
            if bitShift > 0, i + 1 < limbs.count {
                v |= limbs[i + 1] << UInt32(32 - bitShift)
            }
            out.append(v)
        }
        return BigUInt(limbs: out)
    }

    // Knuth Algorithm D, основание 2^32.
    func divmod(_ d: BigUInt) -> (q: BigUInt, r: BigUInt) {
        precondition(!d.isZero, "деление на ноль")
        if self < d { return (BigUInt(0), self) }
        if d.limbs.count == 1 {
            var rem: UInt64 = 0
            var q = [UInt32](repeating: 0, count: limbs.count)
            for i in stride(from: limbs.count - 1, through: 0, by: -1) {
                let cur = (rem << 32) | UInt64(limbs[i])
                q[i] = UInt32(cur / UInt64(d.limbs[0]))
                rem = cur % UInt64(d.limbs[0])
            }
            return (BigUInt(limbs: q), BigUInt(UInt32(rem)))
        }
        let shift = d.limbs.last!.leadingZeroBitCount
        let vn = d.shiftedLeft(bits: shift)
        var un = shiftedLeft(bits: shift).limbs
        let n = vn.limbs.count
        let m = un.count - n
        if un.count == limbs.count { un.append(0) }
        var q = [UInt32](repeating: 0, count: m + 1)
        let vTop = UInt64(vn.limbs[n - 1])
        let vNext = UInt64(vn.limbs[n - 2])
        for j in stride(from: m, through: 0, by: -1) {
            let num = (UInt64(un[j + n]) << 32) | UInt64(un[j + n - 1])
            var qhat = num / vTop
            var rhat = num % vTop
            while qhat >= (1 << 32) || qhat * vNext > ((rhat << 32) | UInt64(un[j + n - 2])) {
                qhat -= 1
                rhat += vTop
                if rhat >= (1 << 32) { break }
            }
            // un[j...j+n] -= qhat * vn
            var borrow: Int64 = 0
            var carry: UInt64 = 0
            for i in 0..<n {
                let p = qhat * UInt64(vn.limbs[i]) + carry
                carry = p >> 32
                let sub = Int64(un[j + i]) - Int64(p & 0xffff_ffff) - borrow
                if sub < 0 { un[j + i] = UInt32(sub + (1 << 32)); borrow = 1 }
                else { un[j + i] = UInt32(sub); borrow = 0 }
            }
            let subTop = Int64(un[j + n]) - Int64(carry) - borrow
            if subTop < 0 {
                // qhat на единицу велик: прибавить vn обратно.
                un[j + n] = UInt32(subTop + (1 << 32))
                qhat -= 1
                var c: UInt64 = 0
                for i in 0..<n {
                    let t = UInt64(un[j + i]) + UInt64(vn.limbs[i]) + c
                    un[j + i] = UInt32(t & 0xffff_ffff)
                    c = t >> 32
                }
                un[j + n] = UInt32((UInt64(un[j + n]) + c) & 0xffff_ffff)
            } else {
                un[j + n] = UInt32(subTop)
            }
            q[j] = UInt32(qhat)
        }
        let r = BigUInt(limbs: Array(un[0..<n])).shiftedRight(bits: shift)
        return (BigUInt(limbs: q), r)
    }

    func mod(_ m: BigUInt) -> BigUInt { divmod(m).r }

    func modpow(_ e: BigUInt, modulus m: BigUInt) -> BigUInt {
        if m == BigUInt(1) { return BigUInt(0) }
        var result = BigUInt(1)
        var base = mod(m)
        for i in 0..<e.bitWidth {
            if e.bit(i) { result = (result * base).mod(m) }
            if i + 1 < e.bitWidth { base = (base * base).mod(m) }
        }
        return result
    }
}

// MARK: - SRP-6a (RFC 5054; GrandSlam Apple: группа 2048, g=2, SHA-256)

enum SRPHash { case sha1, sha256 }

struct SRPGroup {
    var n: BigUInt
    var g: BigUInt
    var byteCount: Int { (n.bitWidth + 7) / 8 }
    func pad(_ v: BigUInt) -> Data { v.data(paddedTo: byteCount) }

    // Группа 2048 бит RFC 5054 Appendix A — та же, что GrandSlam.
    static let grandSlam2048 = SRPGroup(
        n: BigUInt(hex: "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB694B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73") ?? BigUInt(0),
        g: BigUInt(2))
}

enum SRPClient {
    static func hash(_ kind: SRPHash, _ parts: [Data]) -> Data {
        switch kind {
        case .sha1:
            var h = Insecure.SHA1()
            for p in parts { h.update(data: p) }
            return Data(h.finalize())
        case .sha256:
            var h = SHA256()
            for p in parts { h.update(data: p) }
            return Data(h.finalize())
        }
    }
    static func k(group: SRPGroup, hash kind: SRPHash) -> BigUInt {
        BigUInt(bigEndian: hash(kind, [group.pad(group.n), group.pad(group.g)]))
    }
    static func x(username: String, password: Data, salt: Data, hash kind: SRPHash) -> BigUInt {
        let inner = hash(kind, [Data(username.utf8), Data(":".utf8), password])
        return BigUInt(bigEndian: hash(kind, [salt, inner]))
    }
    static func u(group: SRPGroup, aPublic: BigUInt, bPublic: BigUInt, hash kind: SRPHash) -> BigUInt {
        BigUInt(bigEndian: hash(kind, [group.pad(aPublic), group.pad(bPublic)]))
    }
    // S = (B - k*g^x)^(a + u*x) mod N
    static func sessionSecret(group: SRPGroup, aPrivate: BigUInt, bPublic: BigUInt,
                              x: BigUInt, u: BigUInt, k: BigUInt) -> BigUInt {
        let gx = group.g.modpow(x, modulus: group.n)
        let kgx = (k * gx).mod(group.n)
        let base = bPublic >= kgx ? (bPublic - kgx) : (bPublic + group.n - kgx)
        return base.modpow(aPrivate + u * x, modulus: group.n)
    }
    static func randomPrivate(byteCount: Int = 32) -> BigUInt {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        _ = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        return BigUInt(bigEndian: Data(bytes))
    }
}

// MARK: - Гейты готовности подписи (честный статус первого цикла)

struct SigningReadiness {
    var hasPairing: Bool
    var vpnOK: Bool
    var anisetteOK: Bool
    var anisetteName: String
    var lines: [String] {
        [
            hasPairing ? "✅ Pairing-файл в Keychain" : "❌ Нет pairing-файла (один раз по кабелю)",
            vpnOK ? "✅ LocalDevVPN отвечает" : "❌ LocalDevVPN не отвечает (включи его)",
            anisetteOK ? "✅ Anisette выбран ИИ: \(anisetteName)" : "❌ Anisette не проверен (вкладка Servers)",
            "⏳ GrandSlam-транспорт и установка через minimuxer — следующие циклы форка",
        ]
    }
    var readyForNextCycle: Bool { hasPairing && vpnOK && anisetteOK }
}
