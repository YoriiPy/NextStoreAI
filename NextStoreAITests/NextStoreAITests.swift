import XCTest
import UniformTypeIdentifiers
@testable import NextStoreAI

final class NextStoreAITests: XCTestCase {
    func testXcodeIdentityPenalised() {
        XCTAssertLessThan(ServerAI.identityScore("<Mac> <com.apple.dt.Xcode>"), 0)
        XCTAssertGreaterThan(ServerAI.identityScore("<Mac OS X> <com.apple.akd/1>"), 0)
    }
    func testVersionCompare() {
        XCTAssertEqual(PlannerAI.compareVersions("1.2", "1.10"), -1)
        XCTAssertEqual(PlannerAI.compareVersions("2.0", "2.0.0"), 0)
        XCTAssertEqual(PlannerAI.compareVersions("3.1", "3.0.9"), 1)
    }
    func testPlannerRoutes() {
        let item = LibraryItem(fileName: "a.ipa", displayName: "A", bundleID: "com.a",
            version: "1", build: "1", minOS: "16", sizeBytes: 1, sha256: "x",
            hasProfile: false, hasCodeSignature: false, frameworks: [], warnings: [])
        XCTAssertEqual(PlannerAI.plan(item: item, hasCert: true, bestServerOK: false).route, .liveContainer)
        XCTAssertEqual(PlannerAI.plan(item: item, hasCert: false, bestServerOK: true).route, .sideStore)
        XCTAssertEqual(PlannerAI.plan(item: nil, hasCert: false, bestServerOK: false).route, .manual)
    }
    func testServerScorePrefersSuccess() {
        let s = AniServer(name: "x", address: "https://x.example")
        var good = ServerStats(); good.probes = 10; good.successes = 10
        good.ewmaLatencyMs = 100; good.lastOK = true; good.clientInfo = "Mac OS X com.apple.akd"
        var bad = ServerStats(); bad.probes = 10; bad.successes = 1
        bad.ewmaLatencyMs = 2000; bad.lastOK = false; bad.clientInfo = "com.apple.dt.Xcode"
        XCTAssertGreaterThan(ServerAI.score(server: s, stats: good, totalProbes: 20),
                             ServerAI.score(server: s, stats: bad, totalProbes: 20))
    }

    func testGateNoDoubleAndNeedsHuman() {
        var g = OperationGate()
        XCTAssertTrue(g.reserve("a")); XCTAssertFalse(g.reserve("a"))
        XCTAssertTrue(g.beginSending("a")); XCTAssertFalse(g.beginSending("a"))
        g.finish("a", provedOK: false, definiteReject: false)
        XCTAssertEqual(g.states["a"], .needsHuman)
        var g2 = OperationGate(); _ = g2.reserve("b"); _ = g2.beginSending("b")
        g2.recoverAfterRestart(); XCTAssertEqual(g2.states["b"], .needsHuman)
    }
    func testConfirmTTLBoundary() {
        XCTAssertTrue(GrokGates.confirmAllowed(createdAt: 1000, now: 1299))
        XCTAssertFalse(GrokGates.confirmAllowed(createdAt: 1000, now: 1300))
    }
    func testDiskAndHashAndRedact() {
        XCTAssertFalse(GrokGates.diskOK(freeBytes: 100, fileBytes: 100))
        XCTAssertTrue(GrokGates.diskOK(freeBytes: 3_000_000_000, fileBytes: 100))
        let a = GrokGates.canonicalHash([("1","ok",100),("2","ok",200)])
        let b = GrokGates.canonicalHash([("2","ok",200),("1","ok",101)])
        XCTAssertNotEqual(a, b)
        XCTAssertFalse(GrokGates.redact("Authorization: Bearer secret").contains("secret"))
        XCTAssertTrue(GrokGates.shouldFallback(httpCode: 403, speedKBs: 9999, fileMB: 1))
    }
    func testShortcutPack() throws {
        let a = LibraryItem(fileName: "a.ipa", displayName: "Alpha", bundleID: "com.a.alpha",
            version: "1", build: "1", minOS: "16", sizeBytes: 1, sha256: "x",
            hasProfile: false, hasCodeSignature: false, frameworks: [], warnings: [])
        let b = LibraryItem(fileName: "b.ipa", displayName: "Beta", bundleID: "com.b.beta",
            version: "1", build: "1", minOS: "16", sizeBytes: 1, sha256: "y",
            hasProfile: false, hasCodeSignature: false, frameworks: [], warnings: [])
        XCTAssertTrue(ShortcutFactory.launchURL(a).contains("livecontainer-launch"))
        let profile = try ShortcutFactory.webClipProfile(items: [a, b])
        let plist = try PropertyListSerialization.propertyList(from: profile, format: nil) as? [String: Any]
        let clips = plist?["PayloadContent"] as? [[String: Any]]
        XCTAssertEqual(clips?.count, 2)
        XCTAssertEqual(clips?.first?["Label"] as? String, "Alpha")
        // Тот же пакет — тот же UUID, дубли профилей не плодятся.
        XCTAssertEqual(ShortcutFactory.deterministicUUID("x"), ShortcutFactory.deterministicUUID("x"))
        let sc = try ShortcutFactory.shortcutFile(item: a)
        let wf = try PropertyListSerialization.propertyList(from: sc, format: nil) as? [String: Any]
        XCTAssertNotNil(wf?["WFWorkflowActions"])
    }

    func testPickerTypesAllowUnknownExtensions() {
        // Регрессия v1.0.1: [.data, .item] + динамический UTType всё равно
        // серым показывал .mobiledevicepairing в Файлах. Только [.item].
        for types in [PickerTypes.ipa, PickerTypes.pairing, PickerTypes.p12] {
            XCTAssertEqual(types, [.item])
            XCTAssertFalse(types.contains(.data))
        }
    }
    func testVersionIs103() {
        XCTAssertEqual(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String, "1.2.0")
    }
    func testPairingTextParse() {
        let xml = "<?xml version=\"1.0\"?><plist><dict><key>SystemBUID</key><string>x</string></dict></plist>"
        XCTAssertNotNil(PairingStore.parseText(xml))
        XCTAssertNotNil(PairingStore.parseText(Data(xml.utf8).base64EncodedString()))
        XCTAssertNil(PairingStore.parseText(""))
        XCTAssertNil(PairingStore.parseText("not a pairing"))
    }
    func testAnisetteProvisioningStepParser() {
        XCTAssertEqual(AnisetteV3.provisioningStep(Data(#"{"result":"GiveIdentifier"}"#.utf8)), "GiveIdentifier")
        XCTAssertEqual(AnisetteV3.provisioningStep(Data(#"{"GiveIdentifier":{}}"#.utf8)), "GiveIdentifier")
        XCTAssertNil(AnisetteV3.provisioningStep(Data("not json".utf8)))
        XCTAssertEqual(AnisetteV3.base("https://ani.example.com/"), "https://ani.example.com")
    }

    // Цикл 1 форка SideStore: SRP-6a ядро. Вектор RFC 5054 Appendix B
    // (1024 бит, SHA-1), сверен независимым расчётом.
    func testSRPRFC5054Vector() {
        let n = BigUInt(hex: "EEAF0AB9ADB38DD69C33F80AFA8FC5E86072618775FF3C0B9EA2314C9C256576D674DF7496EA81D3383B4813D692C6E0E0D5D8E250B98BE48E495C1D6089DAD15DC7D7B46154D6B6CE8EF4AD69B15D4982559B297BCF1885C529F566660E57EC68EDBC3C05726CC02FD4CBF4976EAA9AFD5138FE8376435B9FC61D2FC0EB06E3")!
        let group = SRPGroup(n: n, g: BigUInt(2))
        XCTAssertEqual(SRPClient.k(group: group, hash: .sha1).hexString,
                       "7556AA045AEF2CDD07ABAF0F665C3E818913186F")
        let salt = Data([0xBE,0xB2,0x53,0x79,0xD1,0xA8,0x58,0x1E,0xB5,0xA7,0x27,0x67,0x3A,0x24,0x41,0xEE])
        let x = SRPClient.x(username: "alice", password: Data("password123".utf8), salt: salt, hash: .sha1)
        XCTAssertEqual(x.hexString, "94B7555AABE9127CC58CCF4993DB6CF84D16C124")
        let a = BigUInt(hex: "60975527035CF2AD1989806F0407210BC81EDC04E2762A56AFD529DDDA2D4393")!
        XCTAssertEqual(group.g.modpow(a, modulus: n).hexString,
            "61D5E490F6F1B79547B0704C436F523DD0E560F0C64115BB72557EC44352E8903211C04692272D8B2D1A5358A2CF1B6E0BFCF99F921530EC8E39356179EAE45E42BA92AEACED825171E1E8B9AF6D9C03E1327F44BE087EF06530E69F66615261EEF54073CA11CF5858F0EDFDFE15EFEAB349EF5D76988A3672FAC47B0769447B")
    }
    func testGrandSlamGroupAndBigUInt() {
        XCTAssertEqual(SRPGroup.grandSlam2048.byteCount, 256)
        XCTAssertEqual(SRPGroup.grandSlam2048.g, BigUInt(2))
        let a = BigUInt(hex: "123456789ABCDEF0123456789ABCDEF0")!
        let b = BigUInt(hex: "FEDCBA9876543210")!
        let (q, r) = (a * b).divmod(b)
        XCTAssertEqual(q, a); XCTAssertTrue(r.isZero)
        XCTAssertEqual(BigUInt(2).modpow(BigUInt(10), modulus: BigUInt(1000)), BigUInt(24))
    }
    func testSigningReadinessGates() {
        let ok = SigningReadiness(hasPairing: true, vpnOK: true, anisetteOK: true, anisetteName: "jkcoxson")
        XCTAssertTrue(ok.readyForNextCycle)
        let no = SigningReadiness(hasPairing: false, vpnOK: true, anisetteOK: true, anisetteName: "x")
        XCTAssertFalse(no.readyForNextCycle)
    }

    // Циклы 2-4 форка: PBKDF2 вектор, фрейминг lockdown, CSR.
    func testPBKDF2Vector() throws {
        let dk = try GrandSlam.pbkdf2SHA256(password: Data("password".utf8),
            salt: Data("salt".utf8), iterations: 1, outputLength: 32)
        XCTAssertEqual(dk.map { String(format: "%02x", $0) }.joined(),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    }
    func testLockdownFrameRoundtrip() throws {
        let cmd = Minimuxer.installCommand(ipaPath: "/PublicStaging/a.ipa", bundleId: "com.a")
        let parsed = try Minimuxer.parseFrame(try Minimuxer.frame(cmd))
        XCTAssertEqual(parsed["Command"] as? String, "Install")
        XCTAssertEqual(parsed["PackagePath"] as? String, "/PublicStaging/a.ipa")
    }
    func testCSRPEM() throws {
        let bundle = try DeveloperServices.generateCSR()
        XCTAssertTrue(bundle.csrPEM.hasPrefix("-----BEGIN CERTIFICATE REQUEST-----"))
        XCTAssertTrue(bundle.csrPEM.contains("-----END CERTIFICATE REQUEST-----"))
    }
}
