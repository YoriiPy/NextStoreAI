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
        XCTAssertEqual(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String, "1.0.3")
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
}
