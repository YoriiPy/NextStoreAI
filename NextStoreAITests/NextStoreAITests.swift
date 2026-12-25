import XCTest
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
}
