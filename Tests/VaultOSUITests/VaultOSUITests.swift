import XCTest

final class VaultOSUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    func testLaunchShowsOnboardingOrLockScreen() throws {
        let app = XCUIApplication()
        app.launch()

        let onboardingBegin = app.buttons["onboarding_begin_button"]
        let lockUnlock = app.buttons["lock_unlock_button"]
        XCTAssertTrue(
            onboardingBegin.waitForExistence(timeout: 8) || lockUnlock.waitForExistence(timeout: 8),
            "VaultOS should present either Onboarding or Lock Screen on launch."
        )
    }
}
