import LocalAuthentication
import SwiftUI

/// Optional Face ID (or Touch ID) lock, falling back to the phone’s passcode.
enum AppLock {
    static let enabledKey = "appLockEnabled"
    static let delayKey = "appLockDelay"

    static var enabled: Bool { UserDefaults.standard.bool(forKey: enabledKey) }
    /// Seconds away before the app locks again; 0 means immediately.
    static var delay: TimeInterval { UserDefaults.standard.double(forKey: delayKey) }

    struct Delay: Identifiable {
        var seconds: Double
        var label: String
        var id: Double { seconds }
    }

    static let delays: [Delay] = [
        Delay(seconds: 0, label: "Immediately"),
        Delay(seconds: 60, label: "After 1 minute"),
        Delay(seconds: 15 * 60, label: "After 15 minutes"),
        Delay(seconds: 60 * 60, label: "After 1 hour"),
    ]

    /// “Face ID”, “Touch ID”, or “Passcode” if there’s no biometry.
    static var methodName: String {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return "Passcode" }
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return "Passcode"
        }
    }

    /// Whether the phone has a passcode at all (required for the lock).
    static var available: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
    }

    static func authenticate(_ reason: String) async -> Bool {
        let context = LAContext()
        context.localizedFallbackTitle = "Use Passcode"
        return (try? await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) ?? false
    }
}

struct LockView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(spacing: 20) {
            Spacer()
            Image(systemName: "lock.fill")
                .font(.system(size: 40))
                .foregroundStyle(.secondary)
            Text("Chain is locked").font(.title3.weight(.semibold))
            Button("Unlock with \(AppLock.methodName)") { Task { await model.unlock() } }
                .buttonStyle(.borderedProminent)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemBackground))
        .task { await model.unlock() }
    }
}

/// Shown over everything while the app is in the background with the lock on,
/// so the app switcher doesn’t show conversations.
struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Color(.systemBackground)
            Image(systemName: "lock.fill").font(.system(size: 40)).foregroundStyle(.secondary)
        }
        .ignoresSafeArea()
    }
}
