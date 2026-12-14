import SwiftUI

struct RootView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ZStack {
            switch model.phase {
            case .loading: Color(.systemBackground)
            case .onboarding: OnboardingView()
            case .ready: ConversationListView()
            }
            if model.locked && model.phase == .ready {
                LockView()
            } else if model.obscured && model.phase == .ready {
                PrivacyCover()
            }
        }
    }
}

struct OnboardingView: View {
    enum Step: Hashable { case join, recover, recoveryKey([String]) }
    @State private var path: [Step] = []

    var body: some View {
        NavigationStack(path: $path) {
            VStack(alignment: .leading, spacing: 16) {
                Spacer()
                Text("Chain")
                    .font(.system(size: 44, weight: .bold))
                Text("Private, end-to-end encrypted messages for a small group.")
                    .font(.title3)
                    .foregroundStyle(.secondary)
                Spacer()
                Button { path.append(.join) } label: {
                    Text("Join with an invite").frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                Button { path.append(.recover) } label: {
                    Text("Recover your account").frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
            }
            .padding(24)
            .navigationDestination(for: Step.self) { step in
                switch step {
                case .join: JoinView { words in path.append(.recoveryKey(words)) }
                case .recover: RecoverView()
                case .recoveryKey(let words): RecoveryKeyView(words: words)
                }
            }
        }
    }
}

struct JoinView: View {
    @EnvironmentObject private var model: AppModel
    var onCreated: ([String]) -> Void
    @State private var name = ""
    @State private var invite = ""
    @State private var working = false
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                TextField("Your name", text: $name)
                    .textContentType(.name)
                TextField("Invite code", text: $invite)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    .font(.body.monospaced())
            } footer: {
                Text("Your name is what other people in Chain see.")
            }
            if let error {
                Section { Text(error).foregroundStyle(.red) }
            }
            Section {
                Button {
                    Task { await join() }
                } label: {
                    HStack {
                        Text("Continue")
                        if working { Spacer(); ProgressView() }
                    }
                }
                .disabled(working || name.trimmingCharacters(in: .whitespaces).isEmpty || invite.count < 6)
            }
        }
        .navigationTitle("Join Chain")
    }

    private func join() async {
        working = true
        defer { working = false }
        do {
            let words = try await model.signUp(name: name.trimmingCharacters(in: .whitespaces), invite: invite)
            onCreated(words)
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
        }
    }
}

struct RecoveryKeyView: View {
    @EnvironmentObject private var model: AppModel
    let words: [String]
    @State private var copied = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("This is your recovery key. If you lose this phone, these 24 words are the only way to get your account and messages back.")
                Text("Save them in your password manager or write them down. Chain can’t show them again.")
                    .foregroundStyle(.secondary)
                LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], alignment: .leading, spacing: 10) {
                    ForEach(Array(words.enumerated()), id: \.offset) { i, word in
                        HStack(spacing: 8) {
                            Text("\(i + 1)")
                                .font(.footnote.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .frame(width: 22, alignment: .trailing)
                            Text(word).font(.body.monospaced())
                        }
                    }
                }
                .padding()
                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
                Button(copied ? "Copied for 2 minutes" : "Copy") {
                    UIPasteboard.general.setItems([["public.utf8-plain-text": words.joined(separator: " ")]],
                                                  options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(120)])
                    copied = true
                }
                Button {
                    model.finishOnboarding()
                } label: {
                    Text("I’ve saved my recovery key").frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            }
            .padding(24)
        }
        .navigationTitle("Recovery key")
        .navigationBarBackButtonHidden()
    }
}

struct RecoverView: View {
    @EnvironmentObject private var model: AppModel
    @State private var phrase = ""
    @State private var working = false
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                TextEditor(text: $phrase)
                    .frame(minHeight: 140)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.body.monospaced())
            } header: {
                Text("Your 24 words")
            } footer: {
                Text("This replaces any Chain account on this phone. Your other devices keep working; remove lost ones in Settings afterward.")
            }
            if let error {
                Section { Text(error).foregroundStyle(.red) }
            }
            Section {
                Button {
                    Task { await recover() }
                } label: {
                    HStack {
                        Text("Recover")
                        if working { Spacer(); ProgressView() }
                    }
                }
                .disabled(working || phrase.split(whereSeparator: \.isWhitespace).count != 24)
            }
        }
        .navigationTitle("Recover")
    }

    private func recover() async {
        working = true
        defer { working = false }
        do { try await model.recover(phrase: phrase) } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
        }
    }
}
