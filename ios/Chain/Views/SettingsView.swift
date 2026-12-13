import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var invite: String?
    @State private var error: String?
    @State private var pins = Pins.all()

    private var me: DirectoryUser? { model.directory.user(model.userID ?? "") }
    private var others: [DirectoryUser] {
        model.directory.users.filter { $0.id != model.userID }.sorted { $0.displayName < $1.displayName }
    }

    var body: some View {
        NavigationStack {
            List {
                Section("You") {
                    LabeledContent("Name", value: Keychain.string(.displayName) ?? me?.displayName ?? "")
                    if let me { safetyNumber(me) }
                }

                if let me {
                    Section {
                        ForEach(me.devices, id: \.deviceId) { d in
                            HStack {
                                Text(label(d))
                                Spacer()
                                if d.deviceId == model.deviceID {
                                    Text("This device").foregroundStyle(.secondary)
                                }
                            }
                            .swipeActions {
                                if d.deviceId != model.deviceID {
                                    Button("Remove", role: .destructive) { Task { await remove(d.deviceId) } }
                                }
                            }
                        }
                    } header: {
                        Text("Your devices")
                    } footer: {
                        Text("Swipe to remove a lost device. It loses access to all conversations.")
                    }
                }

                if model.isAdmin {
                    Section {
                        if let invite {
                            Text(invite).font(.title3.monospaced()).textSelection(.enabled)
                            ShareLink(item: "Join me on Chain. Your invite code: \(invite)") { Text("Share invite") }
                        }
                        Button(invite == nil ? "Create invite code" : "Create another") { Task { await makeInvite() } }
                    } header: {
                        Text("Invite someone")
                    } footer: {
                        Text("Each code works once.")
                    }
                }

                Section {
                    ForEach(others) { person in
                        NavigationLink(person.displayName) { PersonView(person: person) }
                            .badge(pins[person.id] == person.accountPublicKey ? nil : Text("Key changed"))
                    }
                } header: {
                    Text("People")
                } footer: {
                    Text("Compare safety numbers in person to make sure no one is in the middle.")
                }

                if let error { Section { Text(error).foregroundStyle(.red) } }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
            .task { await model.loadAdminStatus() }
            .onAppear { pins = Pins.all() }
        }
    }

    private func label(_ d: CertJSON) -> String {
        let platform = (d.platform ?? "device").capitalized
        let date = Date(timeIntervalSince1970: TimeInterval(d.issuedAt)).formatted(date: .abbreviated, time: .omitted)
        return "\(platform == "Ios" ? "iPhone" : platform), added \(date)"
    }

    private func safetyNumber(_ u: DirectoryUser) -> some View {
        let number = Data(base64Encoded: u.accountPublicKey).flatMap { try? accountFingerprint(accountPublicKey: $0) } ?? ""
        return VStack(alignment: .leading, spacing: 4) {
            Text("Safety number").font(.caption).foregroundStyle(.secondary)
            Text(number).font(.footnote.monospaced()).textSelection(.enabled)
        }
    }

    private func makeInvite() async {
        guard let engine = model.engine else { return }
        do { invite = try await engine.createInvite() } catch { self.error = error.localizedDescription }
    }

    private func remove(_ id: String) async {
        guard let engine = model.engine else { return }
        do {
            try await engine.removeDevice(id)
            await model.refresh()
        } catch { self.error = error.localizedDescription }
    }
}

struct PersonView: View {
    @EnvironmentObject private var model: AppModel
    let person: DirectoryUser
    @State private var trusted = false

    var body: some View {
        List {
            Section {
                let number = Data(base64Encoded: person.accountPublicKey).flatMap { try? accountFingerprint(accountPublicKey: $0) } ?? ""
                Text(number).font(.body.monospaced()).textSelection(.enabled)
            } header: {
                Text("Safety number")
            } footer: {
                Text("If this matches what \(person.displayName) sees for themselves in their Settings, your messages to each other can’t be read by anyone else.")
            }
            if !trusted {
                Section {
                    Button("Accept new key") {
                        Pins.accept(person)
                        trusted = true
                        model.nudge()
                    }
                } footer: {
                    Text("\(person.displayName)’s account key changed, which happens when someone resets their account. Chain won’t add their new devices until you accept. If you didn’t expect this, check with them first.")
                }
            }
        }
        .navigationTitle(person.displayName)
        .onAppear { trusted = Pins.isTrusted(person) }
    }
}
