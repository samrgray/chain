import SwiftUI

struct ConversationListView: View {
    @EnvironmentObject private var model: AppModel
    @State private var path: [String] = []
    @State private var composing = false
    @State private var showingSettings = false

    var body: some View {
        NavigationStack(path: $path) {
            List(model.rows) { row in
                NavigationLink(value: row.id) {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(alignment: .firstTextBaseline) {
                            Text(row.title).font(.headline).lineLimit(1)
                            Spacer()
                            Text(row.updatedAt, format: .relative(presentation: .numeric, unitsStyle: .abbreviated))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Text(row.preview)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    .padding(.vertical, 2)
                }
            }
            .listStyle(.plain)
            .overlay {
                if model.rows.isEmpty {
                    ContentUnavailableView("No conversations", systemImage: "bubble.left.and.bubble.right",
                                           description: Text("Tap the pencil to start one."))
                }
            }
            .safeAreaInset(edge: .bottom) {
                if let error = model.errorMessage {
                    Text(error)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .padding(8)
                        .frame(maxWidth: .infinity)
                        .background(.bar)
                }
            }
            .refreshable { await model.refresh() }
            .navigationTitle("Chain")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button { showingSettings = true } label: { Image(systemName: "gearshape") }
                        .accessibilityLabel("Settings")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button { composing = true } label: { Image(systemName: "square.and.pencil") }
                        .accessibilityLabel("New conversation")
                }
            }
            .navigationDestination(for: String.self) { id in
                ConversationView(conversationID: id)
            }
            .sheet(isPresented: $composing) {
                NewConversationView { id in
                    composing = false
                    path = [id]
                }
            }
            .sheet(isPresented: $showingSettings) { SettingsView() }
            .onChange(of: model.route) { _, id in
                guard let id else { return }
                path = [id]
                model.route = nil
            }
        }
    }
}

struct NewConversationView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    var onCreated: (String) -> Void
    @State private var selected: Set<String> = []
    @State private var working = false
    @State private var error: String?

    private var people: [DirectoryUser] {
        model.directory.users.filter { $0.id != model.userID }.sorted { $0.displayName < $1.displayName }
    }

    var body: some View {
        NavigationStack {
            List {
                if let error { Text(error).foregroundStyle(.red) }
                Section {
                    Button {
                        Task { await openNoteToSelf() }
                    } label: {
                        Label("Note to Self", systemImage: "note.text").foregroundStyle(.primary)
                    }
                    .disabled(working)
                }
                Section {
                ForEach(people) { person in
                    Button {
                        if selected.contains(person.id) { selected.remove(person.id) } else { selected.insert(person.id) }
                    } label: {
                        HStack {
                            Text(person.displayName).foregroundStyle(.primary)
                            Spacer()
                            if selected.contains(person.id) {
                                Image(systemName: "checkmark").foregroundStyle(.tint)
                            }
                        }
                    }
                }
                } header: {
                    if !people.isEmpty { Text("People") }
                }
            }
            .safeAreaInset(edge: .bottom) {
                if people.isEmpty {
                    Text("No one else is on Chain yet. Invite people from Settings.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .padding()
                }
            }
            .navigationTitle("New conversation")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    if working { ProgressView() } else {
                        Button("Start") { Task { await start() } }.disabled(selected.isEmpty)
                    }
                }
            }
        }
    }

    private func openNoteToSelf() async {
        working = true
        defer { working = false }
        do {
            onCreated(try await model.noteToSelf())
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
        }
    }

    private func start() async {
        working = true
        defer { working = false }
        do {
            let id = try await model.startConversation(with: Array(selected))
            onCreated(id)
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
        }
    }
}
