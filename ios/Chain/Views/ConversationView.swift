import SwiftUI

struct ConversationView: View {
    @EnvironmentObject private var model: AppModel
    let conversationID: String
    @State private var messages: [StoredMessage] = []
    @State private var draft = ""
    @FocusState private var focused: Bool

    private var isGroup: Bool {
        (Cache.conversations().first { $0.id == conversationID }?.memberUserIds.count ?? 2) > 2
    }

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 6) {
                    ForEach(Array(messages.enumerated()), id: \.element.localId) { i, m in
                        row(m, previous: i > 0 ? messages[i - 1] : nil)
                            .id(m.localId)
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
            }
            .defaultScrollAnchor(.bottom)
            .scrollDismissesKeyboard(.interactively)
            .onChange(of: messages.last?.localId) { _, id in
                guard let id else { return }
                withAnimation { proxy.scrollTo(id, anchor: .bottom) }
            }
        }
        .safeAreaInset(edge: .bottom) { composer }
        .navigationTitle(Cache.title(for: conversationID, me: model.userID))
        .navigationBarTitleDisplayMode(.inline)
        .task(id: model.revision) { messages = await model.messages(conversationID) }
        .onAppear { model.openConversation = conversationID }
        .onDisappear { if model.openConversation == conversationID { model.openConversation = nil } }
    }

    @ViewBuilder
    private func row(_ m: StoredMessage, previous: StoredMessage?) -> some View {
        if m.kind == "system" {
            Text(model.systemText(m) ?? "")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
        } else if let text = m.decodedBody?.text {
            let showName = isGroup && !m.outgoing && previous?.senderUserId != m.senderUserId
            VStack(alignment: m.outgoing ? .trailing : .leading, spacing: 2) {
                if showName {
                    Text(model.directory.name(m.senderUserId))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 12)
                }
                Text(text)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .foregroundStyle(m.outgoing ? Color.white : Color.primary)
                    .background(m.outgoing ? Color.accentColor : Color(.secondarySystemBackground),
                                in: RoundedRectangle(cornerRadius: 18))
                    .textSelection(.enabled)
                if m.outgoing && m.seq == nil {
                    Text("Sending…").font(.caption2).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: m.outgoing ? .trailing : .leading)
            .padding(m.outgoing ? Edge.Set.leading : Edge.Set.trailing, 48)
            .padding(.top, showName ? 6 : 0)
        }
    }

    private var composer: some View {
        HStack(alignment: .bottom, spacing: 8) {
            TextField("Message", text: $draft, axis: .vertical)
                .lineLimit(1...6)
                .focused($focused)
                .padding(.horizontal, 14)
                .padding(.vertical, 9)
                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 20))
            Button {
                let text = draft.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !text.isEmpty else { return }
                draft = ""
                Task { await model.send(text, to: conversationID) }
            } label: {
                Image(systemName: "arrow.up.circle.fill").font(.system(size: 32))
            }
            .disabled(draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            .accessibilityLabel("Send")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(.bar)
    }
}
