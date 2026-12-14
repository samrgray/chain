import PhotosUI
import SwiftUI

struct ConversationView: View {
    @EnvironmentObject private var model: AppModel
    let conversationID: String
    @State private var messages: [StoredMessage] = []
    @State private var draft = ""
    @State private var pickedPhoto: PhotosPickerItem?
    @State private var sendingPhoto = false
    @State private var viewing: ImageRef?
    @State private var editing: StoredMessage?
    @State private var pickingEmoji: StoredMessage?
    @State private var deleting: StoredMessage?
    @FocusState private var focused: Bool
    @State private var lastTypingSent: Date?
    @Environment(\.scenePhase) private var scenePhase

    static let quickReactions = ["❤️", "👍", "😂", "😮", "😢", "🙏"]

    private var isGroup: Bool {
        (Cache.conversations().first { $0.id == conversationID }?.memberUserIds.count ?? 2) > 2
    }

    /// The chat’s cat-ears setting: whatever its newest settings message says.
    private var catEars: Bool {
        messages.last { $0.decodedBody?.type == "settings" }?.decodedBody?.catEars == true
    }

    /// Messages that appear in the timeline, oldest first.
    private var shown: [StoredMessage] {
        messages.filter { $0.kind == "system" || $0.decodedBody?.isShown == true }
    }

    /// Reactions per message: emoji → people, in the order first used. Each
    /// person can add several emojis; a later “remove” takes one back.
    private var reactions: [String: [ReactionSummary]] {
        var byTarget: [String: [ReactionSummary]] = [:]
        for m in messages {
            guard let b = m.decodedBody, b.type == "reaction", let target = b.target, let emoji = b.emoji else { continue }
            var list = byTarget[target] ?? []
            if let i = list.firstIndex(where: { $0.emoji == emoji }) {
                list[i].people.removeAll { $0 == m.senderUserId }
                if b.remove != true { list[i].people.append(m.senderUserId) }
                if list[i].people.isEmpty { list.remove(at: i) }
            } else if b.remove != true {
                list.append(ReactionSummary(emoji: emoji, people: [m.senderUserId]))
            }
            byTarget[target] = list
        }
        return byTarget
    }

    /// For your newest sent message: who (other than you) has read it.
    private func readers(of message: StoredMessage) -> [String] {
        var position: [String: Int] = [:]
        for (i, m) in messages.enumerated() { position[m.localId] = i }
        guard let mine = position[message.localId] else { return [] }
        var latest: [String: Int] = [:]
        for m in messages where !m.outgoing {
            guard let b = m.decodedBody, b.type == "read", let t = b.target, let p = position[t] else { continue }
            latest[m.senderUserId] = max(latest[m.senderUserId] ?? -1, p)
        }
        return latest.filter { $0.value >= mine && $0.key != model.userID }.map(\.key)
    }

    private func readLine(_ ids: [String]) -> String? {
        guard !ids.isEmpty else { return nil }
        if !isGroup { return "Read" }
        return "Read by " + ids.map { model.directory.name($0) }.sorted().joined(separator: ", ")
    }

    private func sendReceiptIfNeeded() {
        guard scenePhase == .active,
              let newest = shown.last(where: { !$0.outgoing && $0.kind != "system" && $0.seq != nil && $0.decodedBody?.type != "settings" })
        else { return }
        Task { await model.markRead(newest.localId, in: conversationID) }
    }

    var body: some View {
        let visible = shown
        let reacts = reactions
        let lastMine = visible.last(where: { $0.outgoing && $0.kind != "system" && $0.decodedBody?.type != "settings" })
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 6) {
                    ForEach(Array(visible.enumerated()), id: \.element.localId) { i, m in
                        row(m, previous: i > 0 ? visible[i - 1] : nil, reactions: reacts[m.localId] ?? [],
                            readStatus: m.localId == lastMine?.localId ? readLine(readers(of: m)) : nil)
                            .id(m.localId)
                    }
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let names = model.typers(in: conversationID, at: context.date).map { model.directory.name($0) }
                        if !names.isEmpty {
                            Text(names.count == 1 ? "\(names[0]) is typing…" : "\(names.joined(separator: ", ")) are typing…")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 12)
                                .padding(.top, 2)
                        }
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
            }
            .defaultScrollAnchor(.bottom)
            .scrollDismissesKeyboard(.interactively)
            .onChange(of: visible.last?.localId) { _, id in
                guard let id else { return }
                withAnimation { proxy.scrollTo(id, anchor: .bottom) }
            }
        }
        .safeAreaInset(edge: .bottom) { composer }
        .navigationTitle(Cache.title(for: conversationID, me: model.userID))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Toggle("Cat Ears", systemImage: "cat", isOn: Binding(
                        get: { catEars },
                        set: { on in Task { await model.setCatEars(on, in: conversationID) } }
                    ))
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityLabel("Chat options")
            }
        }
        .task(id: model.revision) {
            messages = await model.messages(conversationID)
            sendReceiptIfNeeded()
        }
        .onChange(of: scenePhase) { _, phase in if phase == .active { sendReceiptIfNeeded() } }
        .onChange(of: draft) { _, text in
            let empty = text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if empty {
                if lastTypingSent != nil { model.setTyping(false, in: conversationID); lastTypingSent = nil }
            } else if lastTypingSent.map({ Date().timeIntervalSince($0) > 3 }) ?? true {
                model.setTyping(true, in: conversationID)
                lastTypingSent = Date()
            }
        }
        .onDisappear { if lastTypingSent != nil { model.setTyping(false, in: conversationID) } }
        .fullScreenCover(item: $viewing) { ref in PhotoViewer(ref: ref) }
        .sheet(item: $editing) { m in
            EditMessageView(original: m.decodedBody?.text ?? "", isCaption: m.decodedBody?.type == "image") { text in
                Task { await model.edit(m.localId, text: text, in: conversationID) }
            }
        }
        .sheet(item: $pickingEmoji) { m in
            EmojiPickerView { emoji in
                Task { await model.react(emoji, to: m.localId, remove: false, in: conversationID) }
            }
            .presentationDetents([.height(220)])
        }
        .confirmationDialog("Delete this message for everyone?", isPresented: Binding(
            get: { deleting != nil }, set: { if !$0 { deleting = nil } }
        ), titleVisibility: .visible) {
            Button("Delete for Everyone", role: .destructive) {
                if let m = deleting { Task { await model.delete(m.localId, in: conversationID) } }
                deleting = nil
            }
        } message: {
            Text("It’s removed from everyone’s devices.")
        }
        .onChange(of: pickedPhoto) { _, item in
            guard let item else { return }
            pickedPhoto = nil
            Task {
                sendingPhoto = true
                defer { sendingPhoto = false }
                guard let data = try? await item.loadTransferable(type: Data.self) else {
                    model.errorMessage = "That photo couldn’t be loaded."
                    return
                }
                let caption = draft.trimmingCharacters(in: .whitespacesAndNewlines)
                draft = ""
                await model.sendPhoto(data, caption: caption.isEmpty ? nil : caption, to: conversationID)
            }
        }
        .onAppear { model.openConversation = conversationID }
        .onDisappear { if model.openConversation == conversationID { model.openConversation = nil } }
    }

    @ViewBuilder
    private func row(_ m: StoredMessage, previous: StoredMessage?, reactions: [ReactionSummary], readStatus: String?) -> some View {
        if m.decodedBody?.type == "settings" {
            let who = m.outgoing ? "You" : model.directory.name(m.senderUserId)
            Text("\(who) turned \(m.decodedBody?.catEars == true ? "on" : "off") cat ears")
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
        } else if m.kind == "system" {
            Text(model.systemText(m) ?? "")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
        } else if let body = m.decodedBody {
            let showName = isGroup && !m.outgoing && previous?.senderUserId != m.senderUserId
            VStack(alignment: m.outgoing ? .trailing : .leading, spacing: 3) {
                if showName {
                    Text(model.directory.name(m.senderUserId))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 12)
                }
                if body.type == "deleted" {
                    Text("Message deleted")
                        .italic()
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .overlay(RoundedRectangle(cornerRadius: 18).strokeBorder(Color(.separator)))
                } else {
                    VStack(alignment: m.outgoing ? .trailing : .leading, spacing: 4) {
                        let bubbleColor = m.outgoing ? Color.accentColor : Color(.secondarySystemBackground)
                        if let image = body.image {
                            PhotoBubble(ref: image)
                                .onTapGesture { viewing = image }
                                .catEars(catEars, color: Color(.secondarySystemBackground))
                        }
                        if let text = body.text, !text.isEmpty {
                            Text(text)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 8)
                                .foregroundStyle(m.outgoing ? Color.white : Color.primary)
                                .frame(minWidth: catEars ? 60 : nil)
                                .background(bubbleColor, in: RoundedRectangle(cornerRadius: 18))
                                .catEars(catEars && body.image == nil, color: bubbleColor)
                        }
                    }
                    .contentShape(.contextMenuPreview, RoundedRectangle(cornerRadius: 18))
                    .contextMenu { menu(for: m, body: body) }
                }
                if !reactions.isEmpty {
                    ReactionChips(reactions: reactions, me: model.userID ?? "") { emoji, mine in
                        Task { await model.react(emoji, to: m.localId, remove: mine, in: conversationID) }
                    }
                }
                if m.outgoing && m.seq == nil {
                    Text("Sending…").font(.caption2).foregroundStyle(.secondary)
                } else {
                    let notes = [body.edited == true && body.type != "deleted" ? "Edited" : nil, readStatus].compactMap { $0 }
                    if !notes.isEmpty {
                        Text(notes.joined(separator: " · ")).font(.caption2).foregroundStyle(.secondary).padding(.horizontal, 4)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: m.outgoing ? .trailing : .leading)
            .padding(m.outgoing ? Edge.Set.leading : Edge.Set.trailing, 48)
            .padding(.top, showName ? 6 : 0)
        }
    }

    @ViewBuilder
    private func menu(for m: StoredMessage, body: MessageBody) -> some View {
        ControlGroup {
            ForEach(Self.quickReactions, id: \.self) { emoji in
                Button(emoji) { Task { await model.react(emoji, to: m.localId, remove: false, in: conversationID) } }
            }
        }
        .controlGroupStyle(.palette)
        Button("More Reactions…", systemImage: "face.smiling") { pickingEmoji = m }
        if let text = body.text, !text.isEmpty {
            Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = text }
        }
        if m.outgoing && m.seq != nil {
            Button(body.type == "image" ? "Edit Caption" : "Edit", systemImage: "pencil") { editing = m }
            Button("Delete", systemImage: "trash", role: .destructive) { deleting = m }
        }
    }

    private var composer: some View {
        HStack(alignment: .bottom, spacing: 8) {
            PhotosPicker(selection: $pickedPhoto, matching: .images, photoLibrary: .shared()) {
                if sendingPhoto {
                    ProgressView().frame(width: 32, height: 36)
                } else {
                    Image(systemName: "photo").font(.system(size: 22)).frame(width: 32, height: 36)
                }
            }
            .disabled(sendingPhoto)
            .accessibilityLabel("Send a photo")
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

extension ImageRef: Identifiable {
    var id: String { blob }
}

/// A photo in the conversation: the tiny blurred thumbnail first, then the
/// decrypted photo once it’s downloaded.
struct PhotoBubble: View {
    @EnvironmentObject private var model: AppModel
    let ref: ImageRef
    @State private var image: UIImage?
    @State private var failed = false

    private var size: CGSize {
        let maxW: CGFloat = 240, maxH: CGFloat = 320
        let w = CGFloat(max(ref.width, 1)), h = CGFloat(max(ref.height, 1))
        let s = min(maxW / w, maxH / h)
        return CGSize(width: w * s, height: h * s)
    }

    var body: some View {
        ZStack {
            if let image {
                Image(uiImage: image).resizable().scaledToFill()
            } else if let thumb = ref.thumb.flatMap({ Data(base64Encoded: $0) }).flatMap(UIImage.init(data:)) {
                Image(uiImage: thumb).resizable().scaledToFill().blur(radius: 8)
                if failed {
                    Image(systemName: "exclamationmark.triangle").foregroundStyle(.white)
                } else {
                    ProgressView().tint(.white)
                }
            } else {
                Color(.secondarySystemBackground)
                ProgressView()
            }
        }
        .frame(width: size.width, height: size.height)
        .clipShape(RoundedRectangle(cornerRadius: 18))
        .task(id: ref.blob) {
            guard image == nil, let engine = model.engine else { return }
            if let data = try? await engine.imageData(ref), let img = UIImage(data: data) {
                image = img
            } else {
                failed = true
            }
        }
    }
}

struct PhotoViewer: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let ref: ImageRef
    @State private var image: UIImage?

    var body: some View {
        NavigationStack {
            ZStack {
                Color.black.ignoresSafeArea()
                if let image {
                    Image(uiImage: image).resizable().scaledToFit()
                } else {
                    ProgressView().tint(.white)
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    if let image {
                        ShareLink(item: Image(uiImage: image), preview: SharePreview("Photo", image: Image(uiImage: image)))
                    }
                }
            }
            .toolbarBackground(.hidden, for: .navigationBar)
        }
        .preferredColorScheme(.dark)
        .task {
            guard let engine = model.engine, let data = try? await engine.imageData(ref) else { return }
            image = UIImage(data: data)
        }
    }
}

struct ReactionSummary: Hashable {
    var emoji: String
    var people: [String]
}

extension StoredMessage: Identifiable {
    public var id: String { localId }
}

/// Reaction counts under a message; yours are highlighted. Tapping one adds
/// that reaction, or removes it if it’s yours.
struct ReactionChips: View {
    let reactions: [ReactionSummary]
    let me: String
    let onTap: (String, Bool) -> Void

    var body: some View {
        HStack(spacing: 4) {
            ForEach(reactions, id: \.emoji) { r in
                let mine = r.people.contains(me)
                Button { onTap(r.emoji, mine) } label: {
                    HStack(spacing: 3) {
                        Text(r.emoji)
                        if r.people.count > 1 { Text("\(r.people.count)").font(.caption.monospacedDigit()) }
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(mine ? Color.accentColor.opacity(0.18) : Color(.secondarySystemBackground), in: Capsule())
                    .overlay(Capsule().strokeBorder(mine ? Color.accentColor : Color.clear))
                }
                .buttonStyle(.plain)
            }
        }
    }
}

struct EditMessageView: View {
    @Environment(\.dismiss) private var dismiss
    let original: String
    let isCaption: Bool
    let onSave: (String) -> Void
    @State private var text = ""

    var body: some View {
        NavigationStack {
            Form {
                TextField(isCaption ? "Caption" : "Message", text: $text, axis: .vertical)
                    .lineLimit(1...10)
            }
            .navigationTitle(isCaption ? "Edit Caption" : "Edit Message")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        onSave(text.trimmingCharacters(in: .whitespacesAndNewlines))
                        dismiss()
                    }
                    .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines) == original
                              || (!isCaption && text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty))
                }
            }
            .onAppear { text = original }
        }
        .presentationDetents([.medium])
    }
}

/// Any emoji: opens the keyboard; the first emoji typed is the reaction.
struct EmojiPickerView: View {
    @Environment(\.dismiss) private var dismiss
    let onPick: (String) -> Void
    @State private var text = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 12) {
            Text("Choose any emoji").font(.headline)
            Text("Switch to the emoji keyboard with the globe or smiley key.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            TextField("", text: $text)
                .font(.system(size: 40))
                .multilineTextAlignment(.center)
                .focused($focused)
                .onChange(of: text) { _, new in
                    if let emoji = new.first(where: \.isEmojiLike) {
                        onPick(String(emoji))
                        dismiss()
                    } else if !new.isEmpty {
                        text = ""
                    }
                }
        }
        .padding()
        .onAppear { focused = true }
    }
}

extension Character {
    /// True for emoji (including ones built from several code points), false
    /// for plain digits and symbols that merely can render as emoji.
    var isEmojiLike: Bool {
        guard let first = unicodeScalars.first else { return false }
        return first.properties.isEmojiPresentation || (first.properties.isEmoji && unicodeScalars.count > 1)
    }
}
