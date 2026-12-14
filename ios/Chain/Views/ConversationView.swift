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
        .fullScreenCover(item: $viewing) { ref in PhotoViewer(ref: ref) }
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
    private func row(_ m: StoredMessage, previous: StoredMessage?) -> some View {
        if m.kind == "system" {
            Text(model.systemText(m) ?? "")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
        } else if let body = m.decodedBody, let image = body.image {
            let showName = isGroup && !m.outgoing && previous?.senderUserId != m.senderUserId
            VStack(alignment: m.outgoing ? .trailing : .leading, spacing: 4) {
                if showName {
                    Text(model.directory.name(m.senderUserId))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 12)
                }
                PhotoBubble(ref: image)
                    .onTapGesture { viewing = image }
                if let caption = body.text, !caption.isEmpty {
                    Text(caption)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .foregroundStyle(m.outgoing ? Color.white : Color.primary)
                        .background(m.outgoing ? Color.accentColor : Color(.secondarySystemBackground),
                                    in: RoundedRectangle(cornerRadius: 18))
                }
                if m.outgoing && m.seq == nil {
                    Text("Sending…").font(.caption2).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: m.outgoing ? .trailing : .leading)
            .padding(m.outgoing ? Edge.Set.leading : Edge.Set.trailing, 48)
            .padding(.top, showName ? 6 : 0)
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
