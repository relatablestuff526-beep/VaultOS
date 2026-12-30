import SwiftUI
import SwiftData
import UserNotifications

/// Module J: Secure Workspace — encrypted notes, journal, bookmarks, code snippets, checklists, and recovery plans.
public struct SecureWorkspaceView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext

    @Query(sort: \WorkspaceItemModel.updatedAt, order: .reverse) private var items: [WorkspaceItemModel]

    @State private var searchText: String = ""
    @State private var selectedKind: WorkspaceItemKind?
    @State private var favoritesOnly: Bool = false
    @State private var showNewSheet: Bool = false
    @State private var editingItem: WorkspaceItemModel?

    private var filteredItems: [WorkspaceItemModel] {
        var list = items
        if let selectedKind { list = list.filter { $0.kind == selectedKind } }
        if favoritesOnly { list = list.filter(\.isFavorite) }
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            list = list.filter {
                $0.title.lowercased().contains(q) ||
                $0.categoryName.lowercased().contains(q) ||
                $0.tagsCSV.lowercased().contains(q)
            }
        }
        return list
    }

    public var body: some View {
        List {
            Section {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        kindChip("All", active: selectedKind == nil && !favoritesOnly) {
                            selectedKind = nil; favoritesOnly = false
                        }
                        kindChip("Favorites", active: favoritesOnly) { favoritesOnly.toggle() }
                        ForEach(WorkspaceItemKind.allCases) { kind in
                            kindChip(kind.rawValue, active: selectedKind == kind) {
                                selectedKind = (selectedKind == kind) ? nil : kind
                            }
                        }
                    }
                }
            }

            if filteredItems.isEmpty {
                Section {
                    EmptyModuleState(
                        icon: "note.text",
                        title: "Secure Workspace Empty",
                        subtitle: "Create AES-256-GCM encrypted notes, private journal entries, bookmarks, code snippets, checklists, and recovery plans.",
                        buttonTitle: "New Workspace Item"
                    ) {
                        showNewSheet = true
                    }
                }
            } else {
                Section("Encrypted Workspace (\(filteredItems.count))") {
                    ForEach(filteredItems) { item in
                        Button {
                            editingItem = item
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: item.kind.systemImage)
                                    .foregroundStyle(settings.accentColor)
                                    .frame(width: 32, height: 32)
                                    .background(settings.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 8))
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(item.title).font(.headline).foregroundStyle(.primary)
                                        if item.isFavorite {
                                            Image(systemName: "star.fill").font(.caption2).foregroundStyle(.yellow)
                                        }
                                    }
                                    Text("\(item.kind.rawValue) • \(item.categoryName) • \(item.updatedAt.formatted(date: .abbreviated, time: .omitted))")
                                        .font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                            }
                        }
                    }
                    .onDelete { offsets in
                        for idx in offsets { modelContext.delete(filteredItems[idx]) }
                        try? modelContext.save()
                    }
                }
            }
        }
        .searchable(text: $searchText, prompt: "Search workspace items...")
        .navigationTitle("Secure Workspace")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    showNewSheet = true
                } label: {
                    Image(systemName: "plus.circle.fill")
                }
            }
        }
        .sheet(isPresented: $showNewSheet) {
            NavigationStack {
                WorkspaceEditorView(existing: nil, session: session, settings: settings)
            }
        }
        .sheet(item: $editingItem) { item in
            NavigationStack {
                WorkspaceEditorView(existing: item, session: session, settings: settings)
            }
        }
    }

    private func kindChip(_ title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.caption.weight(.medium))
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(active ? settings.accentColor.opacity(0.22) : Color.secondary.opacity(0.12), in: Capsule())
                .foregroundStyle(active ? settings.accentColor : .primary)
        }
        .buttonStyle(.plain)
    }
}

private struct WorkspaceEditorView: View {
    let existing: WorkspaceItemModel?
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext
    @Environment(\.dismiss) private var dismiss

    @State private var kind: WorkspaceItemKind = .note
    @State private var title: String = ""
    @State private var categoryName: String = "Personal"
    @State private var tagsText: String = ""
    @State private var isFavorite: Bool = false
    @State private var bodyText: String = ""
    @State private var urlText: String = ""
    @State private var language: String = "swift"
    @State private var checklist: [ChecklistItem] = []
    @State private var newTaskTitle: String = ""
    @State private var hasReminder: Bool = false
    @State private var reminderDate: Date = Date().addingTimeInterval(3600)
    @State private var revisions: [String] = []

    var body: some View {
        Form {
            Section("Classification") {
                Picker("Type", selection: $kind) {
                    ForEach(WorkspaceItemKind.allCases) { k in
                        Label(k.rawValue, systemImage: k.systemImage).tag(k)
                    }
                }
                TextField("Title", text: $title)
                TextField("Category", text: $categoryName)
                TextField("Tags (comma-separated)", text: $tagsText)
                Toggle("Favorite", isOn: $isFavorite)
            }

            if kind == .bookmark {
                Section("Bookmark URL") {
                    TextField("https://...", text: $urlText)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                }
            }

            if kind == .snippet {
                Section("Snippet Language") {
                    TextField("Language (e.g., swift, bash, python)", text: $language)
                }
            }

            if kind == .taskList {
                Section("Private Checklist") {
                    ForEach($checklist) { $task in
                        HStack {
                            Button {
                                task.isCompleted.toggle()
                                Haptics.impact(.light)
                            } label: {
                                Image(systemName: task.isCompleted ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(task.isCompleted ? VaultPalette.emerald : .secondary)
                            }
                            .buttonStyle(.borderless)
                            Text(task.title)
                                .strikethrough(task.isCompleted)
                        }
                    }
                    HStack {
                        TextField("Add checklist item...", text: $newTaskTitle)
                        Button("Add") {
                            guard !newTaskTitle.trimmingCharacters(in: .whitespaces).isEmpty else { return }
                            checklist.append(ChecklistItem(title: newTaskTitle.trimmingCharacters(in: .whitespaces)))
                            newTaskTitle = ""
                        }
                    }
                }
            }

            Section("Encrypted Content") {
                TextEditor(text: $bodyText)
                    .font(kind == .snippet ? .footnote.monospaced() : .body)
                    .frame(minHeight: 160)
            }

            Section("Local Reminder (Privacy-Safe)") {
                Toggle("Schedule Local Reminder", isOn: $hasReminder)
                if hasReminder {
                    DatePicker("Remind At", selection: $reminderDate)
                    Text("Notification uses generic text without leaking encrypted note contents.")
                        .font(.caption2).foregroundStyle(.secondary)
                }
            }

            if !revisions.isEmpty {
                Section("Previous Revisions (\(revisions.count))") {
                    ForEach(Array(revisions.enumerated()), id: \.offset) { idx, snap in
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Revision -\(idx + 1)").font(.caption.bold())
                            Text(String(snap.prefix(140))).font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .navigationTitle(existing == nil ? "New Item" : "Edit Item")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .topBarTrailing) {
                Button("Save") { save() }
                    .fontWeight(.semibold)
                    .disabled(title.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .onAppear(perform: load)
    }

    private func load() {
        guard let existing else { return }
        kind = existing.kind
        title = existing.title
        categoryName = existing.categoryName
        tagsText = existing.tags.joined(separator: ", ")
        isFavorite = existing.isFavorite
        if let rem = existing.reminderDate {
            hasReminder = true
            reminderDate = rem
        }
        let repo = VaultRepository(context: modelContext, session: session)
        if let payload = try? repo.decryptWorkspacePayload(existing) {
            bodyText = payload.body
            urlText = payload.url
            language = payload.language
            checklist = payload.checklist
            revisions = payload.revisionSnapshots
        }
    }

    private func save() {
        var payload = WorkspaceItemPayload()
        payload.body = bodyText
        payload.url = urlText
        payload.language = language
        payload.checklist = checklist
        payload.revisionSnapshots = revisions

        let tags = tagsText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let repo = VaultRepository(context: modelContext, session: session)
        _ = try? repo.saveWorkspaceItem(
            existing: existing,
            kind: kind,
            title: title.trimmingCharacters(in: .whitespacesAndNewlines),
            categoryName: categoryName,
            tags: tags,
            isFavorite: isFavorite,
            reminderDate: hasReminder ? reminderDate : nil,
            payload: payload
        )
        if hasReminder {
            schedulePrivacySafeNotification(at: reminderDate)
        }
        Haptics.notify(.success)
        dismiss()
    }

    private func schedulePrivacySafeNotification(at date: Date) {
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            guard granted else { return }
            let content = UNMutableNotificationContent()
            content.title = "VaultOS Reminder"
            content.body = settings.hideNotificationPreviews
                ? "You have a scheduled private workspace reminder."
                : "Reminder: \(title)"
            content.sound = .default
            let comps = Calendar.current.dateComponents([.year, .month, .day, .hour, .minute], from: date)
            let trigger = UNCalendarNotificationTrigger(dateMatching: comps, repeats: false)
            let req = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: trigger)
            center.add(req)
        }
    }
}
