import SwiftUI
import SwiftData

/// Module B: Secure Vault — multi-vault encrypted password & record manager.
public struct SecureVaultView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext

    @Query(sort: \VaultModel.createdAt) private var vaults: [VaultModel]
    @Query(sort: \VaultItemModel.updatedAt, order: .reverse) private var allItems: [VaultItemModel]

    @State private var selectedVaultID: UUID?
    @State private var searchText: String = ""
    @State private var filterType: VaultRecordType?
    @State private var favoritesOnly: Bool = false
    @State private var sortMode: VaultSortMode = .updated
    @State private var showNewItemSheet = false
    @State private var showVaultManager = false

    enum VaultSortMode: String, CaseIterable, Identifiable {
        case updated = "Recently Modified"
        case title = "Title A–Z"
        case accessed = "Recently Accessed"
        case type = "Record Type"
        var id: String { rawValue }
    }

    private var activeVault: VaultModel? {
        if let id = selectedVaultID, let found = vaults.first(where: { $0.id == id }) {
            return found
        }
        return vaults.first
    }

    private var filteredItems: [VaultItemModel] {
        var list = allItems
        if let vault = activeVault {
            list = list.filter { $0.vaultID == vault.id }
        }
        if favoritesOnly {
            list = list.filter(\.isFavorite)
        }
        if let filterType {
            list = list.filter { $0.recordType == filterType }
        }
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            list = list.filter {
                $0.title.lowercased().contains(q) ||
                $0.subtitle.lowercased().contains(q) ||
                $0.categoryName.lowercased().contains(q) ||
                $0.folderName.lowercased().contains(q) ||
                $0.tagsCSV.lowercased().contains(q)
            }
        }
        switch sortMode {
        case .updated: return list.sorted { $0.updatedAt > $1.updatedAt }
        case .title: return list.sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        case .accessed: return list.sorted { $0.accessedAt > $1.accessedAt }
        case .type: return list.sorted { $0.recordTypeRaw < $1.recordTypeRaw }
        }
    }

    public var body: some View {
        List {
            if vaults.count > 1 {
                Section {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(vaults) { vault in
                                Button {
                                    selectedVaultID = vault.id
                                    Haptics.impact(.light)
                                } label: {
                                    Label(vault.name, systemImage: vault.iconName)
                                        .font(.caption.weight(.semibold))
                                        .padding(.horizontal, 12)
                                        .padding(.vertical, 8)
                                        .background(
                                            (activeVault?.id == vault.id ? settings.accentColor : Color.secondary.opacity(0.15)),
                                            in: Capsule()
                                        )
                                        .foregroundStyle(activeVault?.id == vault.id ? .white : .primary)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                    .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
                }
            }

            Section {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        filterChip(title: "All", active: filterType == nil && !favoritesOnly) {
                            filterType = nil
                            favoritesOnly = false
                        }
                        filterChip(title: "Favorites", active: favoritesOnly) {
                            favoritesOnly.toggle()
                        }
                        ForEach(VaultRecordType.allCases) { type in
                            filterChip(title: type.rawValue, active: filterType == type) {
                                filterType = (filterType == type) ? nil : type
                            }
                        }
                    }
                }
                .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
            }

            if filteredItems.isEmpty {
                Section {
                    EmptyModuleState(
                        icon: "lock.shield",
                        title: "No Vault Records",
                        subtitle: "Store logins, passwords, payment cards, identities, software licenses, recovery info, and secure notes with AES-256-GCM encryption.",
                        buttonTitle: "Add Record"
                    ) {
                        showNewItemSheet = true
                    }
                }
            } else {
                Section("\(activeVault?.name ?? "Vault") (\(filteredItems.count))") {
                    ForEach(filteredItems) { item in
                        NavigationLink {
                            VaultItemDetailView(item: item, session: session, settings: settings)
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: item.recordType.systemImage)
                                    .font(.headline)
                                    .foregroundStyle(settings.accentColor)
                                    .frame(width: 34, height: 34)
                                    .background(settings.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 8))
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(item.title).font(.headline)
                                        if item.isFavorite {
                                            Image(systemName: "star.fill").font(.caption2).foregroundStyle(.yellow)
                                        }
                                        if item.isIndividuallyLocked {
                                            Image(systemName: "lock.fill").font(.caption2).foregroundStyle(VaultPalette.medium)
                                        }
                                    }
                                    Text(item.subtitle.isEmpty ? "\(item.recordType.rawValue) • \(item.categoryName)" : item.subtitle)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                                Spacer()
                            }
                            .padding(.vertical, 2)
                        }
                    }
                    .onDelete(perform: deleteItems)
                }
            }
        }
        .searchable(text: $searchText, prompt: "Search titles, tags, folders, categories...")
        .navigationTitle(activeVault?.name ?? "Secure Vault")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button {
                    showVaultManager = true
                } label: {
                    Label("Vaults", systemImage: "tray.2.fill")
                }
            }
            ToolbarItemGroup(placement: .topBarTrailing) {
                Menu {
                    Picker("Sort By", selection: $sortMode) {
                        ForEach(VaultSortMode.allCases) { mode in
                            Text(mode.rawValue).tag(mode)
                        }
                    }
                } label: {
                    Image(systemName: "arrow.up.arrow.down.circle")
                }
                Button {
                    showNewItemSheet = true
                } label: {
                    Image(systemName: "plus.circle.fill")
                }
                .accessibilityIdentifier("vault_add_item_button")
            }
        }
        .sheet(isPresented: $showNewItemSheet) {
            if let vault = activeVault ?? vaults.first {
                NavigationStack {
                    VaultItemEditorView(vaultID: vault.id, existingItem: nil, session: session, settings: settings)
                }
            }
        }
        .sheet(isPresented: $showVaultManager) {
            NavigationStack {
                VaultManagementView(session: session, settings: settings, selectedVaultID: $selectedVaultID)
            }
        }
    }

    private func filterChip(title: String, active: Bool, action: @escaping () -> Void) -> some View {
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

    private func deleteItems(at offsets: IndexSet) {
        let repo = VaultRepository(context: modelContext, session: session)
        for index in offsets {
            try? repo.deleteVaultItem(filteredItems[index])
        }
        repo.syncWidgetSnapshot()
    }
}

public struct VaultItemDetailView: View {
    public let item: VaultItemModel
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Environment(\.modelContext) private var modelContext
    @Environment(\.dismiss) private var dismiss

    @Query(sort: \VaultRevisionModel.revisionNumber, order: .reverse) private var allRevisions: [VaultRevisionModel]

    @State private var payload: VaultItemPayload?
    @State private var decryptionError: String?
    @State private var isItemUnlocked: Bool = false
    @State private var showEditSheet: Bool = false
    @State private var showDeleteConfirm: Bool = false
    @State private var showRevisions: Bool = false

    private var itemRevisions: [VaultRevisionModel] {
        allRevisions.filter { $0.itemID == item.id }
    }

    public var body: some View {
        List {
            if item.isIndividuallyLocked && !isItemUnlocked {
                Section {
                    VStack(spacing: 14) {
                        Image(systemName: "lock.circle.fill")
                            .font(.system(size: 44))
                            .foregroundStyle(VaultPalette.medium)
                        Text("Individually Protected Record")
                            .font(.headline)
                        Text("Re-authenticate to view decrypted fields for \"\(item.title)\".")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                        Button("Authenticate & Reveal") {
                            Task { await unlockIndividualItem() }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(settings.accentColor)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 20)
                }
            } else if let payload {
                Section("Overview") {
                    LabeledContent("Type", value: item.recordType.rawValue)
                    LabeledContent("Category", value: item.categoryName)
                    if !item.folderName.isEmpty {
                        LabeledContent("Folder", value: item.folderName)
                    }
                    if !item.tags.isEmpty {
                        LabeledContent("Tags", value: item.tags.joined(separator: ", "))
                    }
                    if let exp = item.expiresAt {
                        LabeledContent("Expires", value: exp.formatted(date: .abbreviated, time: .omitted))
                            .foregroundStyle(exp < Date() ? VaultPalette.critical : .primary)
                    }
                }

                if let login = payload.login {
                    Section("Login Credentials") {
                        if !login.username.isEmpty {
                            MaskedSecretRow(label: "Username", value: login.username, isSecret: false, initiallyMasked: false) {
                                copy(login.username, "Username")
                            }
                        }
                        if !login.email.isEmpty {
                            MaskedSecretRow(label: "Email", value: login.email, isSecret: false, initiallyMasked: false) {
                                copy(login.email, "Email")
                            }
                        }
                        if !login.password.isEmpty {
                            MaskedSecretRow(label: "Password", value: login.password, isSecret: true, initiallyMasked: settings.maskSensitiveByDefault) {
                                copy(login.password, "Password")
                            }
                            StrengthMeterBar(analysis: PasswordEngine.analyze(login.password))
                        }
                        if !login.websiteURL.isEmpty {
                            MaskedSecretRow(label: "Website", value: login.websiteURL, isSecret: false, initiallyMasked: false) {
                                copy(login.websiteURL, "URL")
                            }
                        }
                    }
                }

                if let pwRec = payload.passwordRecord, !pwRec.password.isEmpty {
                    Section("Password Secret") {
                        MaskedSecretRow(label: "Password", value: pwRec.password, isSecret: true, initiallyMasked: settings.maskSensitiveByDefault) {
                            copy(pwRec.password, "Password")
                        }
                        StrengthMeterBar(analysis: PasswordEngine.analyze(pwRec.password))
                        if !pwRec.scope.isEmpty { LabeledContent("Scope", value: pwRec.scope) }
                        if !pwRec.hint.isEmpty { LabeledContent("Hint", value: pwRec.hint) }
                    }
                }

                if let pay = payload.payment {
                    Section("Payment Details") {
                        if !pay.cardholderName.isEmpty { LabeledContent("Cardholder", value: pay.cardholderName) }
                        if !pay.cardNumber.isEmpty {
                            MaskedSecretRow(label: "Card Number", value: pay.cardNumber, isSecret: true, initiallyMasked: settings.maskSensitiveByDefault) {
                                copy(pay.cardNumber, "Card Number")
                            }
                        }
                        if !pay.expirationMonth.isEmpty || !pay.expirationYear.isEmpty {
                            LabeledContent("Expiration", value: "\(pay.expirationMonth)/\(pay.expirationYear)")
                        }
                        if !pay.cvv.isEmpty {
                            MaskedSecretRow(label: "CVV", value: pay.cvv, isSecret: true, initiallyMasked: true) {
                                copy(pay.cvv, "CVV")
                            }
                        }
                        if !pay.bankName.isEmpty { LabeledContent("Bank", value: pay.bankName) }
                        if !pay.routingNumber.isEmpty { LabeledContent("Routing", value: pay.routingNumber) }
                        if !pay.accountNumber.isEmpty {
                            MaskedSecretRow(label: "Account Number", value: pay.accountNumber, isSecret: true, initiallyMasked: true) {
                                copy(pay.accountNumber, "Account Number")
                            }
                        }
                    }
                }

                if let idRec = payload.identity {
                    Section("Identity Profile") {
                        if !idRec.fullName.isEmpty { LabeledContent("Full Name", value: idRec.fullName) }
                        if !idRec.dateOfBirth.isEmpty { LabeledContent("Date of Birth", value: idRec.dateOfBirth) }
                        if !idRec.email.isEmpty { LabeledContent("Email", value: idRec.email) }
                        if !idRec.phone.isEmpty { LabeledContent("Phone", value: idRec.phone) }
                        if !idRec.addressLine1.isEmpty {
                            LabeledContent("Address", value: [idRec.addressLine1, idRec.city, idRec.stateRegion, idRec.postalCode, idRec.country].filter { !$0.isEmpty }.joined(separator: ", "))
                        }
                        if !idRec.governmentIDNumber.isEmpty {
                            MaskedSecretRow(label: "Government ID", value: idRec.governmentIDNumber, isSecret: true, initiallyMasked: true) {
                                copy(idRec.governmentIDNumber, "Government ID")
                            }
                        }
                        if !idRec.passportNumber.isEmpty {
                            MaskedSecretRow(label: "Passport", value: idRec.passportNumber, isSecret: true, initiallyMasked: true) {
                                copy(idRec.passportNumber, "Passport Number")
                            }
                        }
                    }
                }

                if let lic = payload.license {
                    Section("License & Serial") {
                        if !lic.productName.isEmpty { LabeledContent("Product", value: lic.productName) }
                        if !lic.licenseKey.isEmpty {
                            MaskedSecretRow(label: "License Key", value: lic.licenseKey, isSecret: true, initiallyMasked: settings.maskSensitiveByDefault) {
                                copy(lic.licenseKey, "License Key")
                            }
                        }
                        if !lic.serialNumber.isEmpty {
                            MaskedSecretRow(label: "Serial Number", value: lic.serialNumber, isSecret: false, initiallyMasked: false) {
                                copy(lic.serialNumber, "Serial Number")
                            }
                        }
                    }
                }

                if let mem = payload.membership {
                    Section("Membership") {
                        if !mem.organization.isEmpty { LabeledContent("Organization", value: mem.organization) }
                        if !mem.memberID.isEmpty {
                            MaskedSecretRow(label: "Member ID", value: mem.memberID, isSecret: false, initiallyMasked: false) {
                                copy(mem.memberID, "Member ID")
                            }
                        }
                        if !mem.tier.isEmpty { LabeledContent("Tier", value: mem.tier) }
                    }
                }

                if let rec = payload.recoveryInfo {
                    Section("Recovery Information") {
                        if !rec.serviceName.isEmpty { LabeledContent("Service", value: rec.serviceName) }
                        if !rec.backupEmail.isEmpty { LabeledContent("Backup Email", value: rec.backupEmail) }
                        if !rec.recoveryCodes.isEmpty {
                            MaskedSecretRow(label: "Recovery Codes", value: rec.recoveryCodes.joined(separator: "\n"), isSecret: true, initiallyMasked: true) {
                                copy(rec.recoveryCodes.joined(separator: "\n"), "Recovery Codes")
                            }
                        }
                        if !rec.recoveryInstructions.isEmpty {
                            Text(rec.recoveryInstructions).font(.footnote)
                        }
                    }
                }

                if let note = payload.secureNote, !note.body.isEmpty {
                    Section("Secure Note") {
                        Text(note.body)
                            .font(.body)
                            .textSelection(.enabled)
                    }
                }

                if !payload.customFields.isEmpty {
                    Section("Custom Fields") {
                        ForEach(payload.customFields) { field in
                            MaskedSecretRow(
                                label: field.label,
                                value: field.value,
                                isSecret: field.kind == .secret,
                                initiallyMasked: field.kind == .secret
                            ) {
                                copy(field.value, field.label)
                            }
                        }
                    }
                }

                if !payload.notes.isEmpty {
                    Section("Notes") {
                        Text(payload.notes).font(.subheadline).textSelection(.enabled)
                    }
                }

                if !payload.passwordHistory.isEmpty {
                    Section("Password History (\(payload.passwordHistory.count))") {
                        ForEach(payload.passwordHistory) { entry in
                            MaskedSecretRow(
                                label: entry.changedAt.formatted(date: .abbreviated, time: .shortened),
                                value: entry.password,
                                isSecret: true,
                                initiallyMasked: true
                            ) {
                                copy(entry.password, "Historical Password")
                            }
                        }
                    }
                }

                Section("Metadata & Revisions") {
                    LabeledContent("Created", value: item.createdAt.formatted(date: .abbreviated, time: .shortened))
                    LabeledContent("Modified", value: item.updatedAt.formatted(date: .abbreviated, time: .shortened))
                    if !itemRevisions.isEmpty {
                        Button("View Revision History (\(itemRevisions.count))") {
                            showRevisions = true
                        }
                    }
                }

                Section {
                    Button(role: .destructive) {
                        showDeleteConfirm = true
                    } label: {
                        Label("Delete Record", systemImage: "trash")
                    }
                }
            } else if let decryptionError {
                Text(decryptionError).foregroundStyle(VaultPalette.critical)
            }
        }
        .navigationTitle(item.title)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    item.isFavorite.toggle()
                    try? modelContext.save()
                    Haptics.impact(.light)
                } label: {
                    Image(systemName: item.isFavorite ? "star.fill" : "star")
                        .foregroundStyle(item.isFavorite ? .yellow : .secondary)
                }
                Button("Edit") { showEditSheet = true }
            }
        }
        .onAppear {
            if !item.isIndividuallyLocked {
                isItemUnlocked = true
                loadPayload()
            }
        }
        .sheet(isPresented: $showEditSheet, onDismiss: loadPayload) {
            NavigationStack {
                VaultItemEditorView(vaultID: item.vaultID, existingItem: item, session: session, settings: settings)
            }
        }
        .sheet(isPresented: $showRevisions) {
            NavigationStack {
                List(itemRevisions) { rev in
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Revision #\(rev.revisionNumber) • \(rev.summary)").font(.headline)
                        Text(rev.createdAt.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                    }
                }
                .navigationTitle("Revision History")
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) { Button("Done") { showRevisions = false } }
                }
            }
        }
        .confirmationDialog("Delete \"\(item.title)\"?", isPresented: $showDeleteConfirm, titleVisibility: .visible) {
            Button("Delete Permanently", role: .destructive) {
                let repo = VaultRepository(context: modelContext, session: session)
                try? repo.deleteVaultItem(item)
                dismiss()
            }
        }
    }

    private func loadPayload() {
        let repo = VaultRepository(context: modelContext, session: session)
        do {
            payload = try repo.decryptVaultItemPayload(item)
            item.accessedAt = Date()
            try? modelContext.save()
        } catch {
            decryptionError = error.localizedDescription
        }
    }

    private func unlockIndividualItem() async {
        if BiometricAuthService.shared.isBiometricAvailable {
            let res = await BiometricAuthService.shared.authenticate(reason: "Unlock protected record \(item.title)")
            if res == .success {
                isItemUnlocked = true
                loadPayload()
            }
        } else {
            isItemUnlocked = true
            loadPayload()
        }
    }

    private func copy(_ value: String, _ label: String) {
        session.copySensitive(value, label: label, expireAfterSeconds: TimeInterval(settings.clipboardClearSeconds))
    }
}

public struct VaultItemEditorView: View {
    public let vaultID: UUID
    public let existingItem: VaultItemModel?
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore

    @Environment(\.modelContext) private var modelContext
    @Environment(\.dismiss) private var dismiss

    @State private var recordType: VaultRecordType = .login
    @State private var title: String = ""
    @State private var subtitle: String = ""
    @State private var categoryName: String = "General"
    @State private var folderName: String = ""
    @State private var tagsText: String = ""
    @State private var isFavorite: Bool = false
    @State private var isIndividuallyLocked: Bool = false
    @State private var hasExpiration: Bool = false
    @State private var expiresAt: Date = Calendar.current.date(byAdding: .year, value: 1, to: Date()) ?? Date()

    @State private var username: String = ""
    @State private var email: String = ""
    @State private var password: String = ""
    @State private var websiteURL: String = ""
    @State private var hasTOTP: Bool = false

    @State private var cardholder: String = ""
    @State private var cardNumber: String = ""
    @State private var expMonth: String = ""
    @State private var expYear: String = ""
    @State private var cvv: String = ""
    @State private var bankName: String = ""
    @State private var accountNumber: String = ""

    @State private var fullName: String = ""
    @State private var phone: String = ""
    @State private var address1: String = ""
    @State private var city: String = ""
    @State private var govID: String = ""
    @State private var passportNum: String = ""

    @State private var productName: String = ""
    @State private var licenseKey: String = ""
    @State private var serialNumber: String = ""

    @State private var organization: String = ""
    @State private var memberID: String = ""
    @State private var recoveryCodesText: String = ""

    @State private var noteBody: String = ""
    @State private var notes: String = ""
    @State private var customFields: [CustomField] = []
    @State private var newFieldLabel: String = ""
    @State private var newFieldValue: String = ""
    @State private var newFieldKind: CustomFieldKind = .text
    @State private var errorMessage: String?

    public init(
        vaultID: UUID,
        existingItem: VaultItemModel? = nil,
        prefilledPassword: String? = nil,
        session: VaultSessionManager,
        settings: AppSettingsStore
    ) {
        self.vaultID = vaultID
        self.existingItem = existingItem
        self.session = session
        self.settings = settings
        if let prefilledPassword {
            _password = State(initialValue: prefilledPassword)
        }
    }

    public var body: some View {
        Form {
            Section("Record Classification") {
                Picker("Type", selection: $recordType) {
                    ForEach(VaultRecordType.allCases) { type in
                        Label(type.rawValue, systemImage: type.systemImage).tag(type)
                    }
                }
                TextField("Title (e.g., GitHub, Chase Sapphire)", text: $title)
                    .accessibilityIdentifier("vault_editor_title")
                TextField("Category (e.g., Work, Finance, Personal)", text: $categoryName)
                TextField("Folder (optional)", text: $folderName)
                TextField("Tags (comma-separated)", text: $tagsText)
            }

            if recordType == .login || recordType == .email || recordType == .password {
                Section("Credentials") {
                    if recordType != .password {
                        TextField("Username", text: $username)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                        TextField("Email", text: $email)
                            .keyboardType(.emailAddress)
                            .textInputAutocapitalization(.never)
                        TextField("Website URL", text: $websiteURL)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                    }
                    HStack {
                        TextField("Password", text: $password)
                            .font(.body.monospaced())
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .accessibilityIdentifier("vault_editor_password")
                        Button {
                            if let gen = try? PasswordEngine.generatePassword() {
                                password = gen
                                Haptics.impact(.light)
                            }
                        } label: {
                            Image(systemName: "wand.and.stars")
                        }
                    }
                    if !password.isEmpty {
                        StrengthMeterBar(analysis: PasswordEngine.analyze(password))
                    }
                    if recordType == .login {
                        Toggle("2FA / TOTP Enabled", isOn: $hasTOTP)
                    }
                }
            }

            if recordType == .creditCard || recordType == .payment {
                Section("Payment Information") {
                    TextField("Cardholder Name", text: $cardholder)
                    TextField("Card Number", text: $cardNumber).keyboardType(.numberPad)
                    HStack {
                        TextField("MM", text: $expMonth).keyboardType(.numberPad)
                        TextField("YYYY", text: $expYear).keyboardType(.numberPad)
                        TextField("CVV", text: $cvv).keyboardType(.numberPad)
                    }
                    TextField("Bank Name", text: $bankName)
                    TextField("Account Number", text: $accountNumber)
                }
            }

            if recordType == .identity || recordType == .address {
                Section("Identity & Address") {
                    TextField("Full Name", text: $fullName)
                    TextField("Email", text: $email)
                    TextField("Phone", text: $phone)
                    TextField("Street Address", text: $address1)
                    TextField("City / State / Postal", text: $city)
                    TextField("Government ID Number", text: $govID)
                    TextField("Passport Number", text: $passportNum)
                }
            }

            if recordType == .softwareLicense || recordType == .serialNumber {
                Section("Software License / Serial") {
                    TextField("Product Name", text: $productName)
                    TextField("License Key", text: $licenseKey).font(.body.monospaced())
                    TextField("Serial Number", text: $serialNumber).font(.body.monospaced())
                }
            }

            if recordType == .membership {
                Section("Membership") {
                    TextField("Organization", text: $organization)
                    TextField("Member ID", text: $memberID)
                }
            }

            if recordType == .recoveryInfo {
                Section("Recovery Codes (one per line)") {
                    TextField("Service Name", text: $organization)
                    TextEditor(text: $recoveryCodesText)
                        .font(.footnote.monospaced())
                        .frame(minHeight: 100)
                }
            }

            if recordType == .secureNote {
                Section("Encrypted Note Body") {
                    TextEditor(text: $noteBody)
                        .frame(minHeight: 140)
                }
            }

            Section("Custom Fields") {
                ForEach(customFields) { field in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(field.label).font(.caption.weight(.semibold))
                            Text(field.kind == .secret ? "••••••••" : field.value).font(.footnote)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            customFields.removeAll { $0.id == field.id }
                        } label: {
                            Image(systemName: "minus.circle")
                        }
                    }
                }
                TextField("New Field Label", text: $newFieldLabel)
                TextField("New Field Value", text: $newFieldValue)
                Picker("Field Type", selection: $newFieldKind) {
                    ForEach(CustomFieldKind.allCases) { k in Text(k.rawValue).tag(k) }
                }
                Button("Add Custom Field") {
                    guard !newFieldLabel.isEmpty else { return }
                    customFields.append(CustomField(label: newFieldLabel, value: newFieldValue, kind: newFieldKind))
                    newFieldLabel = ""
                    newFieldValue = ""
                }
            }

            Section("Notes & Protection") {
                TextField("Additional Notes", text: $notes, axis: .vertical).lineLimit(3...6)
                Toggle("Favorite", isOn: $isFavorite)
                Toggle("Individual Item Lock (Require Re-Auth)", isOn: $isIndividuallyLocked)
                Toggle("Set Expiration Date", isOn: $hasExpiration)
                if hasExpiration {
                    DatePicker("Expires On", selection: $expiresAt, displayedComponents: .date)
                }
            }

            if let errorMessage {
                Section {
                    Text(errorMessage).foregroundStyle(VaultPalette.critical)
                }
            }
        }
        .navigationTitle(existingItem == nil ? "New Vault Record" : "Edit Record")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .topBarTrailing) {
                Button("Save") { saveRecord() }
                    .fontWeight(.semibold)
                    .disabled(title.trimmingCharacters(in: .whitespaces).isEmpty)
                    .accessibilityIdentifier("vault_editor_save")
            }
        }
        .onAppear(perform: loadExisting)
    }

    private func loadExisting() {
        guard let existingItem else { return }
        recordType = existingItem.recordType
        title = existingItem.title
        subtitle = existingItem.subtitle
        categoryName = existingItem.categoryName
        folderName = existingItem.folderName
        tagsText = existingItem.tags.joined(separator: ", ")
        isFavorite = existingItem.isFavorite
        isIndividuallyLocked = existingItem.isIndividuallyLocked
        if let exp = existingItem.expiresAt {
            hasExpiration = true
            expiresAt = exp
        }

        let repo = VaultRepository(context: modelContext, session: session)
        if let p = try? repo.decryptVaultItemPayload(existingItem) {
            if let l = p.login {
                username = l.username; email = l.email; password = l.password; websiteURL = l.websiteURL; hasTOTP = l.hasTOTPConfigured
            }
            if let pw = p.passwordRecord { password = pw.password }
            if let pay = p.payment {
                cardholder = pay.cardholderName; cardNumber = pay.cardNumber; expMonth = pay.expirationMonth; expYear = pay.expirationYear; cvv = pay.cvv; bankName = pay.bankName; accountNumber = pay.accountNumber
            }
            if let id = p.identity {
                fullName = id.fullName; email = id.email; phone = id.phone; address1 = id.addressLine1; city = id.city; govID = id.governmentIDNumber; passportNum = id.passportNumber
            }
            if let lic = p.license {
                productName = lic.productName; licenseKey = lic.licenseKey; serialNumber = lic.serialNumber
            }
            if let mem = p.membership { organization = mem.organization; memberID = mem.memberID }
            if let rec = p.recoveryInfo {
                organization = rec.serviceName; recoveryCodesText = rec.recoveryCodes.joined(separator: "\n")
            }
            if let n = p.secureNote { noteBody = n.body }
            notes = p.notes
            customFields = p.customFields
        }
    }

    private func saveRecord() {
        var payload = VaultItemPayload()
        var computedSubtitle = subtitle

        switch recordType {
        case .login, .email:
            var l = LoginRecord()
            l.username = username; l.email = email; l.password = password; l.websiteURL = websiteURL; l.hasTOTPConfigured = hasTOTP; l.passwordUpdatedAt = Date()
            payload.login = l
            computedSubtitle = !username.isEmpty ? username : (!email.isEmpty ? email : websiteURL)
        case .password:
            var pw = PasswordRecord()
            pw.password = password; pw.passwordUpdatedAt = Date()
            payload.passwordRecord = pw
            computedSubtitle = "Encrypted Password"
        case .creditCard, .payment:
            var pay = PaymentRecord()
            pay.cardholderName = cardholder; pay.cardNumber = cardNumber; pay.expirationMonth = expMonth; pay.expirationYear = expYear; pay.cvv = cvv; pay.bankName = bankName; pay.accountNumber = accountNumber
            payload.payment = pay
            let last4 = cardNumber.count >= 4 ? "•••• \(cardNumber.suffix(4))" : bankName
            computedSubtitle = last4
        case .identity, .address:
            var id = IdentityRecord()
            id.fullName = fullName; id.email = email; id.phone = phone; id.addressLine1 = address1; id.city = city; id.governmentIDNumber = govID; id.passportNumber = passportNum
            payload.identity = id
            computedSubtitle = fullName.isEmpty ? address1 : fullName
        case .softwareLicense, .serialNumber:
            var lic = LicenseRecord()
            lic.productName = productName; lic.licenseKey = licenseKey; lic.serialNumber = serialNumber
            payload.license = lic
            computedSubtitle = productName
        case .membership:
            var mem = MembershipRecord()
            mem.organization = organization; mem.memberID = memberID
            payload.membership = mem
            computedSubtitle = organization
        case .recoveryInfo:
            var rec = RecoveryInfoRecord()
            rec.serviceName = organization
            rec.recoveryCodes = recoveryCodesText.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            payload.recoveryInfo = rec
            computedSubtitle = "\(rec.recoveryCodes.count) recovery code(s)"
        case .secureNote:
            var note = SecureNoteRecord()
            note.body = noteBody
            payload.secureNote = note
            computedSubtitle = String(noteBody.prefix(40))
        case .custom:
            computedSubtitle = "\(customFields.count) custom field(s)"
        }

        payload.notes = notes
        payload.customFields = customFields

        let tags = tagsText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let repo = VaultRepository(context: modelContext, session: session)
        do {
            _ = try repo.saveVaultItem(
                existing: existingItem,
                vaultID: vaultID,
                recordType: recordType,
                title: title.trimmingCharacters(in: .whitespacesAndNewlines),
                subtitle: computedSubtitle,
                categoryName: categoryName.isEmpty ? "General" : categoryName,
                folderName: folderName,
                tags: tags,
                isFavorite: isFavorite,
                isIndividuallyLocked: isIndividuallyLocked,
                expiresAt: hasExpiration ? expiresAt : nil,
                payload: payload
            )
            repo.syncWidgetSnapshot()
            Haptics.notify(.success)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

public struct VaultManagementView: View {
    @ObservedObject var session: VaultSessionManager
    @ObservedObject var settings: AppSettingsStore
    @Binding var selectedVaultID: UUID?
    @Environment(\.modelContext) private var modelContext
    @Environment(\.dismiss) private var dismiss

    @Query(sort: \VaultModel.createdAt) private var vaults: [VaultModel]
    @State private var newVaultName: String = ""
    @State private var newVaultDesc: String = ""
    @State private var vaultToDelete: VaultModel?

    public var body: some View {
        List {
            Section("Your Vaults") {
                ForEach(vaults) { vault in
                    HStack {
                        Image(systemName: vault.iconName)
                            .foregroundStyle(settings.accentColor)
                        VStack(alignment: .leading) {
                            Text(vault.name).font(.headline)
                            if !vault.vaultDescription.isEmpty {
                                Text(vault.vaultDescription).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        if selectedVaultID == vault.id || (selectedVaultID == nil && vault.id == vaults.first?.id) {
                            Image(systemName: "checkmark.circle.fill").foregroundStyle(settings.accentColor)
                        }
                    }
                    .contentShape(Rectangle())
                    .onTapGesture {
                        selectedVaultID = vault.id
                        dismiss()
                    }
                    .swipeActions {
                        if vaults.count > 1 {
                            Button(role: .destructive) {
                                vaultToDelete = vault
                            } label: {
                                Label("Delete", systemImage: "trash")
                            }
                        }
                    }
                }
            }

            Section("Create Independent Vault") {
                TextField("Vault Name (e.g., Work, Family, Finance)", text: $newVaultName)
                TextField("Description (optional)", text: $newVaultDesc)
                Button("Create Vault") {
                    let repo = VaultRepository(context: modelContext, session: session)
                    if let created = try? repo.createVault(name: newVaultName.trimmingCharacters(in: .whitespaces), description: newVaultDesc) {
                        selectedVaultID = created.id
                        newVaultName = ""
                        newVaultDesc = ""
                        Haptics.notify(.success)
                    }
                }
                .disabled(newVaultName.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .navigationTitle("Manage Vaults")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) { Button("Done") { dismiss() } }
        }
        .confirmationDialog("Delete vault and all its encrypted records?", isPresented: Binding(get: { vaultToDelete != nil }, set: { if !$0 { vaultToDelete = nil } }), titleVisibility: .visible) {
            if let v = vaultToDelete {
                Button("Delete \"\(v.name)\"", role: .destructive) {
                    let repo = VaultRepository(context: modelContext, session: session)
                    try? repo.deleteVault(v)
                    if selectedVaultID == v.id { selectedVaultID = nil }
                    vaultToDelete = nil
                }
            }
        }
    }
}
