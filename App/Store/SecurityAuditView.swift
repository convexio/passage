import PassStore
import SwiftUI

/// On-demand security audit for the open store: runs local hygiene checks offline by default,
/// with an explicit opt-in toggle for Have I Been Pwned k-anonymity breach lookups.
struct SecurityAuditView: View {
    @Environment(AppModel.self) private var model
    @Environment(StoreModel.self) private var store
    @Environment(\.scenePhase) private var scenePhase

    let onSelectEntry: (EntryPath) -> Void

    @State private var checkBreaches = false
    @State private var isRunning = false
    @State private var progressCurrent = 0
    @State private var progressTotal = 0
    @State private var report: AuditReport?
    @State private var errorMessage: String?

    var body: some View {
        List {
            Section {
                Toggle("Check for Breached Passwords", isOn: $checkBreaches)
                    .disabled(isRunning)
                Button {
                    Task { await runAudit() }
                } label: {
                    if isRunning {
                        HStack(spacing: 10) {
                            ProgressView()
                            if progressTotal > 0 {
                                Text("Auditing \(progressCurrent) of \(progressTotal)…")
                            } else {
                                Text("Auditing…")
                            }
                        }
                    } else {
                        Label(
                            report == nil ? "Run Audit" : "Run Again",
                            systemImage: "checkmark.shield"
                        )
                    }
                }
                .disabled(isRunning || store.store == nil)
            } footer: {
                if checkBreaches {
                    Text("Sends a 5-character hash prefix of each password to Have I Been Pwned. Passwords never leave this device.")
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("Checks for reused or weak passwords, missing 2FA, and recipient issues on this device.")
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if let errorMessage {
                Section {
                    Label(errorMessage, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.red)
                }
            }

            if let report {
                summarySection(report)

                if report.yubiKeySkipped > 0 {
                    Section {
                        Text("\(report.yubiKeySkipped) YubiKey-only \(report.yubiKeySkipped == 1 ? "entry" : "entries") skipped.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }

                findingsSection(
                    title: "Breached Passwords",
                    findings: report.findings(of: .breachedPassword)
                )
                findingsSection(
                    title: "Weak Passwords",
                    findings: report.findings(of: .veryWeakPassword) + report.findings(of: .weakPassword)
                )
                findingsSection(
                    title: "Reused Passwords",
                    findings: report.findings(of: .reusedPassword)
                )
                findingsSection(
                    title: "Recipients & Access",
                    findings: report.findings(of: .invalidRecipients)
                        + report.findings(of: .incompatibleRecipients)
                        + report.findings(of: .singleRecipient)
                        + report.findings(of: .unreadableEntry)
                )
                findingsSection(
                    title: "No 2FA or Passkey",
                    findings: report.findings(of: .missingSecondFactor)
                )
            }
        }
        .navigationTitle("Security Audit")
        .inlineNavigationTitle()
        .onChange(of: model.lockRevision) { _, _ in report = nil }
        #if DEBUG
            .task {
                if report == nil,
                    UserDefaults.standard.bool(forKey: "PassageAutoAudit")
                        || UserDefaults.standard.string(forKey: "PassageRoute") == "audit"
                {
                    if store.snapshot.entries.isEmpty {
                        await store.refresh()
                    }
                    await runAudit()
                }
            }
        #endif
        #if os(iOS)
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase == .background { report = nil }
            }
        #endif
    }

    @ViewBuilder
    private func summarySection(_ report: AuditReport) -> some View {
        Section("Summary") {
            if report.isClean {
                Label("No issues found", systemImage: "checkmark.circle")
                    .foregroundStyle(.green)
                    .font(.headline)
            } else {
                HStack(spacing: 16) {
                    if report.criticalCount > 0 {
                        severityCount(count: report.criticalCount, label: "Critical", tint: .red)
                    }
                    if report.highCount > 0 {
                        severityCount(count: report.highCount, label: "High", tint: .orange)
                    }
                    if report.mediumCount > 0 {
                        severityCount(count: report.mediumCount, label: "Medium", tint: .orange)
                    }
                    if report.infoCount > 0 {
                        severityCount(count: report.infoCount, label: "Info", tint: .secondary)
                    }
                }
                .padding(.vertical, 4)
            }

            LabeledContent("Entries Scanned", value: report.entriesScanned, format: .number)
            LabeledContent("Passwords Audited", value: report.passwordsAudited, format: .number)
            if report.breachCheckPerformed {
                LabeledContent("Breach Check", value: "Have I Been Pwned")
            }
        }
    }

    private func severityCount(count: Int, label: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(count, format: .number)
                .font(.title3.bold().monospacedDigit())
                .foregroundStyle(tint)
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func findingsSection(
        title: String,
        findings: [AuditFinding]
    ) -> some View {
        if !findings.isEmpty {
            Section(title) {
                ForEach(findings) { finding in
                    if finding.kind == .reusedPassword && finding.relatedEntries.count > 1 {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(finding.message)
                                .font(.subheadline.bold())
                                .foregroundStyle(.orange)
                            ForEach(finding.relatedEntries) { entry in
                                Button {
                                    onSelectEntry(entry)
                                } label: {
                                    HStack {
                                        Text(entry.path)
                                            .font(.subheadline)
                                            .foregroundStyle(.primary)
                                        Spacer()
                                        Image(systemName: "chevron.right")
                                            .font(.caption)
                                            .foregroundStyle(.tertiary)
                                    }
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .tint(.primary)
                            }
                        }
                        .padding(.vertical, 2)
                    } else if let entry = finding.entryPath {
                        Button {
                            onSelectEntry(entry)
                        } label: {
                            findingRow(finding: finding, showChevron: true)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .tint(.primary)
                    } else {
                        findingRow(finding: finding, showChevron: false)
                    }
                }
            }
        }
    }

    private func findingRow(finding: AuditFinding, showChevron: Bool) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(finding.target == "." ? "Store Root" : finding.target)
                    .font(.subheadline.bold())
                    .foregroundStyle(.primary)
                Text(finding.message)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if showChevron {
                Image(systemName: "chevron.right")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
        }
    }

    private func runAudit() async {
        isRunning = true
        errorMessage = nil
        progressCurrent = 0
        progressTotal = store.snapshot.entries.count
        defer { isRunning = false }
        do {
            report = try await model.auditStore(
                store: store,
                checkBreaches: checkBreaches
            ) { current, total in
                progressCurrent = current
                progressTotal = total
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
