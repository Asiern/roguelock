import SwiftUI
import UIKit

struct ContentView: View {
    @State private var controller: LockController
    @State private var showTrace = false
    private let autorun: AppConfig.Action?

    init(config: AppConfig = .load()) {
        _controller = State(initialValue: LockController(config: config))
        autorun = config.autorun
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    LockHero(controller: controller)
                    if let error = controller.errorMessage { ErrorBanner(message: error) }
                    actionsCard
                    securityCard
                    if let info = controller.info {
                        InfoCard(info: info, selectedMode: controller.securityMode)
                            .transition(.move(edge: .bottom).combined(with: .opacity))
                    }
                    TraceCard(entries: controller.exchange, isExpanded: $showTrace)
                }
                .padding()
                .animation(.snappy, value: controller.info)
                .animation(.snappy, value: controller.errorMessage)
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle("Keychain")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Copy protocol trace", systemImage: "doc.on.doc") {
                        UIPasteboard.general.string = controller.exchange
                            .map { "\($0.outgoing ? "TX" : "RX") \($0.text)" }
                            .joined(separator: "\n")
                    }
                    .disabled(controller.exchange.isEmpty)
                }
            }
            .sensoryFeedback(.success, trigger: controller.lockState) { _, new in new != nil }
            .sensoryFeedback(.error, trigger: controller.errorMessage) { _, new in new != nil }
            .task {
                if let autorun { await controller.run(autorun) }
            }
        }
    }

    // MARK: Actions

    private var actionsCard: some View {
        HStack(spacing: 12) {
            actionButton("Unlock", systemImage: "lock.open.fill", action: .unlock, tint: .green)
            actionButton("Lock", systemImage: "lock.fill", action: .lock, tint: .indigo)
            actionButton("Info", systemImage: "info.circle.fill", action: .info, tint: .gray)
        }
    }

    private func actionButton(_ title: String, systemImage: String, action: AppConfig.Action, tint: Color) -> some View {
        Button {
            Task { await controller.run(action) }
        } label: {
            VStack(spacing: 6) {
                Image(systemName: systemImage).font(.title2)
                Text(title).font(.subheadline.weight(.semibold))
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)
        }
        .buttonStyle(.bordered)
        .buttonBorderShape(.roundedRectangle(radius: 16))
        .tint(tint)
        .disabled(controller.busy)
        .accessibilityIdentifier(action.rawValue)
    }

    // MARK: Security

    private var securityCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Label("Channel security", systemImage: "shield.lefthalf.filled")
                    .font(.headline)
                Picker("Security", selection: $controller.securityMode) {
                    ForEach(SecurityMode.allCases) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .disabled(controller.busy)
                .accessibilityIdentifier("securityMode")

                Label(controller.securityMode.summary, systemImage: controller.securityMode.symbol)
                    .font(.footnote)
                    .foregroundStyle(controller.securityMode == .aead ? Color.secondary : Color.orange)
                    .contentTransition(.opacity)
                    .animation(.default, value: controller.securityMode)
            }
        }
    }
}

// MARK: - Hero

private struct LockHero: View {
    let controller: LockController

    var body: some View {
        Card {
            VStack(spacing: 18) {
                Button(action: toggle) {
                    ZStack {
                        Circle().fill(tint.opacity(0.12))
                        Circle().strokeBorder(tint.opacity(0.35), lineWidth: 3)
                        if controller.busy {
                            // Driven by the frame clock rather than a repeating
                            // implicit animation, so it never overlaps the
                            // card's own state animations.
                            TimelineView(.animation) { context in
                                let t = context.date.timeIntervalSinceReferenceDate
                                Circle()
                                    .trim(from: 0, to: 0.25)
                                    .stroke(tint, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                                    .rotationEffect(.degrees(t.truncatingRemainder(dividingBy: 1) * 360))
                            }
                        }
                        Image(systemName: symbol)
                            .font(.system(size: 64, weight: .semibold))
                            .foregroundStyle(tint)
                            .contentTransition(.symbolEffect(.replace))
                            .symbolEffect(.pulse, isActive: controller.busy)
                    }
                    .frame(width: 168, height: 168)
                    .contentShape(Circle())
                }
                .buttonStyle(.plain)
                .disabled(controller.busy)
                .accessibilityLabel(toggleLabel)
                .accessibilityIdentifier("toggle")

                VStack(spacing: 4) {
                    Text(title)
                        .font(.title.bold())
                        .contentTransition(.numericText())
                    Text(subtitle)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                Text(controller.result)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(Color(.tertiarySystemFill), in: Capsule())
                    .accessibilityIdentifier("result")
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
        }
        .animation(.snappy, value: controller.lockState)
        .animation(.snappy, value: controller.busy)
    }

    private var tint: Color {
        switch controller.lockState {
        case .unlocked: .green
        case .locked: .indigo
        case nil: .gray
        }
    }

    private var symbol: String {
        switch controller.lockState {
        case .unlocked: "lock.open.fill"
        case .locked: "lock.fill"
        case nil: "lock.trianglebadge.exclamationmark.fill"
        }
    }

    private var title: String {
        controller.lockState?.name.capitalized ?? "Unknown"
    }

    private var subtitle: String {
        if controller.busy { return "Talking to the lock…" }
        return switch controller.lockState {
        case .unlocked: "Tap to lock"
        case .locked: "Tap to unlock"
        case nil: "Tap to unlock, or fetch info first"
        }
    }

    private var toggleLabel: String {
        controller.lockState == .unlocked ? "Lock" : "Unlock"
    }

    private func toggle() {
        let action: AppConfig.Action = controller.lockState == .unlocked ? .lock : .unlock
        Task { await controller.run(action) }
    }
}

// MARK: - Error

private struct ErrorBanner: View {
    let message: String

    var body: some View {
        Label(message, systemImage: "exclamationmark.triangle.fill")
            .font(.callout.weight(.medium))
            .foregroundStyle(.red)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding()
            .background(.red.opacity(0.12), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .transition(.move(edge: .top).combined(with: .opacity))
    }
}

// MARK: - Info

private struct InfoCard: View {
    let info: LockInfo
    let selectedMode: SecurityMode

    private var activeMode: SecurityMode? { SecurityMode(rawValue: info.activeMode) }

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Label("Lock info", systemImage: "info.circle")
                    .font(.headline)
                LazyVGrid(columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible())], spacing: 12) {
                    tile("Model", info.model, systemImage: "cpu")
                    tile("Firmware", info.firmware, systemImage: "memorychip")
                    tile("Protocol", "v\(info.protocolVersion)", systemImage: "number")
                    tile("Lock mode", activeMode?.displayName ?? "\(info.activeMode)", systemImage: "shield")
                }
                if let activeMode, activeMode != selectedMode {
                    Label("The lock is running \(activeMode.displayName), but the app is set to \(selectedMode.displayName).",
                          systemImage: "exclamationmark.circle")
                        .font(.footnote)
                        .foregroundStyle(.orange)
                }
            }
        }
    }

    private func tile(_ title: String, _ value: String, systemImage: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: systemImage)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.body.weight(.semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Protocol trace

private struct TraceCard: View {
    let entries: [LockController.LogEntry]
    @Binding var isExpanded: Bool

    var body: some View {
        Card {
            DisclosureGroup(isExpanded: $isExpanded) {
                VStack(alignment: .leading, spacing: 0) {
                    if entries.isEmpty {
                        Text("No messages yet")
                            .foregroundStyle(.secondary)
                            .padding(.top, 12)
                    }
                    ForEach(entries) { entry in
                        row(entry)
                        if entry.id != entries.last?.id { Divider() }
                    }
                }
            } label: {
                HStack {
                    Label("Protocol trace", systemImage: "waveform.path.ecg")
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Spacer()
                    if !entries.isEmpty {
                        Text("\(entries.count)")
                            .font(.caption.weight(.semibold).monospacedDigit())
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(Color(.tertiarySystemFill), in: Capsule())
                            .contentTransition(.numericText())
                    }
                }
            }
            .tint(.secondary)
        }
    }

    private func row(_ entry: LockController.LogEntry) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(entry.outgoing ? "TX" : "RX")
                .font(.caption2.weight(.bold).monospaced())
                .foregroundStyle(entry.outgoing ? .blue : .orange)
                .frame(width: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.text)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text(entry.time, format: .dateTime.hour().minute().second().secondFraction(.fractional(3)))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(.vertical, 8)
    }
}

// MARK: - Building blocks

private struct Card<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        content
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20, style: .continuous))
    }
}

private extension SecurityMode {
    var displayName: String {
        switch self {
        case .plaintext: "Plaintext"
        case .aead: "AEAD"
        case .dtls: "DTLS"
        }
    }

    var summary: String {
        switch self {
        case .plaintext: "No encryption. Commands travel in the clear; use only for testing."
        case .aead: "Authenticated encryption with the device pre-shared key."
        case .dtls: "DTLS 1.2 over BLE. Specified but not implemented in this app yet."
        }
    }

    var symbol: String {
        switch self {
        case .plaintext: "exclamationmark.shield"
        case .aead: "lock.shield"
        case .dtls: "checkmark.shield"
        }
    }
}

#Preview {
    ContentView(config: AppConfig(securityMode: .aead, autorun: nil))
}
