import SwiftUI

private struct Sample {
    let title = "Design lab"
    let revision = 2
    let enabled = true
    let intensity = 50
}

/// This screen runs inside the explicit host app and reads only its own sample.
public struct LoadCheckScreen: View {
    @State private var presented = false
    @State private var hasShown = false
    @State private var result = "Ready to scan"
    public init() {}
    private func scan() {
        result = Mirror(reflecting: Sample()).children.map {
            "\($0.label ?? "Field"): \($0.value)"
        }.joined(separator: "\n")
    }
    public var body: some View {
        NavigationView {
            VStack(alignment: .leading, spacing: 20) {
                Label("Library connected", systemImage: "checkmark.seal.fill")
                    .font(.title2.bold()).foregroundColor(.green)
                Text("Load check").font(.title3.bold())
                Text(result).font(.system(.body, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                Button("SCAN", action: scan)
                    .buttonStyle(.borderedProminent)
                Spacer()
            }
            .padding(24)
            .navigationTitle("PGMenu")
        }
        .navigationViewStyle(.stack)
        .task {
            guard !hasShown else { return }
            do {
                try await Task.sleep(nanoseconds: 3_000_000_000)
            } catch { return }
            hasShown = true
            presented = true
        }
        .alert("PGMenu loaded", isPresented: $presented) {
            Button("SCAN", action: scan)
            Button("OK", role: .cancel) {}
        } message: {
            Text("Library is running inside its own demo app.")
        }
    }
}
