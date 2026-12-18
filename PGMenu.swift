import SwiftUI

private struct Sample {
    let title = "Design lab"
    let revision = 1
    var enabled = true
    var intensity = 50
}

@main
struct PGMenuApp: App {
    var body: some Scene { WindowGroup { Inspector() } }
}

private struct Inspector: View {
    @State private var sample = Sample()
    var body: some View {
        NavigationView {
            Form {
                Section("Sample settings") {
                    Toggle("Enabled", isOn: $sample.enabled)
                    Stepper("Intensity: \(sample.intensity)", value: $sample.intensity, in: 0...100, step: 5)
                        .disabled(!sample.enabled)
                    ProgressView(value: sample.enabled ? Double(sample.intensity) : 0, total: 100)
                        .tint(.indigo)
                }
                Section("Live properties") {
                    ForEach(Array(Mirror(reflecting: sample).children.enumerated()), id: \.offset) { item in
                        HStack {
                            Text(item.element.label ?? "Field")
                            Spacer()
                            Text(String(describing: item.element.value))
                                .foregroundColor(.secondary)
                        }.font(.system(.body, design: .monospaced))
                    }
                }
                Button("Reset settings") { sample = Sample() }
            }.navigationTitle("PGMenu")
        }.navigationViewStyle(.stack)
    }
}
