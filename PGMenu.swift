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
    @State private var open = false
    @State private var result = ""
    @State private var anchor: CGPoint?
    @GestureState private var movement = CGSize.zero
    private let blue = Color(red: 0.13, green: 0.45, blue: 1)
    private let mint = Color(red: 0.38, green: 0.94, blue: 0.73)

    private var settings: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                Text("PGMenu").font(.largeTitle.bold())
                VStack(alignment: .leading, spacing: 16) {
                    HStack {
                        Text(sample.title).font(.headline)
                        Spacer()
                        Toggle("Enabled", isOn: $sample.enabled).labelsHidden().tint(mint)
                    }
                    HStack(alignment: .lastTextBaseline) {
                        Text("\(sample.intensity)%").font(.system(size: 48, weight: .bold, design: .rounded)).monospacedDigit()
                        Text("Intensity").foregroundColor(.secondary)
                    }
                    HStack(alignment: .bottom, spacing: 4) {
                        ForEach(0..<20, id: \.self) { index in
                            RoundedRectangle(cornerRadius: 3)
                                .fill(sample.enabled && index * 5 < sample.intensity ? mint : Color.white.opacity(0.12))
                                .frame(height: CGFloat(15 + 3 * index))
                        }
                    }.accessibilityHidden(true)
                    Stepper("Adjust by 5%", value: $sample.intensity, in: 0...100, step: 5)
                        .disabled(!sample.enabled)
                    Divider()
                    Button("Reset settings") { sample = Sample(); result = "" }
                }.padding(20).background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 24))
                Button { open = true } label: {
                    Label("Inspect sample", systemImage: "wrench.and.screwdriver.fill")
                        .frame(maxWidth: .infinity).padding()
                        .background(blue, in: Capsule())
                }
            }.padding(22).padding(.bottom, 88)
        }
    }

    private var panel: some View {
        VStack(spacing: 14) {
            HStack {
                Text("PGMenu").font(.title2.bold())
                Spacer()
                Button { open = false } label: {
                    Image(systemName: "xmark.circle.fill").font(.title2).frame(width: 44, height: 44)
                }.accessibilityLabel("Close")
            }
            ScrollView {
                Text(result.isEmpty ? "Tap SCAN to read the sample settings." : result)
                    .font(.system(.body, design: .monospaced))
                    .foregroundColor(mint).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading).padding()
            }.background(Color.black, in: RoundedRectangle(cornerRadius: 14))
            Button {
                let rows = Mirror(reflecting: sample).children.map {
                    ($0.label ?? "Field") + " = " + String(describing: $0.value)
                }
                result = (["Sample", ""] + rows + ["", "Done · \(rows.count) fields"]).joined(separator: "\n")
            } label: {
                Label("SCAN", systemImage: "viewfinder").font(.headline)
                    .frame(maxWidth: .infinity).padding(14).background(blue, in: Capsule())
            }
        }.padding(18).background(Color(red: 0.1, green: 0.12, blue: 0.16), in: RoundedRectangle(cornerRadius: 24))
    }

    private func clamp(_ p: CGPoint, _ size: CGSize) -> CGPoint {
        CGPoint(x: max(36, min(size.width - 36, p.x)), y: max(36, min(size.height - 36, p.y)))
    }

    var body: some View {
        GeometryReader { geo in
            let size = geo.size
            let start = clamp(anchor ?? CGPoint(x: size.width - 44, y: size.height - 50), size)
            ZStack {
                Color(red: 0.04, green: 0.06, blue: 0.1).ignoresSafeArea()
                settings.accessibilityHidden(open)
                if open {
                    Color.black.opacity(0.68).ignoresSafeArea().onTapGesture { open = false }
                    panel.frame(maxWidth: 360, maxHeight: 420).padding(12)
                } else {
                    Button { open = true } label: {
                        Image(systemName: "wrench.and.screwdriver.fill").font(.title3)
                            .frame(width: 56, height: 56).background(blue, in: Circle())
                    }.accessibilityLabel("Open inspector")
                    .highPriorityGesture(DragGesture(minimumDistance: 6, coordinateSpace: .global)
                        .updating($movement) { value, delta, _ in delta = value.translation }
                        .onEnded { value in
                            anchor = clamp(CGPoint(x: start.x + value.translation.width, y: start.y + value.translation.height), size)
                        })
                    .position(clamp(CGPoint(x: start.x + movement.width, y: start.y + movement.height), size))
                }
            }
        }.preferredColorScheme(.dark).foregroundColor(.white)
    }
}
