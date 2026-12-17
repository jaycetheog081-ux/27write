import SwiftUI

struct ContentView: View {
    var body: some View {
        TabView {
            ConsoleView()
                .tabItem { Label("Jailbreak", systemImage: "terminal") }
            FileBrowserView()
                .tabItem { Label("Files", systemImage: "folder") }
        }
    }
}

struct ConsoleView: View {
    @State private var log: String = ""
    @State private var busy: String? = nil

    private let modes: [(String, String)] = [
        ("info",    "Info"),
        ("probe",   "Probe"),
        ("canary",  "Canary"),
        ("chain",   "Chain"),
        ("prim",    "Prim"),
        ("fs",      "FS"),
        ("sim",     "Sim"),
    ]

    var body: some View {
        NavigationStack {
            ScrollView {
                Text(log.isEmpty ? "27write ready." : log)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .textSelection(.enabled)
            }
            .background(Color.black.opacity(0.92))
            .foregroundStyle(Color(red: 0.85, green: 0.95, blue: 0.85))
            .safeAreaInset(edge: .bottom) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 10) {
                        ForEach(modes, id: \.0) { mode, title in
                            Button(title) { run(mode) }
                                .buttonStyle(.bordered)
                                .disabled(busy != nil)
                        }
                        if let busy {
                            ProgressView().controlSize(.small)
                            Text(busy).font(.caption2)
                        }
                    }
                    .padding(10)
                }
                .background(.ultraThinMaterial)
            }
            .navigationTitle("27write")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private func run(_ mode: String) {
        busy = mode
        DispatchQueue.global(qos: .userInitiated).async {
            let rc = eng_run(mode)
            let text = String(cString: eng_log())
            DispatchQueue.main.async {
                log = "> \(mode) (exit \(rc))\n" + text
                busy = nil
            }
        }
    }
}
