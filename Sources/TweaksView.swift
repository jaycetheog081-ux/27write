import SwiftUI

struct TweaksView: View {
    @State private var files: [String] = []
    @State private var output = ""
    @State private var busy = false

    private var dir: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("tweaks", isDirectory: true)
    }

    var body: some View {
        List {
            Section("tweaks") {
                if files.isEmpty {
                    Text("Empty. Drop .js files into Documents/tweaks.")
                        .foregroundStyle(.secondary)
                }
                ForEach(files, id: \.self) { name in
                    Button(name) { run(name) }
                        .disabled(busy)
                }
            }
            Section("output") {
                Text(output.isEmpty ? "—" : output)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
            }
        }
        .navigationTitle("Tweaks")
        .toolbar {
            Button("Reload") { refresh() }
        }
        .onAppear(perform: refresh)
    }

    private func refresh() {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: dir.path))?
            .filter { $0.hasSuffix(".js") }
            .sorted() ?? []
        files = names
    }

    private func run(_ name: String) {
        busy = true
        DispatchQueue.global(qos: .userInitiated).async {
            let rc = tweak_run_file(name)
            let text = String(cString: tweak_log())
            DispatchQueue.main.async {
                output = "> \(name) (exit \(rc))\n" + text
                busy = false
            }
        }
    }
}
