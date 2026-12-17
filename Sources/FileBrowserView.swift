import SwiftUI

/// Filesystem browser. Its reach is whatever the C probe reports: sandbox-only
/// until an exploit grants more, at which point the root switches to "/".
struct FileBrowserView: View {

    struct Entry: Identifiable {
        let id = UUID()
        let name: String
        let isDir: Bool
        let line: String
    }

    @State private var path: String = String(cString: gtr_fs_root())
    @State private var level: String = String(cString: gtr_fs_level_text())
    @State private var entries: [Entry] = []
    @State private var preview: String = "(tap a file)"
    @State private var status: String = ""

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack {
                        Text("FS ACCESS")
                            .font(.caption).bold()
                        Spacer()
                        Text(level)
                            .font(.caption.monospaced())
                            .foregroundStyle(level == "sandbox only" ? .orange : .green)
                    }
                    Text(path)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    if !status.isEmpty {
                        Text(status).font(.caption2).foregroundStyle(.secondary)
                    }
                }

                Section("Entries") {
                    if entries.isEmpty {
                        Text("nothing readable here")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(entries) { e in
                        Button {
                            open(e)
                        } label: {
                            Text(e.line)
                                .font(.system(.footnote, design: .monospaced))
                                .foregroundStyle(e.isDir ? Color.accentColor : Color.primary)
                        }
                    }
                }

                Section("Preview") {
                    Text(preview)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            .navigationTitle("Files")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button("Up") { goUp() }
                    Button("Reload") { load() }
                }
            }
            .onAppear {
                refreshLevel()
                load()
            }
        }
    }

    private func str(_ buf: [CChar]) -> String {
        buf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
    }

    private func refreshLevel() {
        level = String(cString: gtr_fs_level_text())
        path = String(cString: gtr_fs_root())
    }

    private func load() {
        var buf = [CChar](repeating: 0, count: 16384)
        let n = gtr_fs_list(path, &buf, 16384)
        if n < 0 {
            status = str(buf).trimmingCharacters(in: .whitespacesAndNewlines)
            entries = []
            return
        }
        status = "\(n) entries"
        let text = str(buf)
        entries = text.split(separator: "\n").compactMap { raw in
            let line = String(raw)
            guard let first = line.first else { return nil }
            let rest = String(line.dropFirst(2))
            if first == "d" {
                let name = rest.hasSuffix("/") ? String(rest.dropLast()) : rest
                return Entry(name: name, isDir: true, line: line)
            }
            if first == "l" { return Entry(name: rest, isDir: false, line: line) }
            let name = rest.components(separatedBy: " (").first ?? rest
            return Entry(name: name, isDir: false, line: line)
        }
    }

    private func open(_ e: Entry) {
        if e.isDir {
            path = path == "/" ? "/" + e.name : path + "/" + e.name
            preview = "(tap a file)"
            load()
            return
        }
        var buf = [CChar](repeating: 0, count: 2049)
        let full = path == "/" ? "/" + e.name : path + "/" + e.name
        let n = gtr_fs_preview(full, &buf, 2049)
        preview = (n >= 0 ? "" : "error: ") + str(buf)
    }

    private func goUp() {
        let root = String(cString: gtr_fs_root())
        guard path != root, path != "/" else { load(); return }
        path = (path as NSString).deletingLastPathComponent
        if path.isEmpty { path = root }
        load()
    }
}
