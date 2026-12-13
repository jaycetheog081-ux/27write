import SwiftUI

@main
struct TwentySevenWriteApp: App {
    init() { Bootstrap.up() }
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

enum Bootstrap {
    static func up() {
        let fm = FileManager.default
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let tweakDir = docs.appendingPathComponent("tweaks", isDirectory: true)
        try? fm.createDirectory(at: tweakDir, withIntermediateDirectories: true)

        if let bundled = Bundle.main.urls(forResourcesWithExtension: "js",
                                          subdirectory: "tweaks") {
            for src in bundled {
                let dst = tweakDir.appendingPathComponent(src.lastPathComponent)
                if !fm.fileExists(atPath: dst.path) {
                    try? fm.copyItem(at: src, to: dst)
                }
            }
        }

        if let p = Bundle.main.path(forResource: "ios-27.1-a18", ofType: "json") {
            eng_init(p)
        }
        _ = tweak_init(tweakDir.path)
    }
}
