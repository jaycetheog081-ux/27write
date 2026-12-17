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
        if let p = Bundle.main.path(forResource: "ios-27.1-a18", ofType: "json") {
            eng_init(p)
        }
    }
}
