import SwiftUI

@main
struct TwentySevenWriteApp: App {
    init() {
        let path = Bundle.main.path(forResource: "ios-27.1-a18", ofType: "json")
        eng_init(path)
    }
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}
