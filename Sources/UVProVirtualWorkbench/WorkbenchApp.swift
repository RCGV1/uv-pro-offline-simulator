import AppKit
import SwiftUI

@MainActor
final class WorkbenchAppDelegate: NSObject, NSApplicationDelegate {
    var stockPanel: StockPanelModel?

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let stockPanel, stockPanel.running else { return .terminateNow }
        stockPanel.stop { sender.reply(toApplicationShouldTerminate: true) }
        return .terminateLater
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    func saveScreenshot() {
        guard let window = NSApp.keyWindow, let view = window.contentView,
              let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.cacheDisplay(in: view.bounds, to: bitmap)
        guard let png = bitmap.representation(using: .png, properties: [:]) else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "UV-Pro Simulator.png"
        panel.allowedContentTypes = [.png]
        panel.beginSheetModal(for: window) { response in
            guard response == .OK, let url = panel.url else { return }
            do { try png.write(to: url, options: .atomic) }
            catch { NSAlert(error: error).beginSheetModal(for: window) }
        }
    }
}

@main
enum WorkbenchLaunch {
    @MainActor static func main() {
        StockPanelApp.main()
    }
}

private struct StockPanelApp: App {
    @NSApplicationDelegateAdaptor(WorkbenchAppDelegate.self) private var appDelegate

    var body: some Scene {
        Window("UV-Pro Offline Simulator", id: "stock-panel") {
            StockPanelWindow(appDelegate: appDelegate)
        }
        .defaultSize(width: 1040, height: 760)
        .commands {
            CommandGroup(after: .saveItem) {
                Button("Save Simulator Screenshot…") { appDelegate.saveScreenshot() }
                    .keyboardShortcut("s", modifiers: [.command, .shift])
            }
        }
    }
}
