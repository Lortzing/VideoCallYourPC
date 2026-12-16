import AppKit
import WebKit

final class UtilityPanel: NSPanel {
    override var canBecomeKey: Bool { true }
}

final class OrbButton: NSButton {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override func mouseDown(with event: NSEvent) {
        guard let window else { return }
        let start = NSEvent.mouseLocation, origin = window.frame.origin
        var dragging = false
        while let next = window.nextEvent(matching: [.leftMouseDragged, .leftMouseUp]) {
            let point = NSEvent.mouseLocation
            let dx = point.x - start.x, dy = point.y - start.y
            if hypot(dx,dy) > 4 { dragging = true }
            if dragging {
                let screen = NSScreen.screens.first(where: { $0.frame.contains(point) }) ?? NSScreen.main
                guard let bounds = screen?.visibleFrame else { break }
                let x = max(bounds.minX, min(bounds.maxX-window.frame.width, origin.x+dx))
                let y = max(bounds.minY, min(bounds.maxY-window.frame.height, origin.y+dy))
                window.setFrameOrigin(NSPoint(x:x,y:y))
            }
            if next.type == .leftMouseUp {
                if !dragging { performClick(nil) }
                break
            }
        }
    }
}

final class Assistant: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate {
    private let orb = UtilityPanel(contentRect:NSRect(x:0,y:0,width:64,height:64),
                                   styleMask:[.borderless,.nonactivatingPanel],backing:.buffered,defer:false)
    private let panel = UtilityPanel(contentRect:.zero,styleMask:[.borderless],backing:.buffered,defer:false)
    private var web: WKWebView!
    private var secret = ""
    private var desiredHeight: CGFloat = 244
    private let endpoint = "http://127.0.0.1:18787/tools"

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard let line = readLine(), line.count == 32, let screen = NSScreen.main else { NSApp.terminate(nil); return }
        secret = line
        let menu = NSMenu(), edit = NSMenu(title:"编辑")
        menu.addItem(withTitle:"编辑",action:nil,keyEquivalent:"").submenu = edit
        for (name,action,key) in [("撤销","undo:","z"),("剪切","cut:","x"),("拷贝","copy:","c"),
                                  ("粘贴","paste:","v"),("全选","selectAll:","a")] {
            edit.addItem(withTitle:name,action:Selector(action),keyEquivalent:key)
        }
        NSApp.mainMenu = menu
        for window in [orb,panel] {
            window.isOpaque = false
            window.backgroundColor = .clear
            window.level = .floating
            window.hidesOnDeactivate = false
            window.hasShadow = true
            window.isReleasedWhenClosed = false
            window.collectionBehavior = [.canJoinAllSpaces,.fullScreenAuxiliary]
        }
        orb.title = "通话悬浮球"
        panel.title = "通话助手"
        let button = OrbButton(frame: NSRect(origin:.zero,size:orb.frame.size))
        button.title = ""
        button.isBordered = false
        button.wantsLayer = true
        button.layer?.cornerRadius = 32
        button.layer?.backgroundColor = NSColor(srgbRed:0.46,green:0.96,blue:0.76,alpha:1).cgColor
        button.layer?.borderColor = NSColor.white.withAlphaComponent(0.8).cgColor
        button.layer?.borderWidth = 2
        button.image = NSImage(systemSymbolName:"ellipsis.bubble.fill",accessibilityDescription:"通话悬浮球")?
            .withSymbolConfiguration(.init(pointSize:30,weight:.medium))
        button.imagePosition = .imageOnly
        button.contentTintColor = NSColor(srgbRed:0.05,green:0.2,blue:0.19,alpha:1)
        button.toolTip = "通话悬浮球 · 点击展开或收起，拖动移位"
        button.setAccessibilityLabel("通话悬浮球")
        button.target = self
        button.action = #selector(toggle)
        orb.contentView = button
        // Only a flag crosses this pipe after startup. No task text on the desktop.
        DispatchQueue.global(qos:.utility).async {
            while let flag = readLine() {
                guard flag == "unread" || flag == "clear" else { continue }
                DispatchQueue.main.async {
                    let unread = flag == "unread"
                    button.layer?.backgroundColor = unread
                        ? NSColor(srgbRed:1,green:0.74,blue:0.32,alpha:1).cgColor
                        : NSColor(srgbRed:0.46,green:0.96,blue:0.76,alpha:1).cgColor
                    let label = unread ? "通话悬浮球 · 有未读任务结果" : "通话悬浮球"
                    button.setAccessibilityLabel(label)
                    button.toolTip = label + " · 点击展开或收起，拖动移位"
                }
            }
            DispatchQueue.main.async { NSApp.terminate(nil) }
        }
        placeBall(screen)
        orb.orderFrontRegardless()
        NotificationCenter.default.addObserver(self, selector:#selector(reposition),
            name:NSWindow.didMoveNotification,object:orb)
        NotificationCenter.default.addObserver(self, selector:#selector(screensChanged),
            name:NSApplication.didChangeScreenParametersNotification,object:nil)
    }

    private func placeBall(_ screen:NSScreen) {
        let bounds = screen.visibleFrame
        orb.setFrameOrigin(NSPoint(x:bounds.maxX-88,y:bounds.midY+48))
    }
    @objc private func screensChanged() {
        if let screen = NSScreen.main { placeBall(screen); reposition() }
    }
    @objc private func reposition() {
        guard let bounds = (orb.screen ?? NSScreen.main)?.visibleFrame else { return }
        let w = min(476,bounds.width-100), h = min(desiredHeight,bounds.height-24)
        let left = orb.frame.midX > bounds.midX
        let x = left ? orb.frame.minX-w-10 : orb.frame.maxX+10
        let top = min(bounds.maxY-10,orb.frame.midY+100)
        let y = max(bounds.minY+10,top-h)
        panel.setFrame(NSRect(x:max(bounds.minX,min(x,bounds.maxX-w)),y:y,width:w,height:h),display:true)
    }
    @objc private func toggle() {
        if panel.isVisible { panel.orderOut(nil);return }
        reposition()
        if web == nil {
            let config = WKWebViewConfiguration()
            config.websiteDataStore = .nonPersistent()
            config.userContentController.add(self,name:"fold")
            config.userContentController.add(self,name:"size")
            web = WKWebView(frame:NSRect(origin:.zero,size:panel.frame.size),configuration:config)
            web.navigationDelegate = self
            web.uiDelegate = self
            web.wantsLayer = true
            web.layer?.cornerRadius = 22
            web.layer?.masksToBounds = true
            panel.contentView = web
            load()
        }
        NSApp.activate(ignoringOtherApps:true)
        panel.makeKeyAndOrderFront(nil)
        panel.makeFirstResponder(web)
    }
    private func load() {
        if let url = URL(string:endpoint+"#"+secret) { web.load(URLRequest(url:url)) }
    }
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) { load() }
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy)->Void) {
        let url = action.request.url?.absoluteString
        decisionHandler(url == endpoint+"#"+secret || url == endpoint ? .allow : .cancel)
    }
    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool)->Void) {
        let alert = NSAlert()
        alert.messageText = message
        alert.addButton(withTitle:"取消")
        alert.addButton(withTitle:"确认")
        completionHandler(alert.runModal() == .alertSecondButtonReturn)
    }
}
extension Assistant: WKScriptMessageHandler {
    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        if message.name == "size", let tab = message.body as? String {
            desiredHeight = ["idle":244, "voice":424, "board":720, "tasks":678][tab] ?? 244
            reposition()
        }
        if message.name == "fold" { panel.orderOut(nil) }
    }
}
let app = NSApplication.shared
let assistant = Assistant()
app.setActivationPolicy(.accessory)
app.delegate = assistant
app.run()
