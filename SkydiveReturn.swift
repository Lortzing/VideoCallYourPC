// A single, PID-scoped Return. Never activate a different app or post globally.
import AppKit
import ApplicationServices

func attribute(_ element: AXUIElement, _ name: String) -> CFTypeRef? {
    var value: CFTypeRef?
    guard AXUIElementCopyAttributeValue(element, name as CFString, &value) == .success else { return nil }
    return value
}

func child(_ element: AXUIElement, _ name: String) -> AXUIElement? {
    guard let value = attribute(element, name), CFGetTypeID(value) == AXUIElementGetTypeID() else { return nil }
    return (value as! AXUIElement)
}

func submit() -> String {
    let prompt = FileHandle.standardInput.readDataToEndOfFile()
    guard !prompt.isEmpty, CommandLine.arguments.count == 2,
          let pid = pid_t(CommandLine.arguments[1]), pid > 0 else { return "draft" }
    guard AXIsProcessTrusted(), CGPreflightPostEventAccess() else { return "returnDenied" }
    let bundle = "com.openai.sky.dive"
    let apps = NSRunningApplication.runningApplications(withBundleIdentifier: bundle)
    guard apps.count == 1, apps.first?.processIdentifier == pid else { return "lostFocus" }
    let app = AXUIElementCreateApplication(pid)
    guard let down = CGEvent(keyboardEventSource: nil, virtualKey: 36, keyDown: true),
          let up = CGEvent(keyboardEventSource: nil, virtualKey: 36, keyDown: false) else { return "draft" }
    down.flags = []
    up.flags = []
    guard let editor = child(app, "AXFocusedUIElement"),
          let window = child(editor, "AXWindow"),
          attribute(window, "AXTitle") as? String == "Skydive Launcher",
          attribute(editor, "AXRole") as? String == "AXTextArea",
          attribute(editor, "AXDescription") as? String == "Instructions",
          attribute(editor, "AXFocused") as? Bool == true else { return "lostFocus" }
    guard let value = attribute(editor, "AXValue") as? String, Data(value.utf8) == prompt else { return "mismatch" }
    guard NSWorkspace.shared.frontmostApplication?.processIdentifier == pid,
          let focused = child(app, "AXFocusedUIElement"), CFEqual(focused, editor) else { return "lostFocus" }

    down.postToPid(pid)
    up.postToPid(pid)
    // Only an empty value on the original editor counts as a UI receipt.
    for _ in 0..<20 {
        Thread.sleep(forTimeInterval: 0.15)
        guard let current = attribute(editor, "AXValue") as? String else { return "returnUnknown" }
        if current.isEmpty { return "sent" }
        if Data(current.utf8) != prompt { return "returnUnknown" }
    }
    return "returnUnknown"
}
print(submit())
