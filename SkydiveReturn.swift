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

// A slow or ambiguous acknowledgement must never trigger another Return.
func awaitReceipt(_ prompt: Data, read: () -> String?, wait: () -> Void) -> String {
    for _ in 0..<28 {
        wait()
        guard let current = read() else { return "returnUnknown" }
        if current.isEmpty { return "sent" }
        if !current.utf8.elementsEqual(prompt) { return "returnChanged" }
    }
    return "returnDraft"
}

#if RETURN_RECEIPT_TEST
let original = "synthetic 中文\nsecond"
func check(_ values: [String?], _ expected: String) {
    var index = 0
    let result = awaitReceipt(Data(original.utf8), read: {
        defer { index += 1 }
        return values[min(index, values.count-1)]
    }, wait: {})
    precondition(result == expected)
}
check([original], "returnDraft")
check([original, nil, ""], "returnUnknown")
check([original + "\n", ""], "returnChanged")
check(Array(repeating: original, count: 25) + [""], "sent")
print("Isolated Return receipt checks passed")
#else
func isInstructions(_ editor: AXUIElement) -> Bool {
    let label = attribute(editor, "AXDescription") as? String ?? ""
    return label == "Instructions" || (["", "text entry area", "text area"].contains(label)
        && attribute(editor, "AXPlaceholderValue") as? String == "Instructions")
}

func submit() -> String {
    let prompt = FileHandle.standardInput.readDataToEndOfFile()
    guard !prompt.isEmpty, CommandLine.arguments.count == 2,
          let pid = pid_t(CommandLine.arguments[1]), pid > 0 else { return "returnSetup" }
    guard AXIsProcessTrusted(), CGPreflightPostEventAccess() else { return "returnDenied" }
    let bundle = "com.openai.sky.dive"
    let apps = NSRunningApplication.runningApplications(withBundleIdentifier: bundle)
    guard apps.count == 1, apps.first?.processIdentifier == pid else { return "lostFocus" }
    let app = AXUIElementCreateApplication(pid)
    guard let source = CGEventSource(stateID: .privateState),
          let down = CGEvent(keyboardEventSource: source, virtualKey: 36, keyDown: true),
          let up = CGEvent(keyboardEventSource: source, virtualKey: 36, keyDown: false) else { return "returnSetup" }
    down.flags = []
    up.flags = []
    var carriageReturn: UniChar = 13
    down.keyboardSetUnicodeString(stringLength: 1, unicodeString: &carriageReturn)
    up.keyboardSetUnicodeString(stringLength: 1, unicodeString: &carriageReturn)
    guard let editor = child(app, "AXFocusedUIElement"),
          let window = child(editor, "AXWindow"),
          attribute(window, "AXTitle") as? String == "Skydive Launcher",
          attribute(editor, "AXRole") as? String == "AXTextArea",
          isInstructions(editor),
          attribute(editor, "AXFocused") as? Bool == true else { return "lostFocus" }
    guard let value = attribute(editor, "AXValue") as? String, Data(value.utf8) == prompt else { return "mismatch" }
    // Recheck after the text system has processed the insertion.
    Thread.sleep(forTimeInterval: 0.12)
    if let activeWindow = child(app, "AXFocusedWindow"), !CFEqual(activeWindow, window) { return "lostFocus" }
    guard let final = attribute(editor, "AXValue") as? String, final.utf8.elementsEqual(prompt) else { return "mismatch" }
    guard isInstructions(editor), attribute(editor, "AXEnabled") as? Bool != false,
          attribute(editor, "AXFocused") as? Bool == true,
          let focused = child(app, "AXFocusedUIElement"), CFEqual(focused, editor),
          NSWorkspace.shared.frontmostApplication?.processIdentifier == pid else { return "lostFocus" }

    down.timestamp = DispatchTime.now().uptimeNanoseconds
    down.postToPid(pid)
    Thread.sleep(forTimeInterval: 0.04)
    up.timestamp = DispatchTime.now().uptimeNanoseconds
    up.postToPid(pid)
    // Only an empty value on the original editor counts as a UI receipt.
    return awaitReceipt(prompt, read: { attribute(editor, "AXValue") as? String },
                        wait: { Thread.sleep(forTimeInterval: 0.15) })
}
print(submit())
#endif
