import Foundation

@main struct NativeBoardCheck {
    typealias Mark = NativeBoard.Mark
    static func reject(_ data: Data) {
        do { _ = try NativeBoard(data: data); fatalError("invalid board accepted") }
        catch NativeBoard.Failure.invalid {}
        catch { fatalError("unexpected board error") }
    }
    static func codec() throws {
        let valid = ##"[{"tool":"pen","color":"#142d38","size":10,"xy":[0,0,1080,720]}]"##
        let data = Data(valid.utf8)
        let mark = Mark(tool: .pen, color: "#142d38", size: 10, xy: [0,0,1080,720])
        let decoded = try NativeBoard(data: data)
        precondition(decoded.marks == [mark])
        let roundTrip = try NativeBoard(data: decoded.encoded())
        precondition(roundTrip == decoded)
        let padded = data + Data(repeating: 32, count: 60000 - data.count)
        _ = try NativeBoard(data: padded)
        reject(padded + Data([32]))
        reject(Data([255,254,0]))
        for bad in ["", "[]", "{}", "[[]]", "[null]", valid + valid,
                    String(valid.dropLast()) + ",]", valid.replacingOccurrences(of: "]}", with: "],}")] {
            reject(Data(bad.utf8))
        }
        for (old, bad) in [
            ("pen","arrow"), ("pen","box"), ("pen","erase"), ("pen","text"), ("#142d38","#ffffff"),
            (":10,",":8,"), (":10,",":true,"), (":10,",":10.0,"), (":10,",":1e1,"),
            (":10,",#":10,"size":5,"#), (":10,",#":10,"\u0073ize":5,"#),
            (":10,",#":10,"label":null,"#), (":10,",#":10,"label":"hidden","#),
            (":10,",#":10,"undo":[1,2],"#), ("1080","1081"), ("1080","-1"),
            ("720","721"), ("720","false"), ("720","720.01"), (",720",""),
            ("[0,0,1080,720]","[]")] {
            let changed = valid.replacingOccurrences(of: old, with: bad)
            if old == "pen" && (bad == "arrow" || bad == "box") {
                reject(Data(changed.replacingOccurrences(of: ",1080,720", with: "").utf8))
            } else { reject(Data(changed.utf8)) }
        }
        var stroke = mark
        stroke.xy = Array(repeating: [1080,720], count: 4400).flatMap { $0 }
        let full = try NativeBoard(marks: [stroke])
        _ = try NativeBoard(data: full.encoded())
        reject(try JSONEncoder().encode([stroke, mark]))
        _ = try NativeBoard(marks: Array(repeating: mark, count: 128))
        reject(try JSONEncoder().encode(Array(repeating: mark, count: 129)))
        var text = Mark(tool: .text, color: "#c66a05", size: 18, xy: [1080,720], label: String(repeating: "🐋", count: 30))
        _ = try NativeBoard(marks: [text])
        for label in ["", "  \n", "\u{feff}", String(repeating: "🐋", count: 31), String(repeating: "汉", count: 61)] {
            text.label = label
            reject(try JSONEncoder().encode([text]))
        }
        text.label = #"标注 : "你好" \ [ ] { } ❤️"#
        let labelData = try NativeBoard(marks: [text]).encoded()
        let received = try NativeBoard(data: labelData)
        precondition(received.marks == [text])
        text.label = String(repeating: "画", count: 60)
        stroke.xy = Array(stroke.xy.prefix(8400))
        let oversized = [stroke] + Array(repeating: text, count: 127)
        precondition((try? NativeBoard(marks: oversized)) == nil)
        print("Board codec, Unicode, strict schema, point, object and byte limits passed")
    }

    @MainActor static func drafts() throws {
        let draft = NativeBoardDraft(), size = CGSize(width: 540, height: 360)
        func draw(_ from: CGPoint, _ to: CGPoint) {
            draft.move(to: from, in: size)
            precondition((try? draft.sendable()) == nil)
            draft.move(to: to, in: size)
            draft.finish()
        }
        let start = CGPoint(x: 10, y: 20), end = CGPoint(x: 200, y: 20)
        draw(start, end)
        precondition(draft.marks[0].xy == [20,40,400,40])
        draft.tool = .box
        draw(CGPoint(x: 500, y: 320), CGPoint(x: 350, y: 270))
        draft.tool = .arrow
        draw(CGPoint(x: 100, y: 190), CGPoint(x: 250, y: 190))
        draft.tool = nil
        draw(CGPoint(x: 90, y: 1), CGPoint(x: 90, y: 80))
        let retained = try NativeBoard(data: draft.sendable().encoded())
        precondition(retained.marks.map(\.tool) == [.box, .arrow])
        draft.undo()
        precondition(draft.marks.count == 3 && draft.canRedo)
        draft.redo()
        draft.clear()
        precondition(draft.marks.isEmpty)
        draft.undo()
        precondition(draft.marks == retained.marks)
        draft.tool = .text
        draft.label = ""
        draw(start, end)
        precondition(!draft.notice.isEmpty && draft.marks == retained.marks)
        draft.label = "标注"
        draw(start, end)
        precondition(draft.marks.last?.xy == [20,40] && !draft.canRedo)
        draft.tool = .pen
        draft.move(to: start, in: size)
        draft.finish(cancel: true)
        precondition(draft.marks.count == 3)
        for _ in 0..<126 { draw(start, end) }
        precondition(draft.nearLimit && draft.marks.count == 128 && !draft.notice.isEmpty)
        draft.reset()
        precondition(draft.marks.isEmpty && draft.label.isEmpty && !draft.canRedo && !draft.canUndo)
        print("Board placement, whole-object erasure, undo, redo, saturation and cleanup passed")
    }

    @MainActor static func sessions() throws {
        // Never create an NSApplication, show a panel or use a real call.
        let assistant = NativeAssistant()
        let first = UUID(), next = UUID()
        var ring = 0, hangup = 0, stop = 0, voices = [String](), boards = [Data]()
        func start(_ id: UUID) {
            assistant.bind(session: id, wholeScreen: true, ring: { ring += 1 }, voice: { voices.append($0) },
                board: { boards.append($0) }, hangup: { hangup += 1 }, stopPlayback: { stop += 1 })
        }
        start(first)
        let old = assistant.active!
        old.ring()
        old.ring()
        old.stopPlayback()
        old.edit("\0")
        precondition(old.text.isEmpty)
        old.edit(String(repeating: "a", count: 299) + "🐋")
        old.speak()
        precondition(old.busy && ring == 1 && stop == 1 && voices.isEmpty && old.text.utf16.count == 299)
        assistant.update(session: first, status: "已接收", busy: false)
        old.speak()
        precondition(voices == [old.text])
        assistant.update(session: first, status: "播放完成", busy: false)
        old.draft.move(to: .zero, in: CGSize(width: 300, height: 200))
        old.draft.finish()
        let data = try old.draft.sendable().encoded()
        old.sendBoard(Data())
        old.sendBoard(data)
        assistant.update(session: first, status: "发送失败", busy: false)
        old.sendBoard(data)
        precondition(boards == [data, data])
        start(next)
        old.edit("late")
        old.ring()
        old.speak()
        old.sendBoard(data)
        old.stopPlayback()
        old.hangup()
        assistant.end(session: first)
        assistant.update(session: first, status: "late", busy: true)
        precondition(old.text.isEmpty && old.status.isEmpty && old.draft.marks.isEmpty && !old.draft.canUndo)
        precondition(assistant.active?.id == next && assistant.active?.busy == false && assistant.active?.status == "")
        precondition(ring == 1 && stop == 1 && hangup == 0 && boards.count == 2 && voices.count == 1)
        assistant.active?.hangup()
        assistant.end(session: next)
        precondition(assistant.active == nil && hangup == 1)
        print("Assistant sending, retry, stale controls, receipt isolation and hangup cleanup passed")
    }
    @MainActor static func main() throws {
        if CommandLine.arguments.dropFirst().first == "--ink" {
            let candidate = try NativeBoard(data: FileHandle.standardInput.readDataToEndOfFile())
            FileHandle.standardOutput.write(try candidate.encoded())
            return
        }
        try codec()
        try drafts()
        try sessions()
    }
}
