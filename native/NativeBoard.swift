import SwiftUI

extension String {
    // The web and Android wire limits count UTF-16 units. Do not split an
    // emoji when the user pastes a long label or reply.
    func prefixUTF16(_ limit: Int) -> String {
        var count = 0
        return String(prefix { character in
            count += character.utf16.count
            return count <= limit
        })
    }
}

// Only these primitives ever cross the channel. A draft or undo stack cannot
// be encoded as a board. Coordinates and limits follow public/ink.js.
struct NativeBoard: Equatable, Sendable {
    enum Failure: Error { case invalid }
    static let width = 1080, height = 720, maxMarks = 128, maxPoints = 4400, maxBytes = 60000
    static let colors = ["#142d38", "#147e64", "#155dce", "#d53544", "#c66a05"]
    static let sizes = [5, 10, 18]
    enum Tool: String, Codable, CaseIterable, Sendable { case pen, arrow, box, text }
    struct Mark: Codable, Equatable, Sendable {
        let tool: Tool
        let color: String
        let size: Int
        var xy: [Int]
        var label: String? = nil
    }
    let marks: [Mark]

    init(marks: [Mark]) throws {
        guard (1...Self.maxMarks).contains(marks.count) else { throw Failure.invalid }
        var points = 0
        for m in marks {
            points += m.xy.count / 2
            guard Self.colors.contains(m.color), Self.sizes.contains(m.size),
                  points <= Self.maxPoints, m.xy.count >= 2, m.xy.count.isMultiple(of: 2),
                  m.xy.enumerated().allSatisfy({ (0...($0.offset.isMultiple(of: 2) ? Self.width : Self.height)).contains($0.element) })
            else { throw Failure.invalid }
            if m.tool == .text {
                guard let label = m.label, m.xy.count == 2, label.utf16.count <= 60,
                      !label.trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{feff}"))).isEmpty
                else { throw Failure.invalid }
            } else {
                guard m.label == nil, m.tool == .pen || m.xy.count == 4 else { throw Failure.invalid }
            }
        }
        self.marks = marks
        _ = try encoded()
    }

    init(data: Data) throws {
        guard (1...Self.maxBytes).contains(data.count), !data.contains(0),
              String(data: data, encoding: .utf8) != nil else { throw Failure.invalid }
        // Foundation may accept trailing commas, integer-valued floats and
        // duplicate fields. Count members independently so a duplicate, unknown
        // field or explicit label:null cannot disappear during Codable decoding.
        var quoted = false, escaped = false, fields = 0, depth = 0, last: UInt8 = 0
        for byte in data {
            if quoted {
                if escaped { escaped = false }
                else if byte == 92 { escaped = true }
                else if byte == 34 { quoted = false }
                continue
            }
            switch byte {
            case 9, 10, 13, 32: continue
            case 34: quoted = true
            case 58: fields += 1
            case 91, 123:
                depth += 1
                guard depth <= 3 else { throw Failure.invalid }
            case 93, 125:
                guard depth > 0, last != 44 else { throw Failure.invalid }
                depth -= 1
            case 44, 48...57: break
            default: throw Failure.invalid
            }
            last = byte
        }
        guard !quoted, depth == 0, fields <= Self.maxMarks * 5,
              let list = try? JSONDecoder().decode([Mark].self, from: data),
              fields == list.reduce(0, { $0 + ($1.tool == .text ? 5 : 4) })
        else { throw Failure.invalid }
        try self.init(marks: list)
    }

    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(marks)
        guard data.count <= Self.maxBytes else { throw Failure.invalid }
        return data
    }
}

private func boardInk(_ color: String) -> Color {
    let n = UInt32(color.dropFirst(), radix: 16) ?? 0
    return Color(.sRGB, red: Double(n >> 16) / 255, green: Double((n >> 8) & 255) / 255,
                 blue: Double(n & 255) / 255)
}

private extension NativeBoard.Mark {
    var ink: Color { boardInk(color) }
    var fontSize: CGFloat { CGFloat(24 + size * 2) }
    var annotation: String { (label ?? "").components(separatedBy: .newlines).joined(separator: " ") }

    func textRect(width: CGFloat) -> CGRect {
        let w = min(1068, width)
        return CGRect(x: min(CGFloat(xy[0]), 1074 - w), y: min(CGFloat(xy[1]), 716 - fontSize),
                      width: w, height: fontSize)
    }
    var path: Path {
        let start = CGPoint(x: xy[0], y: xy[1])
        var path = Path()
        path.move(to: start)
        if xy.count == 2 {
            path.addLine(to: CGPoint(x: start.x + 0.01, y: start.y))
            return path
        }
        let end = CGPoint(x: xy[2], y: xy[3])
        if tool == .box {
            path.addRect(CGRect(origin: start, size: CGSize(width: end.x - start.x, height: end.y - start.y)).standardized)
            return path
        }
        for i in stride(from: 2, to: xy.count, by: 2) {
            path.addLine(to: CGPoint(x: xy[i], y: xy[i + 1]))
        }
        if tool == .arrow {
            let angle = atan2(end.y - start.y, end.x - start.x)
            let length = 22 + CGFloat(size) * 1.5
            for direction in [angle - 0.52, angle + 0.52] {
                path.move(to: end)
                path.addLine(to: CGPoint(x: end.x - length * cos(direction), y: end.y - length * sin(direction)))
            }
        }
        return path
    }
}

private struct InkCanvas: View {
    let marks: [NativeBoard.Mark]
    var body: some View {
        Canvas { context, size in
            context.scaleBy(x: size.width / 1080, y: size.height / 720)
            for mark in marks {
                if mark.tool == .text {
                    let text = context.resolve(Text(verbatim: mark.annotation)
                        .font(.system(size: mark.fontSize, weight: .semibold)).foregroundColor(mark.ink))
                    let width = text.measure(in: CGSize(width: 10000, height: 200)).width
                    let rect = mark.textRect(width: width)
                    var copy = context
                    copy.translateBy(x: rect.minX, y: rect.midY)
                    copy.scaleBy(x: rect.width / max(1, width), y: 1)
                    copy.draw(text, at: .zero, anchor: .leading)
                } else {
                    context.stroke(mark.path, with: .color(mark.ink),
                                   style: StrokeStyle(lineWidth: CGFloat(mark.size), lineCap: .round, lineJoin: .round))
                }
            }
        }
        .background(Color.white).clipped()
        .accessibilityLabel("画板回复")
        .accessibilityValue(marks.compactMap(\.label).joined(separator: " "))
    }
}

struct NativeBoardViewer: View {
    let board: NativeBoard
    let close: () -> Void
    @State private var zoom: CGFloat = 1
    @GestureState private var pinch: CGFloat = 1
    var body: some View {
        VStack {
            HStack {
                Text("画板回复").font(.headline)
                Spacer()
                Button(zoom > 1 ? "还原画板" : "放大画板") { zoom = zoom > 1 ? 1 : 2 }
                Button("关闭画板", action: close).accessibilityIdentifier("关闭画板")
            }
            GeometryReader { proxy in
                let factor = min(4, max(1, zoom * pinch))
                let width = min(proxy.size.width, proxy.size.height * 1.5) * factor
                ScrollView([.horizontal, .vertical]) {
                    InkCanvas(marks: board.marks)
                        .frame(width: width, height: width / 1.5)
                        .frame(minWidth: proxy.size.width, minHeight: proxy.size.height)
                }
                .simultaneousGesture(MagnifyGesture()
                    .updating($pinch) { value, scale, _ in scale = value.magnification }
                    .onEnded { zoom = min(4, max(1, zoom * $0.magnification)) })
            }
        }
        .padding()
        .onChange(of: board) { _, _ in zoom = 1 }
    }
}

#if os(macOS)
@MainActor final class NativeBoardDraft: ObservableObject {
    typealias Mark = NativeBoard.Mark
    @Published var tool: NativeBoard.Tool? = .pen // nil is the local eraser
    @Published var color = NativeBoard.colors[0]
    @Published var size = 10
    @Published var label = ""
    @Published private(set) var marks: [Mark] = []
    @Published private(set) var drawing = false
    @Published private(set) var notice = ""
    private var undoList: [[Mark]] = [], redoList: [[Mark]] = []
    private var original: [Mark] = []
    private var last: CGPoint?
    private var erasing = false
    private var hits: [(mark: Mark, path: Path)] = []
    private var used = 0
    private let full = "画板已满，请先发送或撤销几笔"
    var canUndo: Bool { !drawing && !undoList.isEmpty }
    var canRedo: Bool { !drawing && !redoList.isEmpty }
    var points: Int { marks.reduce(0) { $0 + $1.xy.count / 2 } }
    var nearLimit: Bool { marks.count > 100 || points > 3600 }
    func sendable() throws -> NativeBoard {
        guard !drawing else { throw NativeBoard.Failure.invalid }
        return try NativeBoard(marks: marks)
    }
    func reset() {
        marks = []
        undoList = []
        redoList = []
        discardStroke()
        label = ""
        notice = ""
        tool = .pen
        color = NativeBoard.colors[0]
        size = 10
    }

    private func commit(_ before: [Mark]) {
        guard before != marks else { return }
        guard marks.isEmpty || (try? NativeBoard(marks: marks)) != nil else {
            marks = before
            notice = full
            return
        }
        undoList.append(before)
        if undoList.count > NativeBoard.maxMarks { undoList.removeFirst() }
        redoList.removeAll()
    }
    func undo() {
        guard canUndo, let previous = undoList.popLast() else { return }
        redoList.append(marks)
        marks = previous
        notice = ""
    }
    func redo() {
        guard canRedo, let next = redoList.popLast() else { return }
        undoList.append(marks)
        marks = next
        notice = ""
    }
    func clear() {
        guard !drawing else { return }
        let before = marks
        marks = []
        commit(before)
        notice = ""
    }

    func move(to location: CGPoint, in canvas: CGSize) {
        guard canvas.width > 0, canvas.height > 0, location.x.isFinite, location.y.isFinite else { return }
        let x = Int(min(1080, max(0, (location.x * 1080 / canvas.width).rounded())))
        let y = Int(min(720, max(0, (location.y * 720 / canvas.height).rounded())))
        let here = CGPoint(x: x, y: y)
        if !drawing {
            notice = ""
            original = marks
            used = points
            drawing = true
            last = here
            erasing = tool == nil
            if let tool {
                let shape = tool == .arrow || tool == .box
                guard marks.count < NativeBoard.maxMarks, used + (shape ? 2 : 1) <= NativeBoard.maxPoints else {
                    notice = full
                    return
                }
                var mark = Mark(tool: tool, color: color, size: size, xy: shape ? [x,y,x,y] : [x,y])
                if tool == .text {
                    let content = label.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !content.isEmpty, content.utf16.count <= 60 else {
                        notice = "请先输入不超过 60 字的标注"
                        return
                    }
                    mark.label = content
                }
                marks.append(mark)
                return
            }
            hits = marks.map { mark in
                if mark.tool == .text {
                    let width = (mark.annotation as NSString).size(withAttributes: [
                        .font: NSFont.systemFont(ofSize: mark.fontSize, weight: .semibold)]).width
                    return (mark, Path(mark.textRect(width: width)))
                }
                return (mark, mark.path.strokedPath(StrokeStyle(lineWidth: CGFloat(mark.size + 20),
                                                              lineCap: .round, lineJoin: .round)))
            }
        }
        guard let from = last else { return }
        let distance = hypot(here.x - from.x, here.y - from.y)
        if erasing {
            let steps = max(1, Int(ceil(distance / 10)))
            for index in 1...steps {
                let ratio = CGFloat(index) / CGFloat(steps)
                let point = CGPoint(x: from.x + (here.x - from.x) * ratio, y: from.y + (here.y - from.y) * ratio)
                hits.removeAll { $0.path.contains(point) }
            }
            marks = hits.map(\.mark)
        } else {
            guard marks.count > original.count else { return }
            let index = marks.count - 1
            switch marks[index].tool {
            case .text: return
            case .box, .arrow: marks[index].xy = [marks[index].xy[0], marks[index].xy[1], x, y]
            case .pen:
                guard distance >= 3 else { return }
                guard used + marks[index].xy.count / 2 < NativeBoard.maxPoints else { notice = full; return }
                marks[index].xy.append(contentsOf: [x,y])
            }
        }
        last = here
    }

    func finish(cancel: Bool = false) {
        guard drawing else { return }
        if cancel { marks = original } else { commit(original) }
        discardStroke()
    }
    private func discardStroke() {
        drawing = false
        original = []
        hits = []
        last = nil
        used = 0
        erasing = false
    }
}

struct NativeBoardEditor: View {
    @ObservedObject var draft: NativeBoardDraft
    let busy: Bool
    let send: (Data) -> Void
    private let tools = ["画笔", "箭头", "矩形", "放置文字", "整笔擦除"]
    private let colorNames = ["墨黑", "松绿", "蓝色", "红色", "橙色"]
    private let weights = ["细", "中", "粗"]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Picker("工具", selection: $draft.tool) {
                ForEach(0..<5, id: \.self) { index in
                    Text(tools[index]).tag(index == 4 ? nil : Optional(NativeBoard.Tool.allCases[index]))
                }
            }
            .labelsHidden().pickerStyle(.segmented).disabled(draft.drawing)
            HStack {
                ForEach(0..<5, id: \.self) { i in
                    let color = NativeBoard.colors[i]
                    Button { draft.color = color } label: {
                        Circle().fill(boardInk(color))
                            .frame(width: 21, height: 21)
                            .overlay { if draft.color == color { Image(systemName: "checkmark").foregroundStyle(.white) } }
                    }
                    .buttonStyle(.plain).accessibilityLabel(colorNames[i]).help(colorNames[i])
                }
                Spacer()
                Picker("线宽", selection: $draft.size) {
                    ForEach(0..<3, id: \.self) { i in Text(weights[i]).tag(NativeBoard.sizes[i]) }
                }.pickerStyle(.segmented).frame(width: 160)
            }.disabled(draft.drawing)
            if draft.tool == .text {
                TextField("输入文字后，点画板放置标注", text: $draft.label)
                    .onChange(of: draft.label) { _, value in
                        if value.utf16.count > 60 { draft.label = value.prefixUTF16(60) }
                    }
                    .accessibilityIdentifier("画板标注")
            }
            GeometryReader { proxy in
                InkCanvas(marks: draft.marks)
                    .contentShape(Rectangle())
                    .gesture(DragGesture(minimumDistance: 0)
                        .onChanged { draft.move(to: $0.location, in: proxy.size) }
                        .onEnded { draft.move(to: $0.location, in: proxy.size); draft.finish() })
            }
            .aspectRatio(1.5, contentMode: .fit)
            .overlay(Rectangle().strokeBorder(.secondary.opacity(0.3)).allowsHitTesting(false))
            HStack {
                Button("撤销") { draft.undo() }.disabled(!draft.canUndo)
                Button("重做") { draft.redo() }.disabled(!draft.canRedo)
                Button("清空") { draft.clear() }.disabled(draft.drawing || draft.marks.isEmpty)
                Spacer()
                Text("\(draft.marks.count)/128 · \(draft.points)/4400").monospacedDigit()
                Button("发送画板") {
                    guard !busy, let data = try? draft.sendable().encoded() else { return }
                    send(data)
                }
                .buttonStyle(.borderedProminent).accessibilityIdentifier("发送画板")
                .disabled(busy || draft.drawing || draft.marks.isEmpty)
            }
            if !draft.notice.isEmpty || draft.nearLimit {
                Text(draft.notice.isEmpty ? "接近画板上限，请先发送或撤销几笔" : draft.notice)
                    .font(.caption).foregroundStyle(.orange)
            }
        }
        .onDisappear { draft.finish(cancel: true) }
    }
}
#endif
