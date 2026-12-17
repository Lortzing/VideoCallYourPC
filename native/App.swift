import SwiftUI
#if os(iOS)
import PhotosUI
#endif

@main struct VideoCall: App {
    var body: some Scene {
        #if os(macOS)
        Window("VideoCallYourPC", id:"call") {
            Panel().frame(width:550,height:550)
        }.windowResizability(.contentSize)
        #else
        WindowGroup { Panel() }
        #endif
    }
}

struct Panel: View {
    @StateObject private var call = Call()
    @Environment(\.scenePhase) var scene
    #if os(macOS)
    @State private var addresses = [LocalAddress]()
    @State private var address = ""
    #else
    @State private var picked: PhotosPickerItem?
    @State private var loading = false
    #endif
    @State private var input = ""
    var body: some View {
        VStack(spacing:20) {
            HStack {
                Image(systemName:"display.2").foregroundStyle(.teal)
                Text("VideoCallYourPC").bold()
                Spacer()
                Label("加密直连",systemImage:"lock.fill").font(.caption)
            }
            Spacer()
            #if os(iOS)
            if let image = call.image {
                Image(uiImage:image).resizable().scaledToFit().accessibilityLabel("Mac 主屏幕")
            }
            #endif
            Text(call.message).font(.title3.weight(.medium)).multilineTextAlignment(.center)
            if call.phase == .idle {
                #if os(macOS)
                HStack {
                    Menu("选择本机地址") {
                        ForEach(addresses) { item in
                            Button(item.label) { address = item.address }
                        }
                    }.disabled(addresses.isEmpty)
                    Button("刷新") {
                        addresses = LocalAddress.available()
                        if !addresses.contains(where:{$0.address == address}) { address = "" }
                    }
                }.onAppear { addresses = LocalAddress.available() }
                Text("不同网络优先尝试可达的全局 IPv6。私网地址通常仅限同一网络。")
                    .font(.caption).foregroundStyle(.secondary)
                TextField("本机可达的 IPv4 或 IPv6 地址",text:$address)
                Text("仅在指定地址等待连接 · TCP 18944").font(.caption)
                Button("创建一次性邀请") { call.start(address,host:true) }
                    .disabled(address.isEmpty).buttonStyle(.borderedProminent)
                #else
                PhotosPicker(selection:$picked,matching:.images) {
                    Label(loading ? "正在识别…" : "从照片导入邀请二维码",systemImage:"qrcode")
                }
                .disabled(loading)
                .task(id:picked) {
                    guard let photo = picked else { return }
                    loading = true
                    input = ""
                    defer { loading = false; picked = nil }
                    do {
                        guard let data = try await photo.loadTransferable(type:Data.self) else { throw LinkError.invalid }
                        let text = try await Task.detached { try InvitationQR.extract(data) }.value
                        guard !Task.isCancelled, call.phase == .idle else { return }
                        input = text
                        call.message = "已识别一次性邀请，请确认呼叫"
                    } catch {
                        if !Task.isCancelled { call.message = "请选用只含一个有效邀请二维码的图片" }
                    }
                }
                Text("邀请含密钥，请勿分享。导入后请删除照片。").font(.caption)
                SecureField("粘贴 Mac 发来的一次性邀请",text:$input)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                Button("呼叫我的 Mac") { call.start(input); input = "" }
                    .disabled(loading || input.isEmpty).buttonStyle(.borderedProminent)
                #endif
            } else {
                #if os(macOS)
                if !call.invitation.isEmpty {
                    if let qr = InvitationQR.generate(call.invitation) {
                        Image(decorative:qr,scale:1).interpolation(.none).resizable()
                            .frame(width:212,height:212).accessibilityLabel("本次邀请二维码")
                    }
                    Button("复制邀请") {
                        let board = NSPasteboard.general
                        board.clearContents()
                        if board.setString(call.invitation,forType:.string) { call.clipboardVersion = board.changeCount }
                    }
                    Text("仅通过可信渠道发给自己的手机。接听前请清理敏感窗口。").font(.caption)
                }
                if call.phase == .ringing {
                    Button("接听并共享主屏幕") { call.accept() }.buttonStyle(.borderedProminent)
                }
                #endif
                Button(call.phase == .ringing ? "拒绝" : "结束连接",role:.destructive) { call.stop() }.buttonStyle(.bordered)
            }
            Spacer()
            Text("仅共享画面 · 不传声音 · 无键鼠控制").font(.caption).foregroundStyle(.secondary)
        }
        .textFieldStyle(.roundedBorder).controlSize(.large).padding(28)
        .onDisappear { call.stop() }
        #if os(iOS)
        .onChange(of:scene) { _, next in
            if next == .background { call.stop() }
        }
        #else
        .onReceive(DistributedNotificationCenter.default().publisher(for:.init("com.apple.screenIsLocked"))) { _ in call.stop() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for:NSWorkspace.sessionDidResignActiveNotification)) { _ in call.stop() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for:NSWorkspace.willSleepNotification)) { _ in call.stop() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for:NSWorkspace.screensDidSleepNotification)) { _ in call.stop() }
        #endif
    }
}
