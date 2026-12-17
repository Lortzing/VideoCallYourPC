import SwiftUI
#if os(macOS)
import ScreenCaptureKit
import CoreImage
#else
import UIKit
#endif

extension Link: ScreenConnection {}

@MainActor final class Call: ObservableObject {
    enum Phase { case idle, connecting, waiting, ringing, sharing }
    @Published var phase = Phase.idle
    @Published var message = "尚未连接"
    @Published var invitation = ""
    private var current: ScreenConnection?
    private var deadline: Task<Void,Never>?
    #if os(iOS)
    @Published var image: UIImage?
    #endif

    private func clearInvitation() {
        #if os(macOS)
        if let version = clipboardVersion, NSPasteboard.general.changeCount == version {
            NSPasteboard.general.clearContents()
        }
        clipboardVersion = nil
        #endif
        invitation = ""
    }

    func stop(_ reason: String = "通话已结束") {
        deadline?.cancel()
        current?.close()
        current = nil
        clearInvitation()
        phase = .idle
        message = reason
        #if os(iOS)
        image = nil
        #endif
    }

    private func timeout(_ seconds: UInt64) {
        deadline?.cancel()
        deadline = Task { [weak self] in
            do { try await Task.sleep(nanoseconds: seconds * 1_000_000_000) } catch { return }
            self?.stop("直连超时，请检查网络是否可达")
        }
    }

    func start(_ input: String, host: Bool = false) {
        guard phase == .idle else { return }
        guard let invite = try? Invite(input, create:host) else {
            message = "请检查本机 IP 地址或邀请内容"
            return
        }
        let link = Link(invite,mac:host)
        current = link
        phase = .connecting
        message = "正在建立直连…"
        timeout(15)
        Task {
            do {
                #if os(macOS)
                try await link.listen { _ in
                    guard current === link else { return }
                    invitation = invite.text
                    phase = .waiting
                    message = "等待手机直连 · 邀请两分钟内有效"
                    timeout(120)
                }
                guard current === link else { return }
                clearInvitation()
                timeout(10)
                try await link.authenticate()
                guard current === link else { return }
                #else
                link.connect()
                try await link.authenticate()
                guard current === link else { return }
                #endif
                try await established(link)
            } catch {
                if current === link { stop("直连已关闭或不可达，请检查网络和邀请有效期") }
            }
        }
    }

    // Only call after authenticating the paired peer and opening a direct channel.
    // A new Mac call still requires local acceptance before capture starts.
    func startAuthenticated(_ link: ScreenConnection) {
        guard phase == .idle, link.isAuthorized else { link.close(); return }
        current = link
        phase = .connecting
        Task {
            do { try await established(link) }
            catch { if current === link { stop("直连已关闭或不可达，请检查网络和邀请有效期") } }
        }
    }

    private func established(_ link: ScreenConnection) async throws {
        guard current === link else { return }
        #if os(macOS)
        phase = .ringing
        message = "手机请求查看整个主屏幕"
        timeout(60)
        while current === link {
            let reply = try await link.receive()
            guard current === link, phase == .sharing, awaitingAck, reply == Data([2]) else { throw LinkError.invalid }
            awaitingAck = false
            timeout(15)
        }
        #else
        phase = .waiting
        message = "等待 Mac 接听…"
        timeout(75)
        while current === link {
            let data = try await link.receive()
            guard current === link, let frame = try? ScreenJPEG.decode(data) else { throw LinkError.invalid }
            image = UIImage(cgImage:frame)
            phase = .sharing
            message = "正在查看 Mac 主屏幕"
            timeout(15)
            try await link.send(Data([2]))
        }
        #endif
    }

    #if os(macOS)
    var clipboardVersion: Int?
    private var awaitingAck = false
    private func unlocked() -> Bool {
        guard let session = CGSessionCopyCurrentDictionary() as? [String:Any] else { return false }
        return session[kCGSessionOnConsoleKey as String] as? Bool == true &&
            session["CGSSessionScreenIsLocked"] as? Bool != true &&
            CGDisplayIsActive(CGMainDisplayID()) != 0 && CGDisplayIsAsleep(CGMainDisplayID()) == 0
    }
    func authorizedIncoming() -> ScreenConnection? {
        guard phase == .ringing, let link = current else { return nil }
        guard link.isAuthorized else { stop(); return nil }
        return link
    }
    func accept() {
        guard let link = authorizedIncoming() else { return }
        guard CGPreflightScreenCaptureAccess() || CGRequestScreenCaptureAccess() else {
            stop("请在系统设置允许录屏，重启应用后再试")
            return
        }
        guard current === link, link.isAuthorized else { if current === link { stop() }; return }
        phase = .sharing
        awaitingAck = false
        message = "正在共享整个主屏幕"
        timeout(15)
        Task {
            do {
                let content = try await SCShareableContent.excludingDesktopWindows(false,onScreenWindowsOnly:true)
                guard let screen = content.displays.first(where:{$0.displayID == CGMainDisplayID()}) else { throw LinkError.invalid }
                let filter = SCContentFilter(display:screen,excludingWindows:[])
                let config = SCStreamConfiguration()
                let scale = min(1,1280 / Double(max(screen.width,screen.height)))
                config.width = Int(Double(screen.width)*scale)
                config.height = Int(Double(screen.height)*scale)
                config.showsCursor = true
                while current === link {
                    guard link.isAuthorized, unlocked(), CGPreflightScreenCaptureAccess(), screen.displayID == CGMainDisplayID() else { throw LinkError.invalid }
                    if !awaitingAck {
                        let frame = try await SCScreenshotManager.captureImage(contentFilter:filter,configuration:config)
                        guard current === link, unlocked(), CGPreflightScreenCaptureAccess(),
                              screen.displayID == CGMainDisplayID(),
                              let data = NSBitmapImageRep(cgImage:frame).representation(using:.jpeg,properties:[.compressionFactor:0.65]),
                              data.count <= ScreenJPEG.limit else { throw LinkError.invalid }
                        awaitingAck = true
                        try await link.sendScreen(data) {
                            current === link && phase == .sharing && unlocked() &&
                            CGPreflightScreenCaptureAccess() && screen.displayID == CGMainDisplayID()
                        }
                    }
                    try await Task.sleep(nanoseconds:200_000_000)
                }
            } catch {
                if current === link { stop("共享已停止，请检查录屏权限和网络") }
            }
        }
    }
    #endif
}
