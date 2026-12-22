import SwiftUI
#if os(iOS)
import PhotosUI
import UIKit
#endif

// 第一批 Apple 原生视图（macOS 14+ / iOS 17+）：
// 严格遵循 UI_HANDOFF_V2.md「Studio Graphite × Signal Emerald」色板与 NATIVE_DELIVERY.md 接口契约。
// 所有设备列表、配对状态、核对码与撤销均来自真实 PairingController，零演示假数据、零 WebView。

// MARK: - 视觉规范与色板

extension Color {
    init(hex: UInt32, opacity: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: opacity)
    }
}

struct StudioPalette {
    let dark: Bool
    let bgCanvas: Color
    let bgSurface: Color
    let bgSurfaceAlt: Color
    let bgStageDark: Color
    let borderDefault: Color
    let accentPrimary: Color
    let accentSoft: Color
    let semanticAi: Color
    let semanticWarn: Color
    let warnSoft: Color
    let semanticDanger: Color
    let dangerSoft: Color
    let textPrimary: Color
    let textSecondary: Color
    let textMuted: Color
    let onAccent: Color

    init(_ colorScheme: ColorScheme) {
        let isDark = colorScheme == .dark
        self.dark = isDark
        if isDark {
            bgCanvas = Color(hex: 0x0E1013)
            bgSurface = Color(hex: 0x16191E)
            bgSurfaceAlt = Color(hex: 0x1D2128)
            bgStageDark = Color(hex: 0x07080A)
            borderDefault = Color(hex: 0x262B34)
            #if os(macOS)
            accentPrimary = Color(hex: 0x78B2FF)
            accentSoft = Color(hex: 0x142F50)
            #else
            accentPrimary = Color(hex: 0x22C993)
            accentSoft = Color(hex: 0x102B22)
            #endif
            semanticAi = Color(hex: 0x60A5FA)
            semanticWarn = Color(hex: 0xF0A83C)
            warnSoft = Color(hex: 0x2C200E)
            semanticDanger = Color(hex: 0xF05252)
            dangerSoft = Color(hex: 0x301418)
            textPrimary = Color(hex: 0xF1F4F8)
            textSecondary = Color(hex: 0x9CA5B4)
            textMuted = Color(hex: 0x747E8F)
            onAccent = Color(hex: 0x071610)
        } else {
            bgCanvas = Color(hex: 0xF5F6F7)
            bgSurface = Color(hex: 0xFFFFFF)
            bgSurfaceAlt = Color(hex: 0xEFF1F4)
            bgStageDark = Color(hex: 0x0D0F12)
            borderDefault = Color(hex: 0xDFE3E8)
            #if os(macOS)
            accentPrimary = Color(hex: 0x205DC9)
            accentSoft = Color(hex: 0xE9F3FF)
            #else
            accentPrimary = Color(hex: 0x0D9468)
            accentSoft = Color(hex: 0xE6F6F0)
            #endif
            semanticAi = Color(hex: 0x2563EB)
            semanticWarn = Color(hex: 0xB96E0B)
            warnSoft = Color(hex: 0xFEF4E5)
            semanticDanger = Color(hex: 0xD63342)
            dangerSoft = Color(hex: 0xFDECEF)
            textPrimary = Color(hex: 0x11161C)
            textSecondary = Color(hex: 0x525C69)
            textMuted = Color(hex: 0x747F8E)
            onAccent = Color(hex: 0xFFFFFF)
        }
    }
}

enum StatusTone: Equatable {
    case neutral
    case accent
    case warn
    case danger
}

enum PairingFormat {
    static let defaultPhoneName = "我的手机"
    static let defaultMacName = "我的 Mac"
    static let pairingLimitSeconds: TimeInterval = 120
    static func pairingSucceeded(_ status: String) -> Bool {
        status == "配对完成，已加入设备列表" || status == "配对完成，路由已保存"
    }

    static func formatCode(_ code: String) -> String {
        let clean = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard clean.count == 6 else { return clean }
        let idx = clean.index(clean.startIndex, offsetBy: 3)
        return "\(clean[..<idx]) \(clean[idx...])"
    }

    static func shortFingerprint(_ id: String) -> String {
        guard id.count >= 8 else { return "" }
        return "ID \(id.prefix(4))·\(id.suffix(4))"
    }

    static func formatCountdown(since startedAt: Date?, now: Date) -> String {
        guard let startedAt else { return "02:00" }
        let remaining = max(0, Int(ceil(pairingLimitSeconds - now.timeIntervalSince(startedAt))))
        let minutes = remaining / 60
        let seconds = remaining % 60
        return String(format: "%02d:%02d", minutes, seconds)
    }

    static func isAwaitingPeerStatus(_ status: String) -> Bool {
        status.contains("已确认")
    }

    static func isCancellingStatus(_ status: String) -> Bool {
        status.contains("正在取消")
    }

    static func isUnsavedRevocation(_ status: String) -> Bool {
        status.contains("未能保存") || status.contains("尚未保存")
    }

    static func isListeningReady(busy: Bool, invitation: String, code: String, status: String) -> Bool {
        busy && !invitation.isEmpty && code.isEmpty && !isAwaitingPeerStatus(status) && !isCancellingStatus(status)
    }

    static func classifyTone(_ message: String) -> StatusTone {
        guard !message.isEmpty else { return .neutral }
        if message.contains("配对完成") || message.contains("已识别") || message.contains("已粘贴") || message.contains("已复制") {
            return .accent
        }
        if message.contains("未能保存") || message.contains("尚未保存")
            || message.contains("失败") || message.contains("损坏") || message.contains("缺失")
            || message.contains("不一致") || message.contains("冲突") || message.contains("阻止")
            || message.contains("中断") || message.contains("不可达") || message.contains("无法读取")
            || message.contains("无法读写") {
            return .danger
        }
        if message.contains("超时") || message.contains("取消") || message.contains("拒绝")
            || message.contains("不可用") || message.contains("不正确") || message.contains("无效")
            || message.contains("不能用于") || message.contains("不能恢复") || message.contains("请填写")
            || message.contains("请选用") || message.contains("请检查") || message.contains("请在")
            || message.contains("上限") || message.contains("剪贴板") {
            return .warn
        }
        return .neutral
    }
}

// MARK: - 通用组件

private var cardCornerRadius: CGFloat {
    #if os(macOS)
    return 12
    #else
    return 16
    #endif
}

private var controlCornerRadius: CGFloat {
    #if os(macOS)
    return 10
    #else
    return 12
    #endif
}

struct StudioCard<Content: View>: View {
    let palette: StudioPalette
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            content()
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: cardCornerRadius, style: .continuous)
                .fill(palette.bgSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: cardCornerRadius, style: .continuous)
                .stroke(palette.borderDefault, lineWidth: 1)
        )
    }
}

struct StudioBadge: View {
    let text: String
    let tone: StatusTone
    let palette: StudioPalette

    private var colors: (bg: Color, fg: Color) {
        switch tone {
        case .accent: return (palette.accentSoft, palette.accentPrimary)
        case .warn: return (palette.warnSoft, palette.semanticWarn)
        case .danger: return (palette.dangerSoft, palette.semanticDanger)
        case .neutral: return (palette.bgSurfaceAlt, palette.textSecondary)
        }
    }

    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .foregroundStyle(colors.fg)
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .background(Capsule().fill(colors.bg))
    }
}

struct StudioStatusBanner: View {
    let message: String
    let tone: StatusTone
    let palette: StudioPalette
    var actionTitle: String? = nil
    var action: (() -> Void)? = nil

    private var colors: (bg: Color, fg: Color, stroke: Color, icon: String) {
        switch tone {
        case .accent:
            return (palette.accentSoft, palette.accentPrimary, palette.accentPrimary.opacity(0.6), "checkmark.circle.fill")
        case .warn:
            return (palette.warnSoft, palette.semanticWarn, palette.semanticWarn.opacity(0.6), "exclamationmark.triangle.fill")
        case .danger:
            return (palette.dangerSoft, palette.semanticDanger, palette.semanticDanger.opacity(0.7), "xmark.octagon.fill")
        case .neutral:
            return (palette.bgSurfaceAlt, palette.textSecondary, palette.borderDefault, "info.circle.fill")
        }
    }

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            Image(systemName: colors.icon)
                .font(.subheadline)
                .foregroundStyle(colors.fg)
            Text(message)
                .font(.subheadline)
                .foregroundStyle(colors.fg)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            if let actionTitle, let action {
                Button(actionTitle, action: action)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(colors.fg)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .stroke(colors.fg, lineWidth: 1)
                    )
                    .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                .fill(colors.bg)
        )
        .overlay(
            RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                .stroke(colors.stroke, lineWidth: 1)
        )
    }
}

struct StudioMismatchCallout: View {
    let message: String
    let actionLabel: String
    let palette: StudioPalette
    let action: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(message)
                .font(.caption)
                .foregroundStyle(palette.semanticWarn)
                .fixedSize(horizontal: false, vertical: true)
            Button(action: action) {
                HStack(spacing: 4) {
                    Text(actionLabel)
                    Image(systemName: "arrow.right")
                }
                .font(.caption.weight(.semibold))
                .foregroundStyle(palette.semanticWarn)
            }
            .buttonStyle(.plain)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                .fill(palette.warnSoft)
        )
        .overlay(
            RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                .stroke(palette.semanticWarn, lineWidth: 1)
        )
    }
}

struct StudioFieldBox<Content: View>: View {
    let label: String
    let palette: StudioPalette
    @ViewBuilder let field: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(palette.textSecondary)
            field()
                .textFieldStyle(.plain)
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                        .fill(palette.bgSurfaceAlt)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                        .stroke(palette.borderDefault, lineWidth: 1)
                )
        }
    }
}

struct StudioVerificationCodeCard: View {
    let code: String
    let peerNote: String
    let counterpartName: String
    let palette: StudioPalette

    var body: some View {
        VStack(spacing: 10) {
            Text("本轮六位安全码")
                .font(.caption.weight(.semibold))
                .foregroundStyle(palette.textSecondary)
            Text(PairingFormat.formatCode(code))
                .font(.system(size: 36, weight: .bold, design: .monospaced))
                .monospacedDigit()
                .tracking(3)
                .foregroundStyle(palette.textPrimary)
                .accessibilityLabel("六位安全码 \(code)")
            Text("备注：\(peerNote)\n请确认\(counterpartName)上显示完全一致的六位数字后再确认保存。")
                .font(.caption)
                .foregroundStyle(palette.textSecondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(18)
        .frame(maxWidth: .infinity)
        .background(
            RoundedRectangle(cornerRadius: cardCornerRadius, style: .continuous)
                .fill(palette.bgSurfaceAlt)
        )
        .overlay(
            RoundedRectangle(cornerRadius: cardCornerRadius, style: .continuous)
                .stroke(palette.accentPrimary, lineWidth: 1.5)
        )
    }
}

struct StudioPrimaryButtonStyle: ButtonStyle {
    let palette: StudioPalette
    var fullWidth: Bool = true
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(palette.onAccent)
            .padding(.horizontal, 16)
            .padding(.vertical, 11)
            .frame(maxWidth: fullWidth ? .infinity : nil)
            .background(
                RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                    .fill(palette.accentPrimary)
            )
            .opacity(isEnabled ? (configuration.isPressed ? 0.84 : 1.0) : 0.45)
            .contentShape(RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous))
    }
}

struct StudioTonalButtonStyle: ButtonStyle {
    let palette: StudioPalette
    var fullWidth: Bool = false
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(palette.textPrimary)
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .frame(maxWidth: fullWidth ? .infinity : nil)
            .background(
                RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                    .fill(palette.bgSurfaceAlt)
            )
            .overlay(
                RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                    .stroke(palette.borderDefault, lineWidth: 1)
            )
            .opacity(isEnabled ? (configuration.isPressed ? 0.8 : 1.0) : 0.45)
            .contentShape(RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous))
    }
}

struct StudioDangerOutlineButtonStyle: ButtonStyle {
    let palette: StudioPalette
    var fullWidth: Bool = false
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(palette.semanticDanger)
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .frame(maxWidth: fullWidth ? .infinity : nil)
            .background(
                RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                    .fill(palette.dangerSoft)
            )
            .overlay(
                RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                    .stroke(palette.semanticDanger.opacity(0.85), lineWidth: 1)
            )
            .opacity(isEnabled ? (configuration.isPressed ? 0.8 : 1.0) : 0.45)
            .contentShape(RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous))
    }
}

struct StudioDangerSolidButtonStyle: ButtonStyle {
    let palette: StudioPalette
    var fullWidth: Bool = false
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(Color.white)
            .padding(.horizontal, 16)
            .padding(.vertical, 11)
            .frame(maxWidth: fullWidth ? .infinity : nil)
            .background(
                Capsule().fill(palette.semanticDanger)
            )
            .opacity(isEnabled ? (configuration.isPressed ? 0.84 : 1.0) : 0.45)
            .contentShape(Capsule())
    }
}

// MARK: - macOS 视图

#if os(macOS)

enum MacSection { case trusted, pair, temp, tasks }

struct StudioQRCodeCard: View {
    let text: String
    let accessibilityLabel: String
    let palette: StudioPalette

    var body: some View {
        if let cgImage = InvitationQR.generate(text) {
            Image(decorative: cgImage, scale: 1)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .frame(width: 216, height: 216)
                .padding(10)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(Color.white)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(palette.borderDefault, lineWidth: 1)
                )
                .accessibilityLabel(accessibilityLabel)
        }
    }
}

struct MacTrustedDevicesView: View {
    private struct Change {
        let peer: PairingController.Peer
        let pair: StandbyGrant.Binding
        let mode: StandbyGrant.Mode
    }
    @State private var pending: Change?
    @State private var records: [String:StandbyGrant.Record] = [:]
    @State private var review: AutoAnswerReviewSubject?
    @State private var confirmingReview = false
    @State private var grantNotice = ""
    @State private var selected = Set<String>()

    @ViewBuilder private var multiStandby: some View {
        if !call.waitingIDs.isEmpty {
            HStack {
                Text(call.status)
                Spacer()
                Button("停止待机") { call.stop("已停止待机") }
                    .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette))
            }
        } else if selectedPhone == nil && selected.count > 1 && call.available {
            Button("为选中的 \(selected.count) 台手机开启待机") {
                guard !callActive, selectedPhone == nil else { return }
                standbyError = ""
                call.witnessStandby()
                grantNotice = call.startSelected(selected.sorted(), pairing: pairing) ? "" : call.message
            }
            .buttonStyle(StudioPrimaryButtonStyle(palette: palette, fullWidth: false))
            .disabled(call.paused || callActive || review != nil || Call.pairedCallUnavailable != nil)
        }
    }

    private func refreshGrants() {
        guard !pairing.busy else { return }
        records = [:]
        review = nil
        do {
            for peer in pairing.peers {
                let (grant, pair) = try pairing.screenGrant(for: peer.id)
                if call.available { review = try grant.reviewSubject() }
                records[peer.id] = try grant.preference(pair)
            }
        } catch { grantNotice = "无法核对设备授权，请检查可信记录" }
    }

    private func save(_ change: Change) {
        defer { pending = nil; refreshGrants() }
        do {
            let (grant, pair) = try pairing.screenGrant(for: change.peer.id)
            guard call.available, pair == change.pair else { throw StandbyGrant.Failure.changed }
            try grant.configure(pair, mode: change.mode, confirmed: true)
            grantNotice = ""
        } catch { grantNotice = "授权未确认保存，请先检查配对和待机状态" }
    }

    private func grantControls(_ peer: PairingController.Peer) -> some View {
        HStack {
            if selectedPhone == peer.id {
                Menu("接听方式") {
                    ForEach(StandbyGrant.Mode.allCases, id: \.self) { mode in
                        Button(mode.title) {
                            do {
                                let (_, pair) = try pairing.screenGrant(for: peer.id)
                                let change = Change(peer: peer, pair: pair, mode: mode)
                                if mode == .manual { save(change) } else { pending = change }
                            } catch { grantNotice = "设备记录已变更，请刷新" }
                        }
                        .disabled(mode != .manual && Call.pairedCallUnavailable != nil)
                    }
                }
                .fixedSize()
                .disabled(callActive || review != nil)
            }
            if let item = records[peer.id] {
                TimelineView(.periodic(from: .now, by: 1)) { clock in
                    if let end = item.expiry {
                        if clock.date >= end || clock.date < item.issued {
                            Text("已过期 · 手动接听")
                        } else {
                            Text(item.mode == .once ? "自动接听 · 剩余 1 次" : "自动接听 · 不限次数")
                            Text("至 \(end.formatted(date: .abbreviated, time: .standard))")
                        }
                    } else {
                        Text("长期无人值守 · 仅主屏幕")
                    }
                }
            } else {
                Text("每次手动接听")
            }
        }
        .font(.caption)
        .foregroundStyle(palette.textSecondary)
    }
    @ObservedObject var pairing: PairingController
    @ObservedObject var call: Call
    @Binding var standbyError: String
    let palette: StudioPalette
    let onStandby: (PairingController.Peer) -> Void
    private var callActive: Bool { !call.available || pairing.busy }
    let onRefresh: () -> Void
    let selectedPhone: String?
    let onSelectPhone: (String) -> Void
    let onRequestRevoke: (PairingController.Peer) -> Void
    let onRevokeAll: () -> Void
    @State private var revokeAll = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if selectedPhone == nil && !pairing.peers.isEmpty {
                    HStack {
                        Label("手机 · \(pairing.peers.count)", systemImage: "iphone").font(.headline)
                        Spacer()
                        Button("刷新", action: onRefresh)
                        Menu {
                            Button("撤销全部可信手机", role: .destructive) { revokeAll = true }
                                .disabled(pairing.busy)
                        } label: {
                            Image(systemName: "ellipsis.circle")
                        }.fixedSize().accessibilityLabel("设备管理")
                    }
                    .alert("撤销全部可信手机？", isPresented: $revokeAll) {
                        Button("全部撤销", role: .destructive, action: onRevokeAll)
                        Button("取消", role: .cancel) {}
                    } message: {
                        Text("将结束当前通话或待机，撤销所有手机的配对和自动接听，停用关联任务。")
                    }
                }
                if !pairing.status.isEmpty {
                    let unsaved = PairingFormat.isUnsavedRevocation(pairing.status)
                    StudioStatusBanner(
                        message: pairing.status,
                        tone: PairingFormat.classifyTone(pairing.status),
                        palette: palette,
                        actionTitle: unsaved ? "重试补写" : nil,
                        action: unsaved ? onRefresh : nil
                    )
                }

                if pairing.canCleanOrphanRoutes {
                    Button("重试清理失效路由") { pairing.cleanOrphanRoutes() }
                }
                if review != nil {
                    StudioStatusBanner(message: "待机记录未关闭。请先检查其他实例并逐台复核设备和授权。",
                        tone: .warn, palette: palette, actionTitle: "复核并重置", action: { confirmingReview = true })
                }
                multiStandby
                if !grantNotice.isEmpty {
                    StudioStatusBanner(message: grantNotice, tone: .warn, palette: palette)
                }
                if call.paused {
                    StudioStatusBanner(message: "已暂停接收所有来电", tone: .warn, palette: palette,
                        actionTitle: "恢复接收", action: { call.setPaused(false) })
                } else if !standbyError.isEmpty {
                    StudioStatusBanner(message: standbyError, tone: .warn, palette: palette)
                } else if call.diagnostics.kind == .paired && call.waitingIDs.isEmpty {
                    StudioStatusBanner(
                        message: call.releasing ? "正在结束连接并下线…" : call.status,
                        tone: call.offlineUnconfirmed ? .warn : PairingFormat.classifyTone(call.message),
                        palette: palette
                    )
                }
                if !pairing.peers.isEmpty, let unavailable = Call.pairedCallUnavailable {
                    StudioStatusBanner(message: unavailable, tone: .neutral, palette: palette)
                }

                if pairing.peers.isEmpty {
                    VStack(spacing: 14) {
                        Image(systemName: "desktopcomputer.and.iphone")
                            .font(.system(size: 44, weight: .light)).foregroundStyle(.blue)
                        Text("连接你的手机").font(.title2.bold())
                        Text("经常使用的手机，点右上角「添加手机」配对。\n只想试一次，点「临时连接」直接扫码。")
                            .multilineTextAlignment(.center)
                            .foregroundStyle(palette.textSecondary)
                        Button("刷新设备", action: onRefresh)
                    }
                    .padding(28)
                    .frame(maxWidth: .infinity, minHeight: 260)
                    .background(LinearGradient(colors: [Color.blue.opacity(0.11), palette.bgSurface],
                        startPoint: .topLeading, endPoint: .bottomTrailing), in: RoundedRectangle(cornerRadius: 14))
                } else {
                    VStack(spacing: 12) {
                        ForEach(pairing.peers.filter { selectedPhone == nil || selectedPhone == $0.id }) { peer in
                            StudioCard(palette: palette) {
                                HStack(alignment: .center, spacing: 12) {
                                    ZStack {
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .fill(palette.accentSoft)
                                            .frame(width: 40, height: 40)
                                        Image(systemName: "iphone")
                                            .font(.title3)
                                            .foregroundStyle(palette.accentPrimary)
                                    }
                                    VStack(alignment: .leading, spacing: 4) {
                                        HStack(spacing: 8) {
                                            Text(peer.name)
                                                .font(.headline)
                                                .foregroundStyle(palette.textPrimary)
                                            StudioBadge(text: "已记住", tone: .accent, palette: palette)
                                        }
                                        HStack(spacing: 10) {
                                            Text(peer.lastConnected).font(.caption)
                                            Text(PairingFormat.shortFingerprint(peer.id))
                                                .font(.caption.monospaced())
                                                .monospacedDigit()
                                                .foregroundStyle(palette.textMuted)
                                        }
                                    }
                                    Spacer()
                                    if selectedPhone == nil {
                                        Button { onSelectPhone(peer.id) } label: {
                                            Label("设备详情", systemImage: "chevron.right")
                                        }.buttonStyle(.borderless)
                                    } else {
                                        if call.available { PeerRename(pairing: pairing, peer: peer) }
                                        Button("撤销", role: .destructive) { onRequestRevoke(peer) }
                                            .disabled(pairing.busy)
                                            .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette))
                                    }
                                }
                                if call.available {
                                    Button("开启待机") { onStandby(peer) }
                                        .buttonStyle(StudioPrimaryButtonStyle(palette: palette, fullWidth: false))
                                        .disabled(callActive || call.paused || Call.pairedCallUnavailable != nil)
                                }
                                if selectedPhone == nil && pairing.peers.count > 1 && call.available {
                                    Toggle("选入多设备待机", isOn: Binding(
                                        get: { selected.contains(peer.id) },
                                        set: { yes in
                                            if yes { selected.insert(peer.id) } else { selected.remove(peer.id) }
                                        }))
                                        .disabled(pairing.busy || Call.pairedCallUnavailable != nil ||
                                                  (selected.count >= 12 && !selected.contains(peer.id)))
                                }
                                if call.available { grantControls(peer) }
                                if selectedPhone == peer.id && (call.available || call.pairedPeerID == peer.id) {
                                    MacVoiceControls(call: call, scope: pairing.toolScope(peer.id), trusted: true)
                                }
                                if selectedPhone == peer.id && call.pairedPeerID == peer.id && call.phase != .idle {
                                    if call.phase == .ringing {
                                        HStack(spacing: 10) {
                                            Button(call.answerTitle) { call.accept() }
                                                .buttonStyle(StudioPrimaryButtonStyle(palette: palette))
                                            Button("选择窗口接听") { call.chooseWindow() }
                                                .buttonStyle(StudioTonalButtonStyle(palette: palette))
                                            Button("拒绝") { call.stop("已拒接") }
                                                .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette))
                                        }
                                    } else if call.phase == .sharing {
                                        MacInCallTools(palette: palette) { call.stop("已挂断") }
                                    } else {
                                        Button("停止待机") {
                                            call.stop("已停止待机")
                                        }
                                        .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette))
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .padding(24)
        }
        .background(palette.bgCanvas)
        .onAppear { refreshGrants() }
        .onChange(of: pairing.peers) { before, after in
            // A rename or a successful frame does not change the trusted identity.
            selected = selected.filter { id in
                guard let prior = before.first(where: { $0.id == id }) else { return false }
                return after.contains { $0.id == id && $0.pairedAtMs == prior.pairedAtMs }
            }
            refreshGrants()
        }
        .onChange(of: pairing.busy) { _, _ in refreshGrants() }
        .onChange(of: call.phase) { _, _ in refreshGrants() }
        .onChange(of: call.releasing) { _, _ in refreshGrants() }
        .alert("确认自动接听并共享主屏幕？", isPresented: Binding(
            get: { pending != nil }, set: { if !$0 { pending = nil } }), presenting: pending
        ) { change in
            Button("确认授权") { save(change) }
            Button("取消", role: .cancel) { pending = nil }
        } message: { change in
            Text("「\(change.peer.name)」· \(PairingFormat.shortFingerprint(change.peer.id))\n\(change.mode.title)。来电时将自动共享整个主屏幕。手机语音与 Skydive 按该设备的独立授权执行。\n" +
                (change.mode == .longTerm ? "此授权在正常重启后仍有效，直到改回手动或撤销设备。" : "到期或退出应用后恢复手动接听。"))
        }
        .alert("已复核全部可信手机和授权？", isPresented: $confirmingReview, presenting: review) { subject in
            Button("已复核，全部改为手动", role: .destructive) {
                do {
                    guard call.available, let peer = pairing.peers.first else { throw StandbyGrant.Failure.changed }
                    let (grant, _) = try pairing.screenGrant(for: peer.id)
                    try grant.resetAfterReview(.init(subject: subject, devicesReverified: true, authorizationsReverified: true))
                    grantNotice = ""
                } catch { grantNotice = "无法重置，请检查其他待机实例和可信记录" }
                refreshGrants()
            }
            Button("取消", role: .cancel) {}
        } message: { _ in
            Text("清除所有手机的自动接听授权，保留设备配对。请确认已逐台核对，并撤销不再信任的设备。")
        }
    }
}

private struct MacListeningAddress: View {
    @Binding var address: String
    let addresses: [LocalAddress]
    let automatic: LocalAddress?
    let port: Int
    let palette: StudioPalette
    let refresh: () -> Void

    private var summary: String {
        if !address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return "已手动指定地址" }
        return automatic == nil ? "未找到局域网地址，请刷新或手动选择" : "自动选择局域网地址"
    }

    var body: some View {
        DisclosureGroup(summary) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Menu("选择本机地址") {
                        Button("自动选择") { address = ""; refresh() }
                        ForEach(addresses) { item in
                            Button(item.label) { address = item.address }
                        }
                    }
                    Button("刷新地址", action: refresh)
                        .buttonStyle(StudioTonalButtonStyle(palette: palette))
                }
                StudioFieldBox(label: "本机监听地址（TCP \(port)）", palette: palette) {
                    TextField(automatic?.label ?? "本机 IPv4 或 IPv6 地址", text: $address)
                }
                Text("清空后自动选择。跨网直连可手动指定可达的 IPv4 或 IPv6 地址。")
                    .font(.caption).foregroundStyle(palette.textSecondary)
            }
        }
    }
}

struct MacPairingView: View {
    @ObservedObject var pairing: PairingController
    @Binding var address: String
    @Binding var peerName: String
    @Binding var repair: PairingController.Peer?
    let addresses: [LocalAddress]
    let automaticAddress: LocalAddress?
    let activePairName: String
    let pairingStartedAt: Date?
    let copiedFeedback: Bool
    let callActive: Bool
    let palette: StudioPalette
    let onRefreshAddresses: () -> Void
    let onStartListen: () -> Void
    let onCopyInvitation: () -> Void
    let onConfirm: () -> Void
    let onCancel: () -> Void
    let onGoTemp: () -> Void
    let onRetryFlush: () -> Void

    private var trimmedName: String {
        peerName.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var trimmedAddress: String {
        address.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var nameValid: Bool {
        trimmedName.isEmpty || TrustedPeerRules.isValidName(trimmedName)
    }

    private var isListeningReady: Bool {
        PairingFormat.isListeningReady(
            busy: pairing.busy,
            invitation: pairing.invitation,
            code: pairing.code,
            status: pairing.status
        )
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("添加可信手机")
                        .font(.title2.weight(.bold))
                        .foregroundStyle(palette.textPrimary)
                    Text("扫码后，请在两分钟内核对两端的六位安全码并确认保存。")
                        .font(.subheadline)
                        .foregroundStyle(palette.textSecondary)
                }

                if callActive {
                    StudioCard(palette: palette) {
                        StudioBadge(text: "正在进行临时连接", tone: .warn, palette: palette)
                        Text("当前存在进行中的临时通话（VC1），请先结束连接再发起配对。")
                            .font(.subheadline)
                            .foregroundStyle(palette.textSecondary)
                        Button("前往临时连接", action: onGoTemp)
                            .buttonStyle(StudioTonalButtonStyle(palette: palette))
                    }
                } else if !pairing.busy {
                    if !pairing.status.isEmpty {
                        let unsaved = PairingFormat.isUnsavedRevocation(pairing.status)
                        StudioStatusBanner(
                            message: pairing.status,
                            tone: PairingFormat.classifyTone(pairing.status),
                            palette: palette,
                            actionTitle: unsaved ? "重试补写" : nil,
                            action: unsaved ? onRetryFlush : nil
                        )
                    }

                    StudioCard(palette: palette) {
                        RepairPicker(pairing: pairing, selection: $repair, name: $peerName)
                        StudioFieldBox(label: "手机备注名称（最多 \(TrustedPeerRules.maxNameLength) 字）", palette: palette) {
                            TextField("例如：我的手机", text: $peerName)
                        }
                        if !nameValid {
                            Text("备注不能包含换行或控制字符，且不超过 \(TrustedPeerRules.maxNameLength) 字。")
                                .font(.caption)
                                .foregroundStyle(palette.semanticWarn)
                        }

                        MacListeningAddress(address: $address, addresses: addresses,
                            automatic: automaticAddress, port: 18945, palette: palette, refresh: onRefreshAddresses)

                        Button("生成配对二维码", action: onStartListen)
                            .buttonStyle(StudioPrimaryButtonStyle(palette: palette))
                            .disabled((trimmedAddress.isEmpty && automaticAddress == nil) || !nameValid)
                            .padding(.top, 4)
                    }
                } else {
                    StudioCard(palette: palette) {
                        if !pairing.code.isEmpty {
                            HStack {
                                StudioBadge(text: "核对六位安全码", tone: .accent, palette: palette)
                                Spacer()
                                TimelineView(.periodic(from: .now, by: 1.0)) { context in
                                    Text("剩余 \(PairingFormat.formatCountdown(since: pairingStartedAt, now: context.date))")
                                        .font(.caption.monospaced())
                                        .monospacedDigit()
                                        .foregroundStyle(palette.textSecondary)
                                }
                            }
                            Text(pairing.status)
                                .font(.headline)
                                .foregroundStyle(palette.textPrimary)

                            StudioVerificationCodeCard(
                                code: pairing.code,
                                peerNote: activePairName,
                                counterpartName: "手机",
                                palette: palette
                            )

                            HStack(spacing: 10) {
                                Button("号码一致，保存为可信设备", action: onConfirm)
                                    .buttonStyle(StudioPrimaryButtonStyle(palette: palette))
                                Button("不一致 · 取消配对", action: onCancel)
                                    .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette))
                            }
                        } else if isListeningReady {
                            HStack {
                                StudioBadge(text: "等待手机扫码", tone: .accent, palette: palette)
                                Spacer()
                                TimelineView(.periodic(from: .now, by: 1.0)) { context in
                                    Text("剩余 \(PairingFormat.formatCountdown(since: pairingStartedAt, now: context.date))")
                                        .font(.caption.monospaced())
                                        .monospacedDigit()
                                        .foregroundStyle(palette.textSecondary)
                                }
                            }
                            Text(pairing.status)
                                .font(.headline)
                                .foregroundStyle(palette.textPrimary)

                            HStack(alignment: .top, spacing: 20) {
                                StudioQRCodeCard(
                                    text: pairing.invitation,
                                    accessibilityLabel: "本次配对二维码",
                                    palette: palette
                                )
                                VStack(alignment: .leading, spacing: 12) {
                                    Text("手机导入方式")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(palette.textPrimary)
                                    Text("1. 手机在「配对电脑」页扫码、从相册导入或粘贴 VCP2 邀请。\n2. 核对邀请和备注后点击「开始配对」。\n3. 两端核对六位安全码一致后再分别确认保存。")
                                        .font(.caption)
                                        .foregroundStyle(palette.textSecondary)
                                        .fixedSize(horizontal: false, vertical: true)

                                    Button(action: onCopyInvitation) {
                                        Label(
                                            copiedFeedback ? "已复制配对邀请" : "复制配对邀请",
                                            systemImage: copiedFeedback ? "checkmark" : "doc.on.doc"
                                        )
                                    }
                                    .buttonStyle(StudioPrimaryButtonStyle(palette: palette, fullWidth: false))

                                    Text("取消、进入核对、超时或锁屏时，若剪贴板仍为本次复制内容将自动清除。")
                                        .font(.caption2)
                                        .foregroundStyle(palette.textMuted)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }

                            Button("取消配对", action: onCancel)
                                .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette))
                        } else {
                            let awaitingPeer = PairingFormat.isAwaitingPeerStatus(pairing.status)
                            let cancelling = PairingFormat.isCancellingStatus(pairing.status)
                            StudioBadge(
                                text: cancelling ? "正在取消" : (awaitingPeer ? "等待手机确认" : "正在准备配对"),
                                tone: cancelling ? .warn : .neutral,
                                palette: palette
                            )
                            HStack(spacing: 12) {
                                ProgressView()
                                    .controlSize(.small)
                                Text(pairing.status.isEmpty ? "正在准备配对…" : pairing.status)
                                    .font(.headline)
                                    .foregroundStyle(palette.textPrimary)
                            }
                            if awaitingPeer {
                                Text("本机已确认，只有对方手机也点击确认后才会保存到可信设备列表。")
                                    .font(.caption)
                                    .foregroundStyle(palette.textSecondary)
                            }
                            Button("取消配对", action: onCancel)
                                .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette))
                                .disabled(cancelling)
                        }
                    }
                }
            }
            .padding(24)
        }
        .background(palette.bgCanvas)
    }
}

struct MacTempCallView: View {
    @ObservedObject var call: Call
    @Binding var address: String
    let addresses: [LocalAddress]
    let automaticAddress: LocalAddress?
    let pairingBusy: Bool
    let copiedFeedback: Bool
    let palette: StudioPalette
    let onRefreshAddresses: () -> Void
    let onStartHost: () -> Void
    let onCopyInvitation: () -> Void
    let onAccept: () -> Void
    let onStop: () -> Void
    let onGoTrusted: () -> Void
    let onGoPair: () -> Void

    private var trimmedAddress: String {
        address.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if call.phase == .idle {
                    Text("只连接一次，不保存手机。接听时可选显示器或指定窗口。")
                        .foregroundStyle(palette.textSecondary)
                }

                if call.diagnostics.kind == .paired && !call.available {
                    StudioStatusBanner(message: "当前正在处理可信手机的连接", tone: .neutral,
                                       palette: palette, actionTitle: "前往可信手机", action: onGoTrusted)
                } else if pairingBusy {
                    StudioCard(palette: palette) {
                        StudioBadge(text: "正在进行设备配对", tone: .warn, palette: palette)
                        Text("当前正在进行 VCP2 配对，请先完成或取消配对后再创建临时邀请。")
                            .font(.subheadline)
                            .foregroundStyle(palette.textSecondary)
                        Button("前往配对", action: onGoPair)
                            .buttonStyle(StudioTonalButtonStyle(palette: palette))
                    }
                } else if call.phase == .idle {
                    if call.paused {
                        StudioStatusBanner(message: "已暂停接收所有来电", tone: .warn, palette: palette,
                                           actionTitle: "恢复接收", action: { call.setPaused(false) })
                    } else if call.diagnostics.kind != .paired && !call.message.isEmpty && call.message != "尚未连接" {
                        StudioStatusBanner(
                            message: call.message,
                            tone: PairingFormat.classifyTone(call.message),
                            palette: palette
                        )
                    }

                    StudioCard(palette: palette) {
                        MacListeningAddress(address: $address, addresses: addresses,
                            automatic: automaticAddress, port: 18944, palette: palette, refresh: onRefreshAddresses)

                        Button("生成临时二维码", action: onStartHost)
                            .buttonStyle(StudioPrimaryButtonStyle(palette: palette))
                            .disabled(call.paused || !call.available || (trimmedAddress.isEmpty && automaticAddress == nil))
                    }
                } else {
                    StudioCard(palette: palette) {
                        if call.phase != .sharing {
                            Text(call.status).font(.headline).foregroundStyle(palette.textPrimary)
                        }

                        if !call.invitation.isEmpty {
                            HStack(alignment: .top, spacing: 20) {
                                StudioQRCodeCard(
                                    text: call.invitation,
                                    accessibilityLabel: "本次临时邀请二维码",
                                    palette: palette
                                )
                                VStack(alignment: .leading, spacing: 12) {
                                    Text("仅通过可信渠道发给自己的手机。接听前请清理敏感窗口。")
                                        .font(.caption)
                                        .foregroundStyle(palette.textSecondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                    Button(action: onCopyInvitation) {
                                        Label(
                                            copiedFeedback ? "已复制一次性邀请" : "复制一次性邀请",
                                            systemImage: copiedFeedback ? "checkmark" : "doc.on.doc"
                                        )
                                    }
                                    .buttonStyle(StudioPrimaryButtonStyle(palette: palette, fullWidth: false))
                                    Text("邀请失效、连接建立或结束时，若剪贴板仍为本次复制内容将自动清除。")
                                        .font(.caption2)
                                        .foregroundStyle(palette.textMuted)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }

                        if call.phase == .ringing {
                            MacVoiceControls(call: call, scope: nil, trusted: false)
                            StudioStatusBanner(
                                message: "陌生设备通过临时邀请请求查看屏幕。确认接听前不会开始录屏。",
                                tone: .warn,
                                palette: palette
                            )
                            HStack(spacing: 10) {
                                Button(call.answerTitle, action: onAccept)
                                    .buttonStyle(StudioPrimaryButtonStyle(palette: palette))
                                Button("选择窗口接听") { call.chooseWindow() }
                                    .buttonStyle(StudioTonalButtonStyle(palette: palette))
                                Button("拒绝", action: onStop)
                                    .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette))
                            }
                        } else {
                            if call.phase == .sharing {
                                MacVoiceControls(call: call, scope: nil, trusted: false)
                                Text("无键鼠控制。锁屏、休眠或权限变更时将立即停止共享。")
                                    .font(.caption)
                                    .foregroundStyle(palette.textSecondary)
                            }
                            if call.phase == .sharing {
                                MacInCallTools(palette: palette, stop: onStop)
                            }
                        }
                    }
                }
            }
            .padding(24)
        }
        .background(palette.bgCanvas)
    }
}

#endif

// MARK: - iOS 视图

#if os(iOS)

enum IOSTab: String, CaseIterable, Identifiable {
    case home
    case pair
    case temp

    var id: String { rawValue }
}

struct IOSHomeTabView: View {
    @ObservedObject var pairing: PairingController
    let canCall: Bool
    let onCall: (PairingController.Peer) -> Void
    let palette: StudioPalette
    let onGoPair: () -> Void
    let onGoTemp: () -> Void
    let onRequestForget: (PairingController.Peer) -> Void
    let onForgetAll: () -> Void
    @State private var forgetAll = false
    @State private var refreshID = UUID()
    @State private var results = [PairingController.Peer: PeerReachability]()
    private var peers: [PairingController.Peer] { pairing.peers }
    private struct Query: Equatable {
        let peers: [PairingController.Peer]
        let refresh: UUID
    }
    private var query: Query { Query(peers: canCall && pairing.toolRecordsReady ? peers : [], refresh: refreshID) }

    private func lookup(_ request: Query) async {
        results.removeAll()
        guard case .endpoint = PairingController.configuredEndpoint(PairingController.packagedEndpoint()) else { return }
        // Serial, cancellable, one lookup per visible device. No polling loop.
        for peer in request.peers.sorted(by: { ($0.lastConnectedAtMs ?? 0) > ($1.lastConnectedAtMs ?? 0) }) {
            guard !Task.isCancelled, let dep = pairing.callDependencies(for: peer.id) else { return }
            let result = await PeerReachability.query(peer, dependencies: dep)
            guard !Task.isCancelled, request == query else { return }
            results[peer] = result
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if peers.isEmpty {
                StudioCard(palette: palette) {
                    if pairing.canCleanOrphanRoutes {
                        Text(pairing.status)
                        Button("重试清理失效路由") { pairing.cleanOrphanRoutes() }
                    }
                    StudioBadge(text: "尚未配对电脑", tone: .neutral, palette: palette)
                    Text("添加你的第一台 Mac")
                        .font(.title3.weight(.bold))
                        .foregroundStyle(palette.textPrimary)
                    Text("在 Mac 端发起「添加可信手机」后，通过扫码、相册或粘贴 VCP2 邀请完成双向六位码核对。配对完成后默认每次手动接听。")
                        .font(.subheadline)
                        .foregroundStyle(palette.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("配对我的电脑（VCP2）", action: onGoPair)
                        .buttonStyle(StudioPrimaryButtonStyle(palette: palette))
                        .padding(.top, 4)
                    Button("临时一次性连接（VC1）", action: onGoTemp)
                        .buttonStyle(StudioTonalButtonStyle(palette: palette, fullWidth: true))
                }
            } else {
                HStack {
                    Button("刷新状态") { pairing.refresh(); refreshID = UUID() }
                    Spacer()
                    Button("全部忘记", role: .destructive) { forgetAll = true }
                        .alert("忘记所有电脑？", isPresented: $forgetAll) {
                            Button("全部忘记", role: .destructive, action: onForgetAll)
                            Button("取消", role: .cancel) {}
                        } message: { Text("将移除本机所有电脑配对和收件箱，重新连接需双方重新配对。") }
                }.disabled(!canCall)
                if peers.count == 1, let hero = peers.first {
                    peerCard(hero, isHero: true)
                } else {
                    Text("已配对的可信电脑（\(peers.count)）")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(palette.textSecondary)
                        .padding(.horizontal, 4)
                    ForEach(peers) { peer in
                        peerCard(peer, isHero: false)
                    }
                }

                HStack(spacing: 10) {
                    Button("配对另一台电脑", action: onGoPair)
                        .buttonStyle(StudioTonalButtonStyle(palette: palette, fullWidth: true))
                    Button("临时连接（VC1）", action: onGoTemp)
                        .buttonStyle(StudioTonalButtonStyle(palette: palette, fullWidth: true))
                }
                .padding(.top, 2)
            }
        }
        .task(id: query) { await lookup(query) }
    }

    @ViewBuilder
    private func peerCard(_ peer: PairingController.Peer, isHero: Bool) -> some View {
        StudioCard(palette: palette) {
            HStack(alignment: .center) {
                StudioBadge(text: "已记住 · 默认手动接听", tone: .accent, palette: palette)
                Spacer()
                Text(PairingFormat.shortFingerprint(peer.id))
                    .font(.caption.monospaced())
                    .monospacedDigit()
                    .foregroundStyle(palette.textMuted)
            }

            Text(peer.name)
                .font(isHero ? .title2.weight(.bold) : .headline)
                .foregroundStyle(palette.textPrimary)

            HStack {
                Text(peer.lastConnected).font(.caption).foregroundStyle(palette.textSecondary)
                Spacer()
                PeerRename(pairing: pairing, peer: peer).disabled(!canCall)
            }
            if let result = results[peer] {
                TimelineView(.periodic(from: .now, by: 1)) { clock in
                    Text(result.message(at: clock.date)).font(.caption).foregroundStyle(palette.textSecondary)
                }
            } else if Call.pairedCallUnavailable == nil {
                Text(pairing.toolRecordsReady ? "正在查询登记状态…" : "本机配对记录暂不可用")
                    .font(.caption).foregroundStyle(palette.textSecondary)
            }
            if let unavailable = Call.pairedCallUnavailable {
                Text(unavailable).font(.caption).foregroundStyle(palette.textSecondary)
            }

            HStack(spacing: 10) {
                Button("呼叫 Mac") { onCall(peer) }
                    .buttonStyle(StudioPrimaryButtonStyle(palette: palette))
                    .accessibilityLabel("呼叫 " + peer.name)
                    .disabled(!canCall || !pairing.toolRecordsReady || Call.pairedCallUnavailable != nil)
                Button("忘记") { onRequestForget(peer) }
                    .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette))
                    .disabled(!canCall)
            }
            .padding(.top, 2)
        }
    }
}

struct IOSPairingTabView: View {
    @ObservedObject var pairing: PairingController
    @Binding var pairName: String
    @Binding var pairInvite: String
    @Binding var repair: PairingController.Peer?
    let onScan: () -> Void
    @Binding var pickedPhoto: PhotosPickerItem?
    let activePairName: String
    let decoding: Bool
    let canInteract: Bool
    let palette: StudioPalette
    let onPaste: () -> Void
    let onSwitchToTemp: () -> Void
    let onStartPairing: () -> Void
    let onConfirm: () -> Void
    let onCancel: () -> Void

    private var trimmedInvite: String {
        pairInvite.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var trimmedName: String {
        pairName.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var hasVC1Mismatch: Bool {
        trimmedInvite.hasPrefix("VC1|")
    }

    private var nameValid: Bool {
        trimmedName.isEmpty || TrustedPeerRules.isValidName(trimmedName)
    }

    var body: some View {
        if pairing.busy {
            StudioCard(palette: palette) {
                if !pairing.code.isEmpty {
                    StudioBadge(text: "核对六位安全码", tone: .accent, palette: palette)
                    Text(pairing.status)
                        .font(.headline)
                        .foregroundStyle(palette.textPrimary)

                    StudioVerificationCodeCard(
                        code: pairing.code,
                        peerNote: activePairName,
                        counterpartName: "Mac",
                        palette: palette
                    )

                    Button("号码一致，保存设备", action: onConfirm)
                        .buttonStyle(StudioPrimaryButtonStyle(palette: palette))
                    Button("不一致 · 取消配对", action: onCancel)
                        .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette, fullWidth: true))
                } else {
                    let awaitingPeer = PairingFormat.isAwaitingPeerStatus(pairing.status)
                    let cancelling = PairingFormat.isCancellingStatus(pairing.status)
                    StudioBadge(
                        text: cancelling ? "正在取消" : (awaitingPeer ? "等待电脑确认" : "正在连接电脑"),
                        tone: cancelling ? .warn : .neutral,
                        palette: palette
                    )
                    Text(pairing.status.isEmpty ? "正在连接电脑…" : pairing.status)
                        .font(.headline)
                        .foregroundStyle(palette.textPrimary)
                    HStack {
                        Spacer()
                        ProgressView()
                            .tint(palette.accentPrimary)
                            .padding(.vertical, 8)
                        Spacer()
                    }
                    Button("取消配对", action: onCancel)
                        .buttonStyle(StudioDangerOutlineButtonStyle(palette: palette, fullWidth: true))
                        .disabled(cancelling)
                }
            }
        } else {
            StudioCard(palette: palette) {
                Text("添加可信电脑（VCP2）")
                    .font(.headline)
                    .foregroundStyle(palette.textPrimary)
                Text("仅接受 Mac 的 VCP2 配对邀请。导入后不会自动连接，需核对六位安全码并手动确认后保存。")
                    .font(.caption)
                    .foregroundStyle(palette.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)

                RepairPicker(pairing: pairing, selection: $repair, name: $pairName)
                StudioFieldBox(label: "电脑备注", palette: palette) {
                    TextField("例如：我的 Mac", text: $pairName)
                }
                if !nameValid {
                    Text("备注不能包含换行或控制字符，且不超过 \(TrustedPeerRules.maxNameLength) 字。")
                        .font(.caption)
                        .foregroundStyle(palette.semanticWarn)
                }

                StudioFieldBox(label: "配对邀请（VCP2）", palette: palette) {
                    SecureField("粘贴或从相册导入 VCP2 邀请", text: $pairInvite)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                if hasVC1Mismatch {
                    StudioMismatchCallout(
                        message: "检测到一次性临时邀请（VC1），配对流程不会使用它。",
                        actionLabel: "切至临时连接",
                        palette: palette,
                        action: onSwitchToTemp
                    )
                }

                Button("扫码导入", action: onScan)
                    .buttonStyle(StudioTonalButtonStyle(palette: palette, fullWidth: true)).disabled(!canInteract)
                HStack(spacing: 10) {
                    PhotosPicker(selection: $pickedPhoto, matching: .images) {
                        Label(decoding ? "正在识别…" : "从相册导入", systemImage: "photo.on.rectangle")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(palette.textPrimary)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 10)
                            .frame(maxWidth: .infinity)
                            .background(
                                RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                                    .fill(palette.bgSurfaceAlt)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                                    .stroke(palette.borderDefault, lineWidth: 1)
                            )
                    }
                    .disabled(!canInteract)
                    .opacity(canInteract ? 1.0 : 0.45)

                    Button(action: onPaste) {
                        Label("粘贴邀请", systemImage: "doc.on.clipboard")
                    }
                    .buttonStyle(StudioTonalButtonStyle(palette: palette, fullWidth: true))
                    .disabled(!canInteract)
                }

                Text("邀请含一次性密钥，请勿分享。相册导入后建议删除截图。")
                    .font(.caption2)
                    .foregroundStyle(palette.textMuted)

                Button("开始配对", action: onStartPairing)
                    .buttonStyle(StudioPrimaryButtonStyle(palette: palette))
                    .disabled(!canInteract || trimmedInvite.isEmpty || hasVC1Mismatch || !nameValid)
            }
        }
    }
}

struct IOSTempCallTabView: View {
    @Binding var tempInvite: String
    let onScan: () -> Void
    @Binding var pickedPhoto: PhotosPickerItem?
    let decoding: Bool
    let canInteract: Bool
    let palette: StudioPalette
    let onPaste: () -> Void
    let onSwitchToPair: () -> Void
    let onStartTempCall: () -> Void

    private var trimmedInvite: String {
        tempInvite.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var hasVCP2Mismatch: Bool {
        trimmedInvite.hasPrefix("VCP2|")
    }

    var body: some View {
        StudioCard(palette: palette) {
            Text("临时一次性连接（VC1）")
                .font(.headline)
                .foregroundStyle(palette.textPrimary)
            Text("仅本次手动直连查看 Mac 屏幕，不记住设备，也不会创建本机配对身份。")
                .font(.caption)
                .foregroundStyle(palette.textSecondary)
                .fixedSize(horizontal: false, vertical: true)

            StudioFieldBox(label: "一次性通话邀请（VC1）", palette: palette) {
                SecureField("粘贴或从相册导入 VC1 邀请", text: $tempInvite)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }

            if hasVCP2Mismatch {
                StudioMismatchCallout(
                    message: "检测到长期配对邀请（VCP2），临时连接不会使用它。",
                    actionLabel: "切至配对电脑",
                    palette: palette,
                    action: onSwitchToPair
                )
            }

            Button("扫码导入", action: onScan)
                .buttonStyle(StudioTonalButtonStyle(palette: palette, fullWidth: true)).disabled(!canInteract)
            HStack(spacing: 10) {
                PhotosPicker(selection: $pickedPhoto, matching: .images) {
                    Label(decoding ? "正在识别…" : "从相册导入", systemImage: "photo.on.rectangle")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(palette.textPrimary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 10)
                        .frame(maxWidth: .infinity)
                        .background(
                            RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                                .fill(palette.bgSurfaceAlt)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: controlCornerRadius, style: .continuous)
                                .stroke(palette.borderDefault, lineWidth: 1)
                        )
                }
                .disabled(!canInteract)
                .opacity(canInteract ? 1.0 : 0.45)

                Button(action: onPaste) {
                    Label("粘贴邀请", systemImage: "doc.on.clipboard")
                }
                .buttonStyle(StudioTonalButtonStyle(palette: palette, fullWidth: true))
                .disabled(!canInteract)
            }

            Text("邀请含密钥，请勿分享。导入后请删除照片。")
                .font(.caption2)
                .foregroundStyle(palette.textMuted)

            Button("发起临时直连", action: onStartTempCall)
                .buttonStyle(StudioPrimaryButtonStyle(palette: palette))
                .disabled(!canInteract || trimmedInvite.isEmpty || hasVCP2Mismatch)
        }
    }
}

struct IOSCallStageView: View {
    @EnvironmentObject private var phone: PhoneTools
    @ObservedObject var call: Call
    let onHangup: () -> Void

    private let stagePalette = StudioPalette(.dark)
    @State private var zoomScale: CGFloat = 1.0
    @State private var lastZoomScale: CGFloat = 1.0
    @State private var panOffset: CGSize = .zero
    @State private var lastPanOffset: CGSize = .zero
    @State private var showLandscapeHUD = true

    var body: some View {
        GeometryReader { geo in
            let isLandscape = geo.size.width > geo.size.height
            ZStack {
                stagePalette.bgStageDark.ignoresSafeArea()
                if isLandscape {
                    landscapeLayout
                } else {
                    portraitLayout
                }
            }
        }
        .preferredColorScheme(.dark)
        .onChange(of: call.phase) { _, next in
            if next == .idle {
                resetZoom()
            }
        }
    }

    private var portraitLayout: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Circle()
                    .fill(stagePalette.accentPrimary)
                    .frame(width: 8, height: 8)
                Text(call.status)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(stagePalette.textPrimary)
                    .lineLimit(1)
                Spacer()
                if zoomScale > 1.05 {
                    Button("还原") { resetZoom() }
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(stagePalette.accentPrimary)
                        .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            stageCanvas
                .frame(maxWidth: .infinity, maxHeight: .infinity)

            PhoneToolBar(phone: phone, vertical: false)
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("加密直连 · Mac 共享画面")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(stagePalette.textPrimary)
                    Text("双击可放大查看")
                        .font(.caption)
                        .foregroundStyle(stagePalette.textSecondary)
                }
                Spacer()
                Button("挂断", action: onHangup)
                    .buttonStyle(StudioDangerSolidButtonStyle(palette: stagePalette))
                    .frame(minWidth: 104)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .background(stagePalette.bgSurface)
            .overlay(alignment: .top) {
                Rectangle()
                    .fill(stagePalette.borderDefault)
                    .frame(height: 1)
            }
        }
    }

    private var landscapeLayout: some View {
        HStack(spacing: 0) {
            stageCanvas
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .contentShape(Rectangle())
                .onTapGesture {
                    withAnimation(.easeInOut(duration: 0.18)) {
                        showLandscapeHUD.toggle()
                    }
                }

            if showLandscapeHUD {
                VStack(spacing: 14) {
                    Circle()
                        .fill(stagePalette.accentPrimary)
                        .frame(width: 8, height: 8)
                    Text(call.status)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(stagePalette.textPrimary)
                        .multilineTextAlignment(.center)
                        .lineLimit(3)
                    if zoomScale > 1.05 {
                        Button("还原缩放") { resetZoom() }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(stagePalette.accentPrimary)
                            .buttonStyle(.plain)
                    }
                    Spacer(minLength: 8)
                    PhoneToolBar(phone: phone, vertical: true)
                    Button("挂断", action: onHangup)
                        .buttonStyle(StudioDangerSolidButtonStyle(palette: stagePalette, fullWidth: true))
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 16)
                .frame(width: 132)
                .frame(maxHeight: .infinity)
                .background(stagePalette.bgSurface)
                .overlay(alignment: .leading) {
                    Rectangle()
                        .fill(stagePalette.borderDefault)
                        .frame(width: 1)
                }
            }
        }
    }

    @ViewBuilder
    private var stageCanvas: some View {
        ZStack {
            if let image = call.image {
                Image(uiImage: image)
                    .resizable()
                    .scaledToFit()
                    .scaleEffect(zoomScale)
                    .offset(panOffset)
                    .accessibilityLabel("Mac 共享画面")
                    .onChange(of: ObjectIdentifier(image), initial: true) { _, _ in
                        call.imageApplied(image)
                    }
                    .gesture(
                        MagnificationGesture()
                            .onChanged { value in
                                let proposed = lastZoomScale * value
                                zoomScale = min(max(proposed, 1.0), 2.5)
                            }
                            .onEnded { _ in
                                if zoomScale <= 1.04 {
                                    resetZoom()
                                } else {
                                    lastZoomScale = zoomScale
                                }
                            }
                    )
                    .simultaneousGesture(
                        DragGesture()
                            .onChanged { value in
                                guard zoomScale > 1.04 else { return }
                                panOffset = CGSize(
                                    width: lastPanOffset.width + value.translation.width,
                                    height: lastPanOffset.height + value.translation.height
                                )
                            }
                            .onEnded { _ in
                                if zoomScale > 1.04 {
                                    lastPanOffset = panOffset
                                }
                            }
                    )
                    .onTapGesture(count: 2) {
                        withAnimation(.easeInOut(duration: 0.2)) {
                            if zoomScale > 1.04 {
                                resetZoom()
                            } else {
                                zoomScale = 1.8
                                lastZoomScale = 1.8
                                panOffset = .zero
                                lastPanOffset = .zero
                            }
                        }
                    }
            } else {
                VStack(spacing: 12) {
                    ProgressView()
                        .tint(stagePalette.accentPrimary)
                    Text(call.status)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(stagePalette.textPrimary)
                        .multilineTextAlignment(.center)
                    Text("等待首帧画面解码 · 到达前不显示占位图")
                        .font(.caption)
                        .foregroundStyle(stagePalette.textMuted)
                }
                .padding(24)
            }
        }
        .clipped()
    }

    private func resetZoom() {
        zoomScale = 1.0
        lastZoomScale = 1.0
        panOffset = .zero
        lastPanOffset = .zero
    }
}

#endif
