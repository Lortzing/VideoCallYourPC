import SwiftUI

struct PeerRename: View {
    @ObservedObject var pairing: PairingController
    let peer: PairingController.Peer
    @State private var input = ""
    @State private var editing = false

    var body: some View {
        Button("改名") {
            input = peer.name
            editing = true
        }
        .disabled(!pairing.toolRecordsReady)
        .accessibilityLabel("改名 " + peer.name)
        .alert("修改设备备注", isPresented: $editing) {
            TextField("设备名称", text: $input)
            Button("保存") { pairing.rename(peer, to: input) }
                .disabled(!TrustedPeerRules.isValidName(input.trimmingCharacters(in: .whitespacesAndNewlines)))
            Button("取消", role: .cancel) {}
        } message: {
            Text("仅修改本机名称，设备指纹 " + PairingFormat.shortFingerprint(peer.id))
        }
    }
}

// Choosing a revoked peer pins the expected identity for this new handshake.
// Neither a reused name nor a matching network address authorizes a repair.
struct RepairPicker: View {
    @ObservedObject var pairing: PairingController
    @Binding var selection: PairingController.Peer?
    @Binding var name: String

    var body: some View {
        if !pairing.removed.isEmpty {
            Picker("配对方式", selection: $selection) {
                Text("添加新设备").tag(Optional<PairingController.Peer>.none)
                ForEach(pairing.removed) { peer in
                    Text("重新配对 · " + peer.name + " · " + PairingFormat.shortFingerprint(peer.id))
                        .tag(Optional(peer))
                }
            }
            .onChange(of: selection) { _, value in
                if let value { name = value.name }
            }
            if selection != nil {
                Text("仅接受所选设备原来的身份。请在另一端也移除旧记录并选择重新配对，双方重新核对号码。原有授权不会恢复。")
                    .font(.caption)
            }
        }
    }
}

#if os(macOS)
extension PairingController {
    func revokeAllPhones() {
        guard !busy else { return }
        let pending = prepareRetirements(peers)
        var guards = [StandbyGrant]()
        var needsReview = false
        for peer in peers {
            do {
                let (store, pair) = try screenGrant(for: peer.id)
                try store.beforeRevocation(pair)
                guards.append(store)
            } catch { needsReview = true }
        }
        removeAll()
        finishRetirements(pending)
        for store in guards.reversed() {
            do { try store.close() } catch { needsReview = true }
        }
        if needsReview { warnGrantReview() }
    }
}
#endif

#if os(iOS)
enum PeerReachability: Equatable {
    case answer(TrustedRendezvous.Availability)
    case unavailable, unregistered, rejected, localError

    func message(at date: Date) -> String {
        let now = Int64(date.timeIntervalSince1970 * 1000)
        switch self {
        case .answer(.online(let end)): return now < end ? "在线（可尝试呼叫）" : "登记已过期，请刷新"
        case .answer(.busy(let end)): return now < end ? "正在处理呼叫" : "状态已过期，请刷新"
        case .answer(.offline): return "未在线登记或登记已过期"
        case .unavailable: return "查询服务不可达，电脑状态未知"
        case .unregistered: return "未保存当前服务的路由，请在两端移除后重新配对"
        case .rejected: return "查询未获确认，请核对两端配对和服务配置"
        case .localError: return "本机身份或配对记录不可用，请刷新后重试"
        }
    }

    static func query(_ peer: PairingController.Peer, dependencies: PairingController.Dependencies) async -> Self {
        guard case .endpoint(let endpoint) = PairingController.configuredEndpoint(dependencies.signalEndpoint())
        else { return .localError }
        do {
            let input = try TrustedRendezvous.Configuration(role: .phone, peerID: peer.id,
                endpoint: endpoint, directory: dependencies.directory(), key: dependencies.deviceKey(),
                requestTimeout: dependencies.requestTimeout, nowMs: dependencies.nowMs,
                transport: dependencies.enrollmentTransport)
            return .answer(try await TrustedRendezvous.lookup(input, pairedAtMs: peer.pairedAtMs))
        } catch TrustedRendezvousError.routeMissing { return .unregistered }
        catch RendezvousError.transport { return .unavailable }
        catch is RendezvousError { return .rejected }
        catch { return .localError }
    }
}
#endif
