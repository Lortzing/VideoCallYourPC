#if canImport(WebRTC)
import Foundation
import WebRTC

// Optional SDK bridge. The App owns the peer connection and must discard this
// generation if validation throws. Only local SDK callbacks supply path data.
extension DirectRTC {
    static func sdkConfiguration(stunHost: String? = nil, port: Int = 0) throws -> RTCConfiguration {
        let policy = try configuration(stunHost:stunHost,port:port)
        let config = RTCConfiguration()
        config.iceServers = policy.iceServers.map { RTCIceServer(urlStrings:$0.urls) }
        config.sdpSemantics = .unifiedPlan
        config.bundlePolicy = .maxBundle
        return config
    }

    func description(_ side: ICENegotiation.Side, sdk: RTCSessionDescription) throws {
        let kind: DescriptionKind
        switch sdk.type {
        case .offer: kind = .offer
        case .answer: kind = .answer
        default: kind = .pranswer // every other kind must be rejected
        }
        try description(side,kind:kind,sdp:sdk.sdp)
    }

    func candidate(_ side: ICENegotiation.Side, sdk: RTCIceCandidate) throws {
        try candidate(side,sdk.sdp)
    }

    func selected(localSDK: RTCIceCandidate, remoteSDK: RTCIceCandidate) throws {
        try selected(local:localSDK.sdp,remote:remoteSDK.sdp)
    }

    func state(sdk: RTCIceConnectionState) {
        switch sdk {
        case .new: state(.new)
        case .checking: state(.checking)
        case .connected: state(.connected)
        case .completed: state(.completed)
        case .disconnected: state(.disconnected)
        case .failed: state(.failed)
        default: close()
        }
    }

    func checkCurrent(_ connection: RTCPeerConnection, localCandidates: [String] = [],
                      remoteCandidates: [String] = [], result: @escaping (Bool) -> Void) {
        let consume = statsCheck(localCandidates:localCandidates,remoteCandidates:remoteCandidates,result)
        connection.statistics { report in
            let transports = report.statistics.values.filter { $0.type == "transport" }
            guard transports.count == 1,
                  transports[0].values["dtlsState"] as? String == "connected",
                  let cipher = transports[0].values["dtlsCipher"] as? String, !cipher.isEmpty
            else { consume(nil); return }
            let rows = report.statistics.mapValues { row in
                Statistics(id:row.id,type:row.type,values:row.values)
            }
            consume(StatisticsReport(statistics:rows))
        }
    }
}
#endif
