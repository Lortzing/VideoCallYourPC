import Foundation
import WebRTC

// Real WebRTC value objects only. Never create a peer connection or factory.
@main struct WebRTCBridgeCheck {
    static func main() throws {
        let empty = try DirectRTC.sdkConfiguration()
        precondition(empty.iceServers.isEmpty)
        let config = try DirectRTC.sdkConfiguration(stunHost:"stun.example.test",port:3478)
        precondition(config.iceServers.count == 1)
        precondition(config.iceServers[0].urlStrings == ["stun:stun.example.test:3478"])
        let rtc = DirectRTC()
        try rtc.description(.local,sdk:RTCSessionDescription(type:.offer,sdp:"v=0\r\n"))
        try rtc.description(.remote,sdk:RTCSessionDescription(type:.answer,sdp:"v=0\r\n"))
        func candidate(_ type:String) -> RTCIceCandidate {
            RTCIceCandidate(sdp:"candidate:1 1 udp 123 192.0.2.1 51000 typ " + type,
                            sdpMLineIndex:0,sdpMid:"0")
        }
        let host = candidate("host")
        try rtc.candidate(.local,sdk:host)
        try rtc.candidate(.remote,sdk:host)
        rtc.state(sdk:.connected)
        try rtc.selected(localSDK:host,remoteSDK:host)
        let pending = rtc.statsCheck { precondition(!$0) }
        rtc.state(sdk:.disconnected)
        pending(nil)
        do {
            try rtc.selected(localSDK:host,remoteSDK:candidate("relay"))
            fatalError("accepted relay")
        } catch let error as DirectRTC.Rejected {
            precondition(error.code == "relay-not-allowed")
        }
        print("Apple WebRTC SDK configuration and offline event checks passed")
    }
}
