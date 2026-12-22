export const offer=['v=0','m=application 9 UDP/DTLS/SCTP webrtc-datachannel',
 'a=fingerprint:sha-256 '+'AA:'.repeat(31)+'AA','a=setup:actpass','a=sctp-port:5000',
 'a=candidate:1 1 udp 123 192.0.2.1 51000 typ host',''].join('\r\n')
export const answer=offer.replace('actpass','active')
