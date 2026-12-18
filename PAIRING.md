# P04 原生配对接口 · vcdirect-pairing/2

仅限首次配对，现有 VC1 单次邀请保持独立。规范实现见 [direct/pairing.js](direct/pairing.js)。不允许版本回退。此时仍为待集成原型。

## 消息和验证

字段编码 field(x) 为四字节无符号大端字节数后跟原始字节，字符串用严格 UTF-8。完整原生消息为 signingInput 后接 field(signature)，总长上限 1024 字节。读取时先检查长度与剩余字节数，拒绝尾随、截断或不合法组合。传输或测试流在每条消息外再套一层 field。不要把任意输入中的公钥直接当作已信任身份。

- signingInput 依次为 field 包装的 vcdirect-pair/2、vcdirect-pairing/2、pairing、role、step、key、commitment、可选 nonce、previous。
- pairing 是每轮新生成的唯一非空 ID，最多 128 字节。角色为 mac、phone。key 为合法 P256 未压缩 X9.63 公钥 65 字节，signature 为 SHA256withECDSA 的 DER 签名 8–72 字节。commitment、nonce、previous 都是 32 字节。
- Mac invite → 手机 offer → Mac answer → 手机 reveal。只有 answer、reveal 包含 nonce。先验签再改变状态，验证 key、角色、轮次、承诺与前序哈希。双方签名均需验证，完整公式按参考实现 pairingCommitment、pairingTranscript、pairingCheckCode。特别注意链头是 SHA256(field(旧头) || field(signingInput))，不包含随机签名字节。
- 两端各自核对六位码并显式确认。两条 accept 可交叉发送，previous 必须等于 reveal 完成时的固定链头。接受后不再推进链头。只有已绑定的对端可用本轮有效链头签署 reject。保存前收到有效拒绝立即取消，身份取出后走独立撤销流程。拒绝、超时、时钟回退、消费后均不能恢复本轮。
- 任一侧未确认不得保存，核对码不入网、不落盘、不入日志。成功后仅返回待保存的对端公钥和指纹，默认手动接听。配对不自动开启共享。

## 合成互通测试

node test/pairing-vectors.js 只通过管道传给测试进程，不重定向到文件或终端。每次生成三组不同的临时密钥和握手，使用 ASCII、非 ASCII、128 字节上限三种 ID。每组连续八个 field，依次为 invite、offer、answer、reveal、Mac accept、手机 accept 的完整原生消息，随后为最终链头和六位 ASCII 核对码。测试必须独立解码、验签、重编码并逐字节核对，重新计算承诺、链头与核对码。测试只报告汇总，禁止打印字节、邀请和核对码。

运行 test/pairing-wire.sh 可将同一批向量送给 Swift 和 Java，任一侧失败则联合测试失败。字节层的验签只能确认签名与消息内公钥匹配。身份、状态、顺序和有效期由握手状态机验证。

## 直连传输试验

test/live-pair.sh 在本地管道连接 Swift Mac 角色和 Java 手机角色。合成测试通过独立测试通道比对核对码的摘要，实际协议不得发送核对码或其摘要。先覆盖拒绝，再覆盖交叉确认、保存、重新打开、双向验签和撤销。测试密钥在内存生成，重开的是记录文件。

独立配对传输使用 VCP2|地址|Base64(32 字节随机一次性传输密钥)。密钥只用于进入首次配对通道，不授予设备信任、自动接听或访问屏幕。保留 VC1 临时通话原有路径。端口默认 TCP 18945，测试只允许回环随机端口。仅在显式创建配对邀请时监听，两分钟超时或首个连接后停止监听。沿用 VC1 已验证的加密分帧和随机挑战，但从首帧开始隔离密钥。首先 HKDF-SHA256(input=传输密钥, salt=32 字节全零, info=UTF8("VideoCallYourPC/pair/2/bootstrap"), length=32)，挑战成功后以该派生密钥做输入、挑战拼接为 salt、UTF8("VideoCallYourPC/pair/2/session") 为 info 派生 32 字节会话密钥。序号连续，不重置。每条加密帧明文恰为一条完整 PairingWire 消息，最大 1024 字节，使用已有密文长度头，不叠加明文长度头。通道只提供收发握手，无媒体接口。Mac 先发送签名 invite，手机收到后开始握手。两端确认前不得保存。握手结束必须关闭连接，之后重拨另建新会话。

## 确认后保存与撤销后重配

Swift 通过 TrustedPeerStore.register，Android 通过 PairingRegistration.register 直接消费本轮握手。调用者须串行处理握手事件。双方确认且本端尚未消费时才可保存一次，写入失败需重新握手。两端各自保存，连接中断或单端写入失败时不能承诺另一端也已保存。

设备索引为对端已确认公钥的 SHA-256 小写十六进制指纹。名称只用于显示，地址和配对会话 ID 均不参与设备索引。新设备默认需手动接听。已有撤销记录的设备必须走显式重配，记录层在写入锁内检查「撤销时间 < 本端握手开始时间 ≤ 本端验证完成时间」，时间均为本地 Unix 毫秒。不能沿用原授权。测试用 test/handshake.sh 运行两端状态机与管道联调，test/trusted-peers.sh 覆盖存储时间边界和旧实例。

## 加密通道联调

test/pair-session.sh 在 IPv4 和 IPv6 回环随机端口启动 Swift Mac 角色，通过 PairingSession 驱动 Swift 手机角色和 Android JVM 手机角色。Swift 双端覆盖首次保存、双方撤销、按原公钥显式重配。Swift 与 JVM 覆盖成功、手机拒绝、Mac 输入错码，关闭后重新读取双方设备数量。测试通过独立的内存通道核对两边显示的码，密钥均为临时软件密钥。

Swift 宿主先 listen 或 connect，再调用 PairingSession.run。Android 在工作线程调用 PairingSession.run 建立连接，取消时关闭通道并结束等待确认。两端仅读取已创建的身份，重配须指定原设备公钥。宿主须在过期、取消和退后台时关闭等待确认的界面。测试回调模拟本地决定，实际 App 使用配对控制器等待用户操作。此阶段不建立后续通话，不验证公网可达。

### 入库前的最终确认

普通配对与带登记的配对都在两条 accept 验签完成后执行此步骤。双方各发送一帧 ASCII 前缀 `VCFC1|` 加原始 DER 签名。用当前设备身份签名，验签公钥必须来自已核验的对端 accept。签名输入按以下顺序拼接，不带长度或换行。

1. ASCII `vcypc-final/1|mac|` 或 `vcypc-final/1|phone|`，取发送方角色。
2. Mac 完整 accept 明文字节的 SHA-256 原始 32 字节摘要，包括签名，不含传输头。
3. 手机完整 accept 同样计算的摘要。

对端确认通过才可消费握手并登记。此时先收到合法 reject 仍须交给状态机处理，拒绝、超时、断开或错误签名都不能登记。两端仍各自写盘，最终确认不能保证对方写盘成功。旧版 VCP2 缺少此步骤，新端拒绝降级，配对前需同时升级。VC1 临时通话不使用此流程。

## N03 已配对设备在线登记和呼叫

这是内存信令试验。每对设备从可信记录取得已确认的两把公钥。服务端为每个操作签发 32 个随机字节的小写十六进制挑战，作为 session 字段，expiresAt 为签发后 15000 毫秒。使用 SignalInput 与 vcdirect/1 原有签名格式，message 为精确 ASCII 字节 vcdirect-presence/1/ 加下表的操作名，无换行、无 JSON。挑战绑定双方公钥、角色、操作及期限，成功认证后一次消费。收到过期挑战、时钟异常、对端撤销或配对代次变化应拒绝。重配时须废弃旧登记和挑战。

| 角色 | 操作 | 含义 |
| --- | --- | --- |
| mac | register | 待机登记或续约，建议每 30 秒一次，90 秒失效 |
| mac | offline | 停止待机，撤掉在线登记和未接来电 |
| phone | lookup | 查看这台已配对 Mac 的登记状态 |
| phone | dial | 请求一个新的短期协商会话 |

原生签名入口从可信记录重新核对目标指纹、公钥和 pairedAtMs，仅加载本机已有密钥。手机不得签发 register 或 offline。客户端不接受任意消息正文。登记不包含地址或媒体，dial 成功仅返回新协商标识和期限，不授予屏幕、语音或任务权限。

direct/presence.js 的 macDirectory 由本地可信记录管理方持有。只向对应设备提供 bind 返回的单对接口，禁止远程请求自行绑定公钥。重新 bind 关闭同一公钥的旧代次，撤销调用 revoke 或 revokeAll。每对最多保留 32 个待验挑战，时间窗口为 0 < expiresAt - now ≤ 15000 毫秒。呼叫获得 30 秒协商名额，挂断、到期、下线、撤销或重配释放。协商期间仅接受 signedSession 规定的签名消息。实际通话的排他占用仍须由 Mac 在授权和媒体层维持。

## 一次直连协商的签名描述

N05 回环当前使用完整 SDP。手机发起呼叫后，约定由 Mac 提供 offer、手机提供 answer。每个角色只发一份描述，序号各自从 1 开始，暂不混入增量候选。每个实例只服务一个短期会话，重拨或 ICE 重启时分配全新会话。会话标识使用信令生成的 64 位小写十六进制串，expiresAt 为 Unix 毫秒，剩余有效期必须大于 0 且不超过 30000 毫秒。检测到时钟回退或到期后永久拒绝。

签名使用 SignalInput 的 vcdirect/1 编码，message 是精确 UTF-8 字节，格式为 `{"sdp":"…","seq":1,"session":"…","type":"description"}`。字段按示例顺序，最短 JSON，不加空格。SDP 仅可打印 ASCII 和 CR、LF，双引号、反斜杠、CR、LF 按 JSON 转义，斜线不转义。验签使用收到的原始字节，然后解析并核对规范编码。协议、双方公钥、角色、会话、期限从可信会话上下文固定，接收端不可根据来包自行选择。拒绝未认证输入不能推进握手，重复收发同一步拒绝。通过验证后才可向 WebRTC 提交对应类型的远端描述。必须另外检查设备信任、接听授权、实际选中对和 DTLS。

test/rtc-apple.sh 依次运行两组签名协商。第一组双方用 Swift，第二组 Mac 用 Swift、手机签名逻辑用 Android Java。后者用匿名管道和临时软件密钥，手机端先拒绝被篡改的请求，再验签合法请求并拒绝重放。手机角色将本地 WebRTC 引擎产生的应答交给 Java 签名，Swift 验证后设置远端描述。管道不传输数据通道载荷。两组的 ICE、DTLS 与 SCTP 引擎均使用 macOS WebRTC SDK，不能据此认定 Android JNI 已经互通。

## N03 配对后的双签路由登记

仅用于本机回环。测试进程指定 Mac 公钥后启动 listenLocal 的 enrollOnly 模式。这个模式不开放宿主直接绑定或换钥的测试接口。首次登记需要双方在线，普通拨号仍使用现有 presence 和签名描述协议。

1. Mac 用已确认手机公钥向 /v1 提交 `{"op":"enroll-challenge","phoneKey":"<标准 Base64>"}`。服务器返回随机挑战 session 和毫秒截止时间 expiresAt，最长 15 秒。此时未授权任何路由。
2. 双方分别对同一挑战签署 `vcdirect-enroll/1/agree`。沿用 vcdirect/1 的六字段信封及双方固定公钥，HTTP 请求顶层仅含 op 和 packet。操作名为 enroll-agree，签名正文是精确 ASCII 字节。先同意的一侧得到 complete=false。
3. 每侧通过 enroll-poll 提交签名正文 `vcdirect-enroll/1/poll`。只有本人已同意才可查，另一侧未同意时得到 pending=true。双方都同意后才能取得同一路由。每轮只绑定一次，后续拨号仍须重新签名。旧轮次不能覆盖新的登记。
4. 本地服务所有者可以按手机公钥撤销。撤销清空本轮相关挑战和轮询结果，失败保留原登记以供重试，不应向用户报告成功。

Swift 与 JVM 联调在同一 VCP2 加密通道完成挑战交接。应用仍须接入宿主控制器，在保存和使用路由前重新检查当前配对代次与身份。现有登记仅驻内存，服务重启需要重新登记。未认证挑战可以临时占用有限名额，签名轮询在到期前可重复读取。不能把这个回环 HTTP 服务直接部署到公网。

## N03 路由记录与重读

PairedRouteStore 将路由与本机指纹、对端身份、配对毫秒时间和 HTTPS 信令端点绑定，端点的主机名转为小写，省略默认端口 443，保留域名末尾点和 IPv6 的原有分组。变更身份、配对时间、端点或撤销后不能用原路由。双方文件格式各自独立，不跨设备复制。摘要检测意外损坏，不提供防回滚保证。单个 Apple 路由文件上限 64 KiB，超限在写入前失败。两端均最多记录 64 项。

test/paired-routes.sh 逐项检查两端对 test/route-endpoints.txt 的判定。该文件每行是合成输入与预期输出，减号表示拒绝。测试不解析域名、不发送请求。

### 双向确认后的挑战交接

双方明确选择 runWithEnrollment 时，Mac 在本地登记对端之后向服务申请挑战，通过原配对通道发送一帧 ASCII 文本。格式为 `VCER1|<64 位小写十六进制挑战>|<毫秒截止时间>`，截止时间为正十进制整数，无前导零。手机重新检查剩余期限大于零且不超过 15 秒。原有 run 仍在配对完成后结束。Mac 获取挑战默认最多等待 10 秒，Android 收帧最多等待 12 秒。交接失败时保留已经确认的配对，路由不可用。

手机验证挑战后回复 ASCII 前缀 `VCACK1|` 加整帧 VCER1 明文的 SHA-256 原始 32 字节摘要。Mac 最多等 3 秒，仅收到匹配回执才报告交接成功。回执缺失时双方对交接的判断可能不同。

RouteEnrollment 由 Mac 在发挑战前先签署同意，手机收到挑战后再同意。双方分别有限次查询，重新核对身份、写盘并回读成功才能返回路由。不能把 ticket 或 routeAvailable 当成已登记、在线或自动接听授权。test/pair-session.sh 包含双方单独的交接检查，test/rendezvous-client.sh 从邀请开始验证跨端登记与拨号，另覆盖延迟 5.5 秒再申请挑战。

回归观察：Apple 交接加压时曾出现 delivered、final、mirrored 阶段偶发失败，诊断复跑未再现。JVM 回环偶发首次连接超时或首次 HTTP 请求失败，Android 交接单测仅对明确的 connect timeout 最多重试两次。保留这些稳定性问题继续跟踪，不据单次通过推断跨网成功率。
