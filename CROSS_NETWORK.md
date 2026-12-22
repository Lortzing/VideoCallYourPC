# 跨网连接第一版 · 仅直连

2026-12-17 · 原生实验，和原来的浏览器版独立运行。取消媒体中继，不部署 TURN 或 WebSocket 图片转发服务。无法直接访问时结束呼叫。三端都不需要 WebView。

## 临时邀请模式

已配对 RTC 模式另见 [原生交付](NATIVE_DELIVERY.md) 和 [HTTPS 信令部署](DEPLOY_SIGNAL.md)。以下操作只适用于 VC1 临时直连。

1. Mac 打开 VideoCallYourPC.app，在「全部设备」右上角点「临时连接」。同一局域网默认自动选址并显示二维码。要复用手动地址，先检查地址再点「生成临时二维码」。选错网卡或需要跨网时，展开地址选项，选择或手填本机可达的 IPv4 或 IPv6 地址。仅在该地址的 TCP 18944 端口等待，最长两分钟。不接受通配地址，不修改路由或防火墙。
2. 通过可信渠道把邀请发给自己的手机。邀请包含地址和一次性密钥，避免保存在聊天记录、云剪贴板或日志中。Mac 在有连接进入、取消或超时时清除本次复制且未被替换的剪贴板内容。首个连接消耗邀请，如验证失败需重新创建。
3. iPhone 或 Android 打开 App，粘贴邀请并呼叫。两种手机也可以从照片导入 Mac 上的一次性二维码，识别后仍需点呼叫。邀请照片与复制文本具有相同权限，避免同步到云端，使用后删除。核对确实是自己的呼叫，关闭敏感窗口后，在 Mac 手动同意共享主屏幕。首次使用需通过系统录屏授权。如需重启请重建邀请。
4. 若需手机说话，请在接听前选择「允许手机按住说话」的 Mac 输出设备。手机首次授权麦克风后需松开再按住。首帧确认后，Mac 通话页可直接操作回复工具，也可按需显示悬浮球。任一端可挂断，手机转后台、Mac 锁屏或显示器休眠会中止共享。临时邀请不授予键鼠控制、持久配对或自动接听。

### 适用网络

- 同一局域网或已互通的私网可以用 Mac 的内网地址。跨网可尝试双方具备 IPv6、Mac 有可达的全局 IPv6 地址且网络允许入站的环境。公网 IPv4 也必须直接分配给 Mac 且可达。
- 手机在蜂窝网、Mac 只有家庭路由器下的私网地址时，一般无法通过该地址直连。公司防火墙、运营商 NAT、客户端隔离都可能阻断。不要公开旧版管理端口或关闭防火墙。
- 当前邀请手工传递寻址信息，无云端依赖。尚未实现自动打洞。下一步建议试验仅交换连接信息的信令服务和 STUN，在三端使用原生 WebRTC ICE 检测可达路径，仅允许 host、srflx、prflx 候选，拒绝 relay。限制性网络下直接报告失败。

### 实现和验证边界

本机执行 ./build-native.sh 可构建三端。Mac 产物采用本机临时签名，iPhone 产物未签名，Android 产物采用调试签名。

Mac 与 iPhone 使用 SwiftUI 和 Network.framework，Android 使用 Java 和原生 Android View。TCP 流上按长度分帧，双向随机挑战、HKDF-SHA256 会话密钥、AES-256-GCM 认证加密，方向与顺序参与校验。邀请泄露会危及会话，当前协议没有前向保密，尚未通过生产安全审计。Mac 手动接听后使用 ScreenCaptureKit 采集，最长边 1280 像素，最多约 5 帧/秒，每帧上限 2 MiB，等待对端确认后再发送下一帧。

- Apple 端用完整 Xcode 打开 VideoCallYourPC.xcodeproj。macOS 14+、iOS 17+。真机需配置签名团队。无签名编译命令如下。
- Android 8+。安装 JDK、Android SDK platform 35 和 Build Tools 35.0.0，设置 ANDROID_HOME 后执行 android/build.sh，生成 .local/android/VideoCallYourPC.apk。本地调试签名仅供测试。
- test/direct.sh 使用 Swift、JDK 和 Python 3，运行 IPv4、IPv6 回环测试，使用合成 JPEG，分别验证 Swift 客户端和桌面 JVM 上的 Android 通信类，检查像素、帧确认和断开。没有调用真实录屏。此测试不能证明实体设备播放或真实跨网可达。

```sh
for sdk in macosx iphoneos; do
  xcodebuild -project VideoCallYourPC.xcodeproj -target VideoCallYourPC -sdk "$sdk" \
    -configuration Release SYMROOT="$PWD/.local/apps" OBJROOT="$PWD/.local/obj" \
    CODE_SIGNING_ALLOWED=NO build || exit 1
done
```

## 下一轮实测

两种手机分别测试同 Wi-Fi、蜂窝网到可达 IPv6、蜂窝网到不可达私网。记录每类总拨号、认证成功、接听、首帧显示、挂断清理次数。不可达场景单独验证超时退出且不向第三方传输媒体。撤销录屏、锁屏、手机切后台和旧邀请重放分别检查。不要记录地址、密钥或画面。

以下是行业调研，表中各产品的转发功能不在本项目范围内。

## 产品证据

| 产品 | 官方公开的连接方式 | 对本项目的参考 |
| --- | --- | --- |
| [向日葵](https://service.oray.com/question/16055.html) | 尝试 P2P 穿透，失败时通过服务端转发 | 用户只点一次连接 |
| [Chrome 远程桌面](https://support.google.com/chrome/a/answer/16364503?hl=en) | Google 服务先协商，ICE/WebRTC 支持直接、STUN 穿透、TURN 转发 | 信令和实时媒体分开 |
| [RustDesk](https://rustdesk.com/docs/en/self-host/client-configuration/) | ID 服务负责寻址，[hbbr 中继](https://rustdesk.com/docs/en/self-host/rustdesk-server-pro/relay/)可按区域部署 | 单独统计查找设备和媒体建立的成功率 |
| [TeamViewer](https://www.teamviewer.com/en/global/support/knowledge-base/teamviewer-remote/troubleshooting/ports-used-by-teamviewer/) | 终端主动向外建立连接，支持 P2P，通常无需开放入站端口 | 不把 Mac 控制台暴露在公网 |
| [Tailscale](https://tailscale.com/docs/reference/connection-types) | 私网组网，可经 DERP 或同网节点中继，也能 UDP 直连 | 可借鉴先通再优化的策略，独立安装组网工具不符合需求 |

各产品公开的机制不同。没有依据认为它们都用 WebRTC，也没有能直接套用到本项目的穿透成功率。

### ICE 选中连接的验证边界

每轮协商按设备分别记录 SDP 和后续增量交换的候选，按组件、协议、地址、端口和类型核对选中连接。普通本机地址和服务器反射地址必须在对应一侧的记录中。依据 [RFC 8445 第 7.2.5.3.1 节](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.2.5.3.1)，连通性检查期间还可能发现新的对端反射地址（prflx），每侧首次发现的每个不同端点也计入 64 条上限。任何中继候选都会结束本轮。

信令模拟器只报告候选类型是否允许。Android 试验要求先看到连接成功和新的选中对，再按需请求本地统计。报告须在两秒内返回，且仅有一个传输对象，实际选中对处于 succeeded 状态，两端候选类型、地址、传输协议和端口均与本轮匹配。断线时清除旧结果，断线期间的事件不能让重连直接通过。缺失或不匹配的统计不能证明当前路径可用。本试验要求连接成功后再次收到选中对事件，实际 SDK 若只在连接前发送该事件，仍需补做统计恢复。是否接听与是否采集媒体独立判断。

### 可选 SDK 离线回归

先用 `bash rtc/fetch.sh` 获取固定版本并校验。默认 App 不依赖下载目录。随后可用 `bash test/native-regression.sh --sdk` 运行原生回归、SDK 独立检查和默认构建。已有校验文件时可以完全离线运行。

- `test/rtc-apple.sh` 按 XCFramework 清单选取 Apple 设备和桌面切片，分别检查桥接代码。在 Apple Silicon Mac 上链接测试程序，先检查 SDK 对象，再由 test/RTCDataLoop.swift 在限制出站网络的沙盒内创建两个 PeerConnection。只交换回环 host 候选，不创建媒体轨，不配置 STUN 或 TURN。传输前后核验本地统计中的 DTLS 状态、加密套件和实际选中对，双向各发送 16 KiB 合成数据并逐字节核对。
- `test/rtc-android.sh` 在 JVM 中调用真实 SDK 类及合成统计对象，使用 Android 工具链转换为 dex，不启动 JNI。
- Mac 与手机跨端传输、STUN 映射、NAT 打洞和真实媒体仍需单独联调。任何离线回归均不能作为公网可达的证据。

### 先收到候选切换事件的情况

在 Apple SDK 回环中，选中对事件可能早于最终本地描述。测试只对早到事件执行格式和类型检查，不把它保留到重连后使用。连接成功后新请求的本地统计可以核对两端已经交换的候选。仅限组件 1 的 host 和 srflx，必须同时通过本轮协商记录检查。SDK 可能在检查过程中临时报告没有 raddr 与 rport 的 prflx，只有本机 SDK 事件允许同时缺少这两项。远端信令、SDP 和 trickle 仍要求两项齐全。

### 本机信令与直连的边界

`direct/rendezvous.js` 的 `listenLocal({macKey})` 只在 IPv4 回环随机端口启动。宿主从已确认的配对取得两端公钥，调用 `bind(phoneKey)` 得到该代配对的路由标识。重配生成新标识，撤销用 `revoke(id)`，退出用 `await close()`。无公开登记接口。公网版本仍需独立解决 HTTPS、可信登记和撤销同步、限流以及服务发现，不能直接把本机监听地址改为公网地址。

所有操作使用 POST /v1 和 application/json。请求含 id、action，challenge 另带 operation，presence 与 signal 另带 packet。packet 中签名与原始消息用标准 Base64，其余字段见 direct/signed-session.js。仅在内存中保留当前一次协商。

1. Mac 签名 register 保持 90 秒在线。手机签名 lookup 查在线状态，dial 发起最长 30 秒的协商，截止时间不超过拨号时的 Mac 在线租约，后续续租不延长已签名的期限。每次轮询重新申请一次性 15 秒挑战。
2. Mac 再次 register 取得待接来电。Mac 发送签名 offer，手机用 lookup 取回。手机发送签名 answer，Mac 用 register 取回。两端必须自行验签，授权仍由 Mac 决定。
3. 服务只收单个数据通道的完整描述和签名挂断。HTTP 回环用例在传输前停止信令进程，随后再次核验直连和收发结果。协商期结束、下线、撤销或重配后不再提供旧描述。在线登记和协商不承载屏幕与音频，也不代表来电已经接听。
4. 双端交换数据前核对本地 ICE 和 DTLS 统计。若系统使用 ZeroTier、Tailscale 等虚拟网络，应用层的 host 候选无法证明底层隧道没有中继。底层路径需从组网工具查询，不能用虚拟 IP 可达推定。

`bash android/build.sh --rtc` 生成独立的本地调试包 `.local/android/VideoCallYourPC-rtc.apk`，校验固定 Maven AAR，打入四个 ABI 的 JNI 库并检查 APK 签名和对齐。默认构建和现有 VC1 入口保持独立。SDK 二进制的第三方声明和许可清单须在分发前核对，仓库不发布调试包。

### Android 数据通道协商

`rtc/android/DirectPeer.java` 接受由宿主初始化的 PeerConnectionFactory、设备密钥和绑定本次呼叫的 SignedDescription。手机先验签 Mac 的 offer，再创建连接。等 ICE 收集完毕后，对完整 answer 签名。当前只接收一条远端数据通道，拒绝额外音视频轨道。主机端必须先完成授权，协商器本身不授予屏幕访问权。

收发单条最多 256 KiB。收包先进入有界队列，最多容纳一个最大帧所需的 128 片，排队总字节数仍不超过 4 MiB。发送和交付前各自重新请求本地统计。回调内不能同步反调发送或等待释放，宿主应在独立线程处理耗时工作。关闭时拒绝新数据，排队释放 SDK 资源。当前逐包核验方式的吞吐量尚未实测。

`bash test/rtc-android.sh` 使用模拟 PeerConnection 和内存密钥。打包后运行 `python3 test/rtc-apk.py` 检查实验 APK 中的类、四个 JNI 库和两个 64 位架构的 ELF 对齐。默认 App 未初始化这条连接链路。

### 三端 WebRTC 画面实验

预先取得并校验 SDK 后，运行 `bash build-native.sh --rtc`。macOS 本地签名包和 iOS 未签名包在 `.local/apps-rtc`，Android 本地调试包在 `.local/android/VideoCallYourPC-rtc.apk`。构建会检查 Apple 两个平台的动态库依赖与运行时搜索路径。默认构建继续使用 VC1。三端设备列表已接 WebRTC 业务入口，需要构建时配置相同的 HTTPS 信令服务，并完成带登记的配对。详见 [原生交付说明](NATIVE_DELIVERY.md)。无配置时仍能使用临时邀请。

仅一条可靠、有序的二进制数据通道。Mac 每次只发一帧，等待本帧确认。首帧编号 1，之后逐帧加一。所有整数为大端无符号 32 位。

| 消息 | 布局 | 约束 |
| --- | --- | --- |
| 画面分片 | 0x11、帧号、整帧长度、当前偏移、JPEG 或协商后的 VCH1 字节 | 整帧最少 1 字节，最多 2 MiB。偏移从 0 连续递增。每片净载荷为剩余长度与 16384 的较小值 |
| 已交付 | 0x12、帧号 | 仅在完整解码并更新手机界面状态后发送。重复、错号、乱序、越界时关闭 |

发送前再次检查当前通话、权限和主屏。Apple 在每片发出前查询本地直连状态。手机侧检查 JPEG 类型和尺寸上限 1280 × 1280。画面更新的确认不能证明显示硬件已绘制首帧。首帧为 JPEG。后续可在同一连接上协商逐帧 H.264 和自适应码率，详见[工具协议](NATIVE_TOOLS.md)。

- `bash test/screen-stream.sh` 检查 Swift 和 Java 的报文边界及 Mac 接听前的占用、挂断和异常确认。测试不会触发屏幕捕获。
- `bash test/rtc-apple.sh` 在出站受限的同机 SDK 回环中传输多帧合成 JPEG，检查原始内容、解码、确认及中途撤权。Swift/JVM 路径另将接收端实际收到的分片经内存管道交给 Android 重组代码，使用 JVM ImageIO 解码并核对摘要。两端传输引擎仍运行在 Mac。
- `bash test/rtc-android.sh` 在 JVM 替身中检查分片和确认都经过新统计。真实 Android Bitmap 解码、iOS 显示、跨网可达与真实屏幕统一留给项目最终验收。

Android 的 MainActivity 自行处理横竖屏与窗口尺寸变化，复用原有画面和连接，按新窗口重新计算边距。真正进入后台时仍由 onStop 关闭连接。构建检查两种 APK 的配置声明，旋转时的实际显示和生命周期仍需统一真机验收。

### 原生客户端与通话交接

两个平台的 RendezvousClient 都使用宿主注入的服务地址、配对路由和已核对的本地身份。正式路径仅支持系统信任的 HTTPS，禁止重定向。明文 HTTP 仅供显式开启的本机回环测试。已有单 Mac 的 HTTPS 服务入口，详见 [部署说明](DEPLOY_SIGNAL.md)。已用临时 CA 在回环验证 TLS，公网证书和实际部署未验收。主机登记和手机查询分别使用一次性挑战，收到的描述交给 SignedDescription 验签后才可用于 SDK。

- Apple 使用 RendezvousFlow。手机 dial 后只接受自己的呼叫。Mac poll 对同一呼叫只报告一次 incoming。submit 提交本端完整描述，poll 返回已验签的对端描述。ScreenChannel.claim 在交接前重新核对服务端会话、当前设备配对和本地直连统计。交接后不依赖信令服务维持传屏。Mac 默认本地手动接听。已明确授权的单台手机可在本地授权检查通过后自动接听，接听前和共享中检查身份。结束时先作废本地代次，在协商期限内尝试签名挂断。
- Android 后台线程为每次拨号创建一个 RendezvousDial。dial 成功后由 ScreenChannel.answer 等待本轮 offer，使用 DirectPeer 验签、创建连接并签署 answer，重新核对会话后再交给宿主。已收帧交付前和发送确认前检查当前密钥、配对时间与记录代次。取消先调用 cancel，网络挂断和等待应放在后台线程。
- 宿主为同一部手机更换公钥时必须调用 replace(oldId,phoneKey)，废弃旧挑战、在途协商和路由。bind 用于独立设备，新增其他可信手机不能撤销现有设备。撤销时宿主仍需关闭活跃通道并同步本地可信记录。
- `test/rendezvous-client.sh` 用真实本机信令服务联调 Swift Mac 与普通 JVM 手机的签名协商及双向挂断。HTTP 版 `test/rtc-apple.sh` 使用生产 Swift 客户端和 ScreenChannel.claim，两端用临时身份，信令进程退出后传输合成画面。Java 与 Swift 的跨端信令、Apple 同机 SDK 传屏是两项独立证据。

已接入安装身份、双签登记、单台或多台待机、拨号及 SDK 连接释放。尚未部署公网信令或验证真实跨网路径。现有 VC1 呼叫入口保持不变。

### HTTPS、STUN 与短断恢复的验证范围

服务端只交换双签登记、在线状态、信令和挂断，生产入口不开放回环测试注册。安装包内可选 STUN 用于发现映射地址，现有 SDK 仍只允许 host、srflx 和 prflx。只有通道已交接、设备和路径仍可信，才可在首次断线后的 8 秒窗口恢复原通道。超时、通道终止、Android 进入后台、撤销或本地主动停止时，不复活原会话。任何再次待机均不能自行拨号。

HTTPS 回环验证客户端证书检查、双签登记、双方描述交换、拒绝重放、挂断与重开登记库。Apple SDK 使用受限回环和合成图，注入短断事件后重新取 SDK 统计。Android 使用 JVM 替身。三项测试分别覆盖信令、数据通道与接入策略。未证明手机实际经公网打洞或跨运营商切换成功。

#### 最近可用路径

Apple 端在认证交接且本轮 SDK 统计通过后，只在进程内按配对代次记住本地 UDP host 或 srflx 地址和类型的临时哈希，最多 12 项、10 分钟。下一轮若 SDK 又收集到相同地址，将该候选行放在新本地描述的候选首位，再执行原有审核和签名。不存在匹配时使用原顺序。没有保存或插入旧地址和端口，不更改 ICE 优先级或远端已签名的描述。Android 同样收到 Mac 的新 offer。SDK 实际探测和最终选路以本轮统计为准，顺序提示不能保证首先尝试或选中某条路径。
