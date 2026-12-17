# VideoCallYourPC 项目说明

- 从项目根目录执行命令。开始前先读本文，完成代码变更后更新本文。保留已有改动和 TODO.md 中的待办。复杂变更请独立子代理复核。
- 服务使用 Node.js 22+ 内置模块，页面使用原生 WebRTC。优先复用现有代码及依赖。连接和统计逻辑见 public/connection.js，服务端候选交换和诊断见 signaling.js。
- 修改通话逻辑后运行 `node test/routing.js` 和 `node --test test/connection.js`。已具备 playwright-core、Chrome 和项目列出的 macOS 编译工具时，`npm test` 还会运行 test/call.js。默认只绑定回环地址，使用模拟设备，test/loopback.js 通过 Node HTTPS 校验本机测试证书。启动测试前确认端口 18787 和 18443 空闲，结束后核实释放。
- 诊断只保留脱敏摘要。不得把邀请码、配对码、会话凭证、SDP、原始候选地址或媒体写入报告。刷新触发的 pagehide 和手动挂断需分开报告。
- 视频回归应分别检查发送、解码和播放器首帧。保留迟到 ICE 候选、播放受阻后手动恢复和页面离开的测试，不以视频元素可见作为出画面依据。
- public/preview.js 仅供已接听的手动纯画面通话备用。保持双端认证、会话隔离、单帧内存上限及挂断清理。回归时模拟无可用 ICE 配对，核对手机画布像素变化、麦克风停止和挂断后旧凭证失效。备用画面与 WebRTC 直连分开验收。
- 同机模拟无法验证实体手机和真实屏幕。test/voice.js 和 test/blackhole.js 涉及真实音频设备及系统输入，勿作为默认回归测试运行。
- 设备和任务保存在 .local/desk.json。desk.js 管理可信手机与收件箱，tasks.js 管理调度，network.js 管理私网监听地址和可选外部通知。public/desk.js 负责任务和两种回复。默认信任只用于重拨。仅 Mac 明确给单台设备设置 direct 时允许持续自动接听，不得复用旧会话、代授录屏权限、切换系统输入或开启外部通知。手机只读自己的收件箱，任务操作仅限本机控制台。
- 新增测试运行 node --test test/desk.js、node test/features.js 和 node test/menu.js，已纳入 npm test。浏览器测试使用 VC_TEST=1、回环地址和独立数据，不触发真实推送或 Skydive。运行前确认端口空闲，测试进程串行，结束后核实释放。Swift 可用 swiftc Menu.swift -o .local/menu 验证编译，AppleScript 只编译检查。不要在回归中开启实际系统自动化、发送通知或修改网络。
- 区分手机语音合成、手动共享源音轨与 Skydive 自身语音。模拟传输、调度器提交、文字回填、设备实际播放分别验收。菜单栏仅控制自身子进程，保留 Chrome 授权流程。
- 持续自动接听仅限已认证的免扫码来电。Display.swift 用 swiftc -parse-as-library Display.swift -o .local/display 编译，测试只用 test 模式的合成帧，禁止在回归中使用 main 或 request 模式。display.js 管理每次来电独立的采集子进程，public/display.js 将回环帧交给 WebRTC。挂断、权限撤销、过期、页面离开和退出必须释放采集。Skydive 启动需双端确认连接与首帧，语音需单独明确授权，不能停止原有用户语音。
- Floating.swift 和 Floating.plist 由 floating.js 构建为 .local 内的桌面助手，使用独立的回环凭证和通话作用域。保持凭证只通过父子进程管道传递，禁止桌面窗口接管 Chrome 连接、媒体、配对、授权或代发心跳。服务退出必须回收助手。无界面回归默认不启动原生窗口。
- public/tools.js 复用响铃、语音、画板、任务和挂断操作。public/ink.js 是两端共享的绘图白名单与绘制逻辑，public/board.js 管理本机草稿和手机查看器。只发送最后保留的图形，不发送撤销历史、已擦除对象或任意 HTML，挂断清理草稿和手机画布，禁止画板进入诊断。运行 node test/tools.js 和 node --test test/desk.js，另用 swiftc -typecheck Floating.swift 检查原生代码。区分 Chrome 面板测试、真实 AppKit 点击与 Skydive/实体手机验收。
- 任务中心新建只允许 Skydive 原文提交。默认周期 period 从启用或上次提交起计算分钟，定时 timed 使用 Mac 本地日期和时间且只提交一次，高级 cron 由 vendor/croner.js 计算五段表达式。预览、创建和恢复共用 cron.js 的 taskPlan。过期的暂停定时任务不得直接恢复。名称选填。关闭调度或存在其他启用任务时仅允许暂停保存，不能静默启用或恢复。断线须提示无法保存。旧任务保留 once、interval 和 monitor 执行逻辑。本机提醒和 Git 摘要不传给 Skydive，缺少 limit 的旧 Skydive 任务沿用原回填逻辑。新 Skydive 任务必须确认并限制次数，实际执行前须显式启用文字调度。单次和周期原文提交，只有监测需要附加回填要求，核对任务、轮次和回填码。先持久化发送中状态，不重发结果未知的指令。禁止用全局按键或剪贴板替代目标控件。悬浮球无权启用调度或检查输入框。
- task.applescript 的进程、窗口先显式取列表再核对唯一性。检查输入框只读，不提到前台。仅明确提交时激活已有 Skydive。每一遍核对 Launcher 中唯一的 Instructions 输入框，AXEnabled 缺失时检查 AXValue 是否可写。写入前检查空白，提交前复核进程、前台、焦点和原文。未找到发送按钮时才可由 SkydiveReturn.swift 复核后向已验证的 PID 定向发送一次回车。禁止全局按键、剪贴板和失败重发。错误仅传固定阶段和数字错误码，区分未提交、可能有草稿和点击后未知。禁止记录脚本原始报错或输入内容。只读检查通过不代表实际发送或执行成功。
- 单次本机结果与终态一起写盘，失败时重试保存。悬浮球管道只发启动凭证和 unread/clear 标志。使用注入时钟、临时数据和模拟执行器，VC_TEST_PROMPTS=1 仅配合回环 VC_TEST=1 开启模拟调度。不用真实设备、外部通知或持续任务。改动后运行 node --test test/desk.js、node test/tools.js、node test/features.js，分别运行 swiftc -typecheck Floating.swift、swiftc -typecheck SkydiveReturn.swift 和 osacompile 只检查编译。区分界面提交、Skydive 执行和实际投递。

- 原生直连实验见 CROSS_NETWORK.md、native/ 和 android/。仅允许设备直连，失败时明确结束，不经第三方转发媒体。保留原浏览器服务的私网和回环限制。运行 test/direct.sh 验证 Swift 与 JVM 在 IPv4/IPv6 回环的合成画面、认证和挂断。Android 构建使用 android/build.sh，Apple 构建见 CROSS_NETWORK.md。禁止默认测试真实录屏，区分 JVM 协议检查、真机播放和跨网可达。
- [PROJECT_PLAN.md](PROJECT_PLAN.md) 第 12 节记录原生推进状态。更新需求编号与验证范围，区分临时二维码和持久配对。native/InvitationUI.swift 负责 Apple 侧地址筛选和二维码处理，测试限合成邀请，禁止输出邀请内容或截图。
- 用户指定三端当前全部需求完成后统一交给用户做真机验收。主代理和所有 worker 开发期间只做构建、静态检查、自动化、模拟器或隔离回环验证，不分阶段真机测试、邀测或以真机结果作为推进前置条件。实际设备验证项目统一归入 PROJECT_PLAN.md 第 10 节。

- 当前用户指定所有前端视觉和交互设计统一由 Orca 的 Grok 入口下 Gemini 模型负责。模型不可用时保留设计任务，未经用户同意不换模型。Claude worker 可并行开发独立小模块和测试，不能自行决定界面设计。

- 仅直连协商回归运行 node --test test/ice-policy.js test/negotiation.js test/session.js test/signed-session.js。direct/negotiation.js 只做本地模拟，不能作为真实传输或设备授权证据。
- Apple 身份测试使用 swiftc -parse-as-library native/DeviceKey.swift test/DeviceKeyCheck.swift -o .local/device-key-check 并运行 .local/device-key-check。替身仅在测试文件中，开发期不访问真实钥匙串。
- Android 相册邀请回归用 android/test-qr.sh。test/direct.sh 通过匿名管道把 Apple 合成二维码传给 Android JVM 解码，禁止落盘或打印邀请。
- 设备身份互通运行 test/key-interop.sh。保留 Android 测试替身 DeviceKeyCheck.InMemoryBackend，严禁记录密钥或使用真实设备存储。
- native/SignalInput.swift 和 android/src/SignalInput.java 必须与 direct/signed-session.js 的签名字节契约一致。test/key-interop.sh 也检查 Node 端验签和拒绝篡改、重放。
- test/trusted-peers.sh 用隔离临时目录验证 Apple 和 Android JVM 可信设备存储。撤销落盘失败时不能显示撤销完成，禁止用旧快照继续自动接听。
- P04 字节契约参见 PAIRING.md。test/pairing-vectors.js 产生临时合成数据，仅允许管道送入测试进程，禁止将内容写入文件或输出到终端。
- 执行 test/pairing-wire.sh 对同一批合成握手进行 Swift 与 JVM 互通检查。不要把单条消息验签通过当作完成设备配对。
- test/auto-admission.sh 只使用合成密钥和临时目录。AutoAnswerGuard.isArmed 仅表示待机状态。实际来电必须验证签名后经 admit 核对当前可信记录、授权签发时的配对时间及系统权限，拒绝时禁止绕过。
- test/live-pair.sh 联调原生握手及可信记录，使用隔离临时目录和内存密钥。VCP2 配对传输契约见 PAIRING.md，不可直接授予 VC1 媒体权限。
- test/handshake.sh 汇总原生配对状态机和 test/live-pair.sh。宿主保存设备须通过 PairingRegistration 的登记接口消费本轮已确认握手，显式重配必须校验本端握手开始时间晚于撤销时间。
- test/pair-session.sh 只在 IPv4/IPv6 回环随机端口联调 VCP2，使用临时软件密钥。保持核对码及其摘要在协议之外，禁止把测试中的模拟确认用于实际 App。
- test/presence.sh 覆盖 N03 内存登记、挑战、双手机互斥、原生签名及管道验签。test/live-presence.js 由 test/live-pair.sh 驱动，不能直接把管道数据输出到终端。线上状态和协商名额不能作为接听或媒体授权。
- test/pair-transport.sh 覆盖 Android 与 Apple 的 VCP2 传输、正式地址规则及 test/pair-session.sh。JVM 测试以 -Djdk.net.hosts.file=/dev/null 隔离系统解析器，Android 测试通道只连 127.0.0.1 或 ::1。变异测试也要保留此限制，不用真实域名作反例。
- N04 的可选依赖用 rtc/fetch.sh 分平台下载。只允许使用 .local/rtc/150.7871.10 下通过哈希和归档检查的文件，上层目录是未校验的断点文件。默认构建不依赖它们。
- test/ice-interop.sh 以同一批合成数据逐项对照 Node、Swift 与 Java，另查累计上限、断路与重选。test/rtc-android.sh 需要先运行 rtc/fetch.sh android，独立编译 SDK 适配试验，不运行 JNI 或真实网络，不改变默认 App 构建。
- Node 的 pairTypesAllowed 只表示候选类型可接受。测试 ICE 状态时须覆盖断线回调、重新连接后的新选中对、两侧候选来源和 prflx 计数。宿主不能从远端消息推断本地选中对。
- 用 test/native-regression.sh 汇总原生离线回归、回环传输和三端构建。加 --sdk 时需先独立取得并校验本地 SDK，回归脚本不自动联网。Apple 的统计回调必须在发起统计请求之前创建，旧请求不能覆盖重连后的状态。
- test/rtc-apple.sh 的数据通道回归需用 sandbox-exec 限制出站网络，只交换回环候选。禁止移除沙盒或输出 SDK 原始地址。SDK 专用 prflx 兼容分支不得用于远端 SDP、trickle 或信令。
- Android 传输统计检查用单调时钟，统计必须在两秒内返回。test/rtc-android.sh 同时验证已选中和通过已公布候选恢复两条路径，不需等待真实超时。
- N05 完整会话描述先用 SignalInput 对原始 message 验签再解析。test/ice-interop.sh 含 Swift 与 Node 对照，test/rtc-apple.sh 的两个 SDK 端点交换已签名的真实 SDP。记录仅允许固定阶段与通过情况，禁止打印签名、密钥和 SDP。
- test/SDPPartner.swift 与 android/test/SDPPartner.java 是仅供回环测试的跨语言签名伙伴，由 test/rtc-apple.sh 启动。不得将管道中的任何内容写入文件或终端，也不得向生产 App 引入这个测试伙伴。
- direct/rendezvous.js 仅供回环联调。test/presence.sh 覆盖 HTTP 认证与过期，test/rtc-apple.sh 通过 test/RTCService.swift 和 test/rtc-service.js 验证签名描述交换。不得把测试公钥管道或明文 HTTP 用于公网。只允许固定阶段输出，禁止记录路由标识、请求体和响应体。
- android/build.sh --rtc 仅构建本地实验 APK，不能包含测试伙伴。检查四个 ABI、zipalign 及签名。不得从 ICE host 推断用户自行安装的组网工具底层路径。
- rtc/android/DirectPeer.java 仅用于 --rtc。每次发送和接收都要核对当前一轮统计。SDK 回调不得同步释放连接。test/rtc-android.sh 使用 JVM 替身，test/rtc-apk.py 校验实验包的 DEX 类、JNI 与 ELF 对齐，两者均不运行真实 JNI。
