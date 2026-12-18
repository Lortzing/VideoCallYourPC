# 三端原生实施与验收

Codex 维护接口和验收用例，独立构建、复现、审查和发布。Claude 实现业务、传输和测试，先由原作者修复失败项。Gemini 在 Grok Build 实现原生前端和交互，沿用 V2 与 V2.1。所有人遵守 AGENTS.md。全程不用真机、真实凭据或真实采集。

| 顺序 | 可交付流程 | 通过条件 |
| --- | --- | --- |
| 1 | Mac 添加可信手机 → 两种手机导入 → 双向确认 → 重启列出 → 撤销或忘记 | 两端明确确认才入库，临时邀请仍可手动通话，取消和超时不登记，旧回调不能复活，默认手动接听 |
| 2 | 选择已配对电脑 → 待机与拨号 → 手动接听 → 首帧 | 完成配对路由绑定和配置，签名协商，统计核验，拒绝中继，首帧确认后断开信令仍可传屏 |
| 3 | 自动接听与恢复 | 单次、限时、长期分别验证，撤销失败全局阻断自动接听，锁屏停止，断网八秒不延长，恢复重新核验 |
| 4 | 悬浮助手与双向消息 | 固定通话设备，响铃、手机朗读、画板、按住说话分别验证，退出清理 |
| 5 | 任务与收件箱 | 单次、周期、Cron、变化回填、目标隔离，区分执行和投递，挂断仍保留任务 |

每批先检查接口和负例，再运行隔离回环与默认、RTC 构建。应用入口须真实调用业务层，演示数据不能进入正式构建。最后按 PROJECT_PLAN.md 统一交用户验收。

## 第一批并行开发接口

Apple 业务只写 native/PairingController.swift 和 test/PairingControllerCheck.swift。实现 @MainActor final class PairingController: ObservableObject，无参数初始化不触发密钥创建。嵌套 Peer: Identifiable 含 id、name 两个 String。@Published private(set) 的 peers: [Peer]、busy: Bool、invitation: String、code: String、status: String，字符串空表示无。方法均同步返回 Void，由内部持有异步任务。

    refresh()
    listen(address: String, name: String)
    join(invitation: String, name: String)
    confirm()
    cancel()
    remove(id: String)

Android 业务只写 android/src/PairingController.java、android/test/PairingControllerCheck.java 及必要的 android/src/InvitationQR.java 与 android/test/InvitationQRTest.java。包名沿用现有。构造 PairingController(java.io.File directory, Listener listener)，传 getNoBackupFilesDir()，Listener 单方法 void changed(State state)，回调在后台，UI 负责 runOnUiThread。State 不可变字段 List<Peer> peers、boolean busy、String code、String status。Peer 字段 String id、name。方法 void refresh()、join(String invitation,String name)、confirm()、cancel()、remove(String id)、close()，禁止阻塞 UI。close 后禁止新任务，UI 丢弃旧实例回调。

两端 id 为配对设备稳定指纹小写十六进制。name 表示本地给对方的备注。remove 在 Mac 撤销，在手机忘记或本地撤销，随后列表隐藏。显式重配另行提供，普通配对绝不能复活撤销记录。状态只给安全中文提示。复用 PairingSession、系统 DeviceKey、TrustedPeers，已有身份缺失或不可读不得静默换钥。两分钟总期限包含人工核对。服务只在显式操作后启动。界面显示 code，只有用户点击号码一致才调用 confirm，取消、离开页面或后台调用 cancel。临时 VC1 与 VCP2 严格区分。

Gemini 只写 native/App.swift、native/InvitationUI.swift、android/src/MainActivity.java 和新增的 native/PairingViews.swift、android/src/PairingViews.java。沿用现有 Call 和 ScreenSession，禁止修改业务层。实现 Mac 控制中心与手机首页、配对和临时连接、确认、设备列表与移除。Mac 仅在监听就绪时显示可复制的二维码，复制后只清除仍由本次操作写入的剪贴板内容。手机支持粘贴与现有相册识别，导入后必须显式操作。未接通的在线呼叫不得伪造状态。保留后台清理和转屏行为。无 WebView、无新依赖。
## 首次创建设备身份的验收

初始化和刷新不建钥。仅用户显式发起有效的 listen 或 join 时加载身份。仅当明确缺钥、可信记录可读且含撤销记录在内为空、没有本机身份标记时允许创建。已有合法密钥且首次登记时，在私有目录原子保存公钥指纹。取消配对、移除全部设备均保留标记。标记损坏、读写失败、已登记后缺钥或指纹变化均阻断配对，不自动覆盖。若密钥、标记和全部记录同时被清除，本地无法区分首次安装。

合成测试需覆盖首次取消后重启、密钥丢失或变化、空设备列表仍保留标记、仅剩撤销记录、存储不可读和并发创建。验证拒绝时不调用创建且原标记不变。

## 第二批接入顺序

1. Apple 将签名描述交换与 SDK 数据通道接到 ScreenChannel。Android 从选中电脑和已存身份进入 RendezvousDial。两端先用注入的测试路由验证，默认包不加载 WebRTC。
2. 替换测试路由分配。双方证明持有已配对密钥后才能登记，按配对代次撤销，服务只交换信令。真实服务使用 HTTPS，禁止把测试公钥管道、手填路由或回环 HTTP 作为产品入口。
3. Mac 只在身份和通道通过检查后响铃，手动接听前零采集。拒绝、超时、后台、挂断均释放本轮。手机收到首帧、解码、展示后依次确认，再断开信令复核通道独立性。

### Android 拨号交接

每次拨号创建独立 TrustedDial。调用 start 时传入选中的设备 id。ready 与 failed 在后台线程交付，取消先于交付提交时不会再回调。界面取消时立即结束等待。回到主线程后须再次核对当前拨号代次、选中设备和前台状态，过期 ready 必须关闭会话。ready 仅代表已交接，收到图像并解码显示后才能标为已出画面。

### Apple 交接验收

使用同一进程内两个 Apple WebRTC 实例和独立的回环信令进程。Mac 与手机角色从已分配的测试路由进入 DirectPeer，双方经 HTTP 签名交换完整描述。两个连接交接完成后关闭信令进程，再连续发送三张合成 JPEG，每帧比对原始字节、解码尺寸和应答。帧发送中撤销授权必须阻止下一片。该检查不覆盖公网穿透、真实屏幕、手机显示、Android JNI 或 App 点击流程。

### 配对路由验收

登记双方必须各自核对本地可信记录和配对时间后再签名。首次登记在双方在线时完成，之后 Mac 需能独立刷新待机租约。任何未认证的登记尝试不能替换当前路由。撤销、重配或换钥必须废弃旧路由及在途挑战，其他手机不受影响。服务不得把知道路由标识当成已授权。测试要覆盖错设备、错方向、签名重放、超时、撤销和并发重复提交。先用内存和回环 HTTP 验证，公网部署另行安排。

### 双签登记的回环联调契约

- 服务端仅预置合成 Mac 公钥。使用 test/rtc-service.js --enroll 时，父进程管道只写 65 字节公钥，子进程只返回回环服务地址。联调用例不得通过该管道指定手机或取回路由。
- Mac 在确认可信手机后请求 enroll-challenge。配对双方通过已验证的配对通道共享挑战和到期时间。Swift 与 JVM 的 LiveDial 在 IPv4 和 IPv6 上使用实际 VCP2 加密通道。挑战有效期最多 15 秒，签名与双方公钥、角色、会话和截止时间绑定。
- 双方分别提交 enroll-agree，随后各自签名 enroll-poll。服务必须等到两端都同意再分配路由。验收先验证单方查询只得到等待状态，再让双方用各自取得的路由完成在线登记和拨号。旧路由不得在重配后接入。
- 登记不能授权接听或传屏。配对通道交接和私有存储已通过隔离回环，正式控制器接入、服务重启后恢复和公网 HTTPS 仍需验收。

### 本机保存路由

- 路由文件与可信设备分开。读取时重新核对当前设备密钥、对端指纹和配对时间，配置的信令端点也必须匹配。路由只用于定位信令服务上的登记，不能代替双方签名、接听授权或媒体路径验证。
- 两端对 HTTPS 主机名大小写和默认端口 443 做相同处理，其他端口保留。保存 IPv6 地址时只允许一对方括号。保存、重新打开、按设备删除、全部清除均须覆盖。文件校验和用于发现损坏，不能防止有写权限的进程回滚或重写文件。
- 现阶段联调把隔离回环服务分配的测试路由写到临时目录，再由新建的记录实例读取。服务进程持续运行。正式接入后还需处理服务重启、设备忘记、撤销和清理失败，路由不可用时不得复用旧通话或自动接听。

### 第二批登记与拨号的接入条件

- 两端升级后使用带最终签名确认的 VCP2。确认之前取消、断开或收到有效拒绝时不保存设备。确认以后若挑战交接或路由保存失败，保留已完成的本机配对，不能显示已在线。
- 三端 PairingController 在有配置时调用 RouteEnrollment。Mac 申请挑战并先同意，手机核对交接帧、回执并同意，两端分别查询、保存和回读。移除设备会清理本地路由。服务端撤销、重新登记和已配对设备的界面拨号仍需接入。
- 测试入口 LiveDial 的 `--controllers` 模式从 Swift 与 JVM 控制器开始配对，核对双方显示的号码后才确认。测试使用临时目录、内存身份和注入的回环传输，服务持续运行。随后重新打开设备与路由文件，使用业务层拨两次电话，检查签名描述、双方挂断和旧会话失效。没有操作 App 界面或验证公网。

### 信令地址配置

从项目根目录运行 `VC_SIGNAL_ENDPOINT=https://signal.example.test/v1 bash build-native.sh --rtc`。示例域名只用于离线打包检查。实际使用须提供已部署的 HTTPS 地址。地址公开可读，禁止包含凭据。回环测试服务不能直接用作公网服务。

构建脚本将同一个规范地址写进 Apple 的 Info.plist 字段 `VCSignalEndpoint` 和 Android 的 `assets/SignalEndpoint.txt`。不设置变量时 Apple 不带该字段，Android 文件为空。显式非法地址会使构建失败。三端构建后自动从产物读取并对比。直接从 Xcode 构建时默认不配置。

控制器只接受安装包内的配置。无配置时只做本地配对。配置损坏时在加载密钥或建立连接前拒绝。设备已保存但登记未完成时不能标为在线或允许自动接听。撤销或忘记时清理该设备的本地路由，清理失败不得恢复信任。

本机取消登记不会撤回服务已经处理的同意请求。对端可能已保存路由。本机删除也不会自动删除对端记录。正式接入拨号时要重新核对信任、设备身份和在线登记，另行实现服务端撤销与重新登记。

### Android 已存路由拨号

RTC 版使用 `TrustedDial(directory, endpoint, factory, stunHost, stunPort)` 和 `start(id, listener)`。调用方只提供用户选择的设备编号和安装配置。路由文件缺失、与端点不匹配、配对时间失效均按路由不可用处理。拨号期间路由变化须关闭本轮。兼容构造器保留给包内测试，界面不得调用。

### Apple 已存路由待机和拨号

为选中的设备保留一个 `TrustedRendezvous` 实例。传入角色、设备编号、安装包的 HTTPS 端点、私有目录和已有设备密钥。Mac 调用 `standby()` 等待来电，手机调用 `dial()`。同一实例一次只处理一轮。发起时和交付前都会核对本机身份标记、对端指纹、配对时间和本地路由。

交付前取消调用 `cancel()`。交付后由宿主持有会话，在接听和交给媒体连接前调用 `recheck()`，复核失败须关闭。结束时先关闭媒体连接，再等待会话的 `close()`。关闭时会先让在途请求退出，再尝试挂断和下线。Mac 在交付前失败或取消时查看入口的 `lastRelease`，交付后查看 `close()` 的返回值。收到 `offlineUnconfirmed` 时不能显示服务已确认下线。来电仍需单独检查接听授权和系统权限。

`bash test/rendezvous-client.sh` 的控制器联调用 Swift Mac 待机和 JVM 手机拨号，覆盖两次独立呼叫。手机侧使用信令业务层。iPhone 拨号使用合成测试，尚未通过设备列表操作三端 App。
