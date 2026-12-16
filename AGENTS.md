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
