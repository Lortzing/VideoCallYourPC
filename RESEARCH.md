# VideoCallYourPC 可行性调研

2026-12-16 · 本机项目 · 初始调研快照，最新实现见 README.md

希望用户打开手机，点自己的 Mac，看到实时桌面，按住说“打开计算器，算 37 乘 19”，在视频里看到 703。判断成功的标准是电脑真的执行了操作，且挂断后不会再接收手机语音。

## 先验证最容易推翻方案的假设

本机 ChatGPT 26.1212.41730 内置 Skydive.app，检查时进程存在。调研时未检测到虚拟麦克风。没有安装 BlackHole、改默认设备或开启监听。[官方说明](https://help.openai.com/en/articles/20001745-using-skydive-on-your-mac)确认语音、文字、快捷键和后台监听。未查到公开的外部 PCM 注入、指定麦克风、远程启停或读取监听状态接口。账号资格、权限和使用额度也会影响持续运行。

1. 在测试 Mac 上单独安装 [BlackHole 2ch](https://github.com/ExistentialAudio/BlackHole)，系统输出保留耳机。用能单独指定输出的播放器，把一段预录口令只播到 BlackHole。先在 QuickTime 新建音频录制中选择该输入看电平，无需保存。不要把系统全部声音回送给助手。
2. 将 macOS 默认输入选为 BlackHole，再打开 Skydive 进入语音模式。保持房间安静、扬声器无声。用随机数字替换上面的算式做五轮，每轮先静音再播放，记录实际答案。测试后静音或退出 Skydive，恢复原输入。若电平正常却无响应，先查权限、监听模式、设备切换和额度。仍失败则暂停原生客户端投入。
3. 换用两台设备，把播放器替换成 WebRTC 接收音轨。断网、挂断、耳机重连时应立即停止路由，不能回落到物理麦克风继续接收口令。已发给 Skydive 的任务可能继续，另测 Stop。确认录屏能看见实际操作和需要的浮层。
4. 若虚拟输入不可用，可试手机语音转文字、预览后交给 Skydive 文本框。这里仍要验证辅助功能能否定位和提交文本。Codex 线程语音可另做编程模式。

## 首版设计

| 端 | 最小实现 | 后续 |
|---|---|---|
| Mac | 菜单栏常驻，选择共享屏幕，接受已配对来电。快速样机用 Electron 的 Chromium WebRTC 和 [setSinkId](https://developer.mozilla.org/en-US/docs/Web/API/Audio_Output_Devices_API) 指向专用虚拟设备，设备不存在就拒绝送音 | 原生 Swift + [ScreenCaptureKit](https://developer.apple.com/documentation/screencapturekit/capturing-screen-content-in-macos) + Core Audio。验证 [Swift WebRTC 包](https://github.com/stasel/WebRTC) 能否单独指定输出或拿到解码 PCM，再决定是否换栈 |
| Web | HTTPS 前台页面，扫码配对、拨号、看画面、按住说话、挂断。Mac 只发视频，手机只发音频 | 横屏放大、弱网提示、重连。手机浏览器切后台不承诺持续通话 |
| Android / iOS | 先用同一 Web 客户端验证，再用 [Flutter WebRTC](https://github.com/flutter-webrtc/flutter-webrtc) 共用移动端 UI 和协议 | 分平台处理音频焦点、蓝牙、来电打断和锁屏。B 主动拨出，首版不依赖系统来电集成 |
| 配对与信令 | Mac 本地运行，二维码含短时一次性凭证，首次在 Mac 确认并绑定设备公钥，后续校验呼叫签名和 SDP 指纹。只接受一个连接 | 跨网需双方可达的信令服务或私网。按 [ICE](https://webrtc.org/getting-started/peer-connections) 优先直连，允许中继时再上 TURN。严格直连模式遇到部分 NAT 会失败 |

初始目标为 720p、15 fps、Opus 单声道。按住说话只控制手机发音，Mac 另设本地断开按钮。首版仅覆盖 Mac 清醒、已解锁、用户预先开启 Skydive 监听的场景。背景监听消耗额度，最小化不会停听。无人值守需要验证监听状态和异常恢复。首版不回传 Mac 声音，若要听助手回复再独立采集应用音频并排除本应用。项目文件留本机，使用 Skydive 仍涉及 OpenAI 服务。

## 复用判断

当前目录初始为空，未定位用户自有 remote control 源码。以下按本机 Codex Remote 和公开远控项目评估。

| 项目 | 复用价值和限制 |
|---|---|
| [Codex Remote](https://developers.openai.com/blog/mastering-codex-remote-for-engineering) | 内置 CLI 0.178.0-alpha.5 导出的实验类型有 remoteControl 配对、thread/realtime/appendAudio、WebRTC transport。目标是线程，未找到 Skydive 或桌面视频入口，也未证明第三方能复用其配对服务 |
| [RustDesk](https://github.com/rustdesk/rustdesk) | 参考设备列表、直连和中继。AGPL-3.0，直接改造需评估分发义务，额外键鼠控制超出首版需求 |
| [VDO.Ninja](https://docs.vdo.ninja/advanced-settings/setup-parameters/and-sink) | 可快速交叉验证浏览器输出设备路由。设备 ID 与浏览器和域名相关 |
| [LiveKit](https://docs.livekit.io/intro/about/) | 开源自托管或托管服务，适合优先解决跨网接通。媒体经 SFU，不符合严格直连 |
| [声网](https://api-ref.agora.io/en/video-sdk/macos/3.x/Protocols/AgoraAudioDataFrameProtocol.html) | 商业备选，旧版 macOS SDK 有混音前回调，接入前核对当前版本、费用和媒体路径 |
| [网易 UU](https://uuyc.163.com/help/20260311/40220_1286300.html) | 本机 4.48.4 未出现手机麦输入，帮助页写明 Mac 被控端暂不支持。未实测新版 |
| [Loopback](https://rogueamoeba.com/support/knowledgebase/?showArticle=Loopback-VideoVoiceChat) / [BlackHole](https://github.com/ExistentialAudio/BlackHole/blob/master/LICENSE) | 前者可按应用路由，后者适合独立安装试验。正式随包分发前核对授权、签名与安装体验 |

## 本机复验

Chrome 打开 probe.html，若音频上下文被暂停，点击重新测试。页面无外部依赖，无 ICE 服务器，不请求麦克风或屏幕。两个 PeerConnection 交换 Canvas 和 440 Hz 合成音。一次实测解码 18 帧，收到 62 个音频包，接收端 Web Audio 峰值约 1.00。Chrome 的 totalAudioEnergy 仍为 0，故以解码后波形判定有声。此为连通性检查，不代表跨网时延或音质。

协议复查命令如下，结果保存在本地 .check/types。

    /Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex app-server generate-ts --experimental --out .check/types

工作量按一名熟悉 WebRTC 的开发者估算。先用半天验证虚拟输入，通过后约 2–4 天完成局域网 Mac + Web 样机。再用约 2–4 周实现双移动端前台版本、跨网重连和基础配对。未计入自研音频驱动、商店审核、无人值守和生产安全验收。
