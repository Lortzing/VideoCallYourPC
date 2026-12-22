# VideoCallYourPC 中文语音合成选型

2026-12-20 · 适用于 Mac 发出的短回复、手机朗读与收件箱 · 调研与公开合成样例分析

**建议把自选音色放在 Mac 端离线合成，保留手机系统朗读作为轻量默认方案。** 这样同一条 Mac 回复可以在两种手机上播放同一段音频。手机离开通话后，历史消息仍可用本机声音读，不依赖 Mac 在线。若要让收件箱在断网时也有完全相同的 24 个音色，手机还要单独配备模型。

**先对比下表前四个声音。** 日常回复组读完相同内容只差 0.10 秒，便于侧重比较声线。短提示组则更紧凑。首轮包含 12 个女声和 12 个男声，另外准备了 24 个有名称的云端风格参照。未向语音服务提交任何文字，未运行 App 合成、监听样例或做真机验收。

## 1　可离线部署的 24 个候选

点击编号跳到 [sherpa-onnx 同文样例页](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#samples) 对应播放器，手动播放即可。网页示例需要联网。模型部署到本地后，推理可以离线进行。另见 [全部 100 个中文声音的测量数据和试听地址](TTS_VOICES.csv)。顺序表示建议对比先后，音色质量尚待听评。

| 顺序 | 音色与试听 | sid | 组 | 中位音高 Hz | 起伏 半音 | 时长 秒 | 建议比较项 |
|---:|---|---:|:---:|---:|---:|---:|---|
| 1 | [zf_002](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-4---zf_002) | 4 | 女 | 221.3 | 8.1 | 24.87 | 日常回复，较窄音域 |
| 2 | [zm_066](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-90---zm_066) | 90 | 男 | 129.7 | 10.3 | 24.77 | 日常回复，男声中段 |
| 3 | [zf_036](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-22---zf_036) | 22 | 女 | 205.6 | 8.5 | 23.57 | 短提示，较低女声 |
| 4 | [zm_011](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-60---zm_011) | 60 | 男 | 112.5 | 8.2 | 22.08 | 短提示，低音且紧凑 |
| 5 | [zf_044](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-28---zf_044) | 28 | 女 | 229.1 | 7.4 | 25.97 | 较长通知，音高变化小 |
| 6 | [zm_029](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-68---zm_029) | 68 | 男 | 104.2 | 6.3 | 24.19 | 数字核对，低音且起伏小 |
| 7 | [zf_001](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-3---zf_001) | 3 | 女 | 265.3 | 6.6 | 22.11 | 快速提醒，较高且起伏小 |
| 8 | [zm_050](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-77---zm_050) | 77 | 男 | 133 | 13.1 | 22.06 | 快速提醒，起伏大 |
| 9 | [zf_099](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-57---zf_099) | 57 | 女 | 179.8 | 9.2 | 26.16 | 较低女声，常规长度 |
| 10 | [zf_019](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-13---zf_019) | 13 | 女 | 165.7 | 10.6 | 28.01 | 低音慢读，与 099 对照 |
| 11 | [zf_026](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-18---zf_026) | 18 | 女 | 234.9 | 12.0 | 24.91 | 中音，较大起伏 |
| 12 | [zf_048](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-31---zf_048) | 31 | 女 | 237.3 | 8.7 | 30.60 | 慢读长句，核查停顿 |
| 13 | [zf_067](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-36---zf_067) | 36 | 女 | 259.4 | 11.8 | 23.71 | 偏高短句，较大起伏 |
| 14 | [zf_042](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-26---zf_042) | 26 | 女 | 257.1 | 7.4 | 26.88 | 偏高长句，起伏小 |
| 15 | [zf_092](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-54---zf_092) | 54 | 女 | 288.5 | 9.5 | 24.24 | 高音提示 |
| 16 | [zf_074](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-41---zf_074) | 41 | 女 | 315.5 | 10.9 | 26.11 | 高音上界对照 |
| 17 | [zm_098](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-101---zm_098) | 101 | 男 | 104.8 | 8.2 | 26.74 | 低音慢读 |
| 18 | [zm_013](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-62---zm_013) | 62 | 男 | 109.8 | 12.1 | 21.10 | 快速低音，核查漏读 |
| 19 | [zm_097](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-100---zm_097) | 100 | 男 | 121.5 | 10.3 | 24.10 | 中低音，节奏紧凑 |
| 20 | [zm_080](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-93---zm_080) | 93 | 男 | 126.9 | 9.2 | 29.02 | 慢读通知，起伏较小 |
| 21 | [zm_056](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-82---zm_056) | 82 | 男 | 133.4 | 15.0 | 26.69 | 长句，起伏大 |
| 22 | [zm_095](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-98---zm_095) | 98 | 男 | 157.2 | 8.7 | 24.29 | 偏高，起伏较小 |
| 23 | [zm_096](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-99---zm_096) | 99 | 男 | 156.3 | 13.0 | 24.60 | 与 095 音高接近，对比起伏 |
| 24 | [zm_041](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html#speaker-75---zm_041) | 75 | 男 | 196 | 10.1 | 23.67 | 高音男声对照 |

### 怎么看数据

- [原始模型卡](https://huggingface.co/hexgrad/Kokoro-82M-v1.1-zh)列出 100 位中文和 3 位英文说话人。本次按 [sherpa-onnx 的映射](https://k2-fsa.github.io/sherpa/onnx/tts/all/Chinese-English/kokoro-multi-lang-v1_1.html) 取 sid 3–102，按 zf 和 zm 分为 55 和 45 个声音。编号有跳号。持久化时使用模型版本加原始音色名，加载时再映射为对应包的 sid。
- 对 100 段公开 MP3 逐段在内存解码，合计约 18.15 MB。样例是同一段含中文、英文、数字和日期的文本。FFmpeg 转 16 kHz 单声道 PCM16，Praat-Parselmouth 0.4.7 自相关法每 10 ms 估计一次基频，搜索范围 70–450 Hz。保留有声帧的第 10、50 和 90 百分位。起伏按 12 × log₂(P90 / P10) 计算。CSV 的 voiced_fraction 是检测到基频的帧占比。
- 时长包含停顿和英文片段。短可能来自语速、停顿或漏读。音高也可能有倍频或半频误差。按时长、音高和起伏人工分层选样，无法据此判断自然度、普通话准确度、音质或设备推理延迟。特别值得成对比较的是 zm_095 与 zm_096，两段总长和音高接近，起伏相差 4.3 半音。
- 官方示例和本项目固定例句不同。最终应在相同引擎版本、相同语速与响度下复测。模型声音与微软、Apple 的名字没有对应关系。

## 2　系统引擎与内置模型

| 方案 | 可用能力 | 对本项目的判断 |
|---|---|---|
| [Apple AVSpeechSynthesizer](https://developer.apple.com/documentation/AVFAudio/AVSpeechSynthesisVoice) | 枚举设备可用声音，按语言、质量和标识选择 | 继续作为 Mac 与 iOS 低成本路径。排除个人声音，保留系统权限与安装流程。不同设备的中文数量和标识不能预设 |
| [Android TextToSpeech](https://developer.android.com/reference/android/speech/tts/TextToSpeech.Engine) | 按引擎查询声音、是否需网络及资源是否已安装 | 继续过滤需联网和未安装声音。不能保证某一机型有中文，也不能把系统默认试听成功当成离线证明 |
| [Kokoro-82M-v1.1-zh](https://huggingface.co/hexgrad/Kokoro-82M-v1.1-zh) | Apache-2.0，82M 参数。上表 24 个只需要一套模型。sherpa-onnx 提供 Swift、Java、Kotlin 示例，原生输出 24 kHz | 优先在 Mac 上验证。适合固定音色库，需验证多音字、英文缩写、数字和长句 |
| [Qwen3-TTS 0.6B CustomVoice](https://huggingface.co/Qwen/Qwen3-TTS-12Hz-0.6B-CustomVoice) | Apache-2.0，9 个预置中有 5 个以中文为母语或方言的声音。Vivian、Serena、Uncle_Fu、北京话 Dylan、四川话 Eric | 用于 Mac 高质量对照或方言需求。只靠这 5 个无法覆盖目标。与云端同名 ID 不能推断音质一致 |
| [Fun-CosyVoice3 0.5B](https://huggingface.co/FunAudioLLM/Fun-CosyVoice3-0.5B-2512) | Apache-2.0，覆盖 18 种以上中文方言或口音，支持发音控制 | 方言方向备选。语言或口音数量无法换算为现成声音数。首版不引入参考人声和克隆 |
| [MeloTTS-Chinese](https://huggingface.co/myshell-ai/MeloTTS-Chinese) | MIT，[项目](https://github.com/myshell-ai/MeloTTS)支持中英混读并报告可在 CPU 实时运行 | 适合作为基准。实际 Mac 负载需另测，中文预置库规模缺乏覆盖 24 个的依据 |

**包大小与分发。** [sherpa-onnx 对应模型目录](https://huggingface.co/csukuangfj/kokoro-multi-lang-v1_1/tree/main)约 427 MB，其中模型 326 MB，声音数据 53.8 MB。只在界面列出 24 个不会自动缩小文件。建议提供可选 Mac 离线包，显式安装、校验版本和完整性，不在来电时下载。[另一份 ONNX 导出](https://github.com/thewh1teagle/kokoro-onnx/releases)提供 164 MB 的 FP16 和 114 MB 的 INT8 主模型，另需约 53 MB 音色数据与文本处理资源。两种导出不能假定可互换，数字也不能用来推算运行内存。

**版本与授权。** 上表的许可证来自各自模型卡。应逐项检查分发包内的权重、音色、词典、运行库及声明文件。[sherpa-onnx 已移除内建 eSpeak NG](https://github.com/k2-fsa/sherpa-onnx/pull/4055)，上面的历史资源目录仍含 espeak-ng-data。建议先用新版词典路径和中文日期、数字、电话规则，只分发实际需要且已核对授权的文件。上游有 [2.0.1 英文词典漏读数字和生词的报告](https://github.com/k2-fsa/sherpa-onnx/issues/4139)，需复测中英混读。该报告没有证明中文也会漏读。

## 3　六家提供免费额度的中文 API

限额为本次查阅的公开规则，面向不同地区、账号和音色档次。按日或按月续给的额度和一次性资源包分开比较。未开通账户和付费服务，正式接入还要按实际地域、协议、音色授权和控制台计费方式复核。

| 服务及官方依据 | 免费用量 | 资格、续期与成本 |
|---|---|---|
| [讯飞在线合成](https://www.xfyun.cn/doc/tts/online_tts/tts_description.html) · [接口](https://www.xfyun.cn/doc/tts/online_tts/API.html) | 创建应用后默认每天 500 次 | SDK 和 Web API 合计。需应用凭证。仅按该普通在线接口估算，大模型与专用声音另查 |
| [Google Cloud TTS 价格](https://cloud.google.com/text-to-speech/pricing) · [普通话试听](https://docs.cloud.google.com/text-to-speech/docs/list-voices-and-types) | Standard 每月 400 万字符。当前价格表把 WaveNet 也列在相同 SKU 下 | 需要开启计费，超额每百万字符 4 美元。与[产品页](https://cloud.google.com/text-to-speech)的 WaveNet 100 万说法有差异，预算先按 Standard 单独算，不叠加。可比较 cmn-CN-Standard-A、B、C、D |
| [Azure Speech F0](https://azure.microsoft.com/en-us/pricing/details/speech/) · [字符规则](https://learn.microsoft.com/en-us/azure/ai-services/speech-service/text-to-speech) | 神经语音每月 50 万计费字符，约 25 万纯汉字 | 每汉字计 2。[微软产品条款](https://www.microsoft.com/licensing/terms/productoffering/MicrosoftAzure/MCA)将预置神经语音输出的使用权条款限定于付费层，商用发布不依赖 F0 |
| [百度短文本合成](https://ai.baidu.com/ai-doc/SPEECH/Wl9mh4doe) | 个人认证基础、精品各 5 万次，臻品 1 万次。企业对应为 10 万、10 万、2 万次 | 首次发放，按认证信息一次性领取，文档注明额度永久有效。用完不会每月补充。长文本另计 |
| [腾讯云通用合成](https://cloud.tencent.com/document/product/1073/34112) | 基础与精品共享 800 万字符，大模型 10 万，超自然 1.0、2.0 各 2 万 | 控制台领一次，有效 3 个月，排除长文本和播客。每汉字计 1。精品后付费 0.30 元/万字符。注意是否开启后付费 |
| [阿里云百炼 Qwen3-TTS-Flash](https://help.aliyun.com/zh/model-studio/model-pricing) | 北京地域非实时版 1 万计费字符，约 5,000 个纯汉字 | 90 天试用，按开通、模型发布或审批中较晚者起算。每汉字计 2，0.8 元/万计费字符。非实时接口仍需联网 |

**同一用量的例子。** 每天 100 条，每条 40 个纯汉字，30 天共 3,000 次、12 万汉字。假设每条成功调用一次，无标点、无重试、无其他应用共用额度。按上表，讯飞、Google Standard、Azure F0 在数量上覆盖。用尽赠额后，腾讯精品约 3.60 元/月，百炼非实时 Flash 约 19.20 元/月。不同档次声音的质量和权限需分别核对。免费额度无法替代商用授权。

**Edge 与 Azure 分开评估。** 工作区的 [speech/render.py](speech/render.py) 使用 [第三方 edge-tts](https://github.com/rany2/edge-tts)，免 API Key 但仍连接微软在线服务。即使 uv 离线启动，合成仍依赖网络。没有查到这条接入方式面向本 App 的免费额度、可用性承诺和商用输出许可。本次调研未提交正文。工作区的 [sendNatural](native/MacTools.swift) 在用户选中晓晓或晓伊、手机确认接收能力并发送语音回复时，会将该条文字交给微软。建议默认离线，按项目的隐私要求将在线对照限于公开固定例句。[Azure 正式目录](https://learn.microsoft.com/en-us/azure/ai-services/speech-service/language-support)可查 zh-CN-XiaoxiaoNeural、zh-CN-XiaoyiNeural、zh-CN-YunxiNeural、zh-CN-YunjianNeural。旧网页只指定 zh-CN，不能倒推历史默认声线。

## 4　另选 24 个有名称的中文风格参照

可在 [百炼 Qwen-TTS 音色表](https://help.aliyun.com/zh/model-studio/qwen-tts-voice-list) 的 qwen3-tts-flash 区按下方 voice 参数试听。按厂商定位分组，供中文声线和场景对照。这里只使用厂商公开信息，没有测这些音色、下载声库或纳入内置包。

| 对比方向 | 名称和 voice 参数 | 需要听清的区别 |
|---|---|---|
| 日常女声 | 芊悦 Cherry、苏瑶 Serena、四月 Maia、小婉 Seren | 短回复的亲和度与尾音长短。Serena 和 Seren 为不同 ID |
| 日常男声 | 晨煦 Ethan、月白 Moon、凯 Kai、不吃鱼 Nofish | 北方口音、语势和翘舌音，在数字与专名中是否易辨认 |
| 讲解与播报 | 阿闻 Neil、墨讲师 Elias、燕铮莺 Bellona、沧明子 Eldric Sage | 状态通知、清单断句、较低和较强声线。保留参数内空格 |
| 个性对照 | 十三 Vivian、茉兔 Momo、田叔 Vincent、徐大爷 Arthur | 活泼、沙哑、年长等差异，评估反复听是否疲劳 |
| 地区与方言 | 上海阿珍 Jada、北京晓东 Dylan、南京老李 Li、陕西秦川 Marcus | 地方表达与普通话混读，按用户语言需要选用 |
| 川粤对照 | 四川晴儿 Sunny、四川程川 Eric、粤语阿强 Rocky、粤语阿清 Kiki | 同地区男女声对照，重点核对日期、数字和常用词 |

## 5　如何接入我们的 App

1. **保留离线默认路径。** [Apple 声音枚举](native/NativeSound.swift)和 [Android 离线筛选](android/src/OfflineSpeech.java)继续按设备能力选择。iOS 使用本机偏好，Android 仅在本轮尚未开播、满足条件时请求一次 Mac 备用合成。原有 [S-v8、V、T 约定](NATIVE_TOOLS.md)中 T 是按请求返回的 16 kHz 单声道 PCM16，上限 3,840,000 字节。只替换 Mac 的备用合成器无法让两台手机稳定使用指定声线。
2. **指定离线音色时，由 Mac 生成一次。** 用本地模型代替在线请求，保留现有文本上限 300 个 UTF-16 单元。优先复用工作区 [Mac 发送逻辑](native/MacTools.swift)、[Apple 分片](native/ToolWire.swift)和 [Android 分片](android/src/ToolWire.java)中的 M 音频能力。先确认本轮、首帧、前台和接收能力，旧客户端未确认时停止并提示。模型路径应独立于在线引擎，不采用微软在线状态文字，也不静默换声、补发 S 或转云端。
3. **先验证编码，再做两端联调。** Kokoro PCM 需经已核对分发许可的编码器生成 MP3。当前接收端按 15,000 字节分片，总长不超过 720,000 字节，时长不超过 120 秒。[Android](android/src/CallAudio.java)检查开头的 MPEG 同步位，有前置 ID3 标签的文件会被拒绝。[iOS](native/PhoneTools.swift)在接收后解码。按 48 kbps 估计每秒 6,000 字节，20 秒约 120 KB。实际检查编码后字节数和时长，不截断长句。任何停止、改配置、后台或挂断都须丢弃迟到结果。禁止走共享源音轨。
4. **验证性能与内容。** 先取表中前四个音色，用固定例句、数字混排和上限附近的合成文本，测模型冷启动、热合成、峰值内存、编码后大小、完整接收、播放开始与结束。模型首个 PCM 块到达和手机开始播放要分开计时。分别测离线包缺失、格式错误、取消和超时，确认不重播。开发中只用合成数据及隔离回环，真机听感纳入 [统一验收](PROJECT_PLAN.md) 第 10 节。
5. **比较听感。** 复用项目例句“你好，我是你的通话助手。数字测试，一二三。”，再加“下午三点半，下载进度 72%，还剩 1.5 GB。”和“请重新打开银行应用，查看这一行的记录。”。最后一句检查“重”和两个“行”的读音。建议将准确度作为首要筛选项，记录漏字与错读，再比较自然度、听辨难度及连续播放疲劳。设备报告播放完成与人耳听清分开记录。

本文仅新增调研结论及匿名公开样例统计。上述在线分支与 MP3 通道依据调研时的工作区源码描述，未验证打包、服务连通性、端侧性能或播放效果。
