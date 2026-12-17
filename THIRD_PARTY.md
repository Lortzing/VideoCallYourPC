# 第三方组件

仓库原创代码暂选 MIT，见 LICENSE。运行时没有 npm 生产依赖。没有复制 RustDesk、BlackHole、VDO.Ninja、Codex 或 Skydive 的代码、资源或二进制。

- [Croner 10.0.1](https://github.com/Hexagon/croner) 的 ESM 构建随项目保存在 vendor/croner.js，来自本机已有的 npm 包，按 [MIT 许可](vendor/croner.LICENSE) 分发。仅用于计算 Cron 的下次匹配时间。
- 自动化测试通过 npm 安装 playwright-core 1.66.0，Apache-2.0。见 [上游](https://github.com/microsoft/playwright) 和本地 node_modules/playwright-core/{LICENSE,NOTICE,ThirdPartyNotices.txt}。测试包不进入源码交付。
- 用户环境自行提供 Node.js、OpenSSL、macOS Swift 工具链、系统 Core Image 和浏览器。调用系统接口和浏览器 WebRTC，不打包这些程序。
- [BlackHole](https://github.com/ExistentialAudio/BlackHole/blob/master/LICENSE) 为可选的独立音频设备。其源码使用 GPL-3.0，品牌和官方安装包另有说明。本项目通过浏览器和 macOS Core Audio 识别设备、选择播放目标、按需切换默认输入。安装入口链接到官网，不随包分发驱动。Loopback、ChatGPT 和 Skydive 由用户自行安装，遵循各自条款。
- 若后续捆绑第三方二进制、分发驱动、内嵌 SDK 或引入新依赖，发布前须重新核对许可证、通知和源码提供要求。请勿上传 .local、.check 或 node_modules。

- Android 离线二维码识别使用 [ZXing Core 3.5.4](https://github.com/zxing/zxing)，随包附带 [Apache 2.0 许可证](android/third_party/zxing/LICENSE) 和 [来源及校验信息](android/third_party/zxing/NOTICE)。构建与测试校验 JAR 的 SHA-256。

## 原生 ICE 候选依赖

N04 试验选用社区构建的 webrtc-sdk 150.7871.10。[Apple 发布](https://github.com/webrtc-sdk/Specs/releases/tag/150.7871.10)和 [Android 发布](https://github.com/webrtc-sdk/android/releases/tag/v150.7871.10) 都标明由同一版 webrtc-build 构建。rtc/fetch.sh 固定 Apple GitHub 发布资产与 Android [Maven Central AAR](https://repo.maven.apache.org/maven2/io/github/webrtc-sdk/android/150.7871.10/) 的 SHA-256。Android 不与 GitHub 同版本 AAR 混用。已校验 Maven AAR 并确认含 arm64-v8a、armeabi-v7a、x86、x86_64 四种 JNI 库，未见单独许可文件。下载到忽略目录，不随项目或当前 App 分发。集成前需复核二进制架构、WebRTC 授权、专利条款和各项第三方声明。

Apple 发布包已核对 SHA-256、归档完整性和 Info.plist。可用切片包括 iOS 设备 arm64、iOS 模拟器 arm64 与 x86_64、Mac Catalyst arm64 与 x86_64、macOS arm64 与 x86_64。归档内包含 WebRTC.xcframework/LICENSE。离线试验使用 iOS 设备和 macOS 的 arm64 切片。当前未将 SDK 加入默认分发包。
