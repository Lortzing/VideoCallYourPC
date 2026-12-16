# 第三方组件

仓库原创代码暂选 MIT，见 LICENSE。运行时没有 npm 生产依赖。没有复制 RustDesk、BlackHole、VDO.Ninja、Codex 或 Skydive 的代码、资源或二进制。

- [Croner 10.0.1](https://github.com/Hexagon/croner) 的 ESM 构建随项目保存在 vendor/croner.js，来自本机已有的 npm 包，按 [MIT 许可](vendor/croner.LICENSE) 分发。仅用于计算 Cron 的下次匹配时间。
- 自动化测试通过 npm 安装 playwright-core 1.66.0，Apache-2.0。见 [上游](https://github.com/microsoft/playwright) 和本地 node_modules/playwright-core/{LICENSE,NOTICE,ThirdPartyNotices.txt}。测试包不进入源码交付。
- 用户环境自行提供 Node.js、OpenSSL、macOS Swift 工具链、系统 Core Image 和浏览器。调用系统接口和浏览器 WebRTC，不打包这些程序。
- [BlackHole](https://github.com/ExistentialAudio/BlackHole/blob/master/LICENSE) 为可选的独立音频设备。其源码使用 GPL-3.0，品牌和官方安装包另有说明。本项目通过浏览器和 macOS Core Audio 识别设备、选择播放目标、按需切换默认输入。安装入口链接到官网，不随包分发驱动。Loopback、ChatGPT 和 Skydive 由用户自行安装，遵循各自条款。
- 若后续捆绑第三方二进制、分发驱动、内嵌 SDK 或引入新依赖，发布前须重新核对许可证、通知和源码提供要求。请勿上传 .local、.check 或 node_modules。
