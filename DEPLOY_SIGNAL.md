# 单台 Mac 的 HTTPS 信令部署

服务入口为 `node direct/https-service.js`。使用支持内置 `node:sqlite` 的 Node 和 POSIX 文件权限。项目的网页服务、旧 HTTP 回环服务、二维码配对通道均不能作为公网信令入口。公网部署须由主机和域名持有人授权。

## 准备

1. 选择一个由你控制、手机与 Mac 均能访问的 DNS 名称。准备系统信任的 TLS 证书全链与匹配的私钥。保管私钥的文件只允许服务账号读取，使用普通文件，不能是符号链接或硬链接。公网入口应转发原始 TLS 流量，保留客户端请求的 Host 和端口。
2. 在已有 SDK 的构建环境设置 `VC_SIGNAL_ENDPOINT`。如需通过 STUN 发现 NAT 映射，再给三端设置同一个你认可的 `VC_STUN_ENDPOINT`。STUN 服务会看到请求来源。信令进程不提供 STUN，也不转发屏幕。以下保留域名仅供展示配置格式，不能直接部署。

```sh
export VC_SIGNAL_ENDPOINT=https://signal.example.test/v1
export VC_STUN_ENDPOINT=stun:stun.example.test:3478
bash build-native.sh --rtc
```

3. Mac 首次主动开启配对时会核对本机身份，在用户资源库的 `Application Support/VideoCallYourPC/signal-owner.pub` 保存公钥。可在二维码出现后取消本轮配对。只通过可信渠道将这一个 65 字节的 X9.63 公钥交给服务管理员。不要传输二维码、设备目录、身份私钥或日志。核对文件确实来自目标 Mac 后再启动服务。不要把公钥当作登录凭据。
4. 信令主机使用独立服务账号，事先准备其独占的持久目录，权限 0700。服务按同一 Mac 的公钥指纹检查已有登记库，一库只允许一个进程打开。从项目根目录通过项目 uv 环境执行 `uv run python rtc/package_signal.py`。脚本解压到临时目录并运行合成 TLS 回环，通过后生成 `.local/VideoCallYourPC-https.zip`，不含凭据、客户端、测试或登记库。服务端仅需解压后的内容以及单独配置的证书、Mac 公钥和私有目录。在项目根目录指定文件位置。下例假定服务主机已安排公网 443 到该服务的 TLS 透传。默认仅绑定回环。若要对外直接监听，需要另外明确指定该主机获准绑定的 IP 和端口。

```sh
export VC_SIGNAL_ENDPOINT=https://signal.example.test/v1
export VC_SIGNAL_BIND=127.0.0.1
export VC_SIGNAL_PORT=8443
export VC_SIGNAL_DIRECTORY=./private/registrations
export VC_MAC_PUBLIC_KEY_FILE=./private/signal-owner.pub
export VC_TLS_CERT_FILE=./private/fullchain.pem
export VC_TLS_KEY_FILE=./private/service.key
node direct/https-service.js --check
node direct/https-service.js
```

`--check` 不监听、不打开数据库，检查本地配置、目录权限、Mac 公钥、证书 DNS 名称、有效期和密钥匹配。证书链信任、公共 DNS、入口转发、数据库锁及手机可达性仍需分别核对。私钥不写入命令行、仓库或聊天。证书更新后重新预检并安排服务重启。停止服务用 SIGTERM 或 SIGINT。

## 首次登记和通话

- Mac 与手机首先要能直接访问彼此的 VCP2 配对端口。两端使用带相同 HTTPS 地址的 RTC 版本，重新开始配对并分别核对。登记需要两端签名。没有成功登记的旧配对记录不能单靠改地址变为在线。勿为重试随意撤销设备，普通配对不能恢复已撤销记录。
- Mac 在可信手机页选择一台手机开启待机。默认手动接听。需要免接听时先由 Mac 本机按设备确认主屏授权。待机本身不采集。手机从已配对列表呼叫，双方协商后直接传输，不支持 TURN。没有直连可用时呼叫失败，不会改走 HTTPS 画面。
- 路由只是寻址信息。服务只持久化完成登记的设备公钥、路由和所有者指纹。进程重启后须重新上线。信令服务会在协商期处理签名描述，禁止开启请求体、响应体或包含地址的访问日志。

## 维护边界

Mac 针对有登记的设备撤销时，先核对当前配对、安装身份和配置的端点，为本轮随机路由预签一次 retire-route。签名使用 vcdirect/1，session 为当前路由，正文固定为 vcdirect-retire/1，Mac 签发 45 秒有效，服务只接受剩余不超过 60 秒的有效签名。本机撤销及清理不等待网络。最多四路并发，整批 30 秒停止，失败、无配置或无法核实旧路由时报告未确认，不使用旧地址或在后台重试。服务端只删除该登记及相关租约与协商，旧请求无法删除重配后的新路由。未注销时原租约自然失效，服务端登记可能仍保留。服务端登记条目与本地信任分开管理，当前命令行没有远程管理端口。不要在服务运行时编辑登记库或回滚至旧快照。换 Mac 身份时隔离旧库，重新核对新所有者并登记。外部防护、证书续期、正式签名、可达率和故障切换须由部署环境另行验证。

## 回归边界

`node --test test/https-service.js` 用临时目录、合成证书和仅该测试请求信任的 CA 核验 TLS、错误主机拒绝、登记、拨号和重启。不会更改系统信任。原生协商、SDK 回环、实体设备实际呈现与公网连通分别验收。
