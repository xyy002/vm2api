# 实验性 macOS 原生节点（Apple Silicon，仅 CRAG 槽）

把一台常开的 Apple Silicon Mac（例如 Mac mini）作为集群节点接入，用它的算力承载 **CRAG v2 槽位**。出口可以是 Mac 本机网络，
也可以是绑定的 SOCKS5 / HTTP 代理（见「代理出口」）。
账号、调度和用量仍由现有 Linux 控制面管理。节点上不需要 Docker、OrbStack 或 Linux 虚拟机：每个槽位是 SSH 用户的
一个 launchd 服务，运行 `crag-v2-core --gateway-worker --config <槽>/run/kernel.json`。没有 telemetry 边车。

> 前提：控制面要有 darwin/arm64 的 CRAG 产物（见下文）。目前发布物只有 linux/amd64，darwin 产物由维护者另外提供，
> 构建、发布、授权签发和升级回滚见 [MACOS_CRAG_DEPLOY.md](MACOS_CRAG_DEPLOY.md)。
> 产物不全或不是 arm64 Mach-O 时，节点预检的「产物」一项不通过，槽位不会启动。

## 准备 Mac

1. 打开「远程登录」（系统设置 → 通用 → 共享），给要用的用户配好 SSH 登录方式，控制面能用这个用户登录即可，不需要 sudo。
2. 让这个用户**保持图形界面登录**：非 root 用户只能把 launchd 服务放进自己的 `gui/<uid>` 域，没人登录时这个域不存在
   （启动槽位会报 `launchd_gui_required`）。无人值守的 Mac mini 请开启该用户的自动登录。
3. 关闭系统休眠：`sudo pmset -a sleep 0`（预检会提示）。Mac 休眠时节点离线，它上面的槽位不接请求。

## 准备控制面

把 darwin/arm64 产物放到控制面的 `payload/darwin-arm64/`，或用 `KIN_DARWIN_PAYLOAD_DIR` 指向别的目录：

```
payload/darwin-arm64/
  crag-v2-core       # 必填，CRAG v2 内核
  claude             # 必填，Mac 版 Claude Code
  crag_cc_shm.node   # 可选，共享内存传输插件；存在时槽位会带上 CRAG_SHM_ADDON_PATH
  protocol_spec.json # 可选，协议规格；存在时槽位会带上 CRAG_PROTOCOL_SPEC_PATH
  kin-proxy          # 可选，代理转发器；槽位绑 SOCKS5 / HTTP 代理时必填
```

- 每个文件都必须是 arm64 Mach-O（单架构或含 arm64 的通用二进制），否则报 `native_payload_invalid`；缺必填文件报 `native_payload_missing`。
- `claude` 必须认 `BUN_OPTIONS=--preload`，否则内核握手等不到 `CTRL_READY`，槽位起不来。实测 Mac 版 2.1.332 / 2.1.337 可以，2.1.339 不行。
- CRAG 6.0.38 起内核内嵌 2.1.348 的规格，并在启动时核对 Claude 的版本和 SHA-256。Mac 版 2.1.348 不执行预加载，
  所以 Mac 停在 2.1.337：用 6.0.38 及以后的内核时，要把 CRAG 仓库的 `specs/protocol_spec.2.1.337.json` 放进来并改名为
  `protocol_spec.json`，`claude` 也必须是 CRAG 平台锁（`claude_platform_lock.json`）登记的官方 2.1.337。
  规格文件必须是含 `claude_version` 的 JSON，否则报 `native_payload_invalid`。
- 产物按内容哈希（摘要）区分，换了文件就是新摘要。

## 接入与创建槽位

在面板「集群」里像 Linux 节点一样探测、核对指纹、接入。连上后按 `uname -s` 自动识别为 macOS，Docker 页签、安装 Docker 和直连通道对这类节点不可用。

创建槽位时选这个节点，并选 CRAG 数据面（其它数据面返回 `409 native_dataplane_unsupported`）。预检检查：

| 项 | 要求 |
| --- | --- |
| 架构 | `arm64` |
| launchd | 存在 `gui/<uid>` 域（用户已登录） |
| 槽位目录 | `~/.vm2api/vms` 可写（0700） |
| 套接字 | `~/.vm2api/vms/<id>/run/kernel.sock` 不超过 macOS 的 103 字节上限 |
| 产物 | darwin/arm64 CRAG 产物齐全且合法 |
| 运行时 | 不能是 KVM |
| 内存、磁盘、休眠 | 只提示 |

读不到 Mac 的系统信息时报 `placement_preflight_failed`（预检未通过），不会误报成「不支持 CRAG」。不需要构建镜像。

## 授权

macOS 槽只支持 **CRAGL1 离线授权码**，`CRAGR1` / `CRAGU1` 会被拒绝。机器码是 Mac 的 `IOPlatformUUID` 的 sha256，
面板查看授权和提交授权码时都会经 SSH 读一次 UUID（查看时节点连不上，响应里带 `node_error`）。激活后授权文件会推到
节点的 `<槽>/run/crag-license`（目录 0700、文件 0600）；推送失败时同样在响应里带 `node_error`，下次启动槽位时会再推一次。

控制面设 `KIN_DARWIN_CRAG_LICENSE=off` 时，Mac 节点上的槽整体不走授权：授权页显示「未启用授权」，不读 UUID，提交授权码返回
`409 crag_license_disabled`，启动时清掉节点上残留的授权文件，网关派发前也不查授权。这要求节点上的 `crag-v2-core` 是用
`darwin-unlicensed` feature 构建的，否则内核会因为缺授权退出。步骤和风险见 [MACOS_CRAG_DEPLOY.md](MACOS_CRAG_DEPLOY.md) 第 6.1 节。

## 代理出口

Mac 槽可以像 Linux 槽一样绑一条池里的 SOCKS5 / HTTP 代理（创建时选、自动分配或之后换绑）。绑了代理的槽，Claude 的所有
出站都必须经这条代理，绕不过去：

- 启动时控制面先给槽分配一个本机端口（`38000`–`38999`，分到后固定不变，记在 `run/kin-proxy.port`），把上游地址和账密写进
  `run/kin-proxy.json`（0600），再起 launchd 服务 `com.vm2api.slot.<id>.proxy`。它运行产物里的 `kin-proxy`，只在
  `127.0.0.1:<端口>` 上提供 HTTP 代理（CONNECT），由它连上游代理。
- 控制面确认这个端口只被这个 `kin-proxy` 监听后才启动内核，否则报 `native_proxy_unready`，内核不启动。
- 内核的 kernel.json 写 `proxy_url=http://127.0.0.1:<端口>`、`proxy_required=true`。CRAG 把 Claude 放进带出口锁的 Seatbelt
  沙箱：除了这个端口和槽位自己的 Unix 套接字，所有出站连接（包括 DNS）都在 `connect` 时被拒，Claude 和它起的子进程只能经
  `kin-proxy` 出去。装不上出口锁时内核拒绝启动（`egress_lock_unavailable`）。内核 `/health` 里有
  `egress_lock: {proxy_port: <端口>}`。
- 上游代理要能从 **Mac** 连上，不是从控制面连上。

前提和报错：

| 情况 | 结果 |
| --- | --- |
| 产物里没有 `kin-proxy`，或 `crag-v2-core` 不支持出口锁（不含 `darwin_egress_lock_v1` 能力） | 启动返回 `native_proxy_unsupported` |
| 槽位没有绑任何出口 | `proxy_required` |

换绑代理时控制面改写 `kin-proxy.json`；槽在运行就重启转发器并重载内核（进行中的请求会断）。换回本机出口时删掉转发器
服务和这两个文件，kernel.json 不再带代理。绑了代理的槽可以在面板「导入凭证」，控制面经同一条代理换票；只用本机出口的槽
仍然不行（`proxy_unavailable`），要走登录终端。
## 节点上的布局

```
~/.vm2api/native/<摘要>/         crag-v2-core、claude[、crag_cc_shm.node][、protocol_spec.json][、kin-proxy]（多个槽共用，带 .complete 标记）
~/.vm2api/native/.proxy-port.lock  分配代理端口时的互斥锁（临时目录）
~/.vm2api/vms/<id>/cli-home      内核的 HOME 和工作目录（CRAG 会话在 .crag-sessions）
~/.vm2api/vms/<id>/claude        CLAUDE_CONFIG_DIR（凭证、设置）
~/.vm2api/vms/<id>/run           kernel.json、worker.json、令牌、kernel.sock、crag-license/、kin-proxy.json（0600，含上游账密）、kin-proxy.port
~/.vm2api/vms/<id>/logs          kernel.log、proxy.log（启动时超过 8 MiB 就原地截留最后 1 MiB）
~/.vm2api/vms/<id>/tmp           TMPDIR
~/.vm2api/vms/<id>/launchd       com.vm2api.slot.<id>.kernel.plist、com.vm2api.slot.<id>.proxy.plist（绑代理时）
```

plist 放在槽位目录里，不放 `~/Library/LaunchAgents`，避免登录时 launchd 自己再加载一份。kernel.json 里的套接字、
凭证和 CLI 路径写的是节点上的真实路径。

## 运行与恢复

- **启动**：上传产物（同一摘要只传一次，先传到临时目录再改名）、推送配置、凭证和授权、写 plist；绑了代理时先起转发器并确认在监听，再 `launchctl bootstrap` 内核。已在运行且 plist 未变时不打扰。槽位有凭证时，启动接口会等内核健康再返回（最长 30 秒），超时报 `kernel_health_timeout`；没有凭证时不等。
- **崩溃**：服务 `KeepAlive`，退出后 launchd 最快 10 秒重启。没有额外的看门狗。
- **重启 / 重载**：`launchctl kickstart -k`，旧进程收到 SIGTERM，10 秒后 SIGKILL。launchd 对 10 秒内重复拉起会限流，所以刚启动的内核还没就绪时控制面只等它，不再重启它。
- **Mac 重启**：plist 不在 `LaunchAgents` 里，所以重启后槽位**不会自动启动**，需要在面板里手动启动。
- **断网 / 休眠**：节点 SSH 断开期间调度器跳过它的槽位（`node_offline`）；重连后恢复调度，槽位进程在 Mac 上一直跑着。
- **到节点套接字的中继**：优先 SSH `direct-streamlocal`；被拒时（如 InstaBox 的 SSH 网关）回退为在节点上执行 `nc -U`。
- **停止 / 删除**：`launchctl bootout` 内核和转发器；删除时再清掉节点上的槽位目录和本机中继。
- **清除凭证**：除通用路径外，还会删掉 `cli-home/.crag-sessions`。
- **更新产物**：换了 darwin 产物（摘要变化）后，槽位详情「运维」→「重装 kernel」（`POST /vms/:id/wrap-cli/repair`）会把运行中的槽重新加载到新产物上；停止的槽下次启动时自动用新产物。

## 首版限制

- 只支持 Claude 的 CRAG v2 槽。Codex、KVM、wrap / kin-kernel、非 CRAG 数据面都会明确拒绝；运行中切换数据面也会被拒。
- 出口锁只管 Claude 及其子进程；`crag-v2-core` 本身和 `kin-proxy` 不在 Seatbelt 里。同一 macOS 用户下的其它进程也不受限。
- 隔离边界是 SSH 用户：同一节点的槽位共用这个用户、它的网络和硬件，launchd 不限制内存。需要更强隔离时，
  每个账号用单独的 macOS 用户分别接入。
- 不支持面板终端、直连通道、迁移、切内核和 Docker 类操作，这些接口对 macOS 节点返回 `native_node_unsupported` 或对应的拒绝码。
- 无人登录的 Mac 需要自动登录；用 sudo 写 LaunchDaemon（系统域、`UserName` 指定用户）可以去掉这个要求，留作后续。
