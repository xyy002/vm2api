# macOS 节点 CRAG 生产部署

本文说明线上怎样把我们自己构建的 darwin/arm64 CRAG 接到 vm2api，让 Apple Silicon Mac 节点承载 CRAG 槽。
节点本身的准备、预检项和运行行为见 [MACOS_NODE.md](MACOS_NODE.md)，这里只讲构建、发布、授权、升级和回滚。

> 状态：实验性。完整链路已在两台 Mac 上用**测试密钥**跑通（CRAG 6.0.38 `crag-v2-core` + 官方 Claude 2.1.337 +
> `protocol_spec.2.1.337.json`，内核报告规格 2.1.337、Seatbelt 生效、授权有效）。**正式密钥和真实推理还没有验证过**，
> 上线时先按第 7 节做金丝雀。
>
> 可以先不做授权：用 `darwin-unlicensed` 构建 core，并在控制面设 `KIN_DARWIN_CRAG_LICENSE=off`，见第 6.1 节。
> 这条路径已在本机 E2E 跑通到内核健康（`license: disabled`）；真实推理同样没验证过。

## 1. 整体形态

| 角色 | 放什么 | 谁管 |
| --- | --- | --- |
| 构建机（Apple Silicon Mac） | CRAG 源码、Rust 1.98.0、生产**公钥** | 发布负责人 |
| 签发机（现有的 release vault） | `issuer-private.pem`、`payload-key.json`、`crag-license` | 持有发行密钥的人，私钥不离开这台机器 |
| 控制面（Linux，`docker-compose.yml`） | darwin 产物目录、槽位的设备密钥和授权 | 运维 |
| Mac 节点 | 控制面经 SSH 上传的产物和授权 | 运维 |

数据流：构建机产出 4 个文件（绑代理时再加 `kin-proxy`，见 3.5）→ 拷到控制面的产物目录 → 槽位启动时控制面按摘要上传到节点 → launchd 运行
`crag-v2-core --gateway-worker`。授权走离线 `CRAGL1`：面板给出机器码 → 签发机签发 → 面板粘贴 → 控制面推到节点。

当前只支持**明文 core**：vm2api 不认 CRAG 的加密 darwin 包（`crag-v2` 启动器 + `crag-v2.payload.enc`），
CRAG 的 `package-vm2api.mjs --arch darwin-arm64` 目前也会拒绝 2.1.337。上线前请先读第 10 节的风险。

## 2. 密钥关系（必须对齐）

macOS 槽没有在控制面安装的 CRAG 树，控制面校验它的授权时用的是**控制面自己已安装的 Linux CRAG 包**的身份
（`deploy/payload.json` 的 `crag_authorization`）：

| 项 | 值 |
| --- | --- |
| `issuer_public_key_id` | `9dbb4bc2109f1637e64174d80d659168910843b34dbe4870f70a14af49ccb902` |
| 公钥 PEM 文件 SHA-256 | `a38372fb87af66678f7823538f2cf8b9fa7e0f3cbefcd612a4d5c47ebef10126` |
| `payload_key_id` | `835451e266145220a2e75b1f39ff22a0d7b17be48395553a24666b1946e0333a` |

所以三处必须用同一套生产密钥：

1. **构建**：`crag-v2-core` 编译时嵌入的公钥（`CRAG_LICENSE_PUBLIC_KEY_FILE`）必须是上面这把。内核用它验 L1 签名。
2. **签发**：L1 必须用对应的 `issuer-private.pem` 签，并用生产 `payload-key.json`（id `835451e2…`）。
   控制面会核对 L1 的 `payload_key_id`，不一致报 `license_payload_key_mismatch`；签名不对报 `license_invalid`。
3. **控制面**：已安装正常的 Linux CRAG 包（线上本来就有）。

不要为 Mac 单独生成一套密钥，也不要用废弃的 `037adcb9…`。

## 3. 构建 darwin 产物

在 Apple Silicon 构建机上，使用 `dofastted/crag` 的 `feat/macos-native-port` 分支（macOS 移植还没合入 `main`），
记下提交号。仓库的 `mise.toml` 锁定 Rust 1.98.0。

### 3.1 准备生产公钥

公钥是公开信息，直接从 vm2api 的 `deploy/payload.json` 取，不需要从 vault 拷：

```sh
cd /path/to/vm2api
python3 -c "import json;print(json.load(open('deploy/payload.json'))['crag_authorization']['issuer_public_key_pem'],end='')" \
  > /tmp/crag-issuer-public.pem
shasum -a 256 /tmp/crag-issuer-public.pem                                     # 期望 a38372fb…0126
openssl pkey -pubin -in /tmp/crag-issuer-public.pem -outform DER | tail -c 32 | shasum -a 256   # 期望 9dbb4bc2…b902
```

两个值任何一个对不上就停下。

### 3.2 编译

```sh
cd /path/to/crag
git checkout feat/macos-native-port && git pull --ff-only && git rev-parse HEAD

# 共享内存插件
OUT_PATH=/tmp/crag_cc_shm.node mise exec -- bash scripts/build-shm-addon.sh

export CRAG_LICENSE_PUBLIC_KEY_FILE=/tmp/crag-issuer-public.pem
export CRAG_SHM_ADDON_PATH=/tmp/crag_cc_shm.node
export RUSTFLAGS="--remap-path-prefix=$HOME=/build-home --remap-path-prefix=$PWD=/crag"
mise exec -- cargo build --locked --release --bin crag-v2-core --target aarch64-apple-darwin
```

- 不设 `CRAG_LICENSE_PUBLIC_KEY_FILE` 时编译也会成功，但内核里没有公钥，所有授权都无效。
- `CRAG_SHM_ADDON_PATH` 在编译时把插件嵌进内核；我们同时也把 `crag_cc_shm.node` 放进产物，vm2api 启动时会设置同名环境变量指向它。两种方式有一种即可，两者都做最稳。
- 不需要 `crag-v2` 启动器，也不需要 `CRAG_MASTER_PAYLOAD_WRAP`（那是加密包用的）。
- **免授权版本**（第 6.1 节）：在 `cargo build` 上加 `--features darwin-unlicensed`，其余不变。这个 feature 目前在 CRAG 的
  `feat/macos-unlicensed` 分支上（基于 `feat/macos-align-gaps`），合入前从那个分支构建。它只在 macOS 目标上生效，
  Linux 构建加了也不会关掉授权。免授权版本的 `--version` 带 `-unlicensed` 后缀（如 `6.0.39-native-v4-unlicensed`），
  版本目录名也建议带上 `-unlicensed`，避免和授权版本混用。

### 3.3 准备 Claude 和协议规格

- Claude 必须是官方 darwin-arm64 **2.1.337**（2.1.339 及以后、包括 2.1.348，在 macOS 上不执行预加载，槽位起不来）。
  从 `https://downloads.claude.ai/claude-code-releases/2.1.337/darwin-arm64/claude` 下载，或用已安装的
  `~/.local/share/claude/versions/2.1.337`。**不得重新签名。**
- 协议规格用 CRAG 仓库的 `specs/protocol_spec.2.1.337.json`，改名为 `protocol_spec.json`。6.0.38 起内核内嵌的是 2.1.348 的规格，
  缺这个文件时内核会报 `claude binary version mismatch … expected 2.1.348` 并被 launchd 反复拉起。

### 3.4 组装和自检

```sh
REL=crag-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)-$(git rev-parse --short HEAD)-claude2.1.337
mkdir -p "/tmp/$REL"
cp target/aarch64-apple-darwin/release/crag-v2-core "/tmp/$REL/"
cp "$CRAG_SHM_ADDON_PATH"                              "/tmp/$REL/crag_cc_shm.node"
cp /path/to/claude-2.1.337                             "/tmp/$REL/claude"
cp specs/protocol_spec.2.1.337.json                    "/tmp/$REL/protocol_spec.json"
chmod 0755 "/tmp/$REL/crag-v2-core" "/tmp/$REL/crag_cc_shm.node" "/tmp/$REL/claude"
chmod 0644 "/tmp/$REL/protocol_spec.json"
cd "/tmp/$REL"

lipo -archs crag-v2-core crag_cc_shm.node claude       # 都应含 arm64
otool -L crag-v2-core                                  # 只应链接 /usr/lib 和 /System/Library
./crag-v2-core --version
codesign --verify --strict \
  -R='anchor apple generic and certificate leaf[subject.OU] = "Q6L2SF6YDW" and identifier "com.anthropic.claude-code"' claude
shasum -a 256 claude     # 必须是 75b51a9f6ec341865954479a8ea2096e4831222816712b51bb32ace1ee45657f
python3 -c "import json;print(json.load(open('protocol_spec.json'))['claude_version'])"   # 2.1.337
strings crag-v2-core | grep -c '/Users/'               # 记录数量；remap 生效后应明显减少

shasum -a 256 crag-v2-core crag_cc_shm.node claude protocol_spec.json > SHA256SUMS
printf 'crag_commit=%s\nbuilt_at=%s\n' "$(git -C /path/to/crag rev-parse HEAD)" "$(date -u +%FT%TZ)" > BUILDINFO
```

`claude` 的 SHA-256 来自 CRAG 的 `crates/crag-native/src/claude_platform_lock.json`，内核启动时也会核对它。

### 3.5 kin-proxy（槽位要绑代理时）

`kin-proxy` 在 vm2api 仓库里构建，和控制面用同一个提交：

```sh
cd /path/to/vm2api
cargo build --locked --release -p proxy-daemon --bin kin-proxy --target aarch64-apple-darwin
cp target/aarch64-apple-darwin/release/kin-proxy "/tmp/$REL/"
chmod 0755 "/tmp/$REL/kin-proxy"
lipo -archs "/tmp/$REL/kin-proxy"      # arm64
(cd "/tmp/$REL" && shasum -a 256 crag-v2-core crag_cc_shm.node claude protocol_spec.json kin-proxy > SHA256SUMS)
```

只用本机出口的话可以不放。放了 `kin-proxy` 还要求 `crag-v2-core` 带出口锁（CRAG `feat/macos-unlicensed` 分支起，
`crag-v2-core --print-capabilities` 输出里有 `darwin_egress_lock_v1`），否则绑代理的槽启动报 `native_proxy_unsupported`。
## 4. 发布到控制面

### 4.1 目录布局（首次）

控制面容器只持久化 `vms`、`data`、`bin`、`share`、`store`、`config` 六个目录，默认的 `<项目>/payload/darwin-arm64`
在镜像里，升级镜像就没了。所以放在 `share` 下，用版本目录加 `current` 软链：

```
<安装目录>/share/crag-darwin/
  releases/<REL>/        crag-v2-core  claude  crag_cc_shm.node  protocol_spec.json  [kin-proxy]  SHA256SUMS  BUILDINFO
  current -> releases/<REL>      # 相对路径，宿主和容器里都能解析
```

在 `<安装目录>/.env` 加一行，然后重建控制面容器让它生效（这一步会重启控制面，放在维护窗口，或按 [BLUEGREEN.md](BLUEGREEN.md) 做）：

```sh
echo 'KIN_DARWIN_PAYLOAD_DIR=/opt/vm2api/share/crag-darwin/current' >> .env
docker compose up -d vm2api
```

控制面只在启动时读这个变量；之后换产物不需要再重启控制面。

### 4.2 上传一个版本

```sh
# 构建机
rsync -a "/tmp/$REL" cp-host:/tmp/
# 控制面
cd <安装目录>/share/crag-darwin
mkdir -p releases && mv "/tmp/$REL" releases/
(cd "releases/$REL" && sha256sum -c SHA256SUMS)
ln -s "releases/$REL" current.new && mv -T current.new current     # 原子切换
```

- 已发布的版本目录**只读不改**。控制面按「路径 + 大小 + 修改时间」缓存摘要，原地覆盖文件可能不被发现。换任何文件都新建一个版本目录。
- 首次切换后，在面板「集群」里对 Mac 节点重新预检，「产物」一项应通过；缺文件报 `native_payload_missing`，不是 arm64 Mach-O 或规格不合法报 `native_payload_invalid`。

## 5. 节点和槽位

1. 按 [MACOS_NODE.md](MACOS_NODE.md) 准备 Mac：远程登录、该用户保持图形界面登录（无人值守开自动登录）、`sudo pmset -a sleep 0`。
   生产上建议用专门的非管理员 macOS 用户，只开公钥登录。
2. 面板「集群」探测、核对指纹、接入。
3. 新建槽位：选这个节点，数据面选 CRAG（其它数据面返回 `409 native_dataplane_unsupported`）。建好后先完成第 6 节的授权再启动
   （免授权模式下直接启动）。
4. 出口二选一：
   - 本机出口（`px-local` 或节点自己的本机出口）：这种槽不能在面板「导入凭证」（控制面不会用自己的网络替节点换票，
     返回 `proxy_unavailable`），凭证要走登录终端。
   - SOCKS5 / HTTP 代理：产物里要有 `kin-proxy`，core 要带出口锁（3.5 节），否则返回 `native_proxy_unsupported`。
     节点上多一个转发器服务，Claude 的出站全部经它走代理，直连会被 Seatbelt 拒绝，行为见 [MACOS_NODE.md](MACOS_NODE.md)「代理出口」。
     上游代理要能从 Mac 连上。可以在面板「导入凭证」，控制面经同一条代理换票。

## 6. 授权（CRAGL1）

macOS 槽只接受离线 `CRAGL1`。商城 / Authority 的 `CRAGR1` 和通用码 `CRAGU1` 都会被拒（`crag_v2_unsupported_placement`），
所以每个槽都要单独签发。

1. 面板打开槽位的授权页，复制机器码（`CRAGM1.` 开头）。它包含槽 id、`sha256(IOPlatformUUID)` 和控制面为这个槽生成的设备公钥；
   每次查看都会经 SSH 重新读 UUID，节点连不上时响应带 `node_error`。
2. 把机器码交给签发机，存成文件后签发：

   ```sh
   crag-license issue \
     --issuer-private-key ~/.local/state/crag-release-vault/crag/issuer-private.pem \
     --payload-key        ~/.local/state/crag-release-vault/crag/payload-key.json \
     --machine-code-file  mc-<槽id>.txt \
     --term 1m \
     --out  l1-<槽id>.txt
   ```

   `--term` 可选 `1m` / `3m` / `6m` / `1y`。输出文件不会被覆盖。
3. 把 `l1-<槽id>.txt` 的内容粘到面板授权页提交。成功后控制面把 `device.json` 和 `registration.code`
   推到节点的 `~/.vm2api/vms/<id>/run/crag-license/`；推送失败时响应带 `node_error`，下次启动槽位会再推。
4. 启动槽位，按第 8 节确认内核真的起来了（槽位有凭证时启动接口会等内核健康，没有凭证时不等）。

需要重新签发的情况：

- 到期前续期：签一张新的 L1 粘进去即可。
- 换了 Mac（`IOPlatformUUID` 变了）、删了槽重建（槽 id 变了）、或控制面丢了这个槽的设备密钥：机器码会变，旧 L1 失效。
- 设备密钥存在控制面的 `<安装目录>/vms/<id>/run/crag-license/device.json`，UUID 存在 `vms/<id>/crag-platform-uuid`。
  备份 `vms/` 就能保住授权。

> 修复记录：之前网关派发前的授权校验对 macOS 槽按 Linux 的 `machine-id` 核对设备，持有效 L1 的 Mac 槽也会在派发时被拒
> （`license_binding_mismatch`）。现在网关对 Mac 槽按 `sha256(crag-platform-uuid)` 核对，和机器码一致。
> 旧版本的控制面上，Mac 槽走授权模式是派不出请求的。

### 6.1 免授权模式（可选）

不想给每个 Mac 槽签发 L1 时，可以整体关掉 macOS 槽的授权。**两边必须同时做**：

1. core 用 `--features darwin-unlicensed` 构建（第 3.2 节），按第 4 节发布。
2. 控制面 `<安装目录>/.env` 加 `KIN_DARWIN_CRAG_LICENSE=off`（也认 `0` / `false` / `no`），然后重建控制面容器
   （`docker compose up -d vm2api`）。控制面和网关都只在启动时读这个变量。

生效后：

- 开关对**所有** Mac 节点上的槽生效；Linux 槽、KVM 槽不受影响，照旧要授权。
- 面板授权页显示「未启用授权」，接口返回 `{status:"disabled", valid:true, kind:"disabled"}`，不再经 SSH 读 UUID；
  提交授权码返回 `409 crag_license_disabled`。
- 控制面不再往节点推授权文件，启动槽位时会删掉节点上残留的 `run/crag-license/` 文件。
- 网关派发前不再要求这些槽有授权。
- 内核 `/health` 里是 `license: {status:"disabled", valid:true}`。

两边不一致时的表现：

| core | 控制面开关 | 结果 |
| --- | --- | --- |
| 授权版 | `off` | 节点上没有授权文件，内核报 `registration required` 退出，launchd 反复拉起。 |
| 免授权版 | 未设置 | 面板仍要求 L1，没有 L1 的槽派发时被网关拒（`license_required` / `license_unconfigured`）；有 L1 也只是被内核忽略。 |

切回授权模式：换回授权版 core 并对槽「重装 kernel」，去掉 `.env` 里的开关并重建控制面容器，再按本节前面的步骤给每个槽签发 L1。

## 7. 首次上线（金丝雀）

1. 一台 Mac、一个槽、一个可以出问题的账号。
2. 按第 3～6 节走完，确认第 8 节的检查都正常。
3. 发几条真实请求（含流式和工具调用），对比同账号在 Linux 槽上的表现。
4. 观察至少一天：内核日志、launchd 的重启次数、Mac 的内存和休眠。
5. 再逐步加槽。同一 macOS 用户下的槽共用网络出口和硬件，按机器内存控制槽数。

## 8. 日常检查

在 Mac 上（`<id>` 为槽 id）：

```sh
launchctl print gui/$(id -u)/com.vm2api.slot.<id>.kernel | grep -E 'state =|runs =|last exit'
tail -n 100 ~/.vm2api/vms/<id>/logs/kernel.log
ls ~/.vm2api/native/                 # 每个摘要一个目录
~/.vm2api/native/<摘要>/crag-v2-core --version   # 免授权版带 -unlicensed 后缀

# 绑了代理的槽
launchctl print gui/$(id -u)/com.vm2api.slot.<id>.proxy | grep -E 'state =|runs ='
P=$(cat ~/.vm2api/vms/<id>/run/kin-proxy.port); lsof -nP -iTCP:$P -sTCP:LISTEN   # 只应有 kin-proxy
tail -n 50 ~/.vm2api/vms/<id>/logs/proxy.log
```

- `state = running` 且 `runs` 不再增长才算正常。`runs` 一直涨、`last exit code` 非 0 说明在崩溃循环，看 kernel.log。
- 常见报错：`claude binary version mismatch`（Claude 或规格不对）、授权无效（密钥不对齐或过期）、`launchd_gui_required`（用户没登录图形界面）、
  `egress_lock_unavailable`（绑了代理但 core 装不上出口锁）、`native_proxy_unready`（转发器没起来或端口被别的进程占了，看 proxy.log）。
- **Mac 重启后槽位不会自动启动**，要在面板里逐个启动。
- Mac 休眠或断网期间调度器跳过它的槽（`node_offline`），恢复后自动回来。

## 9. 升级和回滚

### 升级 CRAG（或换产物里的任何文件）

1. 按第 3 节构建新版本，按 4.2 上传成新的版本目录并切换 `current`。
2. 先挑一个槽：槽位详情 →「运维」→「重装 kernel」（`POST /api/panel/vms/:id/wrap-cli/repair`）。
   对 macOS 槽，它会在摘要变化时上传新产物并把运行中的槽重启到新产物上；摘要没变或槽已停止时不动（停止的槽下次启动时自动用新产物）。
3. 金丝雀槽按第 8 节检查通过后，再逐个对其它槽执行。重装会重启内核，进行中的请求会断，避开高峰。

Claude 版本暂时只能停在 2.1.337，见 CRAG 的 `docs/MACOS_PORT.md`「Claude 2.1.348 与注入方式」。

### 回滚

```sh
cd <安装目录>/share/crag-darwin
ln -s releases/<上一个REL> current.new && mv -T current.new current
```

然后对受影响的槽再执行一次「重装 kernel」。旧摘要目录还在节点上，不需要重新上传。
因此控制面上至少保留上一个版本目录，节点上的旧目录也别急着删。

### 清理

节点上的 `~/.vm2api/native/<摘要>` 不会自动清理。确认没有槽在用后手动删：

```sh
grep -l <摘要> ~/.vm2api/vms/*/launchd/*.plist   # 没有输出才可以删
rm -r -f ~/.vm2api/native/<摘要>
```

## 10. 风险（上线前需要确认接受）

- **明文 core 落在节点上**：`crag-v2-core` 以明文二进制存放在 `~/.vm2api/native/<摘要>/`，而且 macOS 版没有 VMP 保护。
  这违背 CRAG「明文 core 留在构建侧」的交付边界。只在我们完全掌控的 Mac 上部署。
- **生产载荷密钥可被节点用户解出**：节点上的 `device.json`（设备私钥）加 L1（包着载荷密钥）足以还原 `835451e2…` 这把载荷密钥，
  它同样用于 Linux 的加密包。Linux 集群槽也会把这两份文件下发到节点，但 Mac 节点通常管控更松，风险更高。
- **没有签名和公证**：`crag-v2-core` 没有 Developer ID 签名。
- **隔离边界是 SSH 用户**：同一用户下的槽能互相读文件，launchd 不限内存。需要强隔离时每个账号用单独的 macOS 用户分别接入。
- **没有凭证时启动不等健康**：这时启动接口在内核就绪前就返回成功，要按第 8 节人工确认。
- **代理出口只锁 Claude**：出口锁作用于 Claude 及其子进程；`crag-v2-core`、`kin-proxy` 和同一 macOS 用户下的其它进程不受限。
  `kin-proxy.json` 里有上游代理账密（0600），节点用户能读到。
- **重启后不自启**、**旧产物不清理**：见第 8、9 节。
- **免授权模式没有任何授权约束**（第 6.1 节）：拿到节点上 `crag-v2-core` 的人可以在任何 Mac 上运行它，不受期限和设备绑定限制，
  加上它是明文、没有 VMP，泄露的代价比授权版高。好处是节点上不再有 `device.json` 和 L1，上一条载荷密钥的风险不存在。
  免授权版本不要发到不完全受控的机器上，也不要和授权版本放在同一个版本目录里。
- **节点要开 sftp**：上传产物用 SFTP。节点 sshd 没有 `Subsystem sftp` 或 sftp 无响应时，打开 SFTP 最多等 15 秒
  （开通道和 `INIT` 握手各 15 秒，`SFTP_START_TIMEOUT`），之后启动失败并报 `sftp_failed`（`SFTP init: timed out`），
  不再一直挂着。macOS 默认开着 sftp，改过 `sshd_config` 的机器要确认。上传被中断（例如控制面重启）留下的
  `native/<digest>.tmp-*` 目录，会在下次上传前按 60 分钟未改动清掉。
- **未验证**：正式密钥签发的 L1、真实上游推理、长时间运行。

## 附：相关代码位置

- 产物目录与摘要：`crates/control-plane/vm2-cluster/src/native_slot.rs`（`native_payload_dir`、`describe_native_payload`、`refresh_native_slot_payload`）
- `KIN_DARWIN_PAYLOAD_DIR` 的读取：`crates/gateway/gateway-bin/src/cp_wire/slots.rs`
- macOS 槽的授权身份：`crates/control-plane/vm2-crag/src/license/slot.rs`（`authority`、`native_darwin`、`activate_license`）
- 代理出口：`vm2-cluster/src/native_slot.rs`（`native_upstream`、`allocate_proxy_port_script`、`proxy_plist`、`proxy_listening_script`、`kick_native_kernel`）、
  `vm2-slot/src/kernel_config.rs`（`apply_darwin_crag_overlay`）、`vm2-hostports/src/kernel.rs`（`native_kick`）；CRAG 侧 `crates/crag-native/src/sandbox/`（`EgressLock`）
- 免授权开关：`vm2-crag/src/license/slot.rs`（`darwin_license_disabled`、`native_unlicensed`）、
  `crates/gateway/gateway-risk/src/crag_license.rs`（`with_darwin_unlicensed`、`native_platform_uuid`）、
  `crates/control-plane/vm2-panel/src/handlers/crag.rs`；CRAG 侧 `apps/crag/kernel_license_hook.rs`（`UnlicensedHook`）
