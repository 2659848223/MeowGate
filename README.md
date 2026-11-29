# MeowGate 🐾

轻量、高稳定的 OpenWrt Xray 透明代理网关，面向 **`aarch64` (ARM64) + `iptables/ipset` + Lua LuCI** 路由器打造（已在 GL.iNet GL-MT3000 512MB 无 Swap 环境下深度实测调优）。

## 适用范围与兼容性

本工具不绑定特定路由器硬件，只要满足以下条件即可直接安装使用：

- **支持设备**：
  - **CPU 架构**：`aarch64`（64 位 ARM），涵盖 GL.iNet ARM64 系列（MT3000 / MT6000 / MT2500 / AX1800 / AXT1800 / X3000 等）以及 MT7981 / MT7986 / R2S / R4S / R5S / N1 等同类 `aarch64` 路由器与软路由；
  - **系统环境**：OpenWrt 21.02 及同代固件，或已安装 `iptables`、`ipset`、`dnsmasq`、`curl`、`lua` (5.1) 与 Lua LuCI (`luci-compat`) 的 OpenWrt 衍生固件；
  - **硬件建议**：`/overlay` 剩余闪存 ≥ 40 MB（内嵌完整 Xray 二进制），内存 ≥ 256 MB（512 MB 及以上最佳）。
- **当前限制**：
  - 暂未适配 OpenWrt 22.03+ 原生纯 `nftables (fw4)` 无 `iptables`/`ipset` 环境；
  - 预构建 `.run` 包内嵌 `linux/arm64` 版 Xray；如需用于 `x86_64` 或 `armv7`，仅需替换对应架构的 `assets/xray.bin` 后重新执行打包脚本（全部 Lua/Shell/LuCI 源码本身跨架构通用）。

---

## 核心特性

- **防 OOM 内存守护**：原生注入 `GOMEMLIMIT=150MiB`（可调档位）与 `GOGC`，常驻仅 ~25–38MB，彻底告别小内存无 Swap 路由器频繁 OOM 秒杀。
- **OpenWrt 原生 `procd` 托管**：弃用易崩溃的手写监控循环脚本，由 `procd respawn` 秒级自动拉起；内置 **启动 Fail-Safe 回滚** 与 `dnsmasq --test` 预检，绝不因配置异常导致全屋断网。
- **零 `dns2tcp` 干净 DNS 分流**：直接使用 Xray 内置 DNS 模块（`127.0.0.1:5335` 经代理 TCP 查询 + 原生 `UseIPv4` 过滤 AAAA），搭配国内直连域名表与可选 `dnsmasq-china-list`（约 5–10 万条国内域名）及 Apple CDN 加速。
- **单核支持 5 大主流协议**（基于 Xray 26.x 原生能力，无需额外多内核二进制）：
  - `VLESS`（`XTLS-Vision` / `REALITY` / `XHTTP` / `WS` / `gRPC` / `HTTPUpgrade` / `RAW`）
  - `Hysteria2`（`hysteria2://` & `hy2://`，支持 `Salamander` 混淆、端口跳跃 `udpHop`、`pinSHA256`）
  - `VMess` / `Trojan` / `Shadowsocks`（含 SS-2022）
- **现代单页 LuCI 控制台（零外部 CDN 依赖）**：
  - 亮/暗色双主题切换、3 大主 Tab + 清爽二级子 Tab；
  - 节点按「手动自建 / 订阅分组」自动归类，支持列表/卡片双视图与延迟排序；
  - 完整 **局域网访问控制**（IP / CIDR / MAC 白名单与黑名单、实时扫描在线设备一键添加、网桥接口过滤如隔离访客 Wi-Fi `br-guest`、目标端口过滤、WAN 强制代理/直连/屏蔽域名，保存后热刷新不中断核心）；
  - 可选 **节点假死自动故障转移 (Failover)**；
  - 高亮着色日志终端 + 一键深度体检（`meowgate doctor`）。
- **安全加固**：全链路 LuCI CSRF Token 校验、后端严格白名单正则输入校验、敏感配置 `chmod 600`、混合代理默认仅绑定本机回环与 `br-lan`、订阅列表 Token 自动打码。

---

## 快速安装（纯离线 `.run` 单文件包）

从 [GitHub Releases](https://github.com/2659848223/MeowGate/releases) 下载最新 `.run` 安装包，上传到路由器 `/tmp/` 后执行：

```sh
# 校验安装包完整性
sh /tmp/MeowGate_1.1.0_openwrt_aarch64.run --check

# 一键安装或无痛升级（保留现有节点与配置）
sh /tmp/MeowGate_1.1.0_openwrt_aarch64.run

# 彻底卸载并还原防火墙与 DNS
meowgate uninstall
# 如需连同配置文件一并清除：
sh /tmp/MeowGate_1.1.0_openwrt_aarch64.run --purge
```

安装完成后：
- **LuCI 网页入口**：`服务 (Services) → MeowGate`
- **命令行工具**：`meowgate --help`

---

## 🤖 AI 助手一键安装提示词

如果你正在使用带终端/SSH 能力的 AI 编程助手（如 Antigravity、Claude Code、Cursor 等），可以直接复制下面这段提示词发给 AI，由它安全完成环境检查、校验与安装：

```text
请帮我登录我的 OpenWrt 路由器（SSH 地址：<你的路由器IP，例如 192.168.1.1>，用户：root，认证方式：<密钥路径或密码>），安全安装开源项目 https://github.com/2659848223/MeowGate ：

1. 先只读检查路由器兼容性：确认架构为 aarch64、/overlay 可用空间 >= 40MB、系统具备 iptables/ipset/dnsmasq/lua/curl；若不符合条件请立即停止并告诉我原因，不要强行安装。
2. 从 https://github.com/2659848223/MeowGate/releases/latest 获取最新版 .run 安装包与 SHA256SUMS.txt，下载到路由器 /tmp 目录并核对 SHA256 校验值。
3. 先运行 `sh /tmp/MeowGate_*.run --check` 自检，通过后执行安装（MeowGate 安装在独立路径，不会覆盖或中断我路由器上现有的代理服务），装完立即删除 /tmp 下的临时安装包。
4. 运行 `meowgate doctor` 和 `df -h /overlay` 把体检结果和 LuCI 访问入口告诉我；在我确认导入节点前，不要擅自停用我原有的代理插件，也不要读取或泄露我路由器里的现有节点密钥。
```

---

## 常用命令行 (CLI)

```sh
meowgate status                 # 查看运行状态、内存占用、当前节点与外网 204 连通性
meowgate add '<分享链接>'       # 导入单条 vless/vmess/trojan/ss/hy2 链接
meowgate list                   # 列出所有节点与延迟
meowgate use <ID或关键词>       # 切换主节点
meowgate test                   # 批量 TCPing 测速
meowgate sub add <别名> <URL>   # 添加订阅
meowgate sub update             # 更新全部启用订阅
meowgate update-chnroute        # 在线更新大陆 IP 白名单
meowgate update-china-domains   # 在线更新完整国内直连域名表
meowgate doctor                 # 一键深度体检（内存/procd/防火墙/DNS/conntrack/OOM）
```

---

## 从源码构建离线 `.run` 安装包

仓库本身不包含 `xray.bin` 二进制文件。除了在 GitHub Actions 中点击 **Run workflow** 自动打包外，也可在本地自行构建：

1. 从 [Xray-core Releases](https://github.com/XTLS/Xray-core/releases) 下载对应目标架构的压缩包（`aarch64` 选 `Xray-linux-arm64-v8a.zip`，推荐 `26.x` 及以上以获得原生 Hysteria2 支持）；
2. 解压其中的 `xray` 二进制，重命名为 `xray.bin` 放入 `assets/xray.bin`；
3. 运行打包脚本（Windows / Linux / macOS 通用，仅需 Python 3）：
   ```bash
   python build/build_run.py
   ```
4. 当前目录将生成带 SHA256 自校验的离线单文件安装包（可通过环境变量 `MEOWGATE_VERSION` 指定版本号）。

---

## 架构概览

```text
meowgate/
├── .github/workflows/               # CI 语法质检 & 自动拉取最新 Xray 打包发布 Release
├── build/build_run.py               # 纯 Python 自解压 .run 打包器 (统一 LF + POSIX 权限 + SHA256)
├── scripts/install.sh               # 离线安装器 (含升级保留配置与 GL.iNet 80 端口 /ubus 修复)
├── tests/test_meowgate.lua          # Lua 5.1 协议解析与 Xray 配置生成单测
└── rootfs/
    ├── etc/config/meowgate          # UCI 默认配置
    ├── etc/init.d/meowgate          # OpenWrt procd 守护服务 (含 Fail-Safe 回滚)
    ├── etc/hotplug.d/iface/         # WAN 重拨自动重解析节点 IP 并刷新规则
    ├── etc/meowgate/                # 内置 chnroute.txt / direct_domains.txt / apple_domains.txt
    └── usr/
        ├── bin/meowgate             # 统一 CLI 工具
        ├── lib/meowgate/            # common / uri_parser / gen_xray / tester / rules / dns / watchdog / uninstall
        ├── lib/lua/luci/            # LuCI Controller + 单页现代控制面板 (dashboard.htm)
        └── share/rpcd/acl.d/        # rpcd 标准权限声明
```

## License

[MIT](./LICENSE)
