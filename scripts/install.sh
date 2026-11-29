#!/bin/sh
# MeowGate 离线安装器 (适用于 GL-MT3000 / OpenWrt 21.02 aarch64)

set -e

VERSION="1.1.0"
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ "$1" = "--uninstall" ] || [ "$1" = "--purge" ]; then
	if [ -x /usr/lib/meowgate/uninstall.sh ]; then
		exec /usr/lib/meowgate/uninstall.sh "$1"
	else
		echo "MeowGate 尚未安装。"
		exit 0
	fi
fi

echo "============================================"
echo "  MeowGate v${VERSION} for GL-MT3000 (aarch64)"
echo "============================================"

# 1. 架构检查
ARCH="$(uname -m)"
if [ "$ARCH" != "aarch64" ]; then
	echo "错误：当前架构为 ${ARCH}，本安装包仅适用于 aarch64 (MT3000)。" >&2
	exit 1
fi

# 2. 基础依赖检查
for cmd in iptables ipset ip dnsmasq lua curl; do
	if ! command -v "$cmd" >/dev/null 2>&1; then
		echo "警告：缺少系统命令 ${cmd}，可能影响部分功能。" >&2
	fi
done

# 3. 检测并平滑迁移旧版 CatProxy 配置（避免双份占用闪存及重复菜单）
WAS_RUNNING=0
MIGRATED_CFG=""
MIGRATED_CDOM=""
if [ -f /etc/config/catproxy ] && [ ! -f /etc/config/meowgate ]; then
	echo "检测到旧版 CatProxy，正在无痛迁移节点与设置至 MeowGate..."
	if pidof catproxy-xray >/dev/null 2>&1; then
		WAS_RUNNING=1
	fi
	MIGRATED_CFG="/tmp/meowgate.migrated.uci.$$"
	cp -p /etc/config/catproxy "$MIGRATED_CFG"
	if [ -f /etc/catproxy/china_domains.txt ]; then
		MIGRATED_CDOM="/tmp/meowgate.migrated.cdom.$$"
		cp -p /etc/catproxy/china_domains.txt "$MIGRATED_CDOM"
	fi
	if [ -x /usr/lib/catproxy/uninstall.sh ]; then
		/usr/lib/catproxy/uninstall.sh --purge >/dev/null 2>&1 || true
	fi
fi

# 4. 检查 /overlay 剩余空间 (至少保留 38MB 给 xray + 规则)
AVAIL_KB="$(df -k /overlay 2>/dev/null | awk 'NR==2{print $4}' || echo 999999)"
if [ -n "$AVAIL_KB" ] && [ "$AVAIL_KB" -lt 38000 ]; then
	echo "错误：/overlay 可用空间不足 (${AVAIL_KB} KB < 38000 KB)。" >&2
	exit 1
fi

# 5. 升级模式：先停旧 MeowGate 并备份用户配置
if pidof meowgate-xray >/dev/null 2>&1; then
	WAS_RUNNING=1
	/etc/init.d/meowgate stop >/dev/null 2>&1 || true
fi

BACKUP_CFG=""
if [ -f /etc/config/meowgate ]; then
	BACKUP_CFG="/tmp/meowgate.uci.bak.$$"
	cp -p /etc/config/meowgate "$BACKUP_CFG"
	echo "检测到已有配置，将保留你当前的节点和设置。"
fi

# 6. 安装 rootfs 文件（保留权限）
echo "[1/3] 正在安装 MeowGate 核心脚本与 LuCI 界面..."
tar -xzf "${SELF_DIR}/rootfs.tar.gz" -C /

# 恢复已有用户配置或迁移的旧版配置，并收紧权限为 600
if [ -n "$BACKUP_CFG" ] && [ -f "$BACKUP_CFG" ]; then
	mv "$BACKUP_CFG" /etc/config/meowgate
elif [ -n "$MIGRATED_CFG" ] && [ -f "$MIGRATED_CFG" ]; then
	mv "$MIGRATED_CFG" /etc/config/meowgate
	echo "已成功迁移旧版 CatProxy 全部节点与设置！"
fi
if [ -n "$MIGRATED_CDOM" ] && [ -f "$MIGRATED_CDOM" ]; then
	mv "$MIGRATED_CDOM" /etc/meowgate/china_domains.txt
fi
chmod 600 /etc/config/meowgate 2>/dev/null || true

# 6. 安装内嵌 Xray 核心到独立路径 /usr/bin/meowgate-xray（不覆盖 SSR Plus+ 原文件）
echo "[2/3] 正在安装内嵌 Xray 核心 (/usr/bin/meowgate-xray)..."
if [ -f "${SELF_DIR}/xray.bin" ]; then
	cp -f "${SELF_DIR}/xray.bin" /usr/bin/meowgate-xray
	chmod 755 /usr/bin/meowgate-xray
else
	echo "错误：安装包中缺少 xray.bin" >&2
	exit 1
fi

# 7. 清理 LuCI 缓存并校验核心（不重载 rpcd，避免踢掉当前 LuCI 登录会话）
echo "[3/3] 清理 LuCI 缓存并校验安装..."
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache

if [ -d /etc/nginx/gl-conf.d ] && [ -f /usr/share/gl-ngx/oui-access.lua ]; then
	cat <<'NGXEOF' > /etc/nginx/gl-conf.d/luci-ubus.conf
location ^~ /ubus {
    access_by_lua_file /usr/share/gl-ngx/oui-access.lua;
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
}
NGXEOF
	if nginx -t >/dev/null 2>&1; then
		nginx -s reload >/dev/null 2>&1 || /etc/init.d/nginx reload >/dev/null 2>&1 || true
		echo "已自动修复 GL.iNet 80 端口 LuCI /ubus RPC 反代。"
	else
		rm -f /etc/nginx/gl-conf.d/luci-ubus.conf
	fi
fi

XVER="$(/usr/bin/meowgate-xray version 2>/dev/null | head -n 1 || echo 'unknown')"
echo "核心版本: ${XVER}"

if [ "$WAS_RUNNING" -eq 1 ]; then
	echo "正在重新启动 MeowGate..."
	/etc/init.d/meowgate start || true
fi

echo ""
echo "MeowGate v${VERSION} 安装完成！"
echo "  LuCI 入口 : 路由器后台 -> 服务 (Services) -> MeowGate"
echo "  命令行工具: meowgate --help"
if pidof xray.bin >/dev/null 2>&1 && [ -f /var/etc/ssrplus/local-udp-ssr-retcp.json ]; then
	echo ""
	echo "提示：检测到 ShadowSocksR Plus+ 当前仍在运行。"
	echo "      MeowGate 与其完全隔离安装，未中断你当前网络。"
	echo "      导入节点后，可在 LuCI 页面或运行 'meowgate switch-from-ssrp' 一键切换！"
fi
