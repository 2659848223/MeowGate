#!/bin/sh
# MeowGate 彻底卸载脚本

echo "正在停止并卸载 MeowGate..."

if [ -x /etc/init.d/meowgate ]; then
	/etc/init.d/meowgate stop >/dev/null 2>&1 || true
	/etc/init.d/meowgate disable >/dev/null 2>&1 || true
fi

if [ -x /usr/lib/meowgate/rules.sh ]; then
	/usr/lib/meowgate/rules.sh flush >/dev/null 2>&1 || true
fi
if [ -x /usr/lib/meowgate/dns.sh ]; then
	/usr/lib/meowgate/dns.sh flush >/dev/null 2>&1 || true
fi

# 清理 firewall include
if uci -q get firewall.meowgate >/dev/null 2>&1; then
	uci delete firewall.meowgate
	uci commit firewall
fi

rm -rf /usr/lib/meowgate
rm -rf /var/etc/meowgate
rm -f  /usr/bin/meowgate
rm -f  /usr/bin/meowgate-xray
rm -f  /etc/init.d/meowgate
rm -f  /etc/hotplug.d/iface/99-meowgate
rm -f  /usr/lib/lua/luci/controller/meowgate.lua
rm -f  /usr/share/rpcd/acl.d/luci-app-meowgate.json
rm -rf /usr/lib/lua/luci/model/cbi/meowgate
rm -rf /usr/lib/lua/luci/view/meowgate
rm -f  /var/log/meowgate.log
rm -rf /etc/meowgate

if [ "$1" = "--purge" ]; then
	rm -f /etc/config/meowgate
	echo "已彻底删除 /etc/config/meowgate 配置文件。"
else
	echo "已保留用户配置 /etc/config/meowgate（如需一并删除请加 --purge）。"
fi

# 清理 LuCI 缓存使菜单即时更新
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache

echo "MeowGate 卸载完成，防火墙与 DNS 已恢复正常。"
