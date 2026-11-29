-- MeowGate LuCI 基础设置页
local m, s, o
local uci = require("luci.model.uci").cursor()

m = Map("meowgate", translate("MeowGate 基础设置"),
	translate("专为 GL-MT3000 优化的轻量 Xray 透明代理，使用 OpenWrt 原生 procd 守护与内置 GOMEMLIMIT 防 OOM。"))

s = m:section(NamedSection, "main", "global", translate("核心与代理设置"))
s.anonymous = true
s.addremove = false

o = s:option(Flag, "enabled", translate("启用 MeowGate"))
o.rmempty = false

o = s:option(ListValue, "active_node", translate("当前主节点"))
o:value("", translate("-- 请选择节点 --"))
uci:foreach("meowgate", "node", function(n)
	local label = string.format("[%s] %s (%s:%s)", n.protocol or "?", n.alias or n[".name"], n.server or "", n.port or "")
	o:value(n[".name"], label)
end)

o = s:option(ListValue, "run_mode", translate("分流模式"))
o:value("chnroute", translate("大陆白名单 (国内直连，国外走代理)"))
o:value("global",   translate("全局代理 (除内网与节点 IP 外全部走代理)"))
o.default = "chnroute"

o = s:option(Flag, "router_proxy", translate("路由器自身流量走代理"))
o.default = "1"
o.rmempty = false

o = s:option(Flag, "udp_enable", translate("启用 UDP 透明代理 (TPROXY)"))
o.default = "0"
o.rmempty = false
o.description = translate("适合游戏或 QUIC 流量；日常网页与视频保持关闭可更省内存。")

o = s:option(Flag, "socks_enable", translate("启用本地混合代理 (SOCKS5 + HTTP)"))
o.default = "1"
o.rmempty = false

o = s:option(Value, "socks_port", translate("本地混合代理端口"))
o.datatype = "port"
o.default = "1080"
o:depends("socks_enable", "1")

o = s:option(Value, "tcp_port", translate("TCP 透明代理端口"))
o.datatype = "port"
o.default = "1234"

o = s:option(Value, "udp_port", translate("UDP TPROXY 端口"))
o.datatype = "port"
o.default = "1235"
o:depends("udp_enable", "1")

-- DNS 设置
s = m:section(NamedSection, "main", "global", translate("DNS 分流（Xray 内置，无需 dns2tcp）"))
s.anonymous = true
s.addremove = false

o = s:option(Value, "dns_port", translate("Xray 内置 DNS 监听端口"))
o.datatype = "port"
o.default = "5335"

o = s:option(Value, "remote_dns", translate("国外上游 DNS (通过代理 TCP 查询)"))
o.datatype = "ip4addr"
o.default = "8.8.8.8"

o = s:option(Value, "china_dns", translate("国内直连 DNS"))
o.datatype = "ip4addr"
o.default = "223.5.5.5"

o = s:option(Flag, "filter_aaaa", translate("过滤国外域名 IPv6 (AAAA) 记录"))
o.default = "1"
o.rmempty = false

o = s:option(Flag, "apple_direct", translate("Apple 常用 CDN 国内直连加速"))
o.default = "1"
o.rmempty = false

-- 内存与稳定性
s = m:section(NamedSection, "main", "global", translate("内存保护与日志"))
s.anonymous = true
s.addremove = false

o = s:option(ListValue, "mem_limit", translate("Xray 内存软上限 (GOMEMLIMIT)"))
o:value("100MiB", "100MiB (极致保守)")
o:value("128MiB", "128MiB (稳妥)")
o:value("150MiB", "150MiB (推荐：MT3000 512MB 平衡点)")
o:value("180MiB", "180MiB (较宽松)")
o.default = "150MiB"

o = s:option(Value, "gogc", translate("Go GC 阈值 (GOGC)"))
o.datatype = "uinteger"
o.default = "100"
o.description = translate("默认 100 配合 GOMEMLIMIT 几乎零性能损耗；如需更激进回收可设为 50。")

o = s:option(ListValue, "log_level", translate("Xray 日志级别"))
o:value("none",    "none")
o:value("error",   "error")
o:value("warning", "warning (推荐)")
o:value("info",    "info")
o.default = "warning"

function m.on_after_commit(self)
	luci.sys.call("/etc/init.d/meowgate restart >/dev/null 2>&1 &")
end

return m
