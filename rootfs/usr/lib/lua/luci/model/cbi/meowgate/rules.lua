-- MeowGate LuCI 自定义分流规则与白名单更新页
local m, s, o

m = Map("meowgate", translate("MeowGate 自定义分流规则"),
	translate("配置额外强制直连或强制代理的域名与 IP 网段，以及在线更新大陆 IP 白名单 (chnroute)。"))

s = m:section(NamedSection, "main", "global", translate("自定义分流与白名单"))
s.anonymous = true
s.addremove = false

o = s:option(DynamicList, "proxy_ips", translate("强制走代理的 IP / CIDR"))
o.datatype = "or(ip4addr,cidr4)"
o.description = translate("例如 Telegram 网段：149.154.160.0/20")

o = s:option(DynamicList, "bypass_ips", translate("强制直连绕过的 IP / CIDR"))
o.datatype = "or(ip4addr,cidr4)"

o = s:option(DynamicList, "direct_domains", translate("强制直连的域名 (走国内 DNS)"))
o.placeholder = "example.cn"

o = s:option(DynamicList, "proxy_domains", translate("强制代理的域名 (走 Xray 内置 DNS)"))
o.placeholder = "openai.com"

o = s:option(Value, "chnroute_url", translate("大陆 IP 段 (chnroute) 更新地址"))
o.default = "https://ispip.clang.cn/all_cn.txt"

o = s:option(Button, "_update_chn", translate("在线更新大陆 IP 段"))
o.inputtitle = translate("立即更新 chnroute")
o.inputstyle = "apply"
function o.write()
	luci.sys.call("/usr/bin/meowgate update-chnroute >/dev/null 2>&1")
	luci.http.redirect(luci.dispatcher.build_url("admin", "services", "meowgate", "rules"))
end

function m.on_after_commit(self)
	luci.sys.call("/etc/init.d/meowgate restart >/dev/null 2>&1 &")
end

return m
