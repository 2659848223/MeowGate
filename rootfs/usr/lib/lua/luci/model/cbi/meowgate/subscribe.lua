-- MeowGate LuCI 订阅管理页
local m, s, o

m = Map("meowgate", translate("MeowGate 订阅管理"),
	translate("管理机场订阅链接与节点过滤规则。订阅更新会保留手动导入的节点。"))

s = m:section(NamedSection, "sub", "subscribe", translate("订阅拉取选项"))
s.anonymous = true
s.addremove = false

o = s:option(Flag, "proxy", translate("通过 MeowGate 代理拉取订阅"))
o.default = "0"
o.rmempty = false

o = s:option(Value, "user_agent", translate("User-Agent"))
o.default = "v2rayN/7.0"

o = s:option(Value, "filter_words", translate("排除节点关键词 (用 | 或 / 分隔)"))
o.default = "过期时间|剩余流量|官网|防失联|回国|重置|套餐|地址|群"

o = s:option(Button, "_update_now", translate("立即更新全部订阅"))
o.inputtitle = translate("立即拉取订阅")
o.inputstyle = "apply"
function o.write()
	luci.sys.call("/usr/bin/meowgate sub update >/dev/null 2>&1")
	luci.http.redirect(luci.dispatcher.build_url("admin", "services", "meowgate", "dashboard"))
end

s = m:section(TypedSection, "sub_item", translate("订阅地址列表"))
s.template = "cbi/tblsection"
s.anonymous = true
s.addremove = true

o = s:option(Flag, "enabled", translate("启用"))
o.default = "1"
o.rmempty = false

o = s:option(Value, "alias", translate("名称"))
o.rmempty = false

o = s:option(Value, "url", translate("订阅 URL"))
o.rmempty = false

return m
