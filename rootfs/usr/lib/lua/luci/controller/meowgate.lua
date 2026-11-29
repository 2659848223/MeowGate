-- MeowGate v1.1.0 LuCI Controller & Hardened JSON API (CSRF + Input Validation + Masking)
module("luci.controller.meowgate", package.seeall)

function index()
	if not nixio.fs.access("/etc/config/meowgate") then
		return
	end

	local page = entry({"admin", "services", "meowgate"}, template("meowgate/dashboard"), _("MeowGate"), 20)
	page.dependent = false
	page.leaf = false

	entry({"admin", "services", "meowgate", "api_status"}, call("api_status")).leaf = true
	entry({"admin", "services", "meowgate", "api_action"}, call("api_action")).leaf = true
end

local function load_meowgate_libs()
	if not package.path:find("/usr/lib/?.lua", 1, true) then
		package.path = "/usr/lib/?.lua;" .. package.path
	end
	local common = require("meowgate.common")
	local parser = require("meowgate.uri_parser")
	local tester = require("meowgate.tester")
	return common, parser, tester
end

local function write_json(tbl)
	luci.http.prepare_content("application/json")
	luci.http.write_json(tbl)
end

local function check_csrf()
	local expected = luci.dispatcher.context and luci.dispatcher.context.authtoken
	if expected and expected ~= "" then
		local got = luci.http.formvalue("token") or ""
		if got ~= expected then
			luci.http.status(403, "Forbidden")
			write_json({ ok = false, message = "CSRF 校验失败或会话已过期，请刷新页面后重试" })
			return false
		end
	end
	return true
end

local function get_system_mem()
	local total, avail = 0, 0
	local f = io.open("/proc/meminfo", "r")
	if f then
		for line in f:lines() do
			local k, v = line:match("^([^:]+):%s*(%d+)")
			if k == "MemTotal" then total = tonumber(v) or 0
			elseif k == "MemAvailable" then avail = tonumber(v) or 0 end
		end
		f:close()
	end
	return math.floor(total / 1024), math.floor(avail / 1024)
end

local function get_lan_devices()
	local by_ip = {}
	local f = io.open("/tmp/dhcp.leases", "r")
	if f then
		for line in f:lines() do
			local _, mac, ip, host = line:match("^(%S+)%s+(%S+)%s+(%S+)%s+(%S+)")
			if ip and mac then
				by_ip[ip] = {
					ip   = ip,
					mac  = mac:upper(),
					name = (host and host ~= "*") and host or "",
				}
			end
		end
		f:close()
	end
	local af = io.open("/proc/net/arp", "r")
	if af then
		local first = true
		for line in af:lines() do
			if first then
				first = false
			else
				local ip, _, flags, mac, _, dev = line:match("^(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s+(%S+)")
				if ip and mac and flags ~= "0x0" and mac ~= "00:00:00:00:00:00" and dev and dev:match("^br%-") then
					if not by_ip[ip] then
						by_ip[ip] = { ip = ip, mac = mac:upper(), name = "" }
					elseif by_ip[ip].mac == "" then
						by_ip[ip].mac = mac:upper()
					end
				end
			end
		end
		af:close()
	end

	local list = {}
	for _, v in pairs(by_ip) do list[#list + 1] = v end
	table.sort(list, function(a, b) return a.ip < b.ip end)
	return list
end

local function get_lan_ifaces()
	local list, seen = {}, {}
	local out = luci.sys.exec("ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1") or ""
	for dev in out:gmatch("[^\r\n]+") do
		if (dev:match("^br%-") or dev:match("^lan")) and not seen[dev] then
			seen[dev] = true
			list[#list + 1] = dev
		end
	end
	if #list == 0 then list[1] = "br-lan" end
	table.sort(list)
	return list
end

local function list_to_lines(val)
	if type(val) == "table" then return table.concat(val, "\n")
	elseif type(val) == "string" then return val
	end
	return ""
end

local function list_to_array(val)
	if type(val) == "table" then return val
	elseif type(val) == "string" and val ~= "" then return { val }
	end
	return {}
end

local function validate_lines(common, raw, checker, label)
	local out = {}
	for line in tostring(raw or ""):gmatch("[^\r\n]+") do
		line = common.trim(line)
		if line ~= "" and not line:match("^#") then
			if not checker(line) then
				return nil, string.format("%s 包含非法条目: %s", label, line)
			end
			out[#out + 1] = line
		end
	end
	return out
end

local function set_uci_list(c, cfg, sec, opt, list)
	c:delete(cfg, sec, opt)
	if #list > 0 then
		c:set_list(cfg, sec, opt, list)
	end
end

function api_status()
	local common, _, tester = load_meowgate_libs()
	local c = common.uci_cursor()
	local g = common.get_global(c)
	local sub_cfg = c:get_all(common.CFG_NAME, "sub") or {}
	local nodes = common.get_nodes(c)
	local lat = tester.load_cached_latency()

	local pid_str = luci.sys.exec("pidof meowgate-xray 2>/dev/null"):match("^(%d+)")
	local running = (pid_str ~= nil)
	local rss_mb, threads = 0, 0
	if running then
		local st = common.read_file("/proc/" .. pid_str .. "/status") or ""
		local kb = tonumber(st:match("VmRSS:%s*(%d+)")) or 0
		rss_mb = math.floor(kb / 1024 * 10 + 0.5) / 10
		threads = tonumber(st:match("Threads:%s*(%d+)")) or 0
	end

	local xray_ver = common.trim(luci.sys.exec("/usr/bin/meowgate-xray version 2>/dev/null | head -n 1") or "")
	local ssrp_running = (luci.sys.exec("pidof xray.bin 2>/dev/null"):match("^(%d+)") ~= nil)
	local mem_total_mb, mem_avail_mb = get_system_mem()
	local chn_count = tonumber(luci.sys.exec("wc -l < /etc/meowgate/chnroute.txt 2>/dev/null")) or 0
	local china_dom_count = tonumber(luci.sys.exec("wc -l < /etc/meowgate/china_domains.txt 2>/dev/null")) or 0
	local lan_ip = common.get_lan_ip() or "192.168.8.1"

	local node_list = {}
	for _, n in ipairs(nodes) do
		node_list[#node_list + 1] = {
			id       = n[".name"],
			alias    = n.alias or n[".name"],
			protocol = n.protocol or "-",
			server   = n.server or "",
			port     = n.port or "",
			security = n.security or "none",
			network  = n.network or "tcp",
			flow     = n.flow or "",
			sub_id   = n.sub_id or "",
			latency  = lat[n[".name"]] or 0,
			active   = (n[".name"] == g.active_node),
		}
	end

	local subs = {}
	c:foreach(common.CFG_NAME, "sub_item", function(s)
		subs[#subs + 1] = {
			id         = s[".name"],
			enabled    = (s.enabled ~= "0"),
			alias      = s.alias or s[".name"],
			url        = s.url or "",
			masked_url = common.mask_url(s.url or ""),
		}
	end)

	local log_tail = luci.sys.exec("tail -n 100 /var/log/meowgate.log 2>/dev/null") or ""

	write_json({
		ok                = true,
		version           = "1.1.0",
		enabled           = (g.enabled == "1"),
		running           = running,
		pid               = pid_str or "",
		threads           = threads,
		rss_mb            = rss_mb,
		xray_ver          = xray_ver,
		lan_ip            = lan_ip,
		mem_total_mb      = mem_total_mb,
		mem_avail_mb      = mem_avail_mb,
		chn_count         = chn_count,
		china_dom_count   = china_dom_count,
		ssrp_running      = ssrp_running,
		active_node       = g.active_node or "",
		lan_devices       = get_lan_devices(),
		lan_iface_choices = get_lan_ifaces(),
		settings          = {
			run_mode             = g.run_mode or "chnroute",
			router_proxy         = (g.router_proxy ~= "0"),
			udp_enable           = (g.udp_enable == "1"),
			udp_port             = g.udp_port or "1235",
			tcp_port             = g.tcp_port or "1234",
			socks_enable         = (g.socks_enable ~= "0"),
			socks_lan_only       = (g.socks_lan_only ~= "0"),
			socks_port           = g.socks_port or "1080",
			dns_port             = g.dns_port or "5335",
			remote_dns           = g.remote_dns or "8.8.8.8",
			china_dns            = g.china_dns or "223.5.5.5",
			filter_aaaa          = (g.filter_aaaa ~= "0"),
			apple_direct         = (g.apple_direct ~= "0"),
			china_domains_enable = (g.china_domains_enable == "1"),
			mem_limit            = g.mem_limit or "150MiB",
			gogc                 = g.gogc or "100",
			log_level            = g.log_level or "warning",
			failover_enable      = (g.failover_enable == "1"),
			failover_interval    = g.failover_interval or "120",
			failover_fails       = g.failover_fails or "3",
			lan_ac_mode          = g.lan_ac_mode or "all",
			lan_ac_ips           = list_to_lines(g.lan_ac_ips),
			lan_ifaces           = list_to_array(g.lan_ifaces),
			dports_mode          = g.dports_mode or "all",
			custom_dports        = g.custom_dports or "22,53,80,143,443,465,587,853,993,995,8080,8443,9418",
			proxy_ips            = list_to_lines(g.proxy_ips),
			bypass_ips           = list_to_lines(g.bypass_ips),
			direct_domains       = list_to_lines(g.direct_domains),
			proxy_domains        = list_to_lines(g.proxy_domains),
			block_domains        = list_to_lines(g.block_domains),
		},
		sub_opts          = {
			proxy        = (sub_cfg.proxy == "1"),
			user_agent   = sub_cfg.user_agent or "v2rayN/7.0",
			filter_words = sub_cfg.filter_words or "",
		},
		subs              = subs,
		nodes             = node_list,
		logs              = log_tail,
	})
end

function api_action()
	if not check_csrf() then return end

	local common, parser, tester = load_meowgate_libs()
	local act = luci.http.formvalue("action") or ""
	local c = common.uci_cursor()

	if act == "start" then
		c:set(common.CFG_NAME, "main", "enabled", "1")
		c:commit(common.CFG_NAME)
		common.chmod_600("/etc/config/meowgate")
		luci.sys.call("/etc/init.d/meowgate enable >/dev/null 2>&1")
		local rc = luci.sys.call("/etc/init.d/meowgate restart >/dev/null 2>&1")
		return write_json({ ok = (rc == 0), message = (rc == 0) and "MeowGate 已启动并生效" or "启动失败，已触发防断网保护，请查看日志" })

	elseif act == "stop" then
		c:set(common.CFG_NAME, "main", "enabled", "0")
		c:commit(common.CFG_NAME)
		common.chmod_600("/etc/config/meowgate")
		luci.sys.call("/etc/init.d/meowgate stop >/dev/null 2>&1")
		return write_json({ ok = true, message = "MeowGate 已停止，防火墙与 DNS 已还原" })

	elseif act == "restart" then
		local rc = luci.sys.call("/etc/init.d/meowgate restart >/dev/null 2>&1")
		return write_json({ ok = (rc == 0), message = (rc == 0) and "MeowGate 已重启" or "重启失败，请查看日志" })

	elseif act == "switch_from_ssrp" then
		local rc = luci.sys.call("/usr/bin/meowgate switch-from-ssrp >/dev/null 2>&1")
		return write_json({ ok = (rc == 0), message = (rc == 0) and "已停用 SSR Plus+ 并切换至 MeowGate" or "切换失败，请先确保已选中主节点" })

	elseif act == "use_node" then
		local id = luci.http.formvalue("id") or ""
		if id == "" or not id:match("^[A-Za-z0-9_]+$") or not c:get(common.CFG_NAME, id) then
			return write_json({ ok = false, message = "节点不存在" })
		end
		c:set(common.CFG_NAME, "main", "active_node", id)
		c:commit(common.CFG_NAME)
		common.chmod_600("/etc/config/meowgate")
		if c:get(common.CFG_NAME, "main", "enabled") == "1" then
			luci.sys.call("/etc/init.d/meowgate restart >/dev/null 2>&1")
		end
		return write_json({ ok = true, message = "已切换主节点并应用" })

	elseif act == "del_node" then
		local id = luci.http.formvalue("id") or ""
		if id == "" or not id:match("^[A-Za-z0-9_]+$") or not c:get(common.CFG_NAME, id) then
			return write_json({ ok = false, message = "节点不存在" })
		end
		c:delete(common.CFG_NAME, id)
		if c:get(common.CFG_NAME, "main", "active_node") == id then
			c:set(common.CFG_NAME, "main", "active_node", "")
		end
		c:commit(common.CFG_NAME)
		common.chmod_600("/etc/config/meowgate")
		return write_json({ ok = true, message = "节点已删除" })

	elseif act == "import_uri" then
		local raw = luci.http.formvalue("uris") or ""
		local nodes, stats = parser.parse_text(raw, "")
		if #nodes == 0 then
			return write_json({ ok = false, message = "未能解析出有效节点，请检查链接格式 (vless/vmess/trojan/ss/hy2)" })
		end
		local added = parser.save_nodes_to_uci(nodes, { auto_select = true })
		common.chmod_600("/etc/config/meowgate")
		return write_json({
			ok = true,
			message = string.format("成功导入 %d 个节点（跳过无效 %d 条）", added, stats.invalid),
		})

	elseif act == "test_all" then
		local res = tester.test_all_nodes(1500)
		return write_json({ ok = true, results = res, message = "全部节点 TCPing 测速完成" })

	elseif act == "test_url" then
		local ms, code = tester.url_test_running()
		if ms then
			return write_json({ ok = true, ms = ms, code = code, message = string.format("外网连通正常 (HTTP %d · %d ms)", code, ms) })
		else
			return write_json({ ok = false, code = code, message = "外网连通测试失败，请检查代理状态或节点" })
		end

	elseif act == "save_settings" then
		local f = luci.http.formvalue
		-- 严格白名单校验
		local run_mode = common.trim(f("run_mode") or "chnroute")
		if run_mode ~= "chnroute" and run_mode ~= "global" then
			return write_json({ ok = false, message = "非法的分流模式" })
		end
		for _, pk in ipairs({ "tcp_port", "udp_port", "socks_port" }) do
			local pv = f(pk)
			if pv and pv ~= "" and not common.is_port(pv) then
				return write_json({ ok = false, message = "端口号非法 (" .. pk .. "): 需为 1-65535" })
			end
		end
		local rdns = common.trim(f("remote_dns") or "")
		local cdns = common.trim(f("china_dns") or "")
		if rdns ~= "" and not common.is_ipv4(rdns) then
			return write_json({ ok = false, message = "国外上游 DNS 必须是合法 IPv4 地址" })
		end
		if cdns ~= "" and not common.is_ipv4(cdns) then
			return write_json({ ok = false, message = "国内直连 DNS 必须是合法 IPv4 地址" })
		end
		local mem_limit = common.trim(f("mem_limit") or "150MiB")
		if not common.is_mem_limit(mem_limit) then
			return write_json({ ok = false, message = "内存上限格式非法，需如 150MiB (64-400)" })
		end
		local gogc = tonumber(f("gogc") or "100")
		if not gogc or gogc < 10 or gogc > 500 then
			return write_json({ ok = false, message = "GOGC 需在 10 到 500 之间" })
		end
		local ll = common.trim(f("log_level") or "warning")
		if ll ~= "none" and ll ~= "error" and ll ~= "warning" and ll ~= "info" then
			return write_json({ ok = false, message = "日志级别非法" })
		end
		local fi = tonumber(f("failover_interval") or "120")
		local ff = tonumber(f("failover_fails") or "3")
		if not fi or fi < 30 or fi > 3600 then
			return write_json({ ok = false, message = "故障检测间隔需在 30 到 3600 秒之间" })
		end
		if not ff or ff < 2 or ff > 20 then
			return write_json({ ok = false, message = "故障切换失败阈值需在 2 到 20 次之间" })
		end

		c:set(common.CFG_NAME, "main", "run_mode", run_mode)
		c:set(common.CFG_NAME, "main", "mem_limit", mem_limit)
		c:set(common.CFG_NAME, "main", "gogc", tostring(math.floor(gogc)))
		c:set(common.CFG_NAME, "main", "log_level", ll)
		c:set(common.CFG_NAME, "main", "failover_interval", tostring(math.floor(fi)))
		c:set(common.CFG_NAME, "main", "failover_fails", tostring(math.floor(ff)))
		if rdns ~= "" then c:set(common.CFG_NAME, "main", "remote_dns", rdns) end
		if cdns ~= "" then c:set(common.CFG_NAME, "main", "china_dns", cdns) end
		for _, pk in ipairs({ "tcp_port", "udp_port", "socks_port" }) do
			local pv = common.trim(f(pk) or "")
			if pv ~= "" then c:set(common.CFG_NAME, "main", pk, pv) end
		end
		for _, bk in ipairs({ "udp_enable", "socks_enable", "socks_lan_only", "filter_aaaa", "apple_direct", "failover_enable" }) do
			if f(bk) ~= nil then
				c:set(common.CFG_NAME, "main", bk, (f(bk) == "1" or f(bk) == "true") and "1" or "0")
			end
		end
		c:commit(common.CFG_NAME)
		common.chmod_600("/etc/config/meowgate")
		if c:get(common.CFG_NAME, "main", "enabled") == "1" then
			luci.sys.call("/etc/init.d/meowgate restart >/dev/null 2>&1")
		end
		return write_json({ ok = true, message = "基础设置已校验保存并应用" })

	elseif act == "save_access" then
		local f = luci.http.formvalue
		local lan_ac_mode = common.trim(f("lan_ac_mode") or "all")
		if lan_ac_mode ~= "all" and lan_ac_mode ~= "whitelist" and lan_ac_mode ~= "blacklist" then
			return write_json({ ok = false, message = "非法的内网控制模式" })
		end
		local dports_mode = common.trim(f("dports_mode") or "all")
		if dports_mode ~= "all" and dports_mode ~= "common" and dports_mode ~= "custom" then
			return write_json({ ok = false, message = "非法的端口过滤模式" })
		end
		local custom_dports = common.trim(f("custom_dports") or "")
		if dports_mode == "custom" and not common.is_port_list(custom_dports) then
			return write_json({ ok = false, message = "自定义目标端口格式错误（请用逗号分隔合法端口号）" })
		end

		local lan_ac_ips, err = validate_lines(common, f("lan_ac_ips"), function(x)
			return common.is_ipv4_or_cidr(x) or common.is_mac(x)
		end, "LAN 设备名单")
		if not lan_ac_ips then return write_json({ ok = false, message = err }) end

		local proxy_ips; proxy_ips, err = validate_lines(common, f("proxy_ips"), common.is_ipv4_or_cidr, "强制代理 IP")
		if not proxy_ips then return write_json({ ok = false, message = err }) end

		local bypass_ips; bypass_ips, err = validate_lines(common, f("bypass_ips"), common.is_ipv4_or_cidr, "强制直连 IP")
		if not bypass_ips then return write_json({ ok = false, message = err }) end

		local proxy_domains; proxy_domains, err = validate_lines(common, f("proxy_domains"), common.is_domain, "强制代理域名")
		if not proxy_domains then return write_json({ ok = false, message = err }) end

		local direct_domains; direct_domains, err = validate_lines(common, f("direct_domains"), common.is_domain, "强制直连域名")
		if not direct_domains then return write_json({ ok = false, message = err }) end

		local block_domains; block_domains, err = validate_lines(common, f("block_domains"), common.is_domain, "禁止连接域名")
		if not block_domains then return write_json({ ok = false, message = err }) end

		local iflist = {}
		for item in tostring(f("lan_ifaces") or ""):gmatch("[^,%s]+") do
			if not common.is_iface_name(item) then
				return write_json({ ok = false, message = "非法的接口名称: " .. item })
			end
			iflist[#iflist + 1] = item
		end

		c:set(common.CFG_NAME, "main", "lan_ac_mode", lan_ac_mode)
		c:set(common.CFG_NAME, "main", "dports_mode", dports_mode)
		if custom_dports ~= "" then c:set(common.CFG_NAME, "main", "custom_dports", custom_dports) end
		if f("router_proxy") ~= nil then
			c:set(common.CFG_NAME, "main", "router_proxy", (f("router_proxy") == "1") and "1" or "0")
		end
		if f("china_domains_enable") ~= nil then
			c:set(common.CFG_NAME, "main", "china_domains_enable", (f("china_domains_enable") == "1") and "1" or "0")
		end
		set_uci_list(c, common.CFG_NAME, "main", "lan_ac_ips", lan_ac_ips)
		set_uci_list(c, common.CFG_NAME, "main", "lan_ifaces", iflist)
		set_uci_list(c, common.CFG_NAME, "main", "proxy_ips", proxy_ips)
		set_uci_list(c, common.CFG_NAME, "main", "bypass_ips", bypass_ips)
		set_uci_list(c, common.CFG_NAME, "main", "proxy_domains", proxy_domains)
		set_uci_list(c, common.CFG_NAME, "main", "direct_domains", direct_domains)
		set_uci_list(c, common.CFG_NAME, "main", "block_domains", block_domains)

		c:commit(common.CFG_NAME)
		common.chmod_600("/etc/config/meowgate")

		if c:get(common.CFG_NAME, "main", "enabled") == "1" then
			luci.sys.call("/usr/lib/meowgate/rules.sh apply >/dev/null 2>&1")
			local drc = luci.sys.call("/usr/lib/meowgate/dns.sh apply >/dev/null 2>&1")
			if drc ~= 0 then
				return write_json({ ok = false, message = "规则已保存，但 dnsmasq 预检未通过并已自动回滚 DNS，请查看日志" })
			end
		end
		return write_json({ ok = true, message = "访问控制与分流规则已校验并热生效（未中断核心）" })

	elseif act == "save_sub_opts" then
		c:set(common.CFG_NAME, "sub", "subscribe")
		c:set(common.CFG_NAME, "sub", "proxy", (luci.http.formvalue("proxy") == "1") and "1" or "0")
		c:set(common.CFG_NAME, "sub", "user_agent", common.trim(luci.http.formvalue("user_agent") or "v2rayN/7.0"))
		c:set(common.CFG_NAME, "sub", "filter_words", common.trim(luci.http.formvalue("filter_words") or ""))
		c:commit(common.CFG_NAME)
		common.chmod_600("/etc/config/meowgate")
		return write_json({ ok = true, message = "订阅拉取选项已保存" })

	elseif act == "add_sub" then
		local alias = common.trim(luci.http.formvalue("alias") or "")
		local url   = common.trim(luci.http.formvalue("url") or "")
		if alias == "" or url == "" then
			return write_json({ ok = false, message = "名称和订阅 URL 不能为空" })
		end
		if not common.is_http_url(url) then
			return write_json({ ok = false, message = "订阅 URL 必须以 http:// 或 https:// 开头且不含空白或特殊字符" })
		end
		local sid = c:add(common.CFG_NAME, "sub_item")
		c:set(common.CFG_NAME, sid, "enabled", "1")
		c:set(common.CFG_NAME, sid, "alias", alias)
		c:set(common.CFG_NAME, sid, "url", url)
		c:commit(common.CFG_NAME)
		common.chmod_600("/etc/config/meowgate")
		return write_json({ ok = true, message = "已添加订阅：" .. alias })

	elseif act == "toggle_sub" then
		local id = luci.http.formvalue("id") or ""
		if id == "" or not id:match("^[A-Za-z0-9_]+$") or not c:get(common.CFG_NAME, id) then
			return write_json({ ok = false, message = "订阅不存在" })
		end
		local cur = c:get(common.CFG_NAME, id, "enabled")
		c:set(common.CFG_NAME, id, "enabled", (cur == "0") and "1" or "0")
		c:commit(common.CFG_NAME)
		common.chmod_600("/etc/config/meowgate")
		return write_json({ ok = true, message = "订阅状态已更新" })

	elseif act == "del_sub" then
		local id = luci.http.formvalue("id") or ""
		if id == "" or not id:match("^[A-Za-z0-9_]+$") or not c:get(common.CFG_NAME, id) then
			return write_json({ ok = false, message = "订阅不存在" })
		end
		c:delete(common.CFG_NAME, id)
		c:commit(common.CFG_NAME)
		common.chmod_600("/etc/config/meowgate")
		return write_json({ ok = true, message = "订阅已删除" })

	elseif act == "sub_update" then
		local ok, msg = parser.update_subscriptions(luci.http.formvalue("id"))
		common.chmod_600("/etc/config/meowgate")
		return write_json({ ok = ok, message = msg })

	elseif act == "update_chnroute" then
		local out = luci.sys.exec("/usr/bin/meowgate update-chnroute 2>&1")
		local ok = (out:find("更新成功", 1, true) ~= nil)
		return write_json({ ok = ok, message = common.trim(out) })

	elseif act == "update_china_domains" then
		local out = luci.sys.exec("/usr/bin/meowgate update-china-domains 2>&1")
		local ok = (out:find("更新成功", 1, true) ~= nil)
		return write_json({ ok = ok, message = common.trim(out) })

	elseif act == "doctor" then
		local out = luci.sys.exec("/usr/bin/meowgate doctor 2>&1") or ""
		return write_json({ ok = true, output = out, message = "深度体检完成" })

	elseif act == "clear_log" then
		common.write_file(common.LOG_FILE, "")
		return write_json({ ok = true, message = "日志已清空" })
	end

	return write_json({ ok = false, message = "未知操作: " .. act })
end
