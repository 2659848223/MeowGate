-- MeowGate 分享链接解析器 & 机场订阅同步模块
-- 支持: vless://, vmess://, trojan://, ss://
local common = require("meowgate.common")
local M = {}

local function split_host_port(hostport)
	if type(hostport) ~= "string" then return nil, nil end
	-- IPv6: [2001:db8::1]:443
	local v6, p6 = hostport:match("^%[([^%]]+)%]:(%d+)$")
	if v6 then return v6, tonumber(p6) end
	local h, p = hostport:match("^([^:]+):(%d+)$")
	if h then return h, tonumber(p) end
	return nil, nil
end

-- 解析 vless://uuid@host:port?params#alias
function M.parse_vless(uri)
	local body = uri:match("^vless://(.+)$")
	if not body then return nil, "invalid vless prefix" end

	local main_part, frag = body:match("^([^#]+)#(.*)$")
	if not main_part then main_part, frag = body, "" end
	local alias = common.trim(common.url_decode(frag))

	local authority, qs = main_part:match("^([^%?]+)%?(.*)$")
	if not authority then authority, qs = main_part, "" end
	authority = authority:gsub("/+$", "")

	local uuid, hostport = authority:match("^([^@]+)@(.+)$")
	if not uuid or not hostport then return nil, "missing uuid or host" end
	local server, port = split_host_port(hostport)
	if not server or not port then return nil, "invalid host:port" end

	local q = common.parse_query(qs)
	local net = (q.type or "tcp"):lower()
	if net == "raw" then net = "tcp" end
	local sec = (q.security or "none"):lower()

	local node = {
		protocol      = "vless",
		alias         = (alias ~= "" and alias) or (server .. ":" .. port),
		server        = server,
		port          = tostring(port),
		uuid          = common.url_decode(uuid),
		encryption    = (q.encryption and q.encryption ~= "") and q.encryption or "none",
		flow          = q.flow or "",
		network       = net,
		security      = sec,
		sni           = q.sni or q.serverName or "",
		fingerprint   = q.fp or "",
		alpn          = q.alpn or "",
		insecure      = (q.allowInsecure == "1" or q.insecure == "1") and "1" or "0",
		-- REALITY 参数
		pbk           = q.pbk or "",
		sid           = q.sid or "",
		spx           = q.spx or "",
		-- 传输层参数
		host          = q.host or "",
		path          = q.path or "",
		service_name  = q.serviceName or "",
		mode          = q.mode or "",
		header_type   = q.headerType or "",
	}
	return node
end

-- 解析 vmess://base64(json)
function M.parse_vmess(uri)
	local b64 = uri:match("^vmess://(.+)$")
	if not b64 then return nil, "invalid vmess prefix" end
	local raw = common.b64decode(b64)
	if not raw then return nil, "vmess base64 decode failed" end

	local j = common.json_decode(raw)
	if type(j) ~= "table" then return nil, "vmess json parse failed" end

	local server = common.trim(tostring(j.add or ""))
	local port = tonumber(j.port)
	local uuid = common.trim(tostring(j.id or ""))
	if server == "" or not port or uuid == "" then
		return nil, "vmess missing required fields"
	end

	local net = tostring(j.net or "tcp"):lower()
	if net == "raw" then net = "tcp" end
	local sec = tostring(j.tls or ""):lower()
	if sec ~= "tls" then sec = "none" end

	local alias = common.trim(tostring(j.ps or ""))
	local node = {
		protocol     = "vmess",
		alias        = (alias ~= "" and alias) or (server .. ":" .. port),
		server       = server,
		port         = tostring(port),
		uuid         = uuid,
		alter_id     = tostring(tonumber(j.aid) or 0),
		cipher       = (j.scy and j.scy ~= "") and tostring(j.scy) or "auto",
		network      = net,
		security     = sec,
		sni          = tostring(j.sni or j.host or ""),
		fingerprint  = tostring(j.fp or ""),
		alpn         = tostring(j.alpn or ""),
		insecure     = (tostring(j.allowInsecure or j.insecure or "0") == "1") and "1" or "0",
		host         = tostring(j.host or ""),
		path         = tostring(j.path or ""),
		service_name = (net == "grpc") and tostring(j.path or j.serviceName or "") or "",
		mode         = tostring(j.type or ""),
		header_type  = tostring(j.type or ""),
	}
	return node
end

-- 解析 trojan://password@host:port?params#alias
function M.parse_trojan(uri)
	local body = uri:match("^trojan://(.+)$")
	if not body then return nil, "invalid trojan prefix" end

	local main_part, frag = body:match("^([^#]+)#(.*)$")
	if not main_part then main_part, frag = body, "" end
	local alias = common.trim(common.url_decode(frag))

	local authority, qs = main_part:match("^([^%?]+)%?(.*)$")
	if not authority then authority, qs = main_part, "" end
	authority = authority:gsub("/+$", "")

	local password, hostport = authority:match("^([^@]+)@(.+)$")
	if not password or not hostport then return nil, "missing password or host" end
	local server, port = split_host_port(hostport)
	if not server or not port then return nil, "invalid host:port" end

	local q = common.parse_query(qs)
	local net = (q.type or "tcp"):lower()
	if net == "raw" then net = "tcp" end
	local sec = (q.security or "tls"):lower()

	local node = {
		protocol     = "trojan",
		alias        = (alias ~= "" and alias) or (server .. ":" .. port),
		server       = server,
		port         = tostring(port),
		password     = common.url_decode(password),
		network      = net,
		security     = sec,
		sni          = q.sni or q.peer or server,
		fingerprint  = q.fp or "",
		alpn         = q.alpn or "",
		insecure     = (q.allowInsecure == "1" or q.insecure == "1") and "1" or "0",
		pbk          = q.pbk or "",
		sid          = q.sid or "",
		spx          = q.spx or "",
		host         = q.host or "",
		path         = q.path or "",
		service_name = q.serviceName or "",
		mode         = q.mode or "",
	}
	return node
end

-- 解析 ss:// (支持 SIP002 和传统 Base64 格式)
function M.parse_ss(uri)
	local body = uri:match("^ss://(.+)$")
	if not body then return nil, "invalid ss prefix" end

	local main_part, frag = body:match("^([^#]+)#(.*)$")
	if not main_part then main_part, frag = body, "" end
	local alias = common.trim(common.url_decode(frag))

	-- 去掉可选的 ?plugin=...
	local core = main_part:match("^([^%?]+)") or main_part
	core = core:gsub("/+$", "")

	local method, password, server, port
	if core:find("@", 1, true) then
		local userinfo, hostport = core:match("^([^@]+)@(.+)$")
		server, port = split_host_port(hostport)
		if userinfo:find(":", 1, true) then
			method, password = userinfo:match("^([^:]+):(.*)$")
			method = common.url_decode(method or "")
			password = common.url_decode(password or "")
		else
			local dec = common.b64decode(userinfo)
			if dec then
				method, password = dec:match("^([^:]+):(.*)$")
			end
		end
	else
		local dec = common.b64decode(core)
		if dec then
			local userinfo, hostport = dec:match("^(.+)@([^@]+)$")
			if userinfo and hostport then
				method, password = userinfo:match("^([^:]+):(.*)$")
				server, port = split_host_port(hostport)
			end
		end
	end

	if not method or not password or not server or not port then
		return nil, "invalid ss fields"
	end

	return {
		protocol = "shadowsocks",
		alias    = (alias ~= "" and alias) or (server .. ":" .. port),
		server   = server,
		port     = tostring(port),
		cipher   = method,
		password = password,
		network  = "tcp",
		security = "none",
	}
end

-- 解析 hysteria2:// 或 hy2://auth@host:port?sni=...&obfs=salamander&obfs-password=...&mport=...&insecure=1#alias
function M.parse_hysteria2(uri)
	local body = uri:match("^hysteria2://(.+)$") or uri:match("^hy2://(.+)$")
	if not body then return nil, "invalid hysteria2 prefix" end

	local main_part, frag = body:match("^([^#]+)#(.*)$")
	if not main_part then main_part, frag = body, "" end
	local alias = common.trim(common.url_decode(frag))

	local authority, qs = main_part:match("^([^%?]+)%?(.*)$")
	if not authority then authority, qs = main_part, "" end
	authority = authority:gsub("/+$", "")

	local password, hostport = authority:match("^([^@]+)@(.+)$")
	if not password or not hostport then return nil, "missing auth or host" end

	-- 兼容端口跳跃写法 host:443,20000-30000 或 host:20000-30000
	local mport_inline = ""
	local server, port = split_host_port(hostport)
	if not server then
		local h, rest = hostport:match("^%[([^%]]+)%]:(.+)$")
		if not h then h, rest = hostport:match("^([^:]+):(.+)$") end
		if h and rest then
			local first_p = rest:match("^(%d+)")
			if first_p then
				server = h
				port = tonumber(first_p)
				mport_inline = rest
			end
		end
	end
	if not server or not port then return nil, "invalid host:port" end

	local q = common.parse_query(qs)
	local mport = q.mport or mport_inline or ""
	local up_mbps = (q.upmbps or q.up or ""):gsub("[^%d]", "")
	local down_mbps = (q.downmbps or q.down or ""):gsub("[^%d]", "")

	return {
		protocol      = "hysteria2",
		alias         = (alias ~= "" and alias) or (server .. ":" .. port),
		server        = server,
		port          = tostring(port),
		password      = common.url_decode(password),
		network       = "hysteria",
		security      = "tls",
		sni           = q.sni or q.peer or server,
		alpn          = q.alpn or "",
		insecure      = (q.insecure == "1" or q.allowInsecure == "1") and "1" or "0",
		pin_sha256    = q.pinSHA256 or q.pcs or "",
		obfs          = (q.obfs or ""):lower(),
		obfs_password = q["obfs-password"] or q.obfsParam or "",
		mport         = mport,
		up_mbps       = up_mbps,
		down_mbps     = down_mbps,
	}
end

function M.parse_uri(line)
	line = common.trim(line)
	if line == "" then return nil, "empty" end
	if line:match("^vless://") then return M.parse_vless(line)
	elseif line:match("^vmess://") then return M.parse_vmess(line)
	elseif line:match("^trojan://") then return M.parse_trojan(line)
	elseif line:match("^ss://") then return M.parse_ss(line)
	elseif line:match("^hysteria2://") or line:match("^hy2://") then return M.parse_hysteria2(line)
	end
	return nil, "unsupported scheme"
end

-- 解析多行文本或 Base64 编码订阅内容
function M.parse_text(raw, filter_words)
	local text = common.trim(raw or "")
	if text == "" then return {}, { total = 0, parsed = 0, filtered = 0, invalid = 0 } end

	-- 若不含任何已知协议前缀，尝试整体 Base64 解码
	if not text:match("vless://") and not text:match("vmess://")
	   and not text:match("trojan://") and not text:match("ss://")
	   and not text:match("hysteria2://") and not text:match("hy2://") then
		local dec = common.b64decode(text)
		if dec and (dec:match("vless://") or dec:match("vmess://") or dec:match("trojan://")
		   or dec:match("ss://") or dec:match("hysteria2://") or dec:match("hy2://")) then
			text = dec
		end
	end

	local filters = {}
	if type(filter_words) == "string" and filter_words ~= "" then
		for w in filter_words:gmatch("[^|/]+") do
			w = common.trim(w)
			if w ~= "" then filters[#filters + 1] = w end
		end
	end

	local nodes = {}
	local stats = { total = 0, parsed = 0, filtered = 0, invalid = 0 }
	for line in text:gmatch("[^\r\n]+") do
		line = common.trim(line)
		if line ~= "" and not line:match("^#") then
			stats.total = stats.total + 1
			local node = M.parse_uri(line)
			if node then
				local drop = false
				for _, kw in ipairs(filters) do
					if node.alias:find(kw, 1, true) then
						drop = true
						break
					end
				end
				if drop then
					stats.filtered = stats.filtered + 1
				else
					-- 生成稳定指纹用于去重/保持选中
					local seed = table.concat({
						node.protocol, node.server, node.port,
						node.uuid or node.password or "",
						node.network or "", node.security or "", node.alias or ""
					}, "|")
					node.hash = common.hash_id("nd", seed)
					nodes[#nodes + 1] = node
					stats.parsed = stats.parsed + 1
				end
			else
				stats.invalid = stats.invalid + 1
			end
		end
	end

	return nodes, stats
end

local NODE_FIELDS = {
	"alias", "protocol", "server", "port", "uuid", "password",
	"encryption", "flow", "alter_id", "cipher", "network", "security",
	"sni", "fingerprint", "alpn", "insecure", "pbk", "sid", "spx",
	"host", "path", "service_name", "mode", "header_type",
	"obfs", "obfs_password", "mport", "up_mbps", "down_mbps", "pin_sha256",
	"sub_id", "hash"
}

function M.save_nodes_to_uci(nodes, opts)
	opts = opts or {}
	local c = common.uci_cursor()
	if not c then return 0, "uci unavailable" end

	local active_id = c:get(common.CFG_NAME, "main", "active_node") or ""
	local active_hash = (active_id ~= "") and c:get(common.CFG_NAME, active_id, "hash") or nil
	local active_alias = (active_id ~= "") and c:get(common.CFG_NAME, active_id, "alias") or nil

	-- 订阅模式：仅删除同 sub_id 的旧节点，保留手动节点和其他订阅
	if opts.sub_id then
		local to_del = {}
		c:foreach(common.CFG_NAME, "node", function(s)
			if s.sub_id == opts.sub_id then
				to_del[#to_del + 1] = s[".name"]
			end
		end)
		for _, sid in ipairs(to_del) do
			c:delete(common.CFG_NAME, sid)
		end
	end

	local added = 0
	local new_active = nil
	local first_id = nil

	for idx, node in ipairs(nodes) do
		local sec_id = node.hash or common.hash_id("nd", tostring(os.time()) .. "_" .. idx)
		if opts.sub_id then
			node.sub_id = opts.sub_id
		end
		-- 防止手动重复导入同名 ID 冲突：若已存在则更新字段
		c:set(common.CFG_NAME, sec_id, "node")
		for _, k in ipairs(NODE_FIELDS) do
			local v = node[k]
			if v ~= nil and tostring(v) ~= "" then
				c:set(common.CFG_NAME, sec_id, k, tostring(v))
			else
				c:delete(common.CFG_NAME, sec_id, k)
			end
		end
		added = added + 1
		if not first_id then first_id = sec_id end
		if active_hash and node.hash == active_hash then
			new_active = sec_id
		elseif not new_active and active_alias and node.alias == active_alias then
			new_active = sec_id
		end
	end

	-- 若原选中节点不存在于当前配置，自动恢复匹配项或置空
	if active_id ~= "" and not c:get(common.CFG_NAME, active_id) then
		if new_active then
			c:set(common.CFG_NAME, "main", "active_node", new_active)
		elseif first_id and opts.auto_select then
			c:set(common.CFG_NAME, "main", "active_node", first_id)
		end
	elseif active_id == "" and first_id and opts.auto_select then
		c:set(common.CFG_NAME, "main", "active_node", first_id)
	end

	c:commit(common.CFG_NAME)
	return added, first_id
end

-- 拉取订阅列表并同步写入 UCI
function M.update_subscriptions(target_sub_id)
	local c = common.uci_cursor()
	if not c then return false, "uci unavailable" end

	local g = common.get_global(c)
	local sub_cfg = c:get_all(common.CFG_NAME, "sub") or {}
	local ua = sub_cfg.user_agent or "v2rayN/7.0"
	local filter_words = sub_cfg.filter_words or ""
	local use_proxy = (sub_cfg.proxy == "1") and (g.socks_enable == "1")
	local socks_port = g.socks_port or "1080"

	local subs = {}
	c:foreach(common.CFG_NAME, "sub_item", function(s)
		if s.enabled ~= "0" and s.url and s.url ~= "" then
			if not target_sub_id or target_sub_id == "" or s[".name"] == target_sub_id then
				subs[#subs + 1] = s
			end
		end
	end)

	if #subs == 0 then
		return false, "没有已启用的订阅链接"
	end

	local total_added = 0
	local msgs = {}
	for _, s in ipairs(subs) do
		local proxy_arg = use_proxy and ("-x socks5h://127.0.0.1:" .. socks_port) or ""
		local cmd = string.format(
			"curl -fsSL --connect-timeout 10 --max-time 25 %s -A %s %s 2>/dev/null",
			proxy_arg, common.shell_quote(ua), common.shell_quote(s.url)
		)
		local p = io.popen(cmd)
		local raw = p and p:read("*a") or ""
		if p then p:close() end

		if raw == "" then
			local err = string.format("订阅 [%s] 拉取失败", s.alias or s[".name"])
			common.log(err)
			msgs[#msgs + 1] = err
		else
			local nodes, stats = M.parse_text(raw, filter_words)
			local count = M.save_nodes_to_uci(nodes, { sub_id = s[".name"], auto_select = false })
			total_added = total_added + count
			local info = string.format("订阅 [%s]: 解析 %d 个，过滤 %d 个，无效 %d 个",
				s.alias or s[".name"], stats.parsed, stats.filtered, stats.invalid)
			common.log(info)
			msgs[#msgs + 1] = info
		end
	end

	return total_added > 0, table.concat(msgs, "; ")
end

return M
