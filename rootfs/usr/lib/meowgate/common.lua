-- MeowGate 公共基础库与安全校验器（兼容 OpenWrt 21.02 / Lua 5.1）
local M = {}

local ok_nixio, nixio = pcall(require, "nixio")
local ok_fs, nfs = pcall(require, "nixio.fs")
local ok_json, jsonc = pcall(require, "luci.jsonc")
local ok_uci, uci_mod = pcall(require, "luci.model.uci")

M.LOG_FILE = "/var/log/meowgate.log"
M.RUN_DIR  = "/var/etc/meowgate"
M.CFG_NAME = "meowgate"

function M.trim(s)
	if type(s) ~= "string" then return "" end
	return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

function M.split(str, sep)
	local res = {}
	if type(str) ~= "string" then return res end
	local pattern = string.format("([^%s]+)", sep)
	for part in str:gmatch(pattern) do
		res[#res + 1] = part
	end
	return res
end

function M.url_decode(s)
	if type(s) ~= "string" then return "" end
	s = s:gsub("+", " ")
	return (s:gsub("%%(%x%x)", function(hex)
		return string.char(tonumber(hex, 16))
	end))
end

function M.parse_query(qs)
	local params = {}
	if type(qs) ~= "string" or qs == "" then return params end
	for pair in qs:gmatch("[^&]+") do
		local k, v = pair:match("^([^=]+)=(.*)$")
		if k then
			params[M.url_decode(k)] = M.url_decode(v)
		else
			params[M.url_decode(pair)] = ""
		end
	end
	return params
end

-- 兼容标准与 URL-safe Base64，自动补全 '='
local B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local function pure_b64decode(data)
	data = data:gsub("[^" .. B64_CHARS .. "=]", "")
	return (data:gsub(".", function(x)
		if x == "=" then return "" end
		local r, f = "", (B64_CHARS:find(x, 1, true) - 1)
		for i = 6, 1, -1 do
			r = r .. (f % 2^i - f % 2^(i - 1) > 0 and "1" or "0")
		end
		return r
	end):gsub("%d%d%d?%d?%d?%d?%d?%d?", function(x)
		if #x ~= 8 then return "" end
		local c = 0
		for i = 1, 8 do
			c = c + (x:sub(i, i) == "1" and 2^(8 - i) or 0)
		end
		return string.char(c)
	end))
end

function M.b64decode(s)
	if type(s) ~= "string" or s == "" then return nil end
	local clean = s:gsub("%s+", ""):gsub("%-", "+"):gsub("_", "/")
	local rem = #clean % 4
	if rem == 2 then
		clean = clean .. "=="
	elseif rem == 3 then
		clean = clean .. "="
	elseif rem == 1 then
		return nil
	end
	if ok_nixio and nixio.bin and nixio.bin.b64decode then
		local ok, out = pcall(nixio.bin.b64decode, clean)
		if ok and out then return out end
	end
	return pure_b64decode(clean)
end

function M.json_decode(str)
	if type(str) ~= "string" or str == "" then return nil end
	if ok_json and jsonc and jsonc.parse then
		return jsonc.parse(str)
	end
	return nil
end

function M.json_encode(tbl, pretty)
	if ok_json and jsonc and jsonc.stringify then
		return jsonc.stringify(tbl, pretty and true or false)
	end
	return nil
end

function M.shell_quote(s)
	s = tostring(s or "")
	return "'" .. s:gsub("'", "'\\''") .. "'"
end

function M.chmod_600(path)
	if ok_fs and nfs and nfs.chmod then
		pcall(nfs.chmod, path, "600")
	else
		os.execute("chmod 600 " .. M.shell_quote(path) .. " 2>/dev/null")
	end
end

function M.read_file(path)
	if ok_fs and nfs and nfs.readfile then
		return nfs.readfile(path)
	end
	local f = io.open(path, "rb")
	if not f then return nil end
	local data = f:read("*a")
	f:close()
	return data
end

function M.write_file(path, content, mode_600)
	local dir = path:match("^(.*)/[^/]+$")
	if dir and dir ~= "" then
		os.execute("mkdir -p " .. M.shell_quote(dir))
	end
	local tmp = path .. ".tmp"
	local f = io.open(tmp, "wb")
	if not f then return false end
	f:write(content or "")
	f:close()
	if mode_600 then M.chmod_600(tmp) end
	os.rename(tmp, path)
	if mode_600 then M.chmod_600(path) end
	return true
end

function M.log(msg)
	local ts = os.date("%Y-%m-%d %H:%M:%S")
	local line = string.format("%s [MeowGate] %s\n", ts, tostring(msg or ""))
	local f = io.open(M.LOG_FILE, "a")
	if f then
		f:write(line)
		f:close()
	end
	if ok_fs and nfs and nfs.stat then
		local st = nfs.stat(M.LOG_FILE)
		if st and st.size and st.size > 65536 then
			os.execute("tail -n 300 " .. M.LOG_FILE .. " > " .. M.LOG_FILE .. ".tmp && mv " .. M.LOG_FILE .. ".tmp " .. M.LOG_FILE)
		end
	end
end

-- 生成稳定合法的 UCI section id (严格兼容 OpenWrt Lua 5.1 int32)
function M.hash_id(prefix, seed)
	local h1, h2 = 5381, 216613
	local s = tostring(seed or "")
	for i = 1, #s do
		local b = s:byte(i)
		h1 = ((h1 * 33) + b) % 2147483647
		h2 = ((h2 * 131) + b + i) % 2147483647
	end
	return string.format("%s_%08x%08x", prefix or "n", math.floor(h1), math.floor(h2))
end

-- ===== 严格输入白名单校验 =====
function M.is_ipv4(s)
	if type(s) ~= "string" then return false end
	local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then return false end
	a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
	return a <= 255 and b <= 255 and c <= 255 and d <= 255
end

function M.is_ipv4_or_cidr(s)
	if type(s) ~= "string" then return false end
	local ip, mask = s:match("^([^/]+)/(%d+)$")
	if ip and mask then
		local m = tonumber(mask)
		return M.is_ipv4(ip) and m >= 0 and m <= 32
	end
	return M.is_ipv4(s)
end

function M.is_mac(s)
	if type(s) ~= "string" then return false end
	return s:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") ~= nil
end

function M.is_ipv6(s)
	if type(s) ~= "string" then return false end
	return s:find(":", 1, true) ~= nil
end

function M.is_port(s)
	local n = tonumber(s)
	return n ~= nil and math.floor(n) == n and n >= 1 and n <= 65535
end

function M.is_domain(s)
	if type(s) ~= "string" or #s < 1 or #s > 253 then return false end
	if s:match("[^A-Za-z0-9%.%-_]") then return false end
	if s:match("^%.") or s:match("%.$") or s:match("%.%.") then return false end
	return true
end

function M.is_iface_name(s)
	if type(s) ~= "string" or #s < 1 or #s > 32 then return false end
	return s:match("^[A-Za-z0-9_%-%.]+$") ~= nil
end

function M.is_port_list(s)
	if type(s) ~= "string" or M.trim(s) == "" then return false end
	for part in s:gmatch("[^,%s;]+") do
		local p1, p2 = part:match("^(%d+):(%d+)$")
		if p1 and p2 then
			if not (M.is_port(p1) and M.is_port(p2) and tonumber(p1) <= tonumber(p2)) then
				return false
			end
		elseif not M.is_port(part) then
			return false
		end
	end
	return true
end

function M.is_mem_limit(s)
	if type(s) ~= "string" then return false end
	local n = s:match("^(%d+)MiB$")
	if not n then return false end
	n = tonumber(n)
	return n >= 64 and n <= 400
end

function M.is_http_url(s)
	if type(s) ~= "string" then return false end
	if s:match("[%s\"'`<>\\;|$%c]") then return false end
	return s:match("^https?://[^/]+") ~= nil
end

-- 脱敏 URL 中的 token/key/pass 等敏感查询参数
function M.mask_url(url)
	if type(url) ~= "string" then return "" end
	return (url:gsub("([?&][Tt][Oo][Kk][Ee][Nn]=)([^&]+)", "%1********")
	           :gsub("([?&][Kk][Ee][Yy]=)([^&]+)", "%1********")
	           :gsub("([?&][Pp][Aa][Ss][Ss][Ww]?[Oo]?[Rr]?[Dd]?=)([^&]+)", "%1********")
	           :gsub("([?&][Ss][Ee][Cc][Rr][Ee][Tt]=)([^&]+)", "%1********"))
end

function M.get_lan_ip()
	local p = io.popen("ip -4 addr show br-lan 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1 | head -n 1")
	if p then
		local ip = M.trim(p:read("*a") or "")
		p:close()
		if M.is_ipv4(ip) then return ip end
	end
	local p2 = io.popen("uci -q get network.lan.ipaddr 2>/dev/null | awk '{print $1}'")
	if p2 then
		local ip = M.trim(p2:read("*a") or "")
		p2:close()
		if M.is_ipv4(ip) then return ip end
	end
	return nil
end

function M.resolve_ipv4(host)
	if not host or host == "" then return nil end
	host = host:gsub("^%[", ""):gsub("%]$", "")
	if M.is_ipv4(host) then return host end
	if ok_nixio and nixio.getaddrinfo then
		local ok, res = pcall(nixio.getaddrinfo, host, "inet")
		if ok and type(res) == "table" then
			for _, item in ipairs(res) do
				if item.address and M.is_ipv4(item.address) then
					return item.address
				end
			end
		end
	end
	local p = io.popen("nslookup " .. M.shell_quote(host) .. " 2>/dev/null | awk '/^Address/{print $NF}' | grep -E '^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$' | head -n 1")
	if p then
		local ip = M.trim(p:read("*a") or "")
		p:close()
		if M.is_ipv4(ip) then return ip end
	end
	return nil
end

function M.uci_cursor()
	if ok_uci and uci_mod then
		return uci_mod.cursor()
	end
	return nil
end

function M.get_global(c)
	c = c or M.uci_cursor()
	if not c then return {} end
	return c:get_all(M.CFG_NAME, "main") or {}
end

function M.get_nodes(c)
	c = c or M.uci_cursor()
	if not c then return {} end
	local list = {}
	c:foreach(M.CFG_NAME, "node", function(s)
		list[#list + 1] = s
	end)
	return list
end

return M
