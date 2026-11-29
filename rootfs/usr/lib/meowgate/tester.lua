-- MeowGate 节点测速模块（纯 Lua nixio 非阻塞 TCPing + 代理 HTTP 204 实测）
local common = require("meowgate.common")
local ok_nixio, nixio = pcall(require, "nixio")
local M = {}

M.LATENCY_FILE = common.RUN_DIR .. "/latency.json"

local function now_ms()
	if ok_nixio and nixio.gettimeofday then
		local sec, usec = nixio.gettimeofday()
		return sec * 1000 + math.floor(usec / 1000)
	end
	return os.time() * 1000
end

-- 毫秒级非阻塞 TCPing，返回耗时(ms)或 nil
function M.tcping(host, port, timeout_ms)
	timeout_ms = timeout_ms or 2000
	if not ok_nixio or not host or host == "" then return nil end

	local ip = common.resolve_ipv4(host)
	if not ip then return nil end

	local sock = nixio.socket("inet", "stream")
	if not sock then return nil end
	sock:setblocking(false)

	local t0 = now_ms()
	local ok, err_code = sock:connect(ip, tonumber(port) or 443)
	if ok then
		local dt = now_ms() - t0
		sock:close()
		return dt < 1 and 1 or dt
	end

	-- EINPROGRESS = 115 (Linux)
	if err_code == 115 or err_code == nixio.const.EINPROGRESS then
		local poll_fds = { { fd = sock, events = nixio.poll_flags("out") } }
		local ready = nixio.poll(poll_fds, timeout_ms)
		if ready and ready > 0 then
			local so_err = sock:getopt("socket", "error")
			if so_err == 0 then
				local dt = now_ms() - t0
				sock:close()
				return dt < 1 and 1 or dt
			end
		end
	end

	sock:close()
	return nil
end

-- 测试当前运行中代理的真实 HTTP 204 延迟
function M.url_test_running(url, socks_port)
	local g = common.get_global()
	url = url or g.url_test_url or "https://www.google.com/generate_204"
	socks_port = socks_port or g.socks_port or "1080"

	local proxy_arg = (g.socks_enable ~= "0") and ("-x socks5h://127.0.0.1:" .. socks_port) or ""
	local cmd = string.format(
		"curl -s -o /dev/null %s --connect-timeout 5 --max-time 8 -w '%%{http_code} %%{time_total}' %s 2>/dev/null",
		proxy_arg, common.shell_quote(url)
	)
	local p = io.popen(cmd)
	local out = p and common.trim(p:read("*a") or "") or ""
	if p then p:close() end

	local code, sec = out:match("^(%d+)%s+([%d%.]+)$")
	if code and (code == "204" or code == "200" or code == "301" or code == "302") then
		return math.floor(tonumber(sec) * 1000 + 0.5), tonumber(code)
	end
	return nil, tonumber(code) or 0
end

-- 批量测速所有节点并缓存到 /var/etc/meowgate/latency.json
function M.test_all_nodes(timeout_ms)
	local nodes = common.get_nodes()
	local results = {}
	for _, n in ipairs(nodes) do
		local ms = M.tcping(n.server, tonumber(n.port) or 443, timeout_ms or 1500)
		results[n[".name"]] = ms or -1
	end
	local enc = common.json_encode(results)
	if enc then
		common.write_file(M.LATENCY_FILE, enc)
	end
	return results
end

function M.load_cached_latency()
	local raw = common.read_file(M.LATENCY_FILE)
	if not raw then return {} end
	return common.json_decode(raw) or {}
end

return M
