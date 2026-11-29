-- MeowGate 协议解析与 Xray 配置生成端到端测试（运行于路由器真实 Lua 5.1 + LuCI 环境）
package.path = "/tmp/meowgate_test/usr/lib/?.lua;" .. package.path

local common = require("meowgate.common")
local parser = require("meowgate.uri_parser")
local gen    = require("meowgate.gen_xray")

local function assert_eq(a, b, msg)
	if a ~= b then
		error(string.format("ASSERT FAILED [%s]: got=%s, expected=%s", msg or "", tostring(a), tostring(b)))
	end
end

-- 1. VLESS + XTLS-Vision + REALITY
local vless_uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=TESTPUBKEY123456789012345678901234567890123&sid=a1b2c3d4&type=tcp#My%20REALITY"
local n1, e1 = parser.parse_uri(vless_uri)
assert(n1, "vless parse failed: " .. tostring(e1))
assert_eq(n1.protocol, "vless", "vless proto")
assert_eq(n1.alias, "My REALITY", "vless alias decode")
assert_eq(n1.flow, "xtls-rprx-vision", "vless flow")
assert_eq(n1.security, "reality", "vless security")
assert_eq(n1.sni, "www.microsoft.com", "vless sni")
assert_eq(n1.sid, "a1b2c3d4", "vless sid")

-- 2. VMess + WS + TLS
local vmess_json = '{"v":"2","ps":"HK-WS-01","add":"hk.example.org","port":"443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.org","path":"/ws","tls":"tls","sni":"cdn.example.org"}'
local nixio = require("nixio")
local vmess_uri = "vmess://" .. nixio.bin.b64encode(vmess_json)
local n2, e2 = parser.parse_uri(vmess_uri)
assert(n2, "vmess parse failed: " .. tostring(e2))
assert_eq(n2.protocol, "vmess", "vmess proto")
assert_eq(n2.alias, "HK-WS-01", "vmess alias")
assert_eq(n2.network, "ws", "vmess net")
assert_eq(n2.security, "tls", "vmess tls")
assert_eq(n2.path, "/ws", "vmess path")

-- 3. Trojan + gRPC + TLS
local trojan_uri = "trojan://supersecret@jp.example.net:443?security=tls&sni=jp.example.net&type=grpc&serviceName=mygrpc#JP-Trojan"
local n3, e3 = parser.parse_uri(trojan_uri)
assert(n3, "trojan parse failed: " .. tostring(e3))
assert_eq(n3.protocol, "trojan", "trojan proto")
assert_eq(n3.password, "supersecret", "trojan pass")
assert_eq(n3.network, "grpc", "trojan grpc")
assert_eq(n3.service_name, "mygrpc", "trojan serviceName")

-- 4. Shadowsocks (SIP002)
local ss_uri = "ss://" .. nixio.bin.b64encode("aes-256-gcm:mysspass") .. "@1.2.3.4:8388#SG-SS"
local n4, e4 = parser.parse_uri(ss_uri)
assert(n4, "ss parse failed: " .. tostring(e4))
assert_eq(n4.protocol, "shadowsocks", "ss proto")
assert_eq(n4.cipher, "aes-256-gcm", "ss cipher")
assert_eq(n4.password, "mysspass", "ss pass")
assert_eq(n4.server, "1.2.3.4", "ss server")

-- 5. Base64 批量订阅解析 + 过滤关键词
local sub_raw = nixio.bin.b64encode(table.concat({
	vless_uri,
	"vless://11111111-2222-3333-4444-555555555555@info.com:443#剩余流量: 99GB",
	vmess_uri,
	trojan_uri,
	ss_uri,
}, "\n"))
local nodes, stats = parser.parse_text(sub_raw, "剩余流量|过期时间")
assert_eq(#nodes, 4, "sub parsed count")
assert_eq(stats.filtered, 1, "sub filtered count")

-- 6. 生成 4 种协议的 Xray 配置 JSON（含 UDP TPROXY 开启测试）
local global_cfg = {
	tcp_port = "1234",
	udp_enable = "1",
	udp_port = "1235",
	socks_enable = "1",
	socks_port = "1080",
	dns_port = "5335",
	remote_dns = "8.8.8.8",
	china_dns = "223.5.5.5",
	filter_aaaa = "1",
	log_level = "warning",
}

for idx, n in ipairs(nodes) do
	local cfg, err = gen.build_config(global_cfg, n)
	assert(cfg, "gen_xray failed for " .. n.protocol .. ": " .. tostring(err))
	local str = common.json_encode(cfg, true)
	assert(str and #str > 100, "json_encode failed for " .. n.protocol)
	local out = string.format("/tmp/meowgate_test/xray_%d_%s.json", idx, n.protocol)
	assert(common.write_file(out, str), "write json failed: " .. out)
	print("Generated & ready for xray -test: " .. out)
end

print("ALL LUA UNIT TESTS PASSED!")
