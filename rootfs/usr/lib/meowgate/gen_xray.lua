-- MeowGate Xray 配置生成器（专为 Xray 26.x + OpenWrt 轻量透明代理优化）
local common = require("meowgate.common")
local M = {}

local function build_stream_settings(node)
	local net = (node.network or "tcp"):lower()
	if net == "tcp" then net = "raw" end

	local stream = {
		network = net,
		sockopt = {
			mark = 255,
		},
	}

	-- 传输层设置
	if net == "ws" then
		local ws = { path = (node.path and node.path ~= "") and node.path or "/" }
		if node.host and node.host ~= "" then
			ws.host = node.host
		end
		stream.wsSettings = ws
	elseif net == "grpc" then
		stream.grpcSettings = {
			serviceName = node.service_name or node.path or "",
			multiMode   = (node.mode == "multi"),
		}
	elseif net == "httpupgrade" then
		local hu = { path = (node.path and node.path ~= "") and node.path or "/" }
		if node.host and node.host ~= "" then
			hu.host = node.host
		end
		stream.httpupgradeSettings = hu
	elseif net == "xhttp" or net == "splithttp" then
		stream.network = "xhttp"
		local xh = { path = (node.path and node.path ~= "") and node.path or "/" }
		if node.host and node.host ~= "" then xh.host = node.host end
		if node.mode and node.mode ~= "" then xh.mode = node.mode end
		stream.xhttpSettings = xh
	elseif net == "raw" and node.header_type == "http" then
		local req = {
			version = "1.1",
			method  = "GET",
			path    = { (node.path and node.path ~= "") and node.path or "/" },
			headers = {},
		}
		if node.host and node.host ~= "" then
			req.headers.Host = common.split(node.host, ",")
		end
		stream.rawSettings = {
			header = {
				type    = "http",
				request = req,
			},
		}
	end

	-- 安全层设置（原生直出，不强套 fragment/dialerProxy）
	local sec = (node.security or "none"):lower()
	if sec == "reality" then
		stream.security = "reality"
		stream.realitySettings = {
			serverName  = node.sni or "",
			fingerprint = (node.fingerprint and node.fingerprint ~= "") and node.fingerprint or "chrome",
			publicKey   = node.pbk or "",
			shortId     = node.sid or "",
			spiderX     = node.spx or "",
		}
	elseif sec == "tls" then
		stream.security = "tls"
		local tls = {}
		if node.sni and node.sni ~= "" then
			tls.serverName = node.sni
		elseif node.host and node.host ~= "" then
			tls.serverName = node.host
		elseif node.server and not common.is_ipv4(node.server) then
			tls.serverName = node.server
		end
		if node.fingerprint and node.fingerprint ~= "" then
			tls.fingerprint = node.fingerprint
		end
		if node.alpn and node.alpn ~= "" then
			tls.alpn = common.split(node.alpn, ",")
		end
		if node.pin_sha256 and node.pin_sha256 ~= "" then
			tls.pinnedPeerCertSha256 = node.pin_sha256
		end
		stream.tlsSettings = tls
	else
		stream.security = "none"
	end

	return stream
end

function M.build_proxy_outbound(node)
	local proto = (node.protocol or ""):lower()
	local port = tonumber(node.port) or 443
	local server = node.server or ""

	local out = {
		tag            = "proxy",
		protocol       = proto,
		streamSettings = build_stream_settings(node),
	}

	if proto == "vless" then
		local user = {
			id         = node.uuid or "",
			encryption = (node.encryption and node.encryption ~= "") and node.encryption or "none",
		}
		if node.flow and node.flow ~= "" then
			user.flow = node.flow
		end
		out.settings = {
			vnext = {
				{
					address = server,
					port    = port,
					users   = { user },
				},
			},
		}
	elseif proto == "vmess" then
		out.settings = {
			vnext = {
				{
					address = server,
					port    = port,
					users   = {
						{
							id       = node.uuid or "",
							alterId  = tonumber(node.alter_id) or 0,
							security = (node.cipher and node.cipher ~= "") and node.cipher or "auto",
						},
					},
				},
			},
		}
	elseif proto == "trojan" then
		out.settings = {
			servers = {
				{
					address  = server,
					port     = port,
					password = node.password or "",
				},
			},
		}
	elseif proto == "shadowsocks" then
		out.settings = {
			servers = {
				{
					address  = server,
					port     = port,
					method   = node.cipher or "aes-256-gcm",
					password = node.password or "",
				},
			},
		}
	elseif proto == "hysteria2" or proto == "hysteria" then
		-- Xray 26.x 原生 Hysteria2（含 Salamander 混淆、端口跳跃 udpHop 与 pinSHA256）
		local tls = {
			serverName = (node.sni and node.sni ~= "") and node.sni or server,
		}
		if node.alpn and node.alpn ~= "" then
			tls.alpn = common.split(node.alpn, ",")
		end
		if node.pin_sha256 and node.pin_sha256 ~= "" then
			tls.pinnedPeerCertSha256 = node.pin_sha256
		end
		local stream = {
			network          = "hysteria",
			hysteriaSettings = {
				version = 2,
				auth    = node.password or "",
			},
			security    = "tls",
			tlsSettings = tls,
			sockopt     = { mark = 255 },
		}

		local finalmask = {}
		local has_fm = false
		if node.obfs == "salamander" and node.obfs_password and node.obfs_password ~= "" then
			finalmask.udp = {
				{
					type     = "salamander",
					settings = { password = node.obfs_password },
				},
			}
			has_fm = true
		end

		local qp = {}
		local has_qp = false
		if node.mport and node.mport ~= "" then
			qp.udpHop = {
				ports    = node.mport,
				interval = "30",
			}
			has_qp = true
		end
		if node.up_mbps and node.up_mbps ~= "" then
			qp.brutalUp = node.up_mbps .. " mbps"
			has_qp = true
		end
		if node.down_mbps and node.down_mbps ~= "" then
			qp.brutalDown = node.down_mbps .. " mbps"
			has_qp = true
		end
		if has_qp then
			finalmask.quicParams = qp
			has_fm = true
		end
		if has_fm then
			stream.finalmask = finalmask
		end

		out.protocol = "hysteria"
		out.settings = {
			version = 2,
			address = server,
			port    = port,
		}
		out.streamSettings = stream
	else
		return nil, "unsupported protocol: " .. tostring(proto)
	end

	return out
end

-- 生成完整运行配置 table
function M.build_config(global_cfg, node)
	local proxy_out, err = M.build_proxy_outbound(node)
	if not proxy_out then return nil, err end

	local tcp_port    = tonumber(global_cfg.tcp_port) or 1234
	local udp_enable  = (global_cfg.udp_enable == "1")
	local udp_port    = tonumber(global_cfg.udp_port) or 1235
	local socks_en    = (global_cfg.socks_enable ~= "0")
	local socks_port  = tonumber(global_cfg.socks_port) or 1080
	local dns_port    = tonumber(global_cfg.dns_port) or 5335
	local remote_dns  = (global_cfg.remote_dns and global_cfg.remote_dns ~= "") and global_cfg.remote_dns or "8.8.8.8"
	local china_dns   = (global_cfg.china_dns and global_cfg.china_dns ~= "") and global_cfg.china_dns or "223.5.5.5"
	local filter_aaaa = (global_cfg.filter_aaaa ~= "0")
	local log_level   = (global_cfg.log_level and global_cfg.log_level ~= "") and global_cfg.log_level or "warning"

	local inbounds = {
		{
			tag      = "tcp-in",
			listen   = "0.0.0.0",
			port     = tcp_port,
			protocol = "dokodemo-door",
			settings = {
				network        = "tcp",
				followRedirect = true,
			},
			sniffing = {
				enabled      = true,
				destOverride = { "http", "tls", "quic" },
				metadataOnly = false,
				domainsExcluded = {
					"courier.push.apple.com",
					"Mijia Cloud",
					"dlg.io.mi.com",
				},
			},
		},
		{
			tag      = "dns-in",
			listen   = "127.0.0.1",
			port     = dns_port,
			protocol = "dokodemo-door",
			settings = {
				address = remote_dns,
				port    = 53,
				network = "tcp,udp",
			},
		},
	}

	if udp_enable then
		inbounds[#inbounds + 1] = {
			tag      = "udp-in",
			listen   = "0.0.0.0",
			port     = udp_port,
			protocol = "dokodemo-door",
			settings = {
				network        = "udp",
				followRedirect = true,
			},
			streamSettings = {
				sockopt = {
					tproxy = "tproxy",
				},
			},
			sniffing = {
				enabled      = true,
				destOverride = { "quic" },
				metadataOnly = false,
			},
		}
	end

	if socks_en then
		local lan_only = (global_cfg.socks_lan_only ~= "0")
		local lan_ip = lan_only and common.get_lan_ip() or nil
		if lan_only and lan_ip then
			-- 仅绑定本机回环与 LAN IP，不暴露在 WAN 口
			inbounds[#inbounds + 1] = {
				tag      = "socks-in-local",
				listen   = "127.0.0.1",
				port     = socks_port,
				protocol = "socks",
				settings = { auth = "noauth", udp = true, mixed = true },
			}
			inbounds[#inbounds + 1] = {
				tag      = "socks-in-lan",
				listen   = lan_ip,
				port     = socks_port,
				protocol = "socks",
				settings = { auth = "noauth", udp = true, mixed = true },
			}
		else
			inbounds[#inbounds + 1] = {
				tag      = "socks-in",
				listen   = "0.0.0.0",
				port     = socks_port,
				protocol = "socks",
				settings = { auth = "noauth", udp = true, mixed = true },
			}
		end
	end

	-- Xray 内置 DNS：解析节点自身域名走直连 china_dns，其他查询走代理 TCP 上游 DNS
	local dns_servers = {}
	if node.server and node.server ~= "" and not common.is_ipv4(node.server) and not common.is_ipv6(node.server) then
		dns_servers[#dns_servers + 1] = {
			address      = china_dns,
			port         = 53,
			domains      = { "full:" .. node.server },
			skipFallback = true,
		}
	end
	dns_servers[#dns_servers + 1] = {
		address = "tcp://" .. remote_dns,
		port    = 53,
	}

	local rules = {
		{
			type        = "field",
			inboundTag  = { "dns-in" },
			outboundTag = "dns-out",
		},
		{
			type        = "field",
			ip          = { china_dns },
			port        = "53",
			outboundTag = "direct",
		},
	}

	local cfg = {
		log = {
			loglevel = log_level,
		},
		dns = {
			queryStrategy = filter_aaaa and "UseIPv4" or "UseIP",
			servers       = dns_servers,
		},
		inbounds = inbounds,
		outbounds = {
			proxy_out,
			{
				tag            = "direct",
				protocol       = "freedom",
				settings       = { domainStrategy = "AsIs" },
				streamSettings = { sockopt = { mark = 255 } },
			},
			{
				tag      = "dns-out",
				protocol = "dns",
				settings = {
					nonIPQuery = "reject",
				},
			},
			{
				tag      = "block",
				protocol = "blackhole",
			},
		},
		routing = {
			domainStrategy = "AsIs",
			rules          = rules,
		},
	}

	return cfg
end

-- 从 UCI 读取并写出 /var/etc/meowgate/xray.json 与 server_ip
function M.generate_from_uci(out_path)
	local c = common.uci_cursor()
	if not c then return nil, "uci unavailable" end

	local g = common.get_global(c)
	local node_id = g.active_node or ""
	if node_id == "" then
		return nil, "未选择主节点"
	end

	local node = c:get_all(common.CFG_NAME, node_id)
	if not node or node[".type"] ~= "node" then
		return nil, "主节点不存在: " .. node_id
	end

	local cfg, err = M.build_config(g, node)
	if not cfg then return nil, err end

	local json_str = common.json_encode(cfg, true)
	if not json_str then return nil, "json stringify failed" end

	out_path = out_path or (common.RUN_DIR .. "/xray.json")
	if not common.write_file(out_path, json_str, true) then
		return nil, "failed to write " .. out_path
	end

	-- 提前解析并记录节点 IPv4 供防火墙防环路绕过
	local server_ip = common.resolve_ipv4(node.server)
	common.write_file(common.RUN_DIR .. "/server_ip", (server_ip or "") .. "\n")

	return out_path, node, server_ip
end

return M
