#!/bin/sh
# MeowGate 透明代理防火墙规则引擎 (iptables + ipset + LAN/端口访问控制)

RUN_DIR="/var/etc/meowgate"
CHNROUTE_FILE="/etc/meowgate/chnroute.txt"
SERVER_IP_FILE="${RUN_DIR}/server_ip"
FW_INCLUDE="${RUN_DIR}/firewall.include"
COMMON_DPORTS="22,53,80,143,443,465,587,853,993,995,8080,8443,9418"

uci_get() {
	uci -q get "meowgate.main.$1" 2>/dev/null || echo "$2"
}

flush_rules() {
	# 摘除所有跳往 MEOWGATE_LAN / MEOWGATE_CORE 的钩子
	iptables -t nat -S PREROUTING 2>/dev/null | grep -E ' -j MEOWGATE(_LAN|_CORE)?$' | sed 's/^-A /-D /' | while read -r rule; do
		[ -n "$rule" ] && iptables -t nat $rule 2>/dev/null || true
	done
	iptables -t nat -S OUTPUT 2>/dev/null | grep -E ' -j MEOWGATE(_CORE)?$' | sed 's/^-A /-D /' | while read -r rule; do
		[ -n "$rule" ] && iptables -t nat $rule 2>/dev/null || true
	done
	for ch in MEOWGATE_LAN MEOWGATE_CORE MEOWGATE; do
		iptables -t nat -F "$ch" 2>/dev/null || true
		iptables -t nat -X "$ch" 2>/dev/null || true
	done

	# 摘除 UDP TPROXY 钩子
	iptables -t mangle -S PREROUTING 2>/dev/null | grep -E ' -j MEOWGATE_UDP(_LAN|_CORE)?$' | sed 's/^-A /-D /' | while read -r rule; do
		[ -n "$rule" ] && iptables -t mangle $rule 2>/dev/null || true
	done
	for ch in MEOWGATE_UDP_LAN MEOWGATE_UDP_CORE MEOWGATE_UDP; do
		iptables -t mangle -F "$ch" 2>/dev/null || true
		iptables -t mangle -X "$ch" 2>/dev/null || true
	done

	ip rule del fwmark 1 lookup 100 2>/dev/null || true
	ip route flush table 100 2>/dev/null || true

	ipset destroy meowgate_bypass 2>/dev/null || true
	ipset destroy meowgate_proxy 2>/dev/null || true
	ipset destroy meowgate_chnroute 2>/dev/null || true
	ipset destroy meowgate_lan_ac 2>/dev/null || true
}

is_mac() {
	echo "$1" | grep -qiE '^([0-9a-f]{2}:){5}[0-9a-f]{2}$'
}

build_ipsets() {
	local china_dns server_ip
	china_dns="$(uci_get china_dns 223.5.5.5)"
	server_ip=""
	[ -f "$SERVER_IP_FILE" ] && server_ip="$(cat "$SERVER_IP_FILE" 2>/dev/null | tr -d '[:space:]')"

	# 1. meowgate_bypass: 保留段 + 节点 IP + 国内 DNS + 用户自定义直连 IP
	{
		echo "create meowgate_bypass hash:net family inet hashsize 1024 maxelem 65536 -exist"
		echo "flush meowgate_bypass"
		for net in \
			0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 \
			169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 \
			192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 \
			203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 255.255.255.255/32; do
			echo "add meowgate_bypass $net -exist"
		done
		[ -n "$server_ip" ] && echo "add meowgate_bypass ${server_ip} -exist"
		[ -n "$china_dns" ] && echo "add meowgate_bypass ${china_dns} -exist"
		for ip in $(uci -q get meowgate.main.bypass_ips 2>/dev/null); do
			echo "add meowgate_bypass ${ip} -exist"
		done
	} | ipset restore

	# 2. meowgate_proxy: 强制走代理的 IP 段
	{
		echo "create meowgate_proxy hash:net family inet hashsize 1024 maxelem 65536 -exist"
		echo "flush meowgate_proxy"
		for ip in $(uci -q get meowgate.main.proxy_ips 2>/dev/null); do
			echo "add meowgate_proxy ${ip} -exist"
		done
	} | ipset restore

	# 3. meowgate_chnroute: 大陆白名单 IP 段
	if [ -f "$CHNROUTE_FILE" ]; then
		{
			echo "create meowgate_chnroute hash:net family inet hashsize 4096 maxelem 65536 -exist"
			echo "flush meowgate_chnroute"
			awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ {print "add meowgate_chnroute " $1 " -exist"}' "$CHNROUTE_FILE"
		} | ipset restore
	fi

	# 4. meowgate_lan_ac: 局域网访问控制源 IP / CIDR 集合
	{
		echo "create meowgate_lan_ac hash:net family inet hashsize 256 maxelem 4096 -exist"
		echo "flush meowgate_lan_ac"
		for item in $(uci -q get meowgate.main.lan_ac_ips 2>/dev/null); do
			if ! is_mac "$item"; then
				echo "add meowgate_lan_ac ${item} -exist"
			fi
		done
	} | ipset restore
}

# 按 multiport 15 端口上限拆分添加重定向/TPROXY 规则
add_port_filtered_action() {
	local table="$1" chain="$2" proto="$3" dports_mode="$4" port_list="$5"
	shift 5
	# 剩余参数为目标动作 (如 -j REDIRECT --to-ports 1234)
	if [ "$dports_mode" = "all" ] || [ -z "$port_list" ]; then
		iptables -t "$table" -A "$chain" -p "$proto" "$@"
		return 0
	fi

	local cleaned chunk count p
	cleaned="$(echo "$port_list" | tr ' ;' ',' | tr -s ',' | sed 's/^,//;s/,$//')"
	chunk=""
	count=0
	IFS=','
	for p in $cleaned; do
		[ -n "$p" ] || continue
		chunk="${chunk:+${chunk},}${p}"
		count=$((count + 1))
		if [ "$count" -ge 14 ]; then
			iptables -t "$table" -A "$chain" -p "$proto" -m multiport --dports "$chunk" "$@"
			chunk=""
			count=0
		fi
	done
	unset IFS
	if [ -n "$chunk" ]; then
		iptables -t "$table" -A "$chain" -p "$proto" -m multiport --dports "$chunk" "$@"
	fi
}

# 构建 LAN 设备访问控制跳转链 (whitelist / blacklist / all)
build_lan_ac_chain() {
	local table="$1" lan_chain="$2" core_chain="$3" mode="$4"
	iptables -t "$table" -N "$lan_chain"

	if [ "$mode" = "whitelist" ]; then
		# 仅允许名单内的 IP/MAC 走代理，其余直接 RETURN
		iptables -t "$table" -A "$lan_chain" -m set --match-set meowgate_lan_ac src -j "$core_chain"
		for item in $(uci -q get meowgate.main.lan_ac_ips 2>/dev/null); do
			if is_mac "$item"; then
				iptables -t "$table" -A "$lan_chain" -m mac --mac-source "$item" -j "$core_chain"
			fi
		done
		iptables -t "$table" -A "$lan_chain" -j RETURN
	elif [ "$mode" = "blacklist" ]; then
		# 名单内的 IP/MAC 排除代理直接 RETURN，其余走代理
		iptables -t "$table" -A "$lan_chain" -m set --match-set meowgate_lan_ac src -j RETURN
		for item in $(uci -q get meowgate.main.lan_ac_ips 2>/dev/null); do
			if is_mac "$item"; then
				iptables -t "$table" -A "$lan_chain" -m mac --mac-source "$item" -j RETURN
			fi
		done
		iptables -t "$table" -A "$lan_chain" -j "$core_chain"
	else
		iptables -t "$table" -A "$lan_chain" -j "$core_chain"
	fi
}

apply_rules() {
	local enabled run_mode tcp_port udp_enable udp_port router_proxy
	local lan_ac_mode dports_mode custom_dports active_ports lan_ifaces iface
	enabled="$(uci_get enabled 0)"
	[ "$enabled" = "1" ] || { flush_rules; return 0; }

	run_mode="$(uci_get run_mode chnroute)"
	tcp_port="$(uci_get tcp_port 1234)"
	udp_enable="$(uci_get udp_enable 0)"
	udp_port="$(uci_get udp_port 1235)"
	router_proxy="$(uci_get router_proxy 1)"
	lan_ac_mode="$(uci_get lan_ac_mode all)"
	dports_mode="$(uci_get dports_mode all)"
	custom_dports="$(uci_get custom_dports "$COMMON_DPORTS")"
	lan_ifaces="$(uci -q get meowgate.main.lan_ifaces 2>/dev/null || true)"

	active_ports=""
	if [ "$dports_mode" = "common" ]; then
		active_ports="$COMMON_DPORTS"
	elif [ "$dports_mode" = "custom" ]; then
		active_ports="$custom_dports"
	fi

	mkdir -p "$RUN_DIR"
	flush_rules
	build_ipsets

	# ===== TCP 透明代理链 =====
	iptables -t nat -N MEOWGATE_CORE
	iptables -t nat -A MEOWGATE_CORE -m mark --mark 0xff -j RETURN
	iptables -t nat -A MEOWGATE_CORE -m set --match-set meowgate_bypass dst -j RETURN
	iptables -t nat -A MEOWGATE_CORE -m set --match-set meowgate_proxy dst -p tcp -j REDIRECT --to-ports "$tcp_port"
	if [ "$run_mode" = "chnroute" ] && ipset list -n meowgate_chnroute >/dev/null 2>&1; then
		iptables -t nat -A MEOWGATE_CORE -m set --match-set meowgate_chnroute dst -j RETURN
	fi
	add_port_filtered_action nat MEOWGATE_CORE tcp "$dports_mode" "$active_ports" -j REDIRECT --to-ports "$tcp_port"

	build_lan_ac_chain nat MEOWGATE_LAN MEOWGATE_CORE "$lan_ac_mode"

	if [ -n "$lan_ifaces" ]; then
		for iface in $lan_ifaces; do
			iptables -t nat -A PREROUTING -i "$iface" -p tcp -j MEOWGATE_LAN
		done
	else
		iptables -t nat -A PREROUTING -p tcp -j MEOWGATE_LAN
	fi

	if [ "$router_proxy" = "1" ]; then
		iptables -t nat -A OUTPUT -p tcp -j MEOWGATE_CORE
	fi

	# ===== 可选 UDP 透明代理链 (TPROXY) =====
	if [ "$udp_enable" = "1" ]; then
		ip rule add fwmark 1 lookup 100 2>/dev/null || true
		ip route replace local 0.0.0.0/0 dev lo table 100 2>/dev/null || true

		iptables -t mangle -N MEOWGATE_UDP_CORE
		iptables -t mangle -A MEOWGATE_UDP_CORE -m mark --mark 0xff -j RETURN
		iptables -t mangle -A MEOWGATE_UDP_CORE -p udp --dport 53 -j RETURN
		iptables -t mangle -A MEOWGATE_UDP_CORE -m set --match-set meowgate_bypass dst -j RETURN
		iptables -t mangle -A MEOWGATE_UDP_CORE -m set --match-set meowgate_proxy dst -p udp -j TPROXY --on-port "$udp_port" --tproxy-mark 0x01/0x01
		if [ "$run_mode" = "chnroute" ] && ipset list -n meowgate_chnroute >/dev/null 2>&1; then
			iptables -t mangle -A MEOWGATE_UDP_CORE -m set --match-set meowgate_chnroute dst -j RETURN
		fi
		add_port_filtered_action mangle MEOWGATE_UDP_CORE udp "$dports_mode" "$active_ports" -j TPROXY --on-port "$udp_port" --tproxy-mark 0x01/0x01

		build_lan_ac_chain mangle MEOWGATE_UDP_LAN MEOWGATE_UDP_CORE "$lan_ac_mode"

		if [ -n "$lan_ifaces" ]; then
			for iface in $lan_ifaces; do
				iptables -t mangle -A PREROUTING -i "$iface" -p udp -j MEOWGATE_UDP_LAN
			done
		else
			iptables -t mangle -A PREROUTING -p udp -j MEOWGATE_UDP_LAN
		fi
	fi

	cat <<'EOF' > "$FW_INCLUDE"
#!/bin/sh
if [ "$(uci -q get meowgate.main.enabled 2>/dev/null)" = "1" ] && pidof meowgate-xray >/dev/null 2>&1; then
	/usr/lib/meowgate/rules.sh apply >/dev/null 2>&1
fi
EOF
	chmod 755 "$FW_INCLUDE"
}

case "$1" in
	apply) apply_rules ;;
	flush) flush_rules ;;
	*)
		echo "Usage: $0 {apply|flush}" >&2
		exit 1
		;;
esac
