#!/bin/sh
# MeowGate 轻量节点假死健康检查与自动故障转移守护 (由 OpenWrt procd 托管)
# 仅在连续多次代理不可用且国内 WAN 正常时触发切换，避免 WAN 断网误切。

LOG_FILE="/var/log/meowgate.log"

log_msg() {
	local ts
	ts="$(date '+%Y-%m-%d %H:%M:%S')"
	mkdir -p /var/log
	echo "${ts} [MeowGate-Failover] $1" >> "$LOG_FILE"
	logger -t meowgate-failover "$1"
}

uci_get() {
	uci -q get "meowgate.main.$1" 2>/dev/null || echo "$2"
}

check_proxy_ok() {
	local url socks_port socks_en code
	url="$(uci_get url_test_url 'https://www.google.com/generate_204')"
	socks_en="$(uci_get socks_enable 1)"
	socks_port="$(uci_get socks_port 1080)"
	if [ "$socks_en" = "1" ]; then
		code="$(curl -s -o /dev/null -x "socks5h://127.0.0.1:${socks_port}" --connect-timeout 5 --max-time 8 -w '%{http_code}' "$url" 2>/dev/null || echo 000)"
	else
		code="$(curl -s -o /dev/null --connect-timeout 5 --max-time 8 -w '%{http_code}' "$url" 2>/dev/null || echo 000)"
	fi
	case "$code" in
		200|204|301|302) return 0 ;;
		*) return 1 ;;
	esac
}

check_wan_ok() {
	local china_dns
	china_dns="$(uci_get china_dns 223.5.5.5)"
	ping -c 1 -W 3 "$china_dns" >/dev/null 2>&1 || curl -s -o /dev/null --connect-timeout 4 --max-time 5 http://connect.rom.miui.com/generate_204 2>/dev/null
}

pick_best_backup_node() {
	lua -e '
		package.path = "/usr/lib/?.lua;" .. package.path
		local common = require("meowgate.common")
		local tester = require("meowgate.tester")
		local g = common.get_global()
		local cur = g.active_node or ""
		local nodes = common.get_nodes()
		local best_id, best_ms, best_alias = nil, 999999, nil
		for _, n in ipairs(nodes) do
			if n[".name"] ~= cur then
				local ms = tester.tcping(n.server, tonumber(n.port) or 443, 1500)
				if ms and ms > 0 and ms < best_ms then
					best_ms = ms
					best_id = n[".name"]
					best_alias = n.alias or best_id
				end
			end
		end
		if best_id then
			print(best_id .. "|" .. best_alias .. "|" .. best_ms)
		end
	' 2>/dev/null
}

# 启动后先缓冲 30 秒，避免刚启动阶段误报
sleep 30
FAIL_COUNT=0

while true; do
	INTERVAL="$(uci_get failover_interval 120)"
	MAX_FAILS="$(uci_get failover_fails 3)"
	[ "${INTERVAL:-120}" -lt 30 ] 2>/dev/null && INTERVAL=30
	[ "${MAX_FAILS:-3}" -lt 2 ] 2>/dev/null && MAX_FAILS=2

	if [ "$(uci_get enabled 0)" != "1" ] || [ "$(uci_get failover_enable 0)" != "1" ]; then
		sleep "$INTERVAL"
		continue
	fi

	if ! pidof meowgate-xray >/dev/null 2>&1; then
		# 进程没运行交给 procd 拉起，此处不重复干扰
		sleep "$INTERVAL"
		continue
	fi

	if check_proxy_ok; then
		FAIL_COUNT=0
	else
		FAIL_COUNT=$((FAIL_COUNT + 1))
		log_msg "连通性检测失败 (${FAIL_COUNT}/${MAX_FAILS})"
		if [ "$FAIL_COUNT" -ge "$MAX_FAILS" ]; then
			FAIL_COUNT=0
			if ! check_wan_ok; then
				log_msg "检测到本地 WAN/国内网络本身不通，跳过切换节点。"
			else
				BEST="$(pick_best_backup_node)"
				if [ -n "$BEST" ]; then
					NEW_ID="$(echo "$BEST" | cut -d'|' -f1)"
					NEW_ALIAS="$(echo "$BEST" | cut -d'|' -f2)"
					NEW_MS="$(echo "$BEST" | cut -d'|' -f3)"
					log_msg "当前节点持续异常，自动切换至备用节点: ${NEW_ALIAS} (${NEW_MS}ms)"
					uci set "meowgate.main.active_node=${NEW_ID}"
					uci commit meowgate
					/etc/init.d/meowgate restart >/dev/null 2>&1 &
					# 切换后进入冷却，避免短时间抖动
					sleep 60
				else
					log_msg "未找到可用备用节点，尝试重启当前 MeowGate 核心..."
					/etc/init.d/meowgate restart >/dev/null 2>&1 &
					sleep 60
				fi
			fi
		fi
	fi

	sleep "$INTERVAL"
done
