# Network: firewall, listening sockets, connections, VPN, local databases.

audit_firewall() {
    subsection "Firewall: Inbound Filtering (UFW / firewalld / nftables / iptables)"
    local filtering=() configured_only=()

    if have ufw; then
        local ufw_out ufw_default
        ufw_out=$(ufw status verbose 2>/dev/null)
        if [[ "$ufw_out" == *"Status: active"* ]]; then
            ufw_default=$(grep -i -m1 "Default:" <<< "$ufw_out" | sed 's/^Default: *//')
            filtering+=("ufw active (${ufw_default:-default rules})")
        elif [[ -n "$ufw_out" ]]; then
            configured_only+=("ufw installed but inactive")
        fi
    fi

    if have firewall-cmd && [[ "$(firewall-cmd --state 2>/dev/null)" == "running" ]]; then
        filtering+=("firewalld running (zone: $(firewall-cmd --get-default-zone 2>/dev/null))")
    fi

    if have nft; then
        local nft_rules tables
        nft_rules=$(nft list ruleset 2>/dev/null)
        tables=$(grep -c '^table ' <<< "$nft_rules")
        if nft_filters_input "$nft_rules"; then
            filtering+=("nftables input filtering (${tables} tables)")
        elif [[ "$tables" -gt 0 ]]; then
            # Docker / libvirt tables NAT and forward traffic; they do not protect the host
            configured_only+=("nftables: ${tables} table(s), none filters inbound traffic (Docker/libvirt NAT only)")
        fi
    fi

    if have iptables; then
        local input_pol rule_count chain
        chain=$(iptables -S INPUT 2>/dev/null)
        input_pol=$(awk '$1 == "-P" {print $3; exit}' <<< "$chain")
        rule_count=$(grep -c '^-A INPUT' <<< "$chain")
        if [[ "$input_pol" == "DROP" ]] || matches '-j (DROP|REJECT)' "$chain"; then
            filtering+=("iptables INPUT policy ${input_pol:-?} (${rule_count} rules)")
        elif [[ "$rule_count" -gt 0 ]]; then
            configured_only+=("iptables INPUT policy ${input_pol:-?} with ${rule_count} rule(s), none drops traffic")
        fi
    fi

    local line
    for line in "${filtering[@]}"; do printf '  %s%s%s %s\n' "$GREEN" "$G_DOT" "$NC" "$line"; done
    for line in "${configured_only[@]}"; do printf '  %s%s %s%s\n' "$DIM" "$G_DOT" "$line" "$NC"; done

    if [[ ${#filtering[@]} -gt 0 ]]; then
        log_pass "Inbound traffic is filtered by a host firewall."
    else
        log_crit --fix "apt install ufw && ufw default deny incoming && ufw enable" \
            "NO ACTIVE FIREWALL: nothing filters inbound connections to this host."
        return 0
    fi

    # IPv6 has no NAT: a global address is reachable from the whole internet unless the router
    # or this host filters it. Unique local addresses (fc00::/7) are not routed on the internet.
    local v6 covered=false
    v6=$(ip -6 -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4}' | grep -viE '^f[cd]' | head -n 2 | paste -sd' ')
    [[ -n "$v6" ]] || return 0
    if [[ "${filtering[*]}" == *"ufw active"* ]] && grep -qsE '^IPV6=yes' /etc/default/ufw; then covered=true; fi
    [[ "${filtering[*]}" == *firewalld* ]] && covered=true
    if have nft && matches '^(inet|ip6)$' "$(nft_input_families "$(nft list ruleset 2>/dev/null)")"; then covered=true; fi
    if have ip6tables; then
        local chain6
        chain6=$(ip6tables -S INPUT 2>/dev/null)
        if [[ "$(awk '$1 == "-P" {print $3; exit}' <<< "$chain6")" == DROP ]] || matches '-j (DROP|REJECT)' "$chain6"; then covered=true; fi
    fi
    if [[ "$covered" == true ]]; then
        log_pass "IPv6 inbound traffic is filtered as well (global address ${v6})."
    else
        log_warn --fix "ufw: set IPV6=yes in /etc/default/ufw, then ufw reload; nftables: use an 'inet' table for the input chain" \
            "The firewall filters IPv4 only, but this host has a global IPv6 address (${v6}): IPv6 connections reach its services unfiltered unless the router blocks them."
    fi
}

# nft_input_families RULESET: address families (ip, ip6, inet) of tables whose input chain drops
nft_input_families() {
    awk '
        /^table /                     { fam = $2; next }
        /^[[:space:]]*chain [^ ]+ \{/ { in_chain = 1; input = 0; next }
        in_chain && /hook input/      { input = 1; if (/policy drop/) f[fam] = 1; next }
        in_chain && /^[[:space:]]*\}/ { in_chain = 0; input = 0; next }
        in_chain && input && /(^|[[:space:]])(drop|reject)([[:space:];]|$)/ { f[fam] = 1 }
        END { for (k in f) print k }' <<< "$1"
}

# nfs_exports EXPORTS_TEXT: "path|client(options)|risk" per export; risk lists "everyone"
# (exported to any host), "writable" and "root" (no_root_squash: remote root is root here)
nfs_exports() {
    awk '
        !/^[[:space:]]*(#|$)/ {
            path = $1
            if (NF == 1) { print path "|*|everyone, writable?"; next }
            for (i = 2; i <= NF; i++) {
                c = $i; host = c; sub(/\(.*/, "", host); opts = ""
                if (match(c, /\(.*\)/)) opts = substr(c, RSTART + 1, RLENGTH - 2)
                risk = ""
                if (host == "*" || host == "") risk = "everyone"
                if (opts ~ /(^|,)rw(,|$)/) risk = risk (risk ? ", " : "") "writable"
                if (opts ~ /no_root_squash/) risk = risk (risk ? ", " : "") "root"
                print path "|" c "|" risk
            }
        }' <<< "$1"
}

# samba_shares SMB_CONF_TEXT: "share|path|guest|writable" for every share section
samba_shares() {
    awk '
        function flush() { if (name != "" && name !~ /^(global|printers|print\$)$/) print name "|" path "|" guest "|" rw }
        /^[[:space:]]*[#;]/ { next }
        /^[[:space:]]*\[/ { flush(); name = $0; gsub(/^[[:space:]]*\[|\][[:space:]]*$/, "", name); name = tolower(name); path = ""; guest = "no"; rw = "no"; next }
        {
            line = tolower($0); split(line, kv, "="); k = kv[1]; v = kv[2]
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", k); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
            if (k == "path") { path = $0; sub(/^[^=]*=[[:space:]]*/, "", path) }
            else if ((k == "guest ok" || k == "public") && v ~ /^(yes|true|1)$/) guest = "yes"
            else if ((k == "writable" || k == "writeable" || k == "write ok") && v ~ /^(yes|true|1)$/) rw = "yes"
            else if (k == "read only" && v ~ /^(no|false|0)$/) rw = "yes"
        }
        END { flush() }' <<< "$1"
}

audit_shares() {
    local exports smb=""
    exports=$(cat /etc/exports /etc/exports.d/*.exports 2>/dev/null)
    [[ -f /etc/samba/smb.conf ]] && smb=$(cat /etc/samba/smb.conf 2>/dev/null)
    local usershares
    usershares=$(find /var/lib/samba/usershares -maxdepth 1 -type f 2>/dev/null)
    [[ -n "$(grep -vE '^[[:space:]]*(#|$)' <<< "$exports")" || -n "$smb" || -n "$usershares" ]] || return 0
    subsection "Shared Folders (NFS exports, Samba)"

    local path client risk bad=() listed=()
    while IFS='|' read -r path client risk; do
        [[ -n "$path" ]] || continue
        if [[ "$risk" == *everyone* && "$risk" == *writable* || "$risk" == *root* ]]; then
            bad+=("NFS ${path} -> ${client} (${risk})")
        else
            listed+=("NFS ${path} -> ${client}${risk:+ (${risk})}")
        fi
    done < <(nfs_exports "$exports")

    local name share_path guest rw f
    while IFS='|' read -r name share_path guest rw; do
        [[ -n "$name" ]] || continue
        if [[ "$guest" == yes && "$rw" == yes ]]; then
            bad+=("Samba [${name}] ${share_path}: guests can write")
        else
            listed+=("Samba [${name}] ${share_path}$([[ "$guest" == yes ]] && echo ": open to guests")$([[ "$rw" == yes ]] && echo ", writable")")
        fi
    done < <(samba_shares "$smb")
    for f in $usershares; do
        if grep -qs '^guest_ok=y' "$f"; then
            listed+=("Samba user share ${f##*/} ($(grep -s '^path=' "$f" | cut -d= -f2-)): open to guests")
        else
            listed+=("Samba user share ${f##*/} ($(grep -s '^path=' "$f" | cut -d= -f2-))")
        fi
    done

    local running=""
    if systemd_reachable; then
        unit_active nfs-server && running+=" nfs-server"
        unit_active smbd && running+=" smbd"
    fi
    [[ ${#bad[@]} -gt 0 ]] && log_warn --fix "limit exports to your network (192.168.1.0/24(ro,root_squash)); Samba: guest ok = no or read only = yes" \
        "Shared folders anyone on the network can change, or where a remote root is root here:" "${bad[@]}"
    [[ ${#listed[@]} -gt 0 ]] && log_info "Shared folders configured on this host (${running:+running:${running}}${running:-the sharing service is not running}):" "${listed[@]}"
    [[ ${#bad[@]} -eq 0 ]] && log_pass "No shared folder is writable by everyone or exports root rights."
    return 0
}

audit_listening_sockets() {
    subsection "Listening TCP/UDP Ports & Their Processes (ss -tulpn)"
    have ss || return 0
    local ss_output
    ss_output=$(ss -tulpnH 2>/dev/null)
    if [[ -z "$ss_output" ]]; then
        log_pass "No listening TCP/UDP sockets."
        return 0
    fi

    # Names and IPs of virtual bridges (libvirt virbr*, docker*, br-*): reachable only from VMs/containers
    local bridge_ifaces bridge_ips bi
    bridge_ifaces=$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^(virbr|docker|br-|lxcbr|podman|cni)')
    bridge_ips=$(for bi in $bridge_ifaces; do ip -o addr show dev "$bi" 2>/dev/null | awk '{split($4, a, "/"); print a[1]}'; done)

    local -A rank=([Public]=1 [VM-bridge]=2 [Link-local]=3 [Multicast]=4 [Localhost]=5) scope_count=()
    local netid local_addr proc port addr scope proc_name rows=() risky=()
    # Netid State Recv-Q Send-Q Local:Port Peer:Port Process
    while read -r netid _ _ _ local_addr _ proc; do
        [[ -n "$local_addr" ]] || continue
        port="${local_addr##*:}"
        addr="${local_addr%:*}"
        proc_name="?"
        [[ "$proc" =~ users:\(\(\"([^\"]+)\" ]] && proc_name="${BASH_REMATCH[1]}"
        scope=$(socket_scope "$addr" "$port" "$bridge_ifaces" "$bridge_ips")
        rows+=("${rank[$scope]}|${netid}|${addr}|${port}|${scope}|${proc_name}")
        [[ "$scope" == Public ]] || continue
        case "$port" in
            21) risky+=("FTP (port 21, cleartext credentials) - ${proc_name}") ;;
            23) risky+=("Telnet (port 23, cleartext shell) - ${proc_name}") ;;
            25) risky+=("SMTP (port 25, plaintext mail relay) - ${proc_name}") ;;
            69) risky+=("TFTP (port 69, unauthenticated file transfer) - ${proc_name}") ;;
            161|162) risky+=("SNMP (port ${port}, unencrypted management) - ${proc_name}") ;;
            512|513|514) risky+=("Legacy r-services (port ${port}) - ${proc_name}") ;;
            3306|5432|6379|27017|11211|9200) risky+=("Database/cache port ${port} on a public interface - ${proc_name}") ;;
        esac
    done <<< "$ss_output"

    # One row per distinct socket (several threads/processes often share one), public first
    local row style
    mapfile -t rows < <(printf '%s\n' "${rows[@]}" | sort -t'|' -k1,1n -k6,6 -k4,4n -u)
    printf '  %s%-5s %-28s %-6s %-11s %s%s\n' "$DIM" "Proto" "Address" "Port" "Scope" "Process" "$NC"
    for row in "${rows[@]}"; do
        IFS='|' read -r _ netid addr port scope proc_name <<< "$row"
        scope_count[$scope]=$(( ${scope_count[$scope]:-0} + 1 ))
        case "$scope" in
            Public)              style=$YELLOW ;;
            Localhost|Multicast) style=$DIM ;;
            *)                   style="" ;;
        esac
        printf '  %s%-5s %-28s %-6s %-11s %s%s\n' "$style" "$netid" "${addr:0:28}" "$port" "$scope" "$proc_name" "${style:+$NC}"
    done

    log_pass "Listening sockets: ${scope_count[Public]:-0} reachable from the network, ${scope_count[VM-bridge]:-0} VM/container-bridge-only, ${scope_count[Localhost]:-0} localhost-only, ${scope_count[Multicast]:-0} multicast receivers."
    [[ ${#risky[@]} -gt 0 ]] && log_crit "Risky / unencrypted services listening on public interfaces:" "${risky[@]}"

    if matches ':5355[[:space:]].*systemd-resolve' "$ss_output"; then
        log_warn --fix "printf '[Resolve]\nLLMNR=no\n' > /etc/systemd/resolved.conf.d/no-llmnr.conf && systemctl restart systemd-resolved" \
            "LLMNR (UDP/TCP 5355) is active in systemd-resolved: other hosts on the LAN can spoof name answers."
    fi
    if matches ':5353[[:space:]].*avahi' "$ss_output"; then
        log_warn --fix "systemctl disable --now avahi-daemon.socket avahi-daemon.service" \
            "avahi-daemon (mDNS, UDP 5353) is listening. Disable it if you do not need network printers / Chromecast / .local discovery."
    fi
    if matches ':(500|4500)[[:space:]].*charon' "$ss_output"; then
        log_info "strongSwan (charon) listens on IKE ports 500/4500. Expected if you use IPsec/IKEv2; otherwise: systemctl disable --now strongswan-starter strongswan"
    fi
}

# Remote ports that ordinary desktop and server software uses
COMMON_REMOTE_PORTS=" 22 53 80 443 465 587 853 993 995 3478 5222 5228 8080 8443 "

audit_established_connections() {
    subsection "Established Connections to Other Hosts (per process)"
    have ss || return 0
    local conns
    # Netid Recv-Q Send-Q Local:Port Peer:Port Process (state column omitted by the filter)
    conns=$(ss -tunpH state established 2>/dev/null | awk '$5 !~ /^(127\.|\[::1\]|\[::ffff:127\.)/')
    if [[ -z "$conns" ]]; then
        log_pass "No established connections to other hosts."
        return 0
    fi
    local summary uncommon
    # process | connections | distinct peers | remote ports
    summary=$(awk '
        { peer = $5; port = peer; sub(/.*:/, "", port); host = peer; sub(/:[^:]*$/, "", host)
          proc = "?"; if (match($0, /users:\(\("[^"]+"/)) proc = substr($0, RSTART + 9, RLENGTH - 10)
          n[proc]++; if (!((proc, host) in seen)) { seen[proc, host] = 1; hosts[proc]++ }
          if (!((proc, port) in pseen)) { pseen[proc, port] = 1; ports[proc] = ports[proc] (ports[proc] ? "," : "") port } }
        END { for (p in n) printf "%d|%s|%d|%s\n", n[p], p, hosts[p], ports[p] }' <<< "$conns" | sort -t'|' -k1,1nr)
    local cnt proc hosts ports
    printf '  %s%-20s %6s %6s  %s%s\n' "$DIM" "Process" "conns" "hosts" "remote ports" "$NC"
    while IFS='|' read -r cnt proc hosts ports; do
        printf '  %-20s %6s %6s  %s\n' "${proc:0:20}" "$cnt" "$hosts" "${ports:0:40}"
    done < <(head -n 12 <<< "$summary")
    [[ $(count_lines "$summary") -gt 12 ]] && note "... and $(( $(count_lines "$summary") - 12 )) more processes"

    uncommon=$(awk -v common="$COMMON_REMOTE_PORTS" '
        { peer = $5; port = peer; sub(/.*:/, "", port)
          proc = "?"; if (match($0, /users:\(\("[^"]+"/)) proc = substr($0, RSTART + 9, RLENGTH - 10)
          if (index(common, " " port " ") == 0 && $1 == "tcp") print proc " -> " peer }' <<< "$conns" | sort -u)
    log_pass "$(count_lines "$conns") established connection(s) from $(count_lines "$summary") process(es)."
    [[ -n "$uncommon" ]] && log_info "TCP connections to uncommon remote ports (normally games, chat or dev tools; check unknown ones):" "$uncommon"
    return 0
}

audit_vpn() {
    subsection "Active VPN, Mesh & Tunneling Interfaces"
    local vpn_ifaces
    vpn_ifaces=$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^(tun[0-9]|tap[0-9]|wg[0-9]|tailscale|zerotier|zt)' | paste -sd' ' -)
    if [[ -n "$vpn_ifaces" ]]; then
        echo -e "  Active VPN / mesh interfaces: ${CYAN}${vpn_ifaces}${NC}"
    else
        echo -e "  No active VPN/mesh interfaces (WireGuard, OpenVPN, Tailscale, ZeroTier)."
    fi

    local files=() vfile mode bad=()
    while read -r vfile; do files+=("$vfile"); done < <(find /etc/wireguard /etc/openvpn -type f 2>/dev/null)
    [[ ${#files[@]} -gt 0 ]] || return 0

    for vfile in "${files[@]}"; do
        mode=$(file_mode "$vfile")
        if [[ "$(head -c 2 "$vfile" 2>/dev/null)" == "#!" ]]; then
            # Hook scripts (e.g. openvpn update-resolv-conf) are code, not secrets:
            # executable by the owner and not writable by group/others
            if ! mode_has "$mode" 100 || mode_has "$mode" 022; then
                bad+=("${vfile} (hook script, mode ${mode}, expected 755)")
            fi
        elif [[ ! "$mode" =~ ^(600|400|640)$ ]]; then
            bad+=("${vfile} (mode ${mode}, expected 600)")
        fi
    done
    if [[ ${#bad[@]} -gt 0 ]]; then
        log_warn "VPN configuration files with wrong permissions:" "${bad[@]}"
    else
        log_pass "VPN configuration files (${#files[@]}) have correct permissions (configs 600, hook scripts 755)."
    fi
}

# db_present LISTEN PORT UNIT...: a server listens on PORT (in the `ss -tuln` text LISTEN) or
# one of the units is active. An installed client alone is no server to test.
db_present() {
    local listen=$1 port=$2 unit
    shift 2
    matches ":${port}[[:space:]]" "$listen" && return 0
    for unit in "$@"; do unit_active "$unit" && return 0; done
    return 1
}

# Local database services that accept logins without a password
audit_databases() {
    subsection "Database Unauthenticated & Passwordless Access Audit"
    local listen detected=0
    listen=$(ss -tuln 2>/dev/null)

    if db_present "$listen" 3306 mariadb mysql mysqld; then
        detected=$((detected + 1))
        local mysql_cmd
        mysql_cmd=$(command -v mysql || command -v mariadb)
        if [[ -z "$mysql_cmd" ]]; then
            log_info "MySQL/MariaDB port 3306 is open, but no client is installed to test it."
        elif "$mysql_cmd" -h 127.0.0.1 -u root --password="" -e "SELECT 1;" &>/dev/null; then
            log_crit "MySQL/MariaDB allows passwordless 'root' login over TCP (127.0.0.1)!"
        elif "$mysql_cmd" -h 127.0.0.1 -u anonymous --password="" -e "SELECT 1;" &>/dev/null; then
            log_crit "MySQL/MariaDB allows passwordless 'anonymous' login over TCP!"
        else
            log_pass "MySQL/MariaDB requires password authentication over TCP."
        fi
    fi

    if db_present "$listen" 5432 postgresql; then
        detected=$((detected + 1))
        if ! have psql; then
            log_info "PostgreSQL is running; install the psql client to test for passwordless logins."
        elif PGPASSWORD="" psql -h 127.0.0.1 -U postgres -c "SELECT 1;" &>/dev/null; then
            log_crit "PostgreSQL allows passwordless 'postgres' login over TCP (127.0.0.1)!"
        else
            log_pass "PostgreSQL requires password authentication over TCP."
        fi
        local trust_rules
        trust_rules=$(find /etc/postgresql /var/lib/pgsql -name "pg_hba.conf" -exec grep -HEi "^[[:space:]]*(host|local)[[:space:]]+.*trust" {} + 2>/dev/null)
        [[ -n "$trust_rules" ]] && log_warn "PostgreSQL 'trust' authentication rules (no password):" "$trust_rules"
    fi

    if db_present "$listen" 6379 redis-server redis; then
        detected=$((detected + 1))
        if ! have redis-cli; then
            log_info "Redis is running; install redis-tools to test whether it requires a password."
        elif [[ "$(redis-cli -h 127.0.0.1 -p 6379 PING 2>/dev/null)" == "PONG" ]]; then
            log_crit "Redis (127.0.0.1:6379) answers without a password!"
        else
            log_pass "Redis requires authentication (requirepass configured)."
        fi
    fi

    if db_present "$listen" 27017 mongod; then
        detected=$((detected + 1))
        local mongo_cmd mongo_out=""
        mongo_cmd=$(command -v mongosh || command -v mongo)
        [[ -n "$mongo_cmd" ]] && mongo_out=$("$mongo_cmd" --host 127.0.0.1 --port 27017 --eval "db.adminCommand('ping')" --quiet 2>/dev/null)
        if [[ "$mongo_out" == *ok* ]]; then
            log_crit "MongoDB (127.0.0.1:27017) accepts administrative commands without authentication!"
        else
            log_pass "MongoDB requires authentication for database commands."
        fi
    fi

    if db_present "$listen" 11211 memcached; then
        detected=$((detected + 1))
        if have nc && [[ -n "$(echo "stats" | nc -w 2 127.0.0.1 11211 2>/dev/null | grep -i "STAT")" ]]; then
            log_warn "Memcached (127.0.0.1:11211) is accessible without authentication."
        else
            log_pass "Memcached port 11211 is protected or inactive."
        fi
    fi

    if db_present "$listen" 9200 elasticsearch; then
        detected=$((detected + 1))
        local es_out
        es_out=$(curl -s -m 2 http://127.0.0.1:9200/ 2>/dev/null)
        if [[ "$es_out" == *cluster_name* || "$es_out" == *lucene* ]]; then
            log_crit "Elasticsearch (127.0.0.1:9200) answers HTTP requests without authentication!"
        else
            log_pass "Elasticsearch requires HTTP authentication."
        fi
    fi

    if [[ "$detected" -eq 0 ]]; then
        log_pass "No local database services (MySQL, PostgreSQL, Redis, MongoDB, Memcached, Elasticsearch) detected."
    fi
}

section_network() {
    audit_firewall
    audit_listening_sockets
    audit_established_connections
    audit_vpn
    audit_databases
    audit_shares
}

register_section network "Network Security: Firewall, Listening Ports, Databases & VPN" section_network "Network & firewall"
