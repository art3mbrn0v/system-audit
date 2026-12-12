# SSH client side: the host keys saved in known_hosts compared with the keys the hosts present
# now, and client settings that switch off host key verification or forward the agent everywhere.

# Git hosting services whose keys are checked whenever known_hosts has an entry for them
WELL_KNOWN_SSH_HOSTS=(github.com gitlab.com bitbucket.org codeberg.org ssh.dev.azure.com)
# Upper limits: hosts identified per account and hosts asked for their current keys
MAX_SSH_CANDIDATES=300
MAX_KEYSCAN_HOSTS=40

# ssh_history_targets FILE...: "host port" for each destination of ssh, ssh-copy-id, mosh, scp,
# sftp, rsync and git-over-ssh found in shell history files (bash and zsh formats)
ssh_history_targets() {
    sed -E 's/^: [0-9]+:[0-9]+;//' "$@" 2>/dev/null \
      | grep -E '(^|[;&|[:space:]/])(ssh|ssh-copy-id|mosh|scp|sftp|rsync|sshfs|git)[[:space:]]' \
      | awk -v vopts=" -b -B -c -D -E -e -F -I -i -J -L -l -m -O -o -Q -R -S -W -w " '
        function valid(h) { return h ~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/ && h !~ /^[0-9]+$/ }
        {
            gsub(/["\047]/, "")
            n = split($0, w, /[[:space:]]+/)
            for (i = 1; i <= n; i++) {
                cmd = w[i]; sub(/.*\//, "", cmd)
                if (cmd == "ssh" || cmd == "ssh-copy-id" || cmd == "mosh") {
                    port = 22
                    for (j = i + 1; j <= n; j++) {
                        t = w[j]
                        if (t ~ /^[;&|]/) break
                        if (t == "-p") { port = w[j + 1]; j++; continue }
                        if (t ~ /^-p[0-9]+$/) { port = substr(t, 3); continue }
                        if (index(vopts, " " t " ")) { j++; continue }
                        if (t ~ /^-/) continue
                        sub(/^ssh:\/\//, "", t); sub(/^[^@]*@/, "", t)
                        if (t ~ /:[0-9]+$/) { port = t; sub(/.*:/, "", port); sub(/:[0-9]+$/, "", t) }
                        if (valid(t) && port ~ /^[0-9]+$/) print t, port
                        break
                    }
                } else if (cmd == "scp" || cmd == "sftp" || cmd == "rsync" || cmd == "sshfs") {
                    port = 22
                    for (j = i + 1; j <= n; j++) {
                        t = w[j]
                        if (t ~ /^[;&|]/) break
                        if (t == "-P") { port = w[j + 1]; j++; continue }
                        if (t ~ /^-/) continue
                        if (t ~ /^([^@\/:]+@)?[A-Za-z0-9][A-Za-z0-9._-]*:/ && t !~ /^[a-z]+:\/\//) {
                            h = t; sub(/^[^@\/:]*@/, "", h); sub(/:.*/, "", h)
                            if (valid(h) && port ~ /^[0-9]+$/) print h, port
                        }
                    }
                }
            }
            # git@host:org/repo and ssh://[user@]host[:port]/path anywhere in the line
            s = $0
            while (match(s, /ssh:\/\/([^\/@[:space:]]+@)?[A-Za-z0-9][A-Za-z0-9._-]*(:[0-9]+)?\//)) {
                u = substr(s, RSTART + 6, RLENGTH - 7); s = substr(s, RSTART + RLENGTH)
                sub(/^[^@]*@/, "", u); port = 22
                if (u ~ /:[0-9]+$/) { port = u; sub(/.*:/, "", port); sub(/:[0-9]+$/, "", u) }
                if (valid(u)) print u, port
            }
            s = $0
            while (match(s, /git@[A-Za-z0-9][A-Za-z0-9._-]*:/)) {
                u = substr(s, RSTART + 4, RLENGTH - 5); s = substr(s, RSTART + RLENGTH)
                # "git@host:7999/..." is the port of an ssh:// URL, handled above
                if (valid(u) && s !~ /^[0-9]+\//) print u, 22
            }
        }' | sort -u
}

# ssh_config_targets CONFIG: "host port alias" for each concrete Host entry of an ssh config,
# resolved by ssh itself (HostName, Port, HostKeyAlias); alias is "-" when none is set
ssh_config_targets() {
    local cfg=$1 name resolved host port alias
    [[ -r "$cfg" ]] && have ssh || return 0
    for name in $(awk 'tolower($1) == "host" {for (i = 2; i <= NF; i++) if ($i !~ /[*?!]/) print $i}' "$cfg" | sort -u); do
        resolved=$(timeout 5 ssh -G -F "$cfg" "$name" 2>/dev/null) || continue
        host=$(awk '$1 == "hostname" {print $2; exit}' <<< "$resolved")
        port=$(awk '$1 == "port" {print $2; exit}' <<< "$resolved")
        alias=$(awk '$1 == "hostkeyalias" {print $2; exit}' <<< "$resolved")
        [[ -n "$host" ]] && echo "${host} ${port:-22} ${alias:--}"
    done
}

# plain_known_hosts FILE: "host port" for entries that are not hashed (HashKnownHosts no)
plain_known_hosts() {
    awk '!/^[[:space:]]*(#|$)/ && $1 !~ /^[@|]/ {
        n = split($1, names, ",")
        for (i = 1; i <= n; i++) {
            h = names[i]; port = 22
            if (h ~ /^\[.*\]:[0-9]+$/) { port = h; sub(/.*:/, "", port); sub(/^\[/, "", h); sub(/\]:[0-9]+$/, "", h) }
            if (h !~ /[*?!]/) print h, port
        }
    }' "$1" 2>/dev/null | sort -u
}

# known_host_name HOST PORT: the name ssh stores a host under ("host" or "[host]:port")
known_host_name() { if [[ "$2" == 22 ]]; then echo "$1"; else echo "[$1]:$2"; fi; }

# compare_host_keys KNOWN LIVE: compares "type key" lines saved in known_hosts with the ones a
# host presents now. Prints "match", "changed TYPE...", "stale TYPE..." (the current key is
# saved, but an older key of the same type is still trusted too) or "nocommon".
compare_host_keys() {
    local -A live=() ok=() differs=()
    local type key t changed=() stale=()
    while read -r type key; do [[ -n "$type" ]] && live[$type]+=" ${key} "; done <<< "$2"
    while read -r type key; do
        [[ -n "$type" && -n "${live[$type]:-}" ]] || continue
        if [[ "${live[$type]}" == *" ${key} "* ]]; then ok[$type]=1; else differs[$type]=1; fi
    done <<< "$1"
    for t in "${!differs[@]}"; do
        if [[ -n "${ok[$t]:-}" ]]; then stale+=("$t"); else changed+=("$t"); fi
    done
    if [[ ${#changed[@]} -gt 0 ]]; then echo "changed ${changed[*]}"
    elif [[ ${#stale[@]} -gt 0 ]]; then echo "stale ${stale[*]}"
    elif [[ ${#ok[@]} -gt 0 ]]; then echo "match"
    else echo "nocommon"; fi
}

# key_fingerprint TYPE KEY: SHA256 fingerprint as ssh shows it
key_fingerprint() { ssh-keygen -lf /dev/stdin <<< "$1 $2" 2>/dev/null | awk '{print $2}'; }

wait_pids() { local pid; for pid in "$@"; do wait "$pid" 2>/dev/null; done; return 0; }

audit_known_host_keys() {
    subsection "Saved SSH Host Keys vs the Keys the Hosts Present Now (known_hosts)"
    if ! have ssh-keygen || ! have ssh-keyscan; then
        note "ssh-keygen / ssh-keyscan are not installed (package openssh-client): host keys not checked."
        return 0
    fi

    # Saved entries per account. Hashed entries (the Debian default) hide the host names, so
    # candidate names come from ~/.ssh/config, shell history, plain entries and Git hosting
    # services, and ssh-keygen -F tells which of them are saved.
    local user uid home shell file host port alias name found known key i total_lines label type
    local t_user=() t_file=() t_host=() t_port=() t_name=() t_known=()
    local -A identified=() saved_lines=() seen=()
    while IFS=: read -r user uid home shell; do
        local files=() candidates
        for file in "$home/.ssh/known_hosts" "$home/.ssh/known_hosts2"; do
            [[ -s "$file" ]] && files+=("$file")
        done
        [[ ${#files[@]} -gt 0 ]] || continue
        for file in "${files[@]}"; do
            saved_lines[$file]=$(grep -cvE '^[[:space:]]*(#|$)' "$file")
        done
        candidates=$( {
            ssh_config_targets "$home/.ssh/config"
            ssh_history_targets "$home"/.bash_history "$home"/.zsh_history "$home"/.zhistory "$home"/.histfile \
                | sed 's/$/ -/'
            for file in "${files[@]}"; do plain_known_hosts "$file" | sed 's/$/ -/'; done
            printf '%s 22 -\n' "${WELL_KNOWN_SSH_HOSTS[@]}"
        } | awk '!seen[$1 " " $2]++' | head -n "$MAX_SSH_CANDIDATES")
        while read -r host port alias; do
            [[ -n "$host" ]] || continue
            [[ "$alias" == "-" ]] && alias=""
            name=$(known_host_name "${alias:-$host}" "$port")
            for file in "${files[@]}"; do
                found=$(ssh-keygen -F "$name" -f "$file" 2>/dev/null) || continue
                known=$(awk '!/^#/ && $1 !~ /^@/ {print $2, $3}' <<< "$found")
                [[ -n "$known" ]] || continue
                while read -r key; do identified["${file}:${key}"]=1; done \
                    < <(sed -n 's/^# Host .* found: line \([0-9]*\).*/\1/p' <<< "$found")
                [[ -n "${seen["${file}|${name}"]:-}" ]] && continue
                seen["${file}|${name}"]=1
                t_user+=("$user"); t_file+=("$file"); t_host+=("$host"); t_port+=("$port")
                t_name+=("$name"); t_known+=("$known")
            done
        done <<< "$candidates"
    done < <(human_accounts)

    total_lines=0
    for file in "${!saved_lines[@]}"; do total_lines=$(( total_lines + saved_lines[$file] )); done
    if [[ "$total_lines" -eq 0 ]]; then
        note "No saved SSH host keys (no known_hosts files)."
        return 0
    fi
    note "Identified ${#identified[@]} of ${total_lines} saved host keys (hashed entries are found through ~/.ssh/config, shell history and common Git hosts)."
    [[ ${#t_host[@]} -gt 0 ]] || return 0
    [[ "$OFFLINE_MODE" == true ]] && { log_skip "Live host key comparison: skipped (--offline)."; return 0; }

    # One ssh-keyscan per host:port, all in parallel; each only reads the public host keys
    local -A scan_file=()
    local pids=() target dir="$WORK_DIR/keyscan" n=0
    mkdir -p "$dir"
    for i in "${!t_host[@]}"; do
        target="${t_host[$i]} ${t_port[$i]}"
        [[ -n "${scan_file[$target]:-}" ]] && continue
        [[ "$n" -ge "$MAX_KEYSCAN_HOSTS" ]] && break
        n=$((n + 1))
        scan_file[$target]="$dir/${n}.keys"
        timeout 20 ssh-keyscan -T 6 -p "${t_port[$i]}" "${t_host[$i]}" > "$dir/${n}.keys" 2>/dev/null < /dev/null &
        pids+=($!)
    done
    with_spinner "Fetching the current host keys of ${n} host(s)" wait_pids "${pids[@]}"

    local live result types old_fp new_fp ok_hosts=() changed=() stale=() unreachable=() nocommon=()
    local -A changed_fix=()
    for i in "${!t_host[@]}"; do
        target="${t_host[$i]} ${t_port[$i]}"
        [[ -n "${scan_file[$target]:-}" ]] || continue
        live=$(awk '!/^#/ && NF >= 3 {print $2, $3}' "${scan_file[$target]}" 2>/dev/null)
        label="${t_host[$i]}:${t_port[$i]} (${t_user[$i]}, ${t_file[$i]})"
        if [[ -z "$live" ]]; then
            unreachable+=("${t_host[$i]}:${t_port[$i]}")
            continue
        fi
        result=$(compare_host_keys "${t_known[$i]}" "$live")
        types=${result#* }
        case "$result" in
            match) ok_hosts+=("${t_host[$i]}") ;;
            nocommon) nocommon+=("${label}: no key type in common, cannot compare") ;;
            changed*|stale*)
                for type in $types; do
                    old_fp=$(awk -v t="$type" '$1 == t {print $1, $2}' <<< "${t_known[$i]}" \
                        | while read -r _ key; do key_fingerprint "$type" "$key"; done | paste -sd, -)
                    new_fp=$(awk -v t="$type" '$1 == t {print $2; exit}' <<< "$live")
                    new_fp=$(key_fingerprint "$type" "$new_fp")
                    if [[ "$result" == changed* ]]; then
                        changed+=("${label}: ${type} saved ${old_fp}, now ${new_fp}")
                        changed_fix["ssh-keygen -R '${t_name[$i]}' -f ${t_file[$i]}"]=1
                    else
                        stale+=("${label}: ${type} also trusts an older key besides the current ${new_fp}")
                    fi
                done
                ;;
        esac
    done

    [[ ${#unreachable[@]} -gt 0 ]] && note "Not reachable now, not compared: $(printf '%s\n' "${unreachable[@]}" | sort -u | paste -sd' ' -)"
    if [[ ${#changed[@]} -gt 0 ]]; then
        # ssh refuses such a host anyway; the danger is accepting the new key without checking it
        log_warn --fix "verify the new fingerprint through another channel (server console, provider page), then: $(printf '%s\n' "${!changed_fix[@]}" | paste -sd';' -)" \
            "Host keys CHANGED since they were saved: a reinstalled server or VM, or a man-in-the-middle. ssh will refuse these hosts:" "${changed[@]}"
    fi
    [[ ${#stale[@]} -gt 0 ]] && log_info "Hosts with an extra, older key still trusted in known_hosts (left over from a key rotation; remove the old line):" "${stale[@]}"
    [[ ${#nocommon[@]} -gt 0 ]] && log_info "Saved host keys that cannot be compared:" "${nocommon[@]}"
    if [[ ${#ok_hosts[@]} -gt 0 && ${#changed[@]} -eq 0 ]]; then
        log_pass "Saved host keys match what $(printf '%s\n' "${ok_hosts[@]}" | sort -u | wc -l) host(s) present now: $(printf '%s\n' "${ok_hosts[@]}" | sort -u | paste -sd' ' -)."
    fi
}

# ssh_config_risks FILE: "LINE|BROAD|SCOPE|SETTING" for client settings that disable host key
# checking or forward the agent. BROAD=1 when the setting applies to every host.
ssh_config_risks() {
    awk 'BEGIN { scope = "all hosts"; broad = 1 }
        {
            line = $0; sub(/#.*/, "", line); sub(/^[[:space:]]+/, "", line)
            if (line == "") next
            k = line; sub(/[[:space:]=].*/, "", k)
            v = line; sub(/^[^[:space:]=]+[[:space:]]*=?[[:space:]]*/, "", v)
            kl = tolower(k); vl = tolower(v)
            if (kl == "host") {
                scope = "Host " v; broad = 0
                n = split(v, p, /[[:space:]]+/); for (i = 1; i <= n; i++) if (p[i] == "*") broad = 1
            } else if (kl == "match") {
                scope = "Match " v; broad = (vl ~ /(^|[[:space:]])all([[:space:]]|$)/)
            } else if ((kl == "stricthostkeychecking" && (vl == "no" || vl == "off")) \
                       || (kl == "userknownhostsfile" && vl == "/dev/null") \
                       || (kl == "forwardagent" && vl != "no")) {
                print FNR "|" broad "|" scope "|" k " " v
            }
        }' "$1" 2>/dev/null
}

audit_ssh_client_config() {
    subsection "SSH Client Settings (ssh_config, ~/.ssh/config)"
    local files=() f user uid home shell line_no broad scope setting broad_hits=() narrow_hits=()
    [[ -f /etc/ssh/ssh_config ]] && files+=(/etc/ssh/ssh_config)
    for f in /etc/ssh/ssh_config.d/*.conf; do [[ -f "$f" ]] && files+=("$f"); done
    while IFS=: read -r user uid home shell; do
        [[ -f "$home/.ssh/config" ]] && files+=("$home/.ssh/config")
    done < <(human_accounts)
    if [[ ${#files[@]} -eq 0 ]]; then
        note "No SSH client configuration files."
        return 0
    fi
    local owner
    for f in "${files[@]}"; do
        owner=$(pkg_owner "$f")
        while IFS='|' read -r line_no broad scope setting; do
            [[ -n "$line_no" ]] || continue
            # Host-specific exceptions shipped by packages (systemd's unix/vsock proxy) are by design
            [[ "$broad" != 1 && -n "$owner" ]] && continue
            if [[ "$broad" == 1 ]]; then
                broad_hits+=("${f}:${line_no} (${scope}): ${setting}")
            else
                narrow_hits+=("${f}:${line_no} (${scope}): ${setting}")
            fi
        done < <(ssh_config_risks "$f")
    done
    if [[ ${#broad_hits[@]} -gt 0 ]]; then
        log_warn --fix "remove these lines; 'StrictHostKeyChecking accept-new' saves new hosts but still rejects changed keys; forward the agent only to named hosts or use ProxyJump" \
            "SSH client settings for every host turn off host key verification (man-in-the-middle goes unnoticed) or hand the agent to every server:" "${broad_hits[@]}"
    else
        log_pass "SSH client keeps host key verification on and does not forward the agent to every host (${#files[@]} config file(s))."
    fi
    [[ ${#narrow_hits[@]} -gt 0 ]] && log_info "Host-specific SSH client exceptions (fine for throw-away VMs; make sure each is intended):" "${narrow_hits[@]}"
}

section_ssh_client() {
    audit_known_host_keys
    audit_ssh_client_config
}

register_section sshclient "SSH Client: Saved Host Keys & Client Settings" section_ssh_client "SSH client"
