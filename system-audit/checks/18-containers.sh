# Docker / Podman containers.

# docker_exposed_ports "NAME<TAB>PORTS" lines: "name: 0.0.0.0:8080->80/tcp" for ports published
# on all interfaces (0.0.0.0 / [::] / ::), as opposed to 127.0.0.1 or a specific address
docker_exposed_ports() {
    awk -F'\t' '{
        n = split($2, p, /, */)
        for (i = 1; i <= n; i++) if (p[i] ~ /^(0\.0\.0\.0|\[::\]|::):[0-9]+(-[0-9]+)?->/) print $1 ": " p[i]
    }' <<< "$1" | sort -u
}

# Capabilities that let a container escape or control the host kernel
DANGEROUS_CAPS_RE='(^|[[ ])(CAP_)?(ALL|SYS_ADMIN|SYS_MODULE|SYS_PTRACE|SYS_RAWIO|DAC_READ_SEARCH)([] ]|$)'
# Host paths whose bind mount gives a container control over the host
SENSITIVE_MOUNTS=" / /etc /root /boot /proc /sys /dev /home /run /var/run /var/lib/docker /usr "

# container_escapes INSPECT: "name: reason" for containers sharing the host PID namespace,
# holding dangerous capabilities or mounting sensitive host paths.
# INSPECT lines: /name|privileged|network|mount sources|pid mode|added capabilities
container_escapes() {
    local name mounts pid caps src
    while IFS='|' read -r name _ _ mounts pid caps; do
        [[ -n "$name" ]] || continue
        name=${name#/}
        [[ "$pid" == host ]] && echo "${name}: shares the host PID namespace (sees and can signal every host process)"
        [[ "$caps" =~ $DANGEROUS_CAPS_RE ]] && echo "${name}: added capabilities ${caps}"
        for src in $mounts; do
            [[ "$SENSITIVE_MOUNTS" == *" ${src%/} "* || "$src" == / ]] && echo "${name}: host path ${src} is mounted"
        done
    done <<< "$1"
}

# docker_tcp_endpoints: tcp:// listen addresses configured for dockerd
docker_tcp_endpoints() {
    grep -shoE 'tcp://[^" ,]+' /etc/docker/daemon.json /etc/default/docker \
        /etc/systemd/system/docker.service /etc/systemd/system/docker.service.d/*.conf 2>/dev/null | sort -u
}

section_containers() {
    if [[ -S /var/run/docker.sock ]]; then
        note "Docker socket: $(stat -c '%A %U:%G' /var/run/docker.sock 2>/dev/null)"
        mode_has "$(file_mode /var/run/docker.sock)" 002 && log_crit --fix "chmod 660 /var/run/docker.sock" "Docker socket is world-writable: every local user is effectively root."
    else
        note "Docker socket (/var/run/docker.sock) is not active."
    fi

    # The Docker API on TCP is root access for whoever reaches the port; without TLS there is
    # no authentication at all (and a browser can be tricked into calling a loopback port)
    local endpoint plain=() local_plain=() tls=()
    while read -r endpoint; do
        [[ -n "$endpoint" ]] || continue
        if [[ "$endpoint" == *:2376* ]] && grep -sqE '"tlsverify"[[:space:]]*:[[:space:]]*true|--tlsverify' \
               /etc/docker/daemon.json /etc/systemd/system/docker.service.d/*.conf; then
            tls+=("$endpoint")
        elif [[ "$endpoint" =~ tcp://(127\.|localhost|\[::1\]) ]]; then
            local_plain+=("$endpoint")
        else
            plain+=("$endpoint")
        fi
    done < <(docker_tcp_endpoints)
    [[ ${#plain[@]} -gt 0 ]] && log_crit --fix "remove the tcp:// host from daemon.json / the docker.service override, or require TLS (tlsverify, port 2376)" \
        "Docker API listens on the network WITHOUT TLS: anyone who reaches the port controls the host as root:" "${plain[@]}"
    [[ ${#local_plain[@]} -gt 0 ]] && log_warn --fix "use the Unix socket instead of tcp://127.0.0.1" \
        "Docker API on a loopback TCP port without TLS: every local process (and web pages via DNS rebinding) can reach it:" "${local_plain[@]}"
    [[ ${#tls[@]} -gt 0 ]] && log_info "Docker API on TCP with TLS client verification:" "${tls[@]}"

    if have docker && docker ps &>/dev/null; then
        subsection "Running Docker Containers"
        local running privileged host_net sock_mounts
        running=$(docker ps --format '{{.Names}} ({{.Image}})' 2>/dev/null)
        sed 's/^/  /' <<< "${running:-No running containers.}"
        [[ -n "$running" ]] || return 0
        local inspect
        inspect=$(docker ps --quiet | xargs -r docker inspect --format \
            '{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{range .Mounts}}{{.Source}} {{end}}|{{.HostConfig.PidMode}}|{{.HostConfig.CapAdd}}' 2>/dev/null)
        privileged=$(awk -F'|' '$2 == "true" {print substr($1, 2)}' <<< "$inspect")
        host_net=$(awk -F'|' '$3 == "host" {print substr($1, 2)}' <<< "$inspect")
        sock_mounts=$(awk -F'|' '$4 ~ /docker\.sock/ {print substr($1, 2)}' <<< "$inspect")
        [[ -n "$privileged" ]] && log_warn "Privileged containers (full access to host devices and kernel):" "$privileged"
        [[ -n "$sock_mounts" ]] && log_warn "Containers with the Docker socket mounted (can control the host):" "$sock_mounts"
        [[ -n "$host_net" ]] && log_info "Containers using the host network namespace:" "$host_net"
        [[ -z "$privileged$sock_mounts" ]] && log_pass "No privileged containers and no Docker socket mounts."
        local escapes
        escapes=$(container_escapes "$inspect" | grep -v 'docker\.sock')
        if [[ -n "$escapes" ]]; then
            log_warn "Containers with a way out to the host (host PID namespace, kernel-level capabilities or system paths mounted):" "$escapes"
        else
            log_pass "No container shares the host PID namespace, holds kernel-level capabilities or mounts system paths."
        fi

        # Docker writes its own iptables/nftables rules for published ports, ahead of ufw and
        # firewalld: a port published on 0.0.0.0 is reachable from the network despite "deny incoming"
        local exposed frontend
        exposed=$(docker_exposed_ports "$(docker ps --format '{{.Names}}{{"\t"}}{{.Ports}}' 2>/dev/null)")
        frontend=$(host_firewall_frontend)
        if [[ -n "$exposed" && -n "$frontend" ]]; then
            log_warn --fix "publish on loopback in compose/run: \"127.0.0.1:HOST:CONTAINER\" (or use the DOCKER-USER chain)" \
                "Container ports published on all interfaces bypass ${frontend} (Docker's own firewall rules come first) - reachable from the LAN:" "$exposed"
        elif [[ -n "$exposed" ]]; then
            log_info "Container ports published on all interfaces (reachable from the network):" "$exposed"
        else
            log_pass "Published container ports are bound to loopback or specific addresses only."
        fi
    elif have podman && podman ps &>/dev/null; then
        subsection "Running Podman Containers"
        podman ps --format '{{.Names}} ({{.Image}})' 2>/dev/null | sed 's/^/  /'
    fi
}

register_section containers "Docker & Container Security" section_containers "Containers"
