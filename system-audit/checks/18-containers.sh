# Docker / Podman containers.

# docker_exposed_ports "NAME<TAB>PORTS" lines: "name: 0.0.0.0:8080->80/tcp" for ports published
# on all interfaces (0.0.0.0 / [::] / ::), as opposed to 127.0.0.1 or a specific address
docker_exposed_ports() {
    awk -F'\t' '{
        n = split($2, p, /, */)
        for (i = 1; i <= n; i++) if (p[i] ~ /^(0\.0\.0\.0|\[::\]|::):[0-9]+(-[0-9]+)?->/) print $1 ": " p[i]
    }' <<< "$1" | sort -u
}

section_containers() {
    if [[ -S /var/run/docker.sock ]]; then
        echo -e "  Docker socket: ${CYAN}$(stat -c '%A %U:%G' /var/run/docker.sock 2>/dev/null)${NC}"
        mode_has "$(file_mode /var/run/docker.sock)" 002 && log_crit --fix "chmod 660 /var/run/docker.sock" "Docker socket is world-writable: every local user is effectively root."
    else
        note "Docker socket (/var/run/docker.sock) is not active."
    fi

    if have docker && docker ps &>/dev/null; then
        subsection "Running Docker Containers"
        local running privileged host_net sock_mounts
        running=$(docker ps --format '{{.Names}} ({{.Image}})' 2>/dev/null)
        sed 's/^/  /' <<< "${running:-No running containers.}"
        [[ -n "$running" ]] || return 0
        local inspect
        inspect=$(docker ps --quiet | xargs -r docker inspect --format \
            '{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{range .Mounts}}{{.Source}} {{end}}' 2>/dev/null)
        privileged=$(awk -F'|' '$2 == "true" {print substr($1, 2)}' <<< "$inspect")
        host_net=$(awk -F'|' '$3 == "host" {print substr($1, 2)}' <<< "$inspect")
        sock_mounts=$(awk -F'|' '$4 ~ /docker\.sock/ {print substr($1, 2)}' <<< "$inspect")
        [[ -n "$privileged" ]] && log_warn "Privileged containers (full access to host devices and kernel):" "$privileged"
        [[ -n "$sock_mounts" ]] && log_warn "Containers with the Docker socket mounted (can control the host):" "$sock_mounts"
        [[ -n "$host_net" ]] && log_info "Containers using the host network namespace:" "$host_net"
        [[ -z "$privileged$sock_mounts" ]] && log_pass "No privileged containers and no Docker socket mounts."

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
