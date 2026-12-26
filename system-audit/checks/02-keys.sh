# SSH keys, Minikube certificates, TLS and OpenSSH certificates.

audit_minikube() {
    subsection "Minikube Certificate Permissions"
    local user uid home shell loose found=0 bad=()
    while IFS=: read -r user uid home shell; do
        [[ -d "$home/.minikube" ]] || continue
        found=1
        loose=$(find "$home/.minikube" -name "*.pem" -perm /077 2>/dev/null)
        [[ -n "$loose" ]] && bad+=("$loose")
    done < <(human_accounts)

    if [[ "$found" -eq 0 ]]; then
        note "No Minikube profiles found."
    elif [[ ${#bad[@]} -gt 0 ]]; then
        log_warn "Minikube PEM files readable by group/others (fix: --fix):" "${bad[@]}"
    else
        log_pass "Minikube certificate permissions are secure."
    fi
}

# key_created_epoch KEY: best guess of when a key was made: the earliest of the modification and
# birth times of the key and its .pub file. Changing the passphrase rewrites the private key
# (new mtime) but not the .pub; birth times are 0 where the filesystem does not record them.
key_created_epoch() {
    local t earliest=""
    for t in $(stat -c '%Y %W' "$1" "${1}.pub" 2>/dev/null); do
        [[ "$t" =~ ^[0-9]+$ && "$t" -gt 0 ]] || continue
        [[ -z "$earliest" || "$t" -lt "$earliest" ]] && earliest=$t
    done
    echo "${earliest:-0}"
}

audit_ssh_private_keys() {
    subsection "SSH Private Keys: Passphrase Protection & Age (Host & User Keys)"
    local now user uid home shell key entry owner
    local keys=() unprotected=() old=()
    local -A seen=()
    now=$(date +%s)

    # Entries are "owner:path"; host keys use the owner "host" and are never passphrase-protected
    while read -r key; do
        keys+=("host:${key}")
    done < <(find /etc/ssh -maxdepth 1 -type f -name "ssh_host_*_key" 2>/dev/null)
    while IFS=: read -r user uid home shell; do
        [[ -d "$home/.ssh" ]] || continue
        while read -r key; do
            [[ -n "${seen[$key]:-}" ]] && continue
            seen[$key]=1
            grep -q "PRIVATE KEY" "$key" 2>/dev/null && keys+=("${user}:${key}")
        done < <(find "$home/.ssh" -maxdepth 2 -type f ! -name "*.pub" ! -name "known_hosts*" ! -name "authorized_keys*" ! -name "config" 2>/dev/null)
    done < <(all_accounts)

    local user_keys=0 mtime age_days created
    for entry in "${keys[@]}"; do
        owner="${entry%%:*}"
        key="${entry#*:}"
        mtime=$(key_created_epoch "$key")
        [[ "$mtime" -gt 0 ]] || continue
        age_days=$(( (now - mtime) / 86400 ))
        created=$(date -d "@${mtime}" +%F)

        if [[ "$owner" == "host" ]]; then
            note "Host key ${key}, modified ${created} (${age_days} days ago)"
        else
            user_keys=$((user_keys + 1))
            if have ssh-keygen && ssh-keygen -y -P "" -f "$key" &>/dev/null; then
                unprotected+=("${owner}: ${key}")
            else
                printf '  %s%s%s %s: %s %s(passphrase set, created %s, %d days ago)%s\n' "$GREEN" "$G_DOT" "$NC" "$owner" "$key" "$DIM" "$created" "$age_days" "$NC"
            fi
            # Host keys are not rotated routinely: every client would see a "host key changed" alarm
            [[ "$age_days" -ge "$KEY_MAX_AGE_DAYS" ]] && old+=("${owner}: ${key} (created ${created}, ${age_days} days ago)")
        fi
    done

    if [[ ${#keys[@]} -eq 0 ]]; then
        log_pass "No SSH private keys found on the system."
        return
    fi
    if [[ ${#unprotected[@]} -gt 0 ]]; then
        log_crit --fix "ssh-keygen -p -f <key>  # adds a passphrase in place" "SSH private keys WITHOUT a passphrase:" "${unprotected[@]}"
    elif [[ "$user_keys" -gt 0 ]]; then
        log_pass "All discovered user SSH private keys (${user_keys}) are protected with passphrases."
    fi
    if [[ ${#old[@]} -gt 0 ]]; then
        log_warn --fix "ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_$(date +%Y); add the new .pub to every server and service (GitHub, GitLab ...), test it, then remove the old key there and here" \
            "User SSH keys older than ${KEY_MAX_AGE_DAYS} days (rotate them: a key that leaked unnoticed keeps working until it is replaced):" "${old[@]}"
    elif [[ "$user_keys" -gt 0 ]]; then
        log_pass "All ${user_keys} user SSH key(s) are younger than ${KEY_MAX_AGE_DAYS} days."
    fi
}

audit_tls_certificates() {
    subsection "SSL/TLS Certificate Expiration (/etc/ssl, /etc/letsencrypt, /etc/pki, ~/.minikube)"
    if ! have openssl; then
        note "openssl is not available: certificate expiry is not checked."
        return
    fi
    local now dir cert enddate end_sec days_left user uid home shell valid=0
    local certs=() expired=() expiring=()
    now=$(date +%s)
    for dir in /etc/ssl/certs /etc/pki; do
        [[ -d "$dir" ]] || continue
        while read -r cert; do certs+=("$cert"); done < <(find "$dir" -type f \( -name "*.crt" -o -name "*.pem" -o -name "*.cer" \) 2>/dev/null | head -n 30)
    done
    # Let's Encrypt 'live' entries are symlinks into ../archive
    while read -r cert; do certs+=("$cert"); done < <(find -L /etc/letsencrypt/live -type f -name "cert.pem" 2>/dev/null)
    while IFS=: read -r user uid home shell; do
        [[ -d "$home/.minikube" ]] || continue
        while read -r cert; do certs+=("$cert"); done < <(find "$home/.minikube" -type f \( -name "*.crt" -o -name "*.pem" \) 2>/dev/null | head -n 30)
    done < <(human_accounts)

    for cert in "${certs[@]}"; do
        enddate=$(openssl x509 -enddate -noout -in "$cert" 2>/dev/null | cut -d= -f2)
        [[ -n "$enddate" ]] || continue
        end_sec=$(date -d "$enddate" +%s 2>/dev/null) || continue
        days_left=$(( (end_sec - now) / 86400 ))
        if [[ "$days_left" -lt 0 ]]; then
            expired+=("${cert} (expired ${enddate})")
        elif [[ "$days_left" -le 30 ]]; then
            expiring+=("${cert} (in ${days_left} days, ${enddate})")
        else
            valid=$((valid + 1))
        fi
    done
    [[ ${#expired[@]} -gt 0 ]] && log_crit "EXPIRED certificates:" "${expired[@]}"
    [[ ${#expiring[@]} -gt 0 ]] && log_warn "Certificates expiring within 30 days:" "${expiring[@]}"
    if [[ ${#expired[@]} -eq 0 && ${#expiring[@]} -eq 0 ]]; then
        log_pass "All scanned SSL/TLS certificates (${valid}) are valid and not expiring within 30 days."
    fi
}

audit_ssh_certificates() {
    subsection "OpenSSH Certificate Expiration (*-cert.pub)"
    local scert validity certs=()
    local user uid home shell
    while read -r scert; do certs+=("$scert"); done < <(
        find /etc/ssh -maxdepth 1 -name "*-cert.pub" -type f 2>/dev/null
        while IFS=: read -r user uid home shell; do
            find "$home/.ssh" -maxdepth 2 -name "*-cert.pub" -type f 2>/dev/null
        done < <(human_accounts) | sort -u)
    if [[ ${#certs[@]} -eq 0 ]]; then
        note "No OpenSSH certificate files (*-cert.pub) found."
        return
    fi
    for scert in "${certs[@]}"; do
        validity=$(ssh-keygen -L -f "$scert" 2>/dev/null | grep -i "Valid:")
        echo -e "  - OpenSSH Cert ${CYAN}${scert}${NC}: ${validity:-Checked}"
    done
    log_pass "Audited ${#certs[@]} OpenSSH certificate(s)."
}

# local_root_cas: root certificates added to the system trust store beyond the distribution's
# bundle: files in /usr/local/share/ca-certificates (Debian) or the anchors folder (Fedora), and
# entries of /etc/ca-certificates.conf outside the Mozilla bundle that packages added
local_root_cas() {
    find /usr/local/share/ca-certificates /etc/pki/ca-trust/source/anchors -type f \
        \( -name '*.crt' -o -name '*.pem' -o -name '*.cer' \) 2>/dev/null | sort
    awk '!/^[[:space:]]*(#|!|$)/ && $0 !~ /^mozilla\// {print "/usr/share/ca-certificates/" $0}' \
        /etc/ca-certificates.conf 2>/dev/null
    return 0
}

# nss_trusted_cas CERTUTIL_LIST: nicknames that `certutil -L` marks as trusted to issue web
# certificates ("C" or "T" in the SSL field), i.e. root certificates a user or a program added
nss_trusted_cas() {
    awk 'NF >= 2 && $NF ~ /^[a-zA-Z]*,[a-zA-Z]*,[a-zA-Z]*$/ {
            split($NF, t, ","); if (t[1] !~ /[CT]/) next
            nick = $0; sub(/[[:space:]]+[^[:space:]]+[[:space:]]*$/, "", nick); print nick
        }' <<< "$1"
}

audit_trusted_roots() {
    subsection "Root Certificates Added to the Trust Store"
    local cert subject added=()
    while read -r cert; do
        [[ -f "$cert" ]] || continue
        subject=$(openssl x509 -noout -subject -enddate -in "$cert" 2>/dev/null | sed -E 's/^subject= ?//; s/^notAfter=/expires /' | paste -sd',' | sed 's/,/, /')
        added+=("${cert}: ${subject:-unreadable}")
    done < <(local_root_cas)

    # Browsers keep their own store: Chrome uses ~/.pki/nssdb, Firefox the profile's cert9.db.
    # certutil runs as the owner, so root never writes into a user's database.
    local user uid home shell db list nick
    if have certutil; then
        while IFS=: read -r user uid home shell; do
            [[ "$uid" -ge 1000 ]] || continue
            for db in "$home/.pki/nssdb" "$home"/.mozilla/firefox/*/; do
                db=${db%/}
                [[ -f "$db/cert9.db" ]] || continue
                if [[ "$(id -un)" == "$user" ]]; then
                    list=$(certutil -L -d "sql:$db" 2>/dev/null)
                else
                    list=$(runuser -u "$user" -- certutil -L -d "sql:$db" 2>/dev/null)
                fi
                while read -r nick; do
                    [[ -n "$nick" ]] && added+=("${db} (${user}): ${nick}")
                done < <(nss_trusted_cas "$list")
            done
        done < <(human_accounts)
    fi

    if [[ ${#added[@]} -gt 0 ]]; then
        log_info --fix "remove the ones you do not know: rm the file, then update-ca-certificates --fresh; browsers: Settings > Privacy and security > Manage certificates" \
            "Root certificates added on this machine (whoever holds their key can read your HTTPS traffic: fine for your company, VPN or antivirus, alarming otherwise):" "${added[@]}"
    else
        log_pass "No root certificates were added to the system trust store or the browsers."
    fi
    have certutil || note "certutil (libnss3-tools) is not installed: certificates added inside Chrome and Firefox are not checked."
    return 0
}

section_keys_and_certs() {
    audit_minikube
    audit_ssh_private_keys
    audit_tls_certificates
    audit_ssh_certificates
    audit_trusted_roots
}

register_section keys "SSH Keys, Minikube & TLS/SSH Certificates" section_keys_and_certs "Keys & certificates"
