# Credentials stored in plain files: access tokens, registry logins, Wi-Fi keys, mount passwords.
# Only file names and the kind of secret are reported, never the secret itself.

# "RELATIVE PATH|KIND|PATTERN": files under each home that hold secrets in clear text when
# PATTERN (extended regex, case-insensitive) matches; an empty pattern means any content
CREDENTIAL_FILES=(
    ".git-credentials|Git credential store (credential.helper store)|://[^:/@]+:[^@]+@"
    ".netrc|netrc logins (curl, ftp, git)|(^|[[:space:]])password[[:space:]]"
    ".docker/config.json|Docker registry logins|\"auth\"[[:space:]]*:[[:space:]]*\"[^\"]+\""
    ".npmrc|npm registry token|_authToken=|_auth[[:space:]]*=|_password[[:space:]]*="
    ".pypirc|PyPI upload password|^[[:space:]]*password[[:space:]]*[:=]"
    ".aws/credentials|AWS access keys|aws_secret_access_key"
    ".config/gh/hosts.yml|GitHub CLI token|oauth_token:"
    ".kube/config|Kubernetes credentials|^[[:space:]]*(token|password|client-key-data):"
    ".pgpass|PostgreSQL passwords|^[^#[:space:]]"
    ".my.cnf|MySQL password|^[[:space:]]*password[[:space:]]*="
    ".config/rclone/rclone.conf|rclone cloud tokens|^[[:space:]]*(token|pass|password|secret_access_key)[[:space:]]*="
    ".cargo/credentials.toml|crates.io token|token"
    ".cargo/credentials|crates.io token|token"
    ".terraform.d/credentials.tfrc.json|Terraform Cloud token|\"token\""
    ".config/gcloud/application_default_credentials.json|Google Cloud credentials|refresh_token|private_key"
    ".s3cfg|s3cmd keys|^[[:space:]]*secret_key[[:space:]]*=[[:space:]]*[^[:space:]]"
    ".vault-token|HashiCorp Vault token|"
    ".smbcredentials|SMB password|password"
)

# credential_hits HOME: "path|kind|mode|matches" for each credential file in HOME with secrets
credential_hits() {
    local home=$1 entry rel kind pattern path count
    for entry in "${CREDENTIAL_FILES[@]}"; do
        IFS='|' read -r rel kind pattern <<< "$entry"
        # The pattern itself may contain "|": everything after the second field
        pattern=${entry#*|}
        pattern=${pattern#*|}
        path="$home/$rel"
        [[ -f "$path" && ! -L "$path" ]] || continue
        if [[ -n "$pattern" ]]; then
            count=$(grep -Eci -- "$pattern" "$path" 2>/dev/null)
            [[ "${count:-0}" -gt 0 ]] || continue
        else
            [[ -s "$path" ]] || continue
            count=1
        fi
        echo "${path}|${kind}|$(file_mode "$path")|${count}"
    done
}

audit_user_credentials() {
    subsection "Tokens & Passwords in Plain Files (home directories)"
    local user uid home shell path kind mode count exposed=() exposed_paths=() stored=()
    while IFS=: read -r user uid home shell; do
        [[ -d "$home" ]] || continue
        while IFS='|' read -r path kind mode count; do
            [[ -n "$path" ]] || continue
            if mode_has "$mode" 044; then
                exposed+=("${path}: ${kind}, mode ${mode} (readable by group/others)")
                exposed_paths+=("$path")
            else
                stored+=("${path}: ${kind} (${count} entr$([[ "$count" -eq 1 ]] && echo y || echo ies))")
            fi
        done < <(credential_hits "$home")
    done < <(human_accounts)

    if [[ ${#exposed[@]} -gt 0 ]]; then
        log_warn --fix "chmod 600 ${exposed_paths[*]}" "Credential files readable by other users:" "${exposed[@]}"
    fi
    if [[ ${#stored[@]} -gt 0 ]]; then
        # Private permissions protect against other users, not against a copied home directory
        log_info "Secrets stored in clear text (private, but anyone with a copy of the home directory - a backup, a synced folder, malware running as you - can use them; prefer a keyring/credential helper):" "${stored[@]}"
    fi
    [[ ${#exposed[@]} -eq 0 ]] && log_pass "No credential file in a home directory is readable by other users."
}

audit_system_credentials() {
    subsection "System Secrets: Wi-Fi Keys, Mount Passwords, PPP Secrets"
    local f mode loose=() loose_paths=() inline=()
    # NetworkManager / wpa_supplicant keep Wi-Fi and VPN passwords; PPP keeps dial-up secrets
    for f in /etc/NetworkManager/system-connections/* /etc/wpa_supplicant/*.conf /etc/ppp/chap-secrets /etc/ppp/pap-secrets; do
        [[ -f "$f" ]] || continue
        mode=$(file_mode "$f")
        if mode_has "$mode" 077; then
            loose+=("${f} (mode ${mode})")
            loose_paths+=("$f")
        fi
    done
    # /etc/fstab is world-readable: a password in it is readable by every user
    local opts cred_file
    while read -r _ _ _ opts _; do
        [[ "$opts" =~ (^|,)(password|pass)= ]] && inline+=("/etc/fstab: password= in mount options (use credentials=FILE with mode 600)")
        if [[ "$opts" =~ (^|,)credentials=([^,]+) ]]; then
            cred_file=${BASH_REMATCH[2]}
            [[ -f "$cred_file" ]] && mode_has "$(file_mode "$cred_file")" 044 \
                && loose+=("${cred_file} (mount credentials, mode $(file_mode "$cred_file"))") && loose_paths+=("$cred_file")
        fi
    done < <(grep -vE '^[[:space:]]*(#|$)' /etc/fstab 2>/dev/null)

    [[ ${#inline[@]} -gt 0 ]] && log_warn "Passwords written into world-readable /etc/fstab:" "$(printf '%s\n' "${inline[@]}" | sort -u)"
    if [[ ${#loose[@]} -gt 0 ]]; then
        log_warn --fix "chmod 600 ${loose_paths[*]}" "System secret files readable by other users (Wi-Fi/VPN keys, mount or PPP passwords):" "${loose[@]}"
    elif [[ ${#inline[@]} -eq 0 ]]; then
        log_pass "Wi-Fi/VPN profiles, mount credentials and PPP secrets are readable by root only."
    fi
}

section_credentials() {
    audit_user_credentials
    audit_system_credentials
}

register_section credentials "Credentials Stored in Plain Files (tokens, registry logins, Wi-Fi keys)" section_credentials "Stored credentials"
