#!/bin/bash
# ============================================================
# NetSpecter IDS/IPS Automated Installer v2.1
# Usage: sudo bash scripts/install.sh
# ============================================================
set -e

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[✓]${NC} $1"; }
err()  { echo -e "${RED}[✗]${NC} $1"; exit 1; }
info() { echo -e "${YELLOW}[*]${NC} $1"; }

[[ $EUID -ne 0 ]] && err "Root privileges required: sudo bash scripts/install.sh"

# Resolve repository root regardless of current working directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
INSTALL_DIR="/opt/netspecter"

echo "============================================================"
echo "       NetSpecter IDS/IPS Installer v2.1"
echo "============================================================"

# ── 1. System Packages ──────────────────────────────────────────────────
info "Installing system packages..."
apt-get update -qq
apt-get install -y -qq suricata suricata-update iptables python3 python3-pip \
    net-tools iproute2 mariadb-server python3-dev default-libmysqlclient-dev \
    build-essential pkg-config fonts-dejavu-core
ok "System packages ready."

# ── 2. Directories ──────────────────────────────────────────────────────
info "Creating directories..."
mkdir -p "$INSTALL_DIR" /var/log/netspecter/reports /var/log/suricata
ok "Directories ready."

# ── 3. Application Files ────────────────────────────────────────────────
info "Copying package files..."
rm -rf "$INSTALL_DIR/src" "$INSTALL_DIR/tests"
cp -r "$REPO_ROOT/src" "$INSTALL_DIR/"
cp -r "$REPO_ROOT/tests" "$INSTALL_DIR/"
cp "$REPO_ROOT/pyproject.toml" "$REPO_ROOT/requirements.txt" "$INSTALL_DIR/"
[[ -f "$REPO_ROOT/.env.example" ]] && cp "$REPO_ROOT/.env.example" "$INSTALL_DIR/"

# .env: copy from repo if present, else preserve existing, else initialize from template
ENV_FILE="$INSTALL_DIR/.env"
if [[ -f "$REPO_ROOT/.env" ]]; then
    cp "$REPO_ROOT/.env" "$ENV_FILE"
elif [[ ! -f "$ENV_FILE" && -f "$REPO_ROOT/.env.example" ]]; then
    cp "$REPO_ROOT/.env.example" "$ENV_FILE"
fi
touch "$ENV_FILE"
chmod 600 "$ENV_FILE"
ok "Application installed to: $INSTALL_DIR/"

# .env helpers
get_env() { grep -E "^$1=" "$ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '\r'; }
set_env() {
    if grep -qE "^$1=" "$ENV_FILE"; then
        sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"
    else
        echo "$1=$2" >> "$ENV_FILE"
    fi
}

# ── 4. Network Interface Auto-Detection ─────────────────────────────────
IFACE=$(ip route show default 2>/dev/null | awk '/dev/{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ -z "$IFACE" ]] && IFACE="eth0"
info "Detected network interface: $IFACE"
sed -i -E "s/('interface':[[:space:]]*)'[^']*'/\1'$IFACE'/" "$INSTALL_DIR/src/netspecter/config.py"
ok "config.py → interface = $IFACE"

# ── 5. Suricata eve.json Configuration ──────────────────────────────────
info "Configuring Suricata eve.json output..."
SCONF="/etc/suricata/suricata.yaml"

python3 << 'PYEOF'
import re, sys

path = "/etc/suricata/suricata.yaml"
try:
    text = open(path).read()
except FileNotFoundError:
    print("suricata.yaml not found, skipping.")
    sys.exit(0)

text = re.sub(r'#\s*(-\s*eve-log:)', r'\1', text)

if 'eve.json' not in text:
    text = text.replace(
        'outputs:',
        'outputs:\n  - eve-log:\n      enabled: yes\n'
        '      filename: /var/log/suricata/eve.json\n'
        '      types:\n        - alert\n        - anomaly\n'
        '        - flow\n'
    )

open(path, 'w').write(text)
print("suricata.yaml updated.")
PYEOF
ok "Suricata eve.json enabled."

# ── 6. Suricata Ruleset Update ──────────────────────────────────────────
info "Downloading Suricata rules (internet required)..."
suricata-update 2>&1 | tail -3 || info "Rule update failed (normal if offline)"
ok "Rules updated."

# ── 7. Suricata Validation ──────────────────────────────────────────────
info "Validating Suricata configuration..."
suricata -T -c "$SCONF" -i "$IFACE" 2>&1 | tail -5
if [[ ${PIPESTATUS[0]} -ne 0 ]]; then
    info "Config validation returned a warning, please verify: $SCONF"
else
    ok "Suricata configuration is valid."
fi

# ── 8. Systemd Service ──────────────────────────────────────────────────
info "Installing systemd service..."
cp "$REPO_ROOT/deploy/netspecter.service" /etc/systemd/system/netspecter.service
systemctl daemon-reload
systemctl enable netspecter.service
ok "systemd service enabled."

# ── 9. CLI Commands ─────────────────────────────────────────────────────
cat > /usr/local/bin/netspecter << 'EOF'
#!/bin/bash
export PYTHONPATH="/opt/netspecter/src${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m netspecter.cli.launcher "$@"
EOF
chmod +x /usr/local/bin/netspecter
ok "Installed command: netspecter"

cat > /usr/local/bin/netspecter-manager << 'EOF'
#!/bin/bash
export PYTHONPATH="/opt/netspecter/src${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m netspecter.cli.manager "$@"
EOF
chmod +x /usr/local/bin/netspecter-manager
ok "Installed command: netspecter-manager"

# ── 10. Python Dependencies ─────────────────────────────────────────────
info "Installing Python dependencies..."
pip3 install -r "$INSTALL_DIR/requirements.txt" --break-system-packages -q
ok "Python dependencies ready."

# ── 11. MariaDB / MySQL Provisioning ────────────────────────────────────
info "Provisioning database..."
systemctl enable --now mariadb >/dev/null 2>&1 || systemctl enable --now mysql >/dev/null 2>&1 || true

DB_NAME=$(get_env DB_NAME); DB_NAME=${DB_NAME:-netspecter}
DB_USER=$(get_env DB_USER); DB_USER=${DB_USER:-netspecter}
DB_PASSWORD=$(get_env DB_PASSWORD)
if [[ -z "$DB_PASSWORD" || "$DB_PASSWORD" == "CHANGE_ME" || "$DB_PASSWORD" == "netspecter" ]]; then
    DB_PASSWORD=$(python3 -c "import secrets; print(secrets.token_hex(16))")
    info "Generated random database password (saved to $ENV_FILE)."
fi
set_env DB_HOST "$(get_env DB_HOST | grep . || echo localhost)"
set_env DB_PORT "$(get_env DB_PORT | grep . || echo 3306)"
set_env DB_NAME "$DB_NAME"
set_env DB_USER "$DB_USER"
set_env DB_PASSWORD "$DB_PASSWORD"

SQL_PASS=${DB_PASSWORD//\'/\'\'}
mysql <<SQL
CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$SQL_PASS';
ALTER USER '$DB_USER'@'localhost' IDENTIFIED BY '$SQL_PASS';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'localhost';
FLUSH PRIVILEGES;
SQL

NEW_ADMIN_PASS=""
if [[ -z "$(get_env DASHBOARD_ADMIN_PASSWORD)" || "$(get_env DASHBOARD_ADMIN_PASSWORD)" == "CHANGE_ME" ]]; then
    NEW_ADMIN_PASS=$(python3 -c "import secrets; print(secrets.token_urlsafe(12))")
    set_env DASHBOARD_ADMIN_PASSWORD "$NEW_ADMIN_PASS"
fi

( cd "$INSTALL_DIR" && PYTHONPATH="$INSTALL_DIR/src" python3 -m netspecter.storage.database ) || info "Database initialization warning — please check MariaDB."
ok "Database ready: $DB_NAME"

# ── 12. Bridge Netfilter & Logrotate ────────────────────────────────────
info "Configuring bridge netfilter (br_netfilter) for transparent bridge mode..."
echo "br_netfilter" > /etc/modules-load.d/netspecter.conf
modprobe br_netfilter 2>/dev/null || true
cat > /etc/sysctl.d/99-netspecter.conf << 'EOF'
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
EOF
sysctl --system >/dev/null 2>&1 || true
ok "Bridge netfilter configured."

cp "$REPO_ROOT/deploy/netspecter.logrotate" /etc/logrotate.d/netspecter
ok "Logrotate configured."

# ── Summary ─────────────────────────────────────────────────────────────
echo ""
echo "============================================================"
echo -e "${GREEN}  Installation complete!${NC}"
echo "============================================================"
echo ""
echo "  Interface : $IFACE"
echo "  Config    : $INSTALL_DIR/src/netspecter/config.py"
echo "  Eve log   : /var/log/suricata/eve.json"
echo "  IDS log   : /var/log/netspecter/system.log"
echo "  Dashboard : http://<host-ip>:5000"
if [[ -n "$NEW_ADMIN_PASS" ]]; then
echo ""
echo "  Dashboard login: admin / $NEW_ADMIN_PASS"
echo "  (Stored in $ENV_FILE as DASHBOARD_ADMIN_PASSWORD."
echo "   Change it anytime from Dashboard → Settings.)"
fi
echo ""
echo "  IMPORTANT: Whitelist your management IP before testing:"
echo "    sudo netspecter-manager whitelist-add <your-ip> --description Admin"
echo ""
echo "  Start NetSpecter:"
echo "    sudo netspecter"
echo "============================================================"
