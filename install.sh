#!/usr/bin/env bash
set -euo pipefail

# ─────────────────────────────────────────────────────
# GAIA Shield — One-command installer
# curl -sL https://raw.githubusercontent.com/orijins-abundance/gaia-shield/main/install.sh | bash
# ─────────────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'
BOLD='\033[1m'

GAIA_SHIELD_DIR="$HOME/gaia-shield"
VENV_DIR="$GAIA_SHIELD_DIR/.venv"
PYTHON_BIN="${PYTHON_BIN:-python3}"
PORT="${PORT:-8600}"

echo -e "${CYAN}${BOLD}"
echo "╔══════════════════════════════════════════╗"
echo "║     🌍 GAIA Shield Installer            ║"
echo "║  Universal Security + Operations Layer  ║"
echo "╚══════════════════════════════════════════╝"
echo -e "${NC}"

# ── 1. Check prerequisites ──
echo -e "\n${BOLD}[1/7]${NC} Checking prerequisites..."

if ! command -v "$PYTHON_BIN" &>/dev/null; then
    echo -e "${RED}✗ python3 not found. Install Python 3.11+ first.${NC}"
    exit 1
fi

PYTHON_VERSION=$("$PYTHON_BIN" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo -e "  ${GREEN}✓${NC} Python $PYTHON_VERSION"

# ── 2. Determine install source ──
if [ -d "$GAIA_SHIELD_DIR" ] && [ -f "$GAIA_SHIELD_DIR/server.py" ]; then
    echo -e "\n${BOLD}[2/7]${NC} GAIA Shield already exists at $GAIA_SHIELD_DIR"
    echo "  Skipping clone, will update dependencies."
    SKIP_CLONE=true
else
    echo -e "\n${BOLD}[2/7]${NC} Installing GAIA Shield..."
    SKIP_CLONE=false

    if [ -d "$GAIA_SHIELD_DIR/.git" ]; then
        echo "  Pulling latest from git..."
        cd "$GAIA_SHIELD_DIR" && git pull --ff-only
    elif [ -f "$GAIA_SHIELD_DIR/server.py" ]; then
        echo "  Directory exists (non-git), updating in place."
    else
        # Clone or download
        REPO_URL="${GAIA_SHIELD_REPO:-https://github.com/orijins-abundance/gaia-shield.git}"
        if git ls-remote "$REPO_URL" &>/dev/null; then
            echo "  Cloning from $REPO_URL..."
            git clone "$REPO_URL" "$GAIA_SHIELD_DIR"
        else
            echo -e "  ${RED}✗ Cannot reach repository and no local copy found.${NC}"
            echo "  Set GAIA_SHIELD_REPO or place gaia-shield/ in $HOME"
            exit 1
        fi
    fi
fi

# ── 3. Create virtual environment ──
echo -e "\n${BOLD}[3/7]${NC} Setting up Python virtual environment..."
"$PYTHON_BIN" -m venv "$VENV_DIR" --clear
source "$VENV_DIR/bin/activate"
echo -e "  ${GREEN}✓${NC} venv created"

# ── 4. Upgrade pip ──
echo -e "\n${BOLD}[4/7]${NC} Upgrading pip..."
pip install --upgrade pip -q
echo -e "  ${GREEN}✓${NC} pip upgraded"

# ── 5. Install dependencies ──
echo -e "\n${BOLD}[5/7]${NC} Installing dependencies..."
pip install -r "$GAIA_SHIELD_DIR/requirements.txt" -q
echo -e "  ${GREEN}✓${NC} Dependencies installed"

# ── 6. Initialize vault ──
echo -e "\n${BOLD}[6/7]${NC} Initializing credential vault..."
"$PYTHON_BIN" -c "
import sys
sys.path.insert(0, '$GAIA_SHIELD_DIR')
from vault import initialize_vault
initialize_vault()
print('  Vault ready at ~/.gaia-shield/vault.enc')
"
echo -e "  ${GREEN}✓${NC} Vault initialized"

# ── 7. Create LaunchAgent (macOS) or systemd service ──
echo -e "\n${BOLD}[7/7]${NC} Setting up auto-start..."

if [[ "$(uname)" == "Darwin" ]]; then
    PLIST="$HOME/Library/LaunchAgents/com.orijins.gaia-shield.plist"
    cat > "$PLIST" << PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.orijins.gaia-shield</string>
    <key>ProgramArguments</key>
    <array>
        <string>$VENV_DIR/bin/python</string>
        <string>$GAIA_SHIELD_DIR/server.py</string>
    </array>
    <key>WorkingDirectory</key>
    <string>$GAIA_SHIELD_DIR</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>$HOME/.gaia-shield/server.log</string>
    <key>StandardErrorPath</key>
    <string>$HOME/.gaia-shield/server.err</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>GAIA_SHIELD_MASTER_KEY</key>
        <string></string>
    </dict>
</dict>
</plist>
PLISTEOF
    launchctl unload "$PLIST" 2>/dev/null || true
    launchctl load "$PLIST" 2>/dev/null || true
    echo -e "  ${GREEN}✓${NC} LaunchAgent installed (macOS)"
elif command -v systemctl &>/dev/null; then
    SERVICE_FILE="/etc/systemd/system/gaia-shield.service"
    sudo tee "$SERVICE_FILE" > /dev/null << SERVICEEOF
[Unit]
Description=GAIA Shield — Security + Operations Layer
After=network.target

[Service]
Type=simple
User=$USER
WorkingDirectory=$GAIA_SHIELD_DIR
ExecStart=$VENV_DIR/bin/python $GAIA_SHIELD_DIR/server.py
Restart=always
RestartSec=5
Environment=GAIA_SHIELD_MASTER_KEY=

[Install]
WantedBy=multi-user.target
SERVICEEOF
    sudo systemctl daemon-reload
    sudo systemctl enable gaia-shield
    sudo systemctl start gaia-shield
    echo -e "  ${GREEN}✓${NC} systemd service installed"
else
    echo -e "  ${CYAN}⚠${NC} Manual start: cd $GAIA_SHIELD_DIR && $VENV_DIR/bin/python server.py"
fi

# ── Done ──
echo -e "\n${GREEN}${BOLD}╔══════════════════════════════════════════╗"
echo "║   ✅ GAIA Shield installed successfully! ║"
echo "╚══════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${BOLD}Dashboard:${NC}  http://localhost:$PORT/dashboard"
echo -e "  ${BOLD}API Docs:${NC}   http://localhost:$PORT/docs"
echo -e "  ${BOLD}Health:${NC}    http://localhost:$PORT/health"
echo -e "  ${BOLD}Vault:${NC}     ~/.gaia-shield/vault.enc"
echo -e "  ${BOLD}Audit DB:${NC}  ~/.gaia-shield/audit.db"
echo -e "  ${BOLD}Logs:${NC}     ~/.gaia-shield/server.log"
echo ""
echo -e "  ${BOLD}Next:${NC} Store your credentials:"
echo -e "    curl -X POST http://localhost:$PORT/vault/set \\"
echo -e "      -H 'Content-Type: application/json' \\"
echo -e "      -d '{\"service\":\"github\",\"key\":\"token\",\"value\":\"ghp_...\"}'"
echo ""
