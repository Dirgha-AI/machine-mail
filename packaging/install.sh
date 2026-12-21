#!/bin/sh
# Machine Mail (Dirgha Inbox) user-level installer for Linux and macOS.
#
#   sh packaging/install.sh              # install for the current user (no root)
#   sh packaging/install.sh --pipx       # force `pipx install .` from this checkout
#   sh packaging/install.sh --no-pipx    # force the offline venv (no pip, no network)
#   sh packaging/install.sh --uninstall  # remove service, venv/app copy and pipx app
#
# What it does:
#   1. Checks for Python >= 3.11.
#   2. Installs the app: `pipx install .` when pipx is on PATH (unless --no-pipx),
#      otherwise an offline venv at ~/.local/share/machine-mail/venv with a copy
#      of the inbox/ and postboxd/ packages (zero dependencies, no pip needed).
#   3. Writes an env template at ~/.config/machine-mail/env (optional
#      INBOX_CONSOLE_PASSWORD / INBOX_CONSOLE_PASSWORD_FILE; keep it 0600).
#   4. Installs a systemd user unit (~/.config/systemd/user/machine-mail.service)
#      on Linux, or a LaunchAgent (~/Library/LaunchAgents/ai.dirgha.machine-mail.plist)
#      on macOS, rendered from the templates under packaging/.
#   5. Prints next steps.
#
# Nothing here needs root. Data lives in ~/.local/share/machine-mail/data/inbox.db
# on Linux and ~/Library/Application Support/machine-mail/inbox.db on macOS.
set -eu

REPO_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PREFIX="${XDG_DATA_HOME:-$HOME/.local/share}/machine-mail"
VENV_DIR="$PREFIX/venv"
APP_DIR="$PREFIX/app"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/machine-mail"
ENV_FILE="$CONFIG_DIR/env"
PORT="${MACHINE_MAIL_PORT:-8090}"
HOST="${MACHINE_MAIL_HOST:-127.0.0.1}"
MODE="auto"
ACTION="install"

SYSTEMD_UNIT_TEMPLATE="$REPO_DIR/packaging/systemd/machine-mail.service"
LAUNCHD_PLIST_TEMPLATE="$REPO_DIR/packaging/launchd/ai.dirgha.machine-mail.plist"

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Usage: sh packaging/install.sh [--pipx | --no-pipx] [--uninstall] [--help]

  (default)    install for the current user; uses pipx when available, else an
               offline venv at ~/.local/share/machine-mail/venv
  --pipx       force `pipx install .` from this checkout
  --no-pipx    force the offline venv (no pip, no network)
  --uninstall  remove the service unit, venv/app copy and pipx app; data kept
  -h, --help   show this help

Environment overrides: MACHINE_MAIL_PORT (default 8090), MACHINE_MAIL_HOST
(default 127.0.0.1), XDG_DATA_HOME, XDG_CONFIG_HOME, PIPX_HOME.
EOF
}

for arg in "$@"; do
    case "$arg" in
        --uninstall) ACTION="uninstall" ;;
        --pipx) MODE="pipx" ;;
        --no-pipx) MODE="venv" ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'install.sh: unknown option: %s\n' "$arg" >&2; usage >&2; exit 2 ;;
    esac
done

# Refuse to rm -rf anything that is not our own prefix.
assert_prefix() {
    case "$PREFIX" in
        */machine-mail) ;;
        *) die "unexpected install prefix '$PREFIX'; refusing to continue" ;;
    esac
    [ -n "${HOME:-}" ] || die "HOME is not set"
}

sed_escape() {
    printf '%s' "$1" | sed -e 's/[&|\\]/\\&/g'
}

uninstall() {
    assert_prefix
    OS=$(uname -s)
    if [ "$OS" = "Darwin" ]; then
        PLIST="$HOME/Library/LaunchAgents/ai.dirgha.machine-mail.plist"
        if [ -f "$PLIST" ]; then
            launchctl bootout "gui/$(id -u)/ai.dirgha.machine-mail" >/dev/null 2>&1 \
                || launchctl unload "$PLIST" >/dev/null 2>&1 || true
            rm -f "$PLIST"
            say "Removed LaunchAgent: $PLIST"
        fi
    else
        UNIT="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/machine-mail.service"
        if [ -f "$UNIT" ]; then
            if command -v systemctl >/dev/null 2>&1; then
                systemctl --user disable --now machine-mail.service >/dev/null 2>&1 || true
            fi
            rm -f "$UNIT"
            if command -v systemctl >/dev/null 2>&1; then
                systemctl --user daemon-reload >/dev/null 2>&1 || true
            fi
            say "Removed systemd user unit: $UNIT"
        fi
    fi
    if command -v pipx >/dev/null 2>&1; then
        pipx uninstall postboxd >/dev/null 2>&1 || true
    fi
    rm -rf "$VENV_DIR" "$APP_DIR"
    say "Removed $VENV_DIR and $APP_DIR (if present)."
    say "Kept data and config: $PREFIX/data and $CONFIG_DIR (delete by hand to purge)."
}

if [ "$ACTION" = "uninstall" ]; then
    uninstall
    exit 0
fi

assert_prefix
OS=$(uname -s)

# 1. Python >= 3.11 ---------------------------------------------------------
PY=""
for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1; then
        if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
            PY=$(command -v "$cand")
            break
        fi
    fi
done
[ -n "$PY" ] || die "Python >= 3.11 is required, and no python3 on PATH satisfies it."
say "Using Python: $PY ($("$PY" -c 'import platform; print(platform.python_version())'))"

mkdir -p "$PREFIX" "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR" 2>/dev/null || true

# 2. Install the app --------------------------------------------------------
PYTHON_BIN=""

install_with_pipx() {
    command -v pipx >/dev/null 2>&1 || return 1
    say "Installing with pipx: pipx install --force \"$REPO_DIR\""
    if ! pipx install --force "$REPO_DIR"; then
        say "pipx install failed; falling back to the offline venv."
        return 1
    fi
    PIPX_HOME_DIR="${PIPX_HOME:-$HOME/.local/share/pipx}"
    for candidate in \
        "$PIPX_HOME_DIR/venvs/postboxd/bin/python" \
        "$HOME/.local/pipx/venvs/postboxd/bin/python"; do
        if [ -x "$candidate" ]; then
            PYTHON_BIN="$candidate"
            return 0
        fi
    done
    if command -v inbox >/dev/null 2>&1; then
        INBOX_BIN=$(command -v inbox)
        if [ -x "$(dirname "$INBOX_BIN")/python" ]; then
            PYTHON_BIN="$(dirname "$INBOX_BIN")/python"
            return 0
        fi
    fi
    say "pipx installed the app but its venv python was not found; falling back to the offline venv."
    return 1
}

install_with_venv() {
    say "Creating offline venv: $VENV_DIR (no pip, no network)"
    rm -rf "$VENV_DIR"
    "$PY" -m venv --without-pip "$VENV_DIR"
    PYTHON_BIN="$VENV_DIR/bin/python"
    rm -rf "$APP_DIR"
    mkdir -p "$APP_DIR"
    cp -R "$REPO_DIR/inbox" "$APP_DIR/inbox"
    cp -R "$REPO_DIR/postboxd" "$APP_DIR/postboxd"
    find "$APP_DIR" -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
}

case "$MODE" in
    pipx)
        install_with_pipx || die "pipx install failed and --pipx was forced."
        APP_DIR="$REPO_DIR"
        ;;
    venv)
        install_with_venv
        ;;
    auto)
        if install_with_pipx; then
            APP_DIR="$REPO_DIR"
        else
            install_with_venv
        fi
        ;;
esac

[ -x "$PYTHON_BIN" ] || die "installed python not found: $PYTHON_BIN"

# 3. Data, logs and env template --------------------------------------------
if [ "$OS" = "Darwin" ]; then
    DATA_DIR="$HOME/Library/Application Support/machine-mail"
    LOG_DIR="$HOME/Library/Logs"
else
    DATA_DIR="$PREFIX/data"
    LOG_DIR="$PREFIX/logs"
fi
mkdir -p "$DATA_DIR" "$LOG_DIR"

if [ ! -f "$ENV_FILE" ]; then
    cat > "$ENV_FILE" <<'EOF'
# Machine Mail (Dirgha Inbox) environment - sourced by the systemd user unit.
# Keep this file private (chmod 600). Never commit it.
#
# Console login password (optional). Leave both unset to keep the local
# unauthenticated demo behaviour on 127.0.0.1.
#INBOX_CONSOLE_PASSWORD=change-me
#INBOX_CONSOLE_PASSWORD_FILE=/home/you/.config/machine-mail/console.pw
#
# Signed-request auth for /api/* and /mcp (optional, JSON pubkey_hex -> role):
#INBOX_AUTH_KEYS={"<pubkey_hex>":"admin"}
#INBOX_AUTH_KEYS_FILE=/home/you/.config/machine-mail/auth-keys.json
EOF
    chmod 600 "$ENV_FILE" 2>/dev/null || true
    say "Wrote env template: $ENV_FILE"
else
    say "Keeping existing env file: $ENV_FILE"
fi

# 4. Service unit -----------------------------------------------------------
PY_E=$(sed_escape "$PYTHON_BIN")
APP_E=$(sed_escape "$APP_DIR")
DATA_E=$(sed_escape "$DATA_DIR")
LOG_E=$(sed_escape "$LOG_DIR")
ENV_E=$(sed_escape "$ENV_FILE")

if [ "$OS" = "Darwin" ]; then
    [ -f "$LAUNCHD_PLIST_TEMPLATE" ] || die "missing template: $LAUNCHD_PLIST_TEMPLATE"
    PLIST_DIR="$HOME/Library/LaunchAgents"
    PLIST="$PLIST_DIR/ai.dirgha.machine-mail.plist"
    mkdir -p "$PLIST_DIR"
    launchctl bootout "gui/$(id -u)/ai.dirgha.machine-mail" >/dev/null 2>&1 || true
    sed -e "s|__PYTHON__|$PY_E|g" \
        -e "s|__APP_DIR__|$APP_E|g" \
        -e "s|__DATA_DIR__|$DATA_E|g" \
        -e "s|__LOG_DIR__|$LOG_E|g" \
        "$LAUNCHD_PLIST_TEMPLATE" > "$PLIST"
    chmod 644 "$PLIST"
    launchctl bootstrap "gui/$(id -u)" "$PLIST" 2>/dev/null || launchctl load "$PLIST"
    say "Installed LaunchAgent: $PLIST"
else
    [ -f "$SYSTEMD_UNIT_TEMPLATE" ] || die "missing template: $SYSTEMD_UNIT_TEMPLATE"
    UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    UNIT="$UNIT_DIR/machine-mail.service"
    mkdir -p "$UNIT_DIR"
    # Render the user-level variant from the system unit template: substitute the
    # per-user paths and drop the system-only directives (see the header comment
    # in packaging/systemd/machine-mail.service).
    sed -e "s|/usr/bin/env python3|\"$PY_E\"|g" \
        -e "s|/var/lib/machine-mail|$DATA_E|g" \
        -e "s|/opt/machine-mail|$APP_E|g" \
        -e "s|/etc/machine-mail/env|$ENV_E|g" \
        -e "s|--port 8090|--port $PORT|g" \
        -e "s|--host 127.0.0.1|--host $HOST|g" \
        -e "/^User=/d" -e "/^Group=/d" -e "/^StateDirectory=/d" \
        -e "/^StateDirectoryMode=/d" -e "/^ProtectSystem=/d" \
        -e "/^ProtectHome=/d" -e "/^PrivateTmp=/d" \
        -e "s|^WantedBy=multi-user.target|WantedBy=default.target|" \
        "$SYSTEMD_UNIT_TEMPLATE" > "$UNIT"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user daemon-reload >/dev/null 2>&1 || true
        systemctl --user enable --now machine-mail.service \
            || say "Could not start the unit now; run: systemctl --user enable --now machine-mail.service"
    else
        say "systemctl not found; unit written to $UNIT"
    fi
    say "Installed systemd user unit: $UNIT"
fi

# 5. Next steps -------------------------------------------------------------
say ""
say "Machine Mail is installed (user mode, no root)."
say "  console:   http://$HOST:$PORT/"
say "  health:    http://$HOST:$PORT/healthz"
say "  database:  $DATA_DIR/inbox.db"
say "  env file:  $ENV_FILE  (optional: INBOX_CONSOLE_PASSWORD / INBOX_CONSOLE_PASSWORD_FILE)"
if [ "$OS" = "Darwin" ]; then
    say "  logs:      $LOG_DIR/machine-mail.out.log and $LOG_DIR/machine-mail.err.log"
    say "  control:   launchctl kickstart -k gui/$(id -u)/ai.dirgha.machine-mail"
    say "  note:      launchd does not read the env file; add INBOX_CONSOLE_PASSWORD_FILE"
    say "             to EnvironmentVariables in $PLIST if you want a console login."
else
    say "  logs:      journalctl --user -u machine-mail -f"
    say "  control:   systemctl --user restart machine-mail"
    say "  linger:    loginctl enable-linger \"$USER\"  (keep running after logout)"
fi
say "  uninstall: sh packaging/install.sh --uninstall"
