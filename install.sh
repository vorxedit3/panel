#!/bin/sh
# BlazeNodes installer for Linux (Ubuntu, Debian, Fedora, RHEL-like, etc. with systemd)
#   sudo ./install.sh                 install panel + connect THIS machine as a node (recommended)
#   sudo ./install.sh node            install only the node agent (prints its token)
#   sudo ./install.sh update          re-copy files and restart services
#   sudo ./install.sh uninstall       remove services and files (add --purge to delete data too)
# Options: --port 8000   --public-host IP_OR_DOMAIN
set -e
MODE="all"; PORT=8000; PUBHOST=""; PURGE=0
while [ $# -gt 0 ]; do case "$1" in
  all|node|update|uninstall) MODE="$1";; --port) PORT="$2"; shift;; --public-host) PUBHOST="$2"; shift;; --purge) PURGE=1;; -h|--help) sed -n '2,9p' "$0"; exit 0;;
  *) echo "Unknown option: $1"; exit 1;; esac; shift; done
SRC="$(cd "$(dirname "$0")" && pwd)"; DEST=/opt/blazenodes
say(){ printf '\033[1;33m==>\033[0m %s\n' "$1"; }
ok(){ printf '\033[1;32m ✓ \033[0m %s\n' "$1"; }
die(){ printf '\033[1;31mError:\033[0m %s\n' "$1"; exit 1; }
[ "$(uname -s)" = Linux ] || die "This installer is for Linux."
[ "$(id -u)" = 0 ] || die "Run as root:  sudo ./install.sh"
command -v systemctl >/dev/null 2>&1 || die "systemd is required."

if [ "$MODE" = uninstall ]; then
  say "Removing BlazeNodes services"
  systemctl disable --now blazenodes-panel blazenodes-wing 2>/dev/null || true
  rm -f /etc/systemd/system/blazenodes-panel.service /etc/systemd/system/blazenodes-wing.service; systemctl daemon-reload
  rm -rf "$DEST" /opt/blazenodes-wing
  docker ps -aq --filter label=blazenodes=1 2>/dev/null | xargs -r docker rm -f >/dev/null 2>&1 || true
  [ "$PURGE" = 1 ] && rm -rf /var/lib/blazenodes-panel /var/lib/blazenodes-wing && ok "Data deleted"
  ok "Uninstalled. (Data kept in /var/lib/blazenodes-* unless --purge was used.)"; exit 0
fi

pkg(){ if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq "$@"; elif command -v dnf >/dev/null 2>&1; then dnf install -y "$@"; elif command -v yum >/dev/null 2>&1; then yum install -y "$@"; else die "Install $* manually, then re-run."; fi; }
command -v python3 >/dev/null 2>&1 || { say "Installing Python 3"; pkg python3; }
command -v curl >/dev/null 2>&1 || { say "Installing curl"; pkg curl; }
if ! command -v docker >/dev/null 2>&1; then say "Installing Docker (this takes a minute)"; curl -fsSL https://get.docker.com | sh; fi
systemctl enable --now docker >/dev/null 2>&1 || true
docker info >/dev/null 2>&1 || die "Docker is installed but not running. Check: systemctl status docker"
ok "Docker is ready"

say "Copying files to $DEST"
mkdir -p "$DEST" /var/lib/blazenodes-wing /var/lib/blazenodes-panel
rm -rf "$DEST/wing"; cp -r "$SRC/wing" "$DEST/wing"
if [ "$MODE" != node ]; then rm -rf "$DEST/panel"; cp -r "$SRC/panel" "$DEST/panel"; fi

BIND=127.0.0.1; [ "$MODE" = node ] && BIND=0.0.0.0
cat > /etc/systemd/system/blazenodes-wing.service <<EOF
[Unit]
Description=BlazeNodes Wing (node agent)
After=docker.service network-online.target
Requires=docker.service
[Service]
ExecStart=/usr/bin/python3 $DEST/wing/agent.py
Restart=always
Environment=WING_PORT=8443
Environment=WING_BIND=$BIND
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload; systemctl enable blazenodes-wing >/dev/null 2>&1; systemctl restart blazenodes-wing
i=0; while [ ! -s /var/lib/blazenodes-wing/token ] && [ $i -lt 20 ]; do sleep 1; i=$((i+1)); done
[ -s /var/lib/blazenodes-wing/token ] || die "The node agent did not start. Check: journalctl -u blazenodes-wing"
ok "Node agent running"

detect_ip(){ ip=""; ip=$(curl -fsS --max-time 4 https://api.ipify.org 2>/dev/null || true)
  case "$ip" in *.*.*.*) ;; *) ip="";; esac
  [ -n "$ip" ] || ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')
  [ -n "$ip" ] || ip=$(hostname -I 2>/dev/null | awk '{print $1}'); echo "$ip"; }
[ -n "$PUBHOST" ] || PUBHOST=$(detect_ip)

if [ "$MODE" = node ]; then
  if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then ufw allow 8443/tcp >/dev/null; ufw allow 20000:29999/tcp >/dev/null; ok "Firewall ports opened"; fi
  echo; ok "Node installed. Add it in the panel:  Nodes > Add node > Manual"
  echo "    Host:  $PUBHOST     Port: 8443"; echo "    Token: $(cat /var/lib/blazenodes-wing/token)"; echo; exit 0
fi

cat > /etc/systemd/system/blazenodes-panel.service <<EOF
[Unit]
Description=BlazeNodes Panel
After=network-online.target blazenodes-wing.service
Wants=blazenodes-wing.service
[Service]
ExecStart=/usr/bin/python3 $DEST/panel/server.py
Restart=always
Environment=HOST=0.0.0.0
Environment=PORT=$PORT
Environment=BN_DATA=/var/lib/blazenodes-panel
Environment=BN_PUBLIC_HOST=$PUBHOST
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload; systemctl enable blazenodes-panel >/dev/null 2>&1; systemctl restart blazenodes-panel
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then ufw allow "$PORT"/tcp >/dev/null; ufw allow 20000:29999/tcp >/dev/null; ok "Firewall ports opened"; fi
i=0; until curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; do sleep 1; i=$((i+1)); [ $i -ge 20 ] && die "The panel did not start. Check: journalctl -u blazenodes-panel"; done
ok "Panel running"
printf '\n\033[1;32m BlazeNodes is ready!\033[0m\n\n'
echo "   Open:   http://$PUBHOST:$PORT"
echo "   Step 1: create your admin account (the first account is the admin)."
echo "   Step 2: click Create server. This machine is already connected as a node."
echo "   More nodes later: Nodes > Add node > copy the one-line command."
echo; echo "   Manage:  systemctl status blazenodes-panel blazenodes-wing"; echo "   Remove:  sudo ./install.sh uninstall"; echo
