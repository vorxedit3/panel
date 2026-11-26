# BlazeNodes (Linux)

A self-hosted panel that creates real Ubuntu and Debian servers (Docker containers with SSH, sudo, apt) on your own Linux machines.

## Install (about 2 minutes)

```bash
unzip blazenodes-linux.zip
cd blazenodes
sudo ./install.sh
```

The script installs Python, curl and Docker if missing, starts two services, and prints your panel address.

* **Panel** (`blazenodes-panel`): the website, port 8000.
* **Wing** (`blazenodes-wing`): the node agent. On the machine that hosts the panel it listens on `127.0.0.1:8443`, and the panel **connects to it automatically** as the node "This machine". Nothing to configure.

Open `http://YOUR_SERVER_IP:8000`, create your admin account, press **Create server**.

## Add more machines

In the panel: **Nodes > Add node**. Enter a name, copy the one-line command, and paste it into a terminal on the new machine (Linux with systemd, any provider). It installs Docker and the agent, then the node appears as **Online** by itself. Users then pick which node to deploy on.

Prefer manual? On the new machine run `sudo ./install.sh node`, then paste the host and token into **Add node > Manual**.

## Admin pages
Nodes, All servers, Images (add Ubuntu/Debian images), Plans (CPU and RAM presets), Users (per-user limits), Settings.

## Commands
```bash
sudo ./install.sh update         # after replacing files
sudo ./install.sh uninstall      # --purge also deletes data
sudo ./install.sh --port 9000 --public-host panel.example.com
systemctl status blazenodes-panel blazenodes-wing
journalctl -u blazenodes-panel -f
```

## Ports
* `8000/tcp` panel (put it behind HTTPS with Caddy or Nginx for real use)
* `8443/tcp` node agent (remote nodes only; restrict to the panel's IP)
* `20000-29999/tcp` users' SSH and web ports on each node

## Good to know
* Servers are containers, not full VMs. They share the host kernel; do not give untrusted people a machine you care about without extra hardening.
* CPU and RAM are limited by Docker. Disk is not limited.
* There is no systemd inside servers; start services with commands.
* The panel-to-remote-node link is plain HTTP; firewall port 8443 to the panel's IP.
* Data lives in `/var/lib/blazenodes-panel` (users, encrypted tokens and passwords, `secret.key`). Back it up.
