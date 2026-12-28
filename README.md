# AEGIS

An open-source active cyber defense platform for Linux. AEGIS watches SSH
logins, spots password guessing, blocks the attacker's address for a limited
time and shows what happened on a dashboard.

> **Early development.** Use it only on machines you own, and test blocking in a
> virtual machine first.

![AEGIS dashboard showing a lab attack on a Kali virtual machine](docs/dashboard.png)

## How it works

    SSH journal -> agent -> detection -> decision -> nftables block
                     |
                     +-> server (SQLite) -> dashboard

The agent detects and blocks on its own, so protection does not depend on the
server being reachable. The server records and displays.

## Features

- Reads SSH password logins from journald, ignoring forged log messages
- YAML rules: by default, 5 failures from one address within 60 seconds
- Critical incident when a login succeeds after repeated failures
- Three modes: `detect_only` (default), `dry_run`, `enforce`
- Temporary blocks in a separate nftables table, verified after adding
- Allowlist, audit log and manual unblock
- Per-agent tokens and a separate admin token
- Web dashboard with overview, incident search and details

## Requirements

- Linux with systemd and nftables (tried on Kali in VirtualBox)
- Python 3.12 or newer
- Node.js 20.19 or newer and npm, to build the dashboard

## Quick start (Linux)

Run these from the project folder.

### 1. Install

    python3 -m venv .venv
    .venv/bin/pip install -e .
    cd dashboard && npm install && npm run build && cd ..
    cp config.example.yaml config.yaml

### 2. Create the agent's ID

    .venv/bin/python -m aegis.agent      # press Ctrl+C once it is watching

### 3. Start the server (terminal 1)

    export AEGIS_SECRET=$(openssl rand -hex 32)
    export AEGIS_ADMIN_TOKEN=$(openssl rand -hex 32)
    (umask 077
     echo "$AEGIS_ADMIN_TOKEN" > ~/aegis-admin.token
     .venv/bin/python -m aegis.server.tokens $(cat agent_id) > ~/aegis-agent.token)
    .venv/bin/python -m uvicorn aegis.server.app:create_app --factory

### 4. Start the agent (terminal 2)

    export AEGIS_SERVER=http://127.0.0.1:8000
    export AEGIS_TOKEN=$(cat ~/aegis-agent.token)
    sudo --preserve-env=AEGIS_SERVER,AEGIS_TOKEN systemd-run --pty \
      --uid=$(id -un) -p AmbientCapabilities=CAP_NET_ADMIN \
      -p SupplementaryGroups=systemd-journal \
      --setenv=AEGIS_SERVER --setenv=AEGIS_TOKEN \
      --working-directory="$PWD" "$PWD/.venv/bin/python" -m aegis.agent

### 5. Open the dashboard

Go to http://127.0.0.1:8000 and sign in with `cat ~/aegis-admin.token`.

## Blocking

AEGIS blocks nothing by default. To enable it, set both in `config.yaml` and
restart the agent:

    mode: enforce
    enforcement_enabled: true

Add addresses you must never lose access from to `allowlist` first.

    sudo .venv/bin/python -m aegis.enforcement list
    sudo .venv/bin/python -m aegis.enforcement unblock IP
    sudo .venv/bin/python -m aegis.enforcement remove   # stop the agent first

## Development

Windows (PowerShell):

    py -m venv .venv
    .\.venv\Scripts\python -m pip install -e ".[dev]"
    .\.venv\Scripts\python -m pytest

Linux:

    .venv/bin/pip install -e ".[dev]"
    .venv/bin/python -m pytest
    .venv/bin/ruff check .

## Current limitations

- No HTTPS yet: the agent and server must run on the same machine
- Only SSH password failures count; failed key logins are ignored
- Logins made while the agent is stopped are missed
- Unsent reports are kept in memory and lost if the agent stops
- Manual unblocks are not shown on the dashboard
- Cancelling one agent token means changing the secret for all agents
- Attacks spread across many addresses are not detected

## Roadmap

HTTPS, a systemd service, more dashboard pages, then v0.1.0. Windows and
network protection come later.

## License

MIT
