# AEGIS

An open-source, modular active cyber defense platform, starting with Linux.

**Status:** watches SSH logins, detects password guessing, blocks with nftables
and shows it on a dashboard. Early development: test only in a virtual machine.

## Check the setup (Windows, VS Code terminal, inside this folder)

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\python -m pytest
```

## Settings

See `config.example.yaml`. AEGIS starts in `detect_only` mode. Blocking needs `enforce` mode.

## Logs

One JSON object per line, in UTC. Set the detail with `log_level`.

## Run the server (this computer only)

```powershell
.\.venv\Scripts\python -m uvicorn aegis.server.app:create_app --factory --host 127.0.0.1
```

Then open http://127.0.0.1:8000/health

## Heartbeat

The server needs `AEGIS_SECRET` (32+ characters). Get an agent's token with
`python -m aegis.server.tokens AGENT_ID`. The agent needs `AEGIS_SERVER` and
`AEGIS_TOKEN`. Plain HTTP is accepted only for this same computer.

## Blocking (Linux, test in a virtual machine)

Set `mode: enforce` and `enforcement_enabled: true`. The agent needs the
CAP_NET_ADMIN permission. Blocks live in the `inet aegis` table and expire.

    sudo .venv/bin/python -m aegis.enforcement list
    sudo .venv/bin/python -m aegis.enforcement unblock IP
    sudo .venv/bin/python -m aegis.enforcement remove

## Dashboard

    cd dashboard
    npm install
    npm run build

Start the server from the project folder, open http://127.0.0.1:8000 and sign
in with `AEGIS_ADMIN_TOKEN`.
