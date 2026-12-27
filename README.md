# AEGIS

An open-source, modular active cyber defense platform, starting with Linux.

**Status:** project skeleton only. It does not monitor or block anything yet.

## Check the setup (Windows, VS Code terminal, inside this folder)

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\python -m pytest
```

## Settings

See `config.example.yaml`. AEGIS starts in `detect_only` mode. Nothing blocks yet.

## Logs

One JSON object per line, in UTC. Set the detail with `log_level`.

## Run the server (this computer only)

```powershell
.\.venv\Scripts\python -m uvicorn aegis.server.app:create_app --factory --host 127.0.0.1
```

Then open http://127.0.0.1:8000/health
