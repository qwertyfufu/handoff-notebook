"""Run the server:  .venv/bin/python -m handoff.serve   (settings come from HANDOFF_* environment variables)."""
import uvicorn

from .server import Config, build


def main() -> None:
    cfg = Config.from_env()
    _mcp, _store, app = build(cfg)
    uvicorn.run(
        app, host=cfg.bind_host, port=cfg.port, log_level="warning",
        server_header=False, date_header=False, proxy_headers=False,
        access_log=False,                       # request lines would put one-time ids (/consent?req=...) into logs; let the reverse proxy keep an access log with query strings stripped
        ws="none",                              # no WebSocket support: less attack surface
        limit_concurrency=64, backlog=128, timeout_keep_alive=5, h11_max_incomplete_event_size=16384,
    )


if __name__ == "__main__":
    main()
