#!/usr/bin/env python3
"""GAIA Shield — Entry point. Run with: python server.py"""

import sys
from pathlib import Path

# Ensure gaia-shield is on the path
sys.path.insert(0, str(Path(__file__).resolve().parent))

import uvicorn
import yaml

if __name__ == "__main__":
    config_path = Path(__file__).resolve().parent / "config.yaml"
    config = {}
    if config_path.exists():
        with open(config_path) as f:
            config = yaml.safe_load(f) or {}

    server = config.get("server", {})
    host = server.get("host", "127.0.0.1")
    port = server.get("port", 8600)
    workers = server.get("workers", 1)

    print(f"🌍 GAIA Shield starting on {host}:{port}")
    uvicorn.run("api:app", host=host, port=port, workers=workers, reload=False, log_level="info")
