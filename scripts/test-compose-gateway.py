#!/usr/bin/env python3
"""Check Compose precedence with synthetic inputs, never the deployment's env files."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def check() -> None:
    compose = Path(__file__).resolve().parents[1] / "docker-compose.yml"
    with tempfile.TemporaryDirectory(prefix="yd-compose-") as tmp:
        root = Path(tmp)
        shutil.copyfile(compose, root / compose.name)
        config = root / "data" / "proxy.env"
        config.parent.mkdir()
        overrides = {"YD_CAG_HOST": "127.0.0.2", "YD_CAG_PORT": "19876"}
        env = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "YD_"))}
        # Ambient shell values must not silently turn on a desktop tunnel.
        env.update(YD_CAG_HOST="ambient.invalid", YD_CAG_PORT="12999")
        for expected in ({}, overrides):
            if expected:
                config.write_text("".join(f"{k}={v}\n" for k, v in expected.items()), encoding="ascii")
            output = subprocess.check_output(
                ["docker", "compose", "-f", compose.name, "config", "--format", "json"],
                cwd=root, env=env, timeout=20,
            )
            service = json.loads(output)["services"]["ydcloud-platform"]
            configured = service["environment"]
            if str(configured.get("PORT")) != "55088":
                raise SystemExit("Unexpected web control port")
            actual = {k: configured[k] for k in overrides if k in configured}
            if actual != expected:
                raise SystemExit("Compose must not set a default gateway or mask the optional env_file override")
    print("Compose: control port, default gateway and explicit env_file override verified")


if __name__ == "__main__":
    check()
