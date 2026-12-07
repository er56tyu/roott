"""End-to-end check of the automatic bundle flow on the real FastAPI app.

Runs the server in-process with the Telegram bot disabled: a command is
delivered, several files are uploaded, and the quiet timer must package them
into one ZIP artifact. Also exercises the manual bundle endpoint.

Run:  python3 test_bundle_api.py
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import zipfile

_TMP = tempfile.mkdtemp(prefix="vexr-bundle-api-")
os.environ["VEXR_DB"] = os.path.join(_TMP, "test.db")
os.environ["VEXR_ARTIFACTS"] = os.path.join(_TMP, "artifacts")
os.environ["VEXR_OPERATOR_TOKEN"] = "test-operator-token"
os.environ["TELEGRAM_BOT"] = "0"
os.environ["VEXR_BUNDLE_QUIET_SECONDS"] = "2"

sys.path.insert(0, ".")

from fastapi.testclient import TestClient  # noqa: E402

import server  # noqa: E402
import store  # noqa: E402

_checks = 0


def check(name: str, condition: bool, detail: str = "") -> None:
    global _checks
    _checks += 1
    if not condition:
        raise AssertionError(f"{name}{(' · ' + detail) if detail else ''}")


def main() -> None:
    store.init_db()
    headers = {"X-Auth-Token": server.AUTH_TOKEN}
    operator = {"X-Auth-Token": "test-operator-token"}

    with TestClient(server.app) as client:
        client.post(
            "/panel.php?p=EeILBT",
            headers=headers,
            content=b"action=heartbeat&Device_id=dev-api&Model=Pixel&andver=14",
        )
        queued = client.post(
            "/api/command",
            headers=operator,
            json={"device_key": "dev-api", "command": "gallery"},
        ).json()
        client.post(
            "/panel.php?p=EeILBT",
            headers=headers,
            content=b"action=heartbeat&Device_id=dev-api&Model=Pixel",
        )
        check("command delivered", queued["command"] == "gallery")

        for index in range(3):
            response = client.post(
                "/file.php?p=EeILBT&response=true&Device_id=dev-api",
                headers={**headers, "Content-Type": "image/jpeg"},
                content=b"\xff\xd8\xff" + bytes([index]) * 64,
            )
            check("upload accepted", response.status_code == 200)

        # quiet=2: the debounce fires once the three uploads are done
        deadline = time.time() + 15
        bundles = []
        while time.time() < deadline:
            artifacts = client.get(
                "/api/artifacts?limit=50", headers=operator
            ).json()["artifacts"]
            found = [a for a in artifacts if a["kind"] == store.BUNDLE_KIND]
            if found:
                path = store.artifact_path(found[0]["stored_name"])
                if path is not None:
                    with zipfile.ZipFile(path) as archive:
                        if len(json.loads(archive.read("manifest.json"))["files"]) == 3:
                            bundles = found
                            break
            time.sleep(0.25)
        check("automatic bundle appeared", len(bundles) == 1, str(len(bundles)))

        bundle = bundles[0]
        path = store.artifact_path(bundle["stored_name"])
        check("bundle file on disk", path is not None)
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            manifest = json.loads(archive.read("manifest.json"))
        check("all uploads are inside", len(manifest["files"]) == 3, str(names))
        check(
            "gallery folder",
            sum(1 for n in names if n.startswith("gallery/")) == 3,
        )
        check("manifest device", manifest["device_key"] == "dev-api")

        # The original uploads still exist next to the derived ZIP.
        check(
            "originals kept",
            sum(1 for a in artifacts if a["kind"] != store.BUNDLE_KIND) >= 3,
        )

        # A late upload makes a new bundle, replacing the old one.
        client.post(
            "/file.php?p=EeILBT&response=true&Device_id=dev-api",
            headers={**headers, "Content-Type": "image/jpeg"},
            content=b"\xff\xd8\xff-late",
        )
        deadline = time.time() + 10
        replaced = []
        while time.time() < deadline:
            artifacts = client.get(
                "/api/artifacts?limit=50", headers=operator
            ).json()["artifacts"]
            replaced = [
                a
                for a in artifacts
                if a["kind"] == store.BUNDLE_KIND and a["id"] != bundle["id"]
            ]
            if replaced:
                break
            time.sleep(0.2)
        check("late upload rebuilt the bundle", len(replaced) == 1)
        check("old bundle row gone", not path.exists())

        bundles_only = client.get(
            "/api/artifacts?kind=bundle&limit=50", headers=operator
        ).json()["artifacts"]
        check(
            "kind filter returns only bundles",
            bool(bundles_only)
            and all(a["kind"] == store.BUNDLE_KIND for a in bundles_only),
        )

        # Manual endpoint: a fresh command bundled on demand.
        client.post(
            "/api/command",
            headers=operator,
            json={"device_key": "dev-api", "command": "contacts"},
        )
        client.post(
            "/panel.php?p=EeILBT",
            headers=headers,
            content=b"action=heartbeat&Device_id=dev-api",
        )
        client.post(
            "/file.php?p=EeILBT&response=true&Device_id=dev-api",
            headers={**headers, "Content-Type": "application/json"},
            content=json.dumps({"contacts": [1, 2]}).encode(),
        )
        manual = client.post(
            "/api/devices/dev-api/bundle", headers=operator
        ).json()
        check("manual bundle worked", len(manual.get("archives") or []) == 1, str(manual))
        again = client.post("/api/devices/dev-api/bundle", headers=operator).json()
        check("manual bundle is idempotent", not again.get("archives"), str(again))

        stats = client.get("/api/stats", headers=operator).json()
        check("stats still sane", stats["artifacts"] >= 2)

    print(f"all {_checks} API bundle checks passed")


if __name__ == "__main__":
    main()
