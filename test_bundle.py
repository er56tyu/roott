"""Tests for automatic ZIP bundles.

Covers batch matching, the ZIP layout, deduplication, part splitting, stale
bundle replacement, and the quiet-window query the sweeper relies on.

Run:  python3 test_bundle.py
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import zipfile

# Point the store at a scratch location before importing it.
_TMP = tempfile.mkdtemp(prefix="vexr-bundle-test-")
os.environ["VEXR_DB"] = os.path.join(_TMP, "test.db")
os.environ["VEXR_ARTIFACTS"] = os.path.join(_TMP, "artifacts")

sys.path.insert(0, ".")

import store  # noqa: E402

_checks = 0


def check(name: str, condition: bool, detail: str = "") -> None:
    global _checks
    _checks += 1
    if not condition:
        raise AssertionError(f"{name}{(' · ' + detail) if detail else ''}")


def upload(device: str, filename: str, data: bytes, command_id: int | None = None):
    return store.store_artifact(device, filename, data, "application/octet-stream", command_id)


def main() -> None:
    store.init_db()
    device = "dev-1"
    store.register_device({"device_id": device, "model": "Pixel", "manufacturer": "Google"})

    contacts_cmd = store.queue_command(device, "contacts")
    gallery_cmd = store.queue_command(device, "gallery")
    store.claim_pending_commands(device)  # marks both 'sent'

    # --- batch matching -----------------------------------------------------
    # The contacts file must find the contacts command even though gallery is
    # the newer command; an unknown kind falls back to the newest command.
    check(
        "kind match beats recency",
        store.match_command(device, "contacts_2026.json") == contacts_cmd,
    )
    check(
        "gallery images match gallery",
        store.match_command(device, "img_0001.jpg") == gallery_cmd,
    )
    check(
        "unknown kind falls back to newest",
        store.match_command(device, "mystery.bin") == gallery_cmd,
    )
    check("unknown device has no command", store.match_command("nope", "a.jpg") is None)

    # --- one dump, many uploads ---------------------------------------------
    first = upload(device, "img_1.jpg", b"image-one", gallery_cmd)
    upload(device, "img_2.jpg", b"image-two", gallery_cmd)
    upload(device, "img_3.jpg", b"image-one", gallery_cmd)  # retry of img_1
    upload(device, "sms_1.txt", b"sms-text", contacts_cmd)

    # The command is already completed after the first upload, yet later files
    # still attach to it: that is what the window-based matching guarantees.
    check("first upload settled the command", first["command_id"] == gallery_cmd)

    archives = store.bundle_command(gallery_cmd)
    check("bundle created", len(archives) == 1, str(archives))
    meta = archives[0]
    check("bundle kind", meta["kind"] == store.BUNDLE_KIND)
    check("bundle files", meta["bundled_files"] == 2, str(meta["bundled_files"]))  # dedup
    check("bundle is a zip", meta["content_type"] == "application/zip")

    path = store.artifact_path(meta["stored_name"])
    check("bundle on disk", path is not None)
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        manifest = json.loads(archive.read("manifest.json"))
    check("manifest present", "manifest.json" in names)
    check(
        "gallery folder grouping",
        sum(1 for n in names if n.startswith("gallery/")) == 2,
        str(names),
    )
    check("duplicate skipped", manifest["skipped_duplicates"] == 1)
    check("manifest command", manifest["command"]["name"] == "gallery")
    check("manifest files", len(manifest["files"]) == 2)

    # --- idempotence --------------------------------------------------------
    check("second bundle is a no-op", store.bundle_command(gallery_cmd) == [])

    # --- late upload replaces the stale bundle ------------------------------
    upload(device, "img_4.jpg", b"image-four", gallery_cmd)
    replaced = store.bundle_command(gallery_cmd)
    check("late upload rebuilds", len(replaced) == 1)
    check(
        "old bundle row removed",
        all(a["id"] != meta["id"] for a in store.list_artifacts(100)),
    )
    check("old bundle file removed", not path.exists())
    with zipfile.ZipFile(store.artifact_path(replaced[0]["stored_name"])) as archive:
        check(
            "rebuilt bundle has every image",
            sum(1 for n in archive.namelist() if n.startswith("gallery/")) == 3,
        )

    # --- part splitting -----------------------------------------------------
    split_cmd = store.queue_command(device, "applist")
    store.claim_pending_commands(device)
    upload(device, "apps_1.bin", b"a" * 400, split_cmd)
    upload(device, "apps_2.bin", b"b" * 400, split_cmd)
    upload(device, "apps_3.bin", b"c" * 400, split_cmd)
    parts = store.bundle_command(split_cmd, part_bytes=500)
    check("three parts", len(parts) == 3, str(len(parts)))
    check(
        "part names",
        [p["filename"].rsplit("_part", 1)[-1] for p in parts]
        == ["01.zip", "02.zip", "03.zip"],
        str([p["filename"] for p in parts]),
    )
    with zipfile.ZipFile(store.artifact_path(parts[1]["stored_name"])) as archive:
        manifest = json.loads(archive.read("manifest.json"))
    check("part numbering in manifest", (manifest["part"], manifest["parts"]) == (2, 3))

    # --- quiet window -------------------------------------------------------
    fresh_cmd = store.queue_command(device, "allsms")
    store.claim_pending_commands(device)
    upload(device, "sms_9.txt", b"fresh", fresh_cmd)
    ready_now = store.commands_awaiting_bundle(quiet_seconds=0)
    check("fresh batch is ready at zero quiet", fresh_cmd in ready_now)
    ready_later = store.commands_awaiting_bundle(quiet_seconds=600)
    check("fresh batch waits for quiet", fresh_cmd not in ready_later)

    # --- manual target ------------------------------------------------------
    check(
        "manual target is the newest dump",
        store.latest_command_with_artifacts(device) == fresh_cmd,
    )
    check(
        "manual target ignores other devices",
        store.latest_command_with_artifacts("other") is None,
    )

    print(f"all {_checks} bundle checks passed")


if __name__ == "__main__":
    main()
