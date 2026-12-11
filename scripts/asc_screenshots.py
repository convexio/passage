#!/usr/bin/env -S uv run -q --script
# /// script
# dependencies = ["pyjwt", "cryptography", "requests"]
# ///
"""Replaces App Store screenshots with AppStore/Screenshots/<set>/*.png for each matching editable platform.
Usage: asc_screenshots.py [IOS|MAC_OS]
Safe to rerun.
"""
import hashlib, pathlib, sys
import requests
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from asc import api

APP = "6845582013"
ROOT = pathlib.Path(__file__).parent.parent
PLATFORM_SETS = {
    "IOS": {"iPhone-6.9": "APP_IPHONE_67", "iPad-13": "APP_IPAD_PRO_3GEN_129"},
    "MAC_OS": {"macOS": "APP_DESKTOP"},
}
ONLY_PLATFORM = sys.argv[1].upper() if len(sys.argv) > 1 else None

versions = [v for v in api("GET", f"/v1/apps/{APP}/appStoreVersions")["data"]
            if v["attributes"]["appStoreState"] == "PREPARE_FOR_SUBMISSION"
            and (ONLY_PLATFORM is None or v["attributes"]["platform"] == ONLY_PLATFORM)]

for version in versions:
    platform = version["attributes"]["platform"]
    sets = PLATFORM_SETS.get(platform, {})
    if not sets:
        continue
    loc = next(l for l in api("GET", f"/v1/appStoreVersions/{version['id']}/appStoreVersionLocalizations")["data"]
               if l["attributes"]["locale"] == "en-US")
    existing = {s["attributes"]["screenshotDisplayType"]: s for s in
                api("GET", f"/v1/appStoreVersionLocalizations/{loc['id']}/appScreenshotSets")["data"]}

    for folder, display in sets.items():
        pngs = sorted((ROOT / "AppStore/Screenshots" / folder).glob("*.png"))
        if not pngs:
            print(f"{platform}: skipping {folder} (no PNGs found)")
            continue
        if display in existing:
            set_id = existing[display]["id"]
            for shot in api("GET", f"/v1/appScreenshotSets/{set_id}/appScreenshots")["data"]:
                api("DELETE", f"/v1/appScreenshots/{shot['id']}")
        else:
            set_id = api("POST", "/v1/appScreenshotSets", {"data": {"type": "appScreenshotSets",
                "attributes": {"screenshotDisplayType": display},
                "relationships": {"appStoreVersionLocalization": {"data": {"type": "appStoreVersionLocalizations", "id": loc["id"]}}}}})["data"]["id"]
        for path in pngs:
            data = path.read_bytes()
            shot = api("POST", "/v1/appScreenshots", {"data": {"type": "appScreenshots",
                "attributes": {"fileName": path.name, "fileSize": len(data)},
                "relationships": {"appScreenshotSet": {"data": {"type": "appScreenshotSets", "id": set_id}}}}})["data"]
            for op in shot["attributes"]["uploadOperations"]:
                part = data[op["offset"]:op["offset"] + op["length"]]
                r = requests.request(op["method"], op["url"], data=part, headers={h["name"]: h["value"] for h in op["requestHeaders"]})
                r.raise_for_status()
            api("PATCH", f"/v1/appScreenshots/{shot['id']}", {"data": {"type": "appScreenshots", "id": shot["id"],
                "attributes": {"uploaded": True, "sourceFileChecksum": hashlib.md5(data).hexdigest()}}})
            print(f"{platform} {folder}/{path.name}")
