#!/usr/bin/env -S uv run -q --script
# /// script
# dependencies = ["pyjwt", "cryptography", "requests"]
# ///
"""Sets the App Review notes and contact. Usage: asc_review.py [email phone]"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from asc import api

APP = "6845582013"
ROOT = pathlib.Path(__file__).parent.parent
notes = (ROOT / "AppStore/review-notes.md").read_text().split("\n", 2)[2].strip()

attributes = {"contactFirstName": "Enno", "contactLastName": "Richter", "demoAccountRequired": False, "notes": notes}
if len(sys.argv) == 3:
    attributes |= {"contactEmail": sys.argv[1], "contactPhone": sys.argv[2]}

version = next(v for v in api("GET", f"/v1/apps/{APP}/appStoreVersions")["data"]
               if v["attributes"]["appStoreState"] == "PREPARE_FOR_SUBMISSION")
existing = api("GET", f"/v1/appStoreVersions/{version['id']}/appStoreReviewDetail").get("data")
if existing:
    api("PATCH", f"/v1/appStoreReviewDetails/{existing['id']}", {"data": {"type": "appStoreReviewDetails", "id": existing["id"], "attributes": attributes}})
else:
    api("POST", "/v1/appStoreReviewDetails", {"data": {"type": "appStoreReviewDetails", "attributes": attributes,
        "relationships": {"appStoreVersion": {"data": {"type": "appStoreVersions", "id": version["id"]}}}}})
print("review details:", ", ".join(k for k in attributes if k != "notes"), f"+ notes ({len(notes)} chars)")
