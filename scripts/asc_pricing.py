#!/usr/bin/env -S uv run -q --script
# /// script
# dependencies = ["pyjwt", "cryptography", "requests"]
# ///
"""Sets the price (base territory Germany, default Free) and availability. Usage: asc_pricing.py [0.0]"""
from decimal import Decimal
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from asc import api

APP = "6845582013"
RAW_PRICE = sys.argv[1] if len(sys.argv) > 1 else "0.0"
TARGET_PRICE = Decimal("0") if RAW_PRICE.lower() == "free" else Decimal(RAW_PRICE)
# Mainland China needs an ICP filing for new apps.
EXCLUDED = {"CHN"}

points = api("GET", f"/v1/apps/{APP}/appPricePoints", params={"filter[territory]": "DEU", "limit": "200"})["data"]
point = next(p for p in points if Decimal(p["attributes"]["customerPrice"]) == TARGET_PRICE)
api("POST", "/v1/appPriceSchedules", {
    "data": {"type": "appPriceSchedules", "relationships": {
        "app": {"data": {"type": "apps", "id": APP}},
        "baseTerritory": {"data": {"type": "territories", "id": "DEU"}},
        "manualPrices": {"data": [{"type": "appPrices", "id": "${price}"}]}}},
    "included": [{"type": "appPrices", "id": "${price}", "attributes": {"startDate": None},
                  "relationships": {"appPricePoint": {"data": {"type": "appPricePoints", "id": point["id"]}}}}]})
customer_price = point["attributes"]["customerPrice"]
if TARGET_PRICE == 0:
    print("price: Free (EUR 0.0) in Germany, other territories equalized")
else:
    print(f"price: EUR {customer_price} in Germany (proceeds {point['attributes']['proceeds']}), other territories equalized")

territories = [t["id"] for t in api("GET", "/v1/territories", params={"limit": "200"})["data"]]
available = [t for t in territories if t not in EXCLUDED]
api("POST", "/v2/appAvailabilities", {
    "data": {"type": "appAvailabilities", "attributes": {"availableInNewTerritories": True},
             "relationships": {"app": {"data": {"type": "apps", "id": APP}},
                               "territoryAvailabilities": {"data": [{"type": "territoryAvailabilities", "id": f"${{{t}}}"} for t in territories]}}},
    "included": [{"type": "territoryAvailabilities", "id": f"${{{t}}}", "attributes": {"available": t in available},
                  "relationships": {"territory": {"data": {"type": "territories", "id": t}}}} for t in territories]})
print(f"availability: {len(available)} of {len(territories)} territories (not {', '.join(sorted(EXCLUDED))}), new territories automatically")
