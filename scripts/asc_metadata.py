#!/usr/bin/env -S uv run -q --script
# /// script
# dependencies = ["pyjwt", "cryptography", "requests"]
# ///
"""Pushes App Store metadata from AppStore/ to App Store Connect for all editable versions (iOS & macOS). Safe to rerun."""
import re, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from asc import api

APP = "6845582013"
ROOT = pathlib.Path(__file__).parent.parent
META = (ROOT / "AppStore/metadata.md").read_text()


def section(title):
    m = re.search(rf"^## {re.escape(title)}[^\n]*\n\n(.*?)(?=\n## |\Z)", META, re.S | re.M)
    return m.group(1).strip()


def field(label):
    return re.search(rf"\*\*{re.escape(label)}[^*]*:\*\* (.+)", META).group(1).strip()


urls = dict(re.findall(r"^- (Support|Privacy Policy|Marketing) URL: (\S+)", META, re.M))

api("PATCH", f"/v1/apps/{APP}", {"data": {"type": "apps", "id": APP, "attributes": {
    "contentRightsDeclaration": "DOES_NOT_USE_THIRD_PARTY_CONTENT"}}})
print("app: content rights declaration set")

info = api("GET", f"/v1/apps/{APP}/appInfos")["data"][0]
loc = api("GET", f"/v1/appInfos/{info['id']}/appInfoLocalizations")["data"][0]
api("PATCH", f"/v1/appInfoLocalizations/{loc['id']}", {"data": {"type": "appInfoLocalizations", "id": loc["id"], "attributes": {
    "subtitle": field("Subtitle"), "privacyPolicyUrl": urls["Privacy Policy"]}}})
api("PATCH", f"/v1/appInfos/{info['id']}", {"data": {"type": "appInfos", "id": info["id"], "relationships": {
    "primaryCategory": {"data": {"type": "appCategories", "id": "UTILITIES"}},
    "secondaryCategory": {"data": {"type": "appCategories", "id": "PRODUCTIVITY"}}}}})
print("app info: subtitle, privacy policy, categories")

# Age rating: nothing applies (4+).
bools = ["advertising", "gambling", "healthOrWellnessTopics", "lootBox", "messagingAndChat", "parentalControls",
         "ageAssurance", "socialMedia", "unrestrictedWebAccess", "userGeneratedContent"]
levels = ["alcoholTobaccoOrDrugUseOrReferences", "contests", "gamblingSimulated", "gunsOrOtherWeapons",
          "medicalOrTreatmentInformation", "profanityOrCrudeHumor", "sexualContentGraphicAndNudity", "sexualContentOrNudity",
          "horrorOrFearThemes", "matureOrSuggestiveThemes", "violenceCartoonOrFantasy",
          "violenceRealisticProlongedGraphicOrSadistic", "violenceRealistic"]
age = api("GET", f"/v1/appInfos/{info['id']}/ageRatingDeclaration")["data"]
api("PATCH", f"/v1/ageRatingDeclarations/{age['id']}", {"data": {"type": "ageRatingDeclarations", "id": age["id"],
    "attributes": {**{k: False for k in bools}, **{k: "NONE" for k in levels}}}})
print("age rating: none of the categories apply")

versions = [v for v in api("GET", f"/v1/apps/{APP}/appStoreVersions")["data"]
            if v["attributes"]["appStoreState"] == "PREPARE_FOR_SUBMISSION"]
for version in versions:
    platform = version["attributes"]["platform"]
    api("PATCH", f"/v1/appStoreVersions/{version['id']}", {"data": {"type": "appStoreVersions", "id": version["id"],
        "attributes": {"copyright": "2026 Convexio GmbH"}}})
    vloc = next(l for l in api("GET", f"/v1/appStoreVersions/{version['id']}/appStoreVersionLocalizations")["data"]
                if l["attributes"]["locale"] == "en-US")
    api("PATCH", f"/v1/appStoreVersionLocalizations/{vloc['id']}", {"data": {"type": "appStoreVersionLocalizations", "id": vloc["id"],
        "attributes": {"description": section("Description"), "keywords": section("Keywords (100)"),
                       "promotionalText": section("Promotional text (170)"), "supportUrl": urls["Support"],
                       "marketingUrl": urls["Marketing"]}}})
    print(f"{platform} {version['attributes']['versionString']}: description, keywords, promo text, URLs, copyright")

    builds = api("GET", "/v1/builds", params={
        "filter[app]": APP,
        "filter[preReleaseVersion.platform]": platform,
        "filter[processingState]": "VALID",
        "sort": "-uploadedDate",
        "limit": "1",
    })["data"]
    if builds:
        build = builds[0]
        api("PATCH", f"/v1/appStoreVersions/{version['id']}/relationships/build", {"data": {"type": "builds", "id": build["id"]}})
        print(f"{platform}: build {build['attributes']['version']} ({build['id']}) attached")
    else:
        print(f"{platform}: no VALID build found yet")
