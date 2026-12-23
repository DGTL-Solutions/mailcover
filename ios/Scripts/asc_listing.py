#!/usr/bin/env python3
"""Fills in the App Store page from AppStore/listing.json and AppStore/screenshots/<locale>/<iphone|ipad>/*.png:
names, texts, categories, age rating, review notes, price (free), availability everywhere except
mainland China. It overwrites what is there, so it can run again. Nothing is sent to App Review.
    python3 Scripts/asc_listing.py [--screenshots] [--build BUILD_NUMBER]
The review contact (a person's name, phone, email) is not in the repository: set CONTACT_FROM_APP=<app id> to take
the one of another app in the same account. App Privacy can only be answered on the website."""
import glob, hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asc_api import call, configure, find, pages, upload  # noqa: E402

env = dict(line.strip().split("=", 1) for line in open(os.path.expanduser("~/.appstoreconnect/asc.env")) if "=" in line)
env = {k: v.strip('"') for k, v in env.items()}
configure(env["ASC_KEY_ID"], env["ASC_ISSUER_ID"], os.path.expanduser(f"~/.appstoreconnect/private_keys/AuthKey_{env['ASC_KEY_ID']}.p8"))
HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "AppStore")
LISTING = json.load(open(os.path.join(HERE, "listing.json")))
BUNDLE_ID = os.environ.get("BUNDLE_ID", "de.mailcover.app")
V2 = "https://api.appstoreconnect.apple.com/v2"
DISPLAY = {"iphone": "APP_IPHONE_67", "ipad": "APP_IPAD_PRO_3GEN_129"}


def one(kind, identifier):
    return {"data": {"type": kind, "id": identifier}}


def patch(kind, identifier, attributes=None, relationships=None):
    data = {"type": kind, "id": identifier}
    if attributes:
        data["attributes"] = attributes
    if relationships:
        data["relationships"] = relationships
    call("PATCH", f"/{kind}/{identifier}", {"data": data})


def localize(kind, parent_kind, parent, field, wanted):
    """One localization per locale; returns {locale: id}."""
    have = {x["attributes"]["locale"]: x["id"] for x in call("GET", f"/{parent_kind}/{parent}/{kind}")["data"]}
    for locale, attributes in wanted.items():
        if locale in have:
            patch(kind, have[locale], attributes)
        else:
            have[locale] = call("POST", f"/{kind}", {"data": {"type": kind, "attributes": {"locale": locale, **attributes},
                                "relationships": {field: one(parent_kind, parent)}}})["data"]["id"]
    return have


app = call("GET", f"/apps?filter[bundleId]={BUNDLE_ID}")["data"][0]["id"]
version = next(v for v in call("GET", f"/apps/{app}/appStoreVersions")["data"]
               if v["attributes"]["appVersionState"] in ("PREPARE_FOR_SUBMISSION", "DEVELOPER_REJECTED", "REJECTED", "METADATA_REJECTED"))["id"]
info = next(i for i in call("GET", f"/apps/{app}/appInfos")["data"] if i["attributes"]["state"] != "READY_FOR_DISTRIBUTION")["id"]

patch("apps", app, {"contentRightsDeclaration": "DOES_NOT_USE_THIRD_PARTY_CONTENT"})
# Released by hand after approval
patch("appStoreVersions", version, {"copyright": LISTING["copyright"], "releaseType": "MANUAL"})
patch("appInfos", info, relationships={c: one("appCategories", LISTING[c]) for c in ("primaryCategory", "secondaryCategory")})

fields = lambda *names: {locale: {n: t[n] for n in names} for locale, t in LISTING["locales"].items()}  # noqa: E731
localize("appInfoLocalizations", "appInfos", info, "appInfo", fields("name", "subtitle", "privacyPolicyUrl"))
texts = localize("appStoreVersionLocalizations", "appStoreVersions", version, "appStoreVersion",
                 fields("description", "keywords", "promotionalText", "supportUrl", "marketingUrl"))
print("texts:", ", ".join(LISTING["locales"]))

yes_no = ("advertising", "ageAssurance", "gambling", "healthOrWellnessTopics", "lootBox", "messagingAndChat", "parentalControls",
          "socialMedia", "unrestrictedWebAccess", "userGeneratedContent")
graded = ("alcoholTobaccoOrDrugUseOrReferences", "contests", "gamblingSimulated", "gunsOrOtherWeapons", "medicalOrTreatmentInformation",
          "profanityOrCrudeHumor", "sexualContentGraphicAndNudity", "sexualContentOrNudity", "horrorOrFearThemes",
          "matureOrSuggestiveThemes", "violenceCartoonOrFantasy", "violenceRealisticProlongedGraphicOrSadistic", "violenceRealistic")
rating = find(f"/appInfos/{info}/ageRatingDeclaration")
known = rating["attributes"]
patch("ageRatingDeclarations", rating["id"], {**{k: False for k in yes_no if k in known}, **{k: "NONE" for k in graded if k in known}})
print("age rating: nothing to declare")

detail = {"notes": LISTING["reviewNotes"], "demoAccountRequired": False}
if source := os.environ.get("CONTACT_FROM_APP"):
    for v in call("GET", f"/apps/{source}/appStoreVersions?limit=5")["data"]:
        contact = (find(f"/appStoreVersions/{v['id']}/appStoreReviewDetail") or {}).get("attributes", {})
        names = ("contactFirstName", "contactLastName", "contactPhone", "contactEmail")
        if all(contact.get(n) for n in names):
            detail.update({n: contact[n] for n in names})
            break
review = find(f"/appStoreVersions/{version}/appStoreReviewDetail")
if review:
    patch("appStoreReviewDetails", review["id"], detail)
else:
    call("POST", "/appStoreReviewDetails", {"data": {"type": "appStoreReviewDetails", "attributes": detail,
         "relationships": {"appStoreVersion": one("appStoreVersions", version)}}})
print("review notes: set, contact:", "set" if "contactEmail" in detail else "unchanged")

if not find(f"{'/apps/' + app}/appAvailabilityV2"):
    # Mainland China wants an ICP filing and two compliance forms, and blocks the whole submission without them.
    territories = [t["id"] for t in pages("/territories?limit=200")[0]]
    call("POST", f"{V2}/appAvailabilities", {"data": {"type": "appAvailabilities", "attributes": {"availableInNewTerritories": True},
         "relationships": {"app": one("apps", app), "territoryAvailabilities": {"data": [
             {"type": "territoryAvailabilities", "id": "${" + t + "}"} for t in territories]}}},
         "included": [{"type": "territoryAvailabilities", "id": "${" + t + "}", "attributes": {"available": t != "CHN"},
                       "relationships": {"territory": one("territories", t)}} for t in territories]})
    print("availability:", len(territories) - 1, "countries")

if not pages(f"/appPriceSchedules/{app}/manualPrices?limit=1")[0]:
    free = next(p for p in pages(f"/apps/{app}/appPricePoints?filter[territory]=DEU&limit=200")[0]
                if float(p["attributes"]["customerPrice"]) == 0)
    call("POST", "/appPriceSchedules", {"data": {"type": "appPriceSchedules", "relationships": {
             "app": one("apps", app), "baseTerritory": one("territories", "DEU"),
             "manualPrices": {"data": [{"type": "appPrices", "id": "${price}"}]}}},
         "included": [{"type": "appPrices", "id": "${price}", "attributes": {"startDate": None},
                       "relationships": {"appPricePoint": one("appPricePoints", free["id"])}}]})
    print("price: free")

if "--screenshots" in sys.argv:
    for locale, identifier in texts.items():
        for device, display in DISPLAY.items():
            files = sorted(glob.glob(os.path.join(HERE, "screenshots", locale, device, "*.png")))
            if not files:
                continue
            for old in call("GET", f"/appStoreVersionLocalizations/{identifier}/appScreenshotSets")["data"]:
                if old["attributes"]["screenshotDisplayType"] == display:
                    call("DELETE", f"/appScreenshotSets/{old['id']}")
            shots = call("POST", "/appScreenshotSets", {"data": {"type": "appScreenshotSets", "attributes": {"screenshotDisplayType": display},
                         "relationships": {"appStoreVersionLocalization": one("appStoreVersionLocalizations", identifier)}}})["data"]["id"]
            for path in files:
                data = open(path, "rb").read()
                shot = call("POST", "/appScreenshots", {"data": {"type": "appScreenshots",
                            "attributes": {"fileName": os.path.basename(path), "fileSize": len(data)},
                            "relationships": {"appScreenshotSet": one("appScreenshotSets", shots)}}})["data"]
                upload(shot["attributes"]["uploadOperations"], data)
                patch("appScreenshots", shot["id"], {"uploaded": True, "sourceFileChecksum": hashlib.md5(data).hexdigest()})
            print("screenshots:", locale, device, len(files))

if "--build" in sys.argv:
    number = sys.argv[sys.argv.index("--build") + 1]
    build = call("GET", f"/builds?filter[app]={app}&filter[version]={number}")["data"][0]
    if build["attributes"]["processingState"] != "VALID":
        sys.exit(f"build {number} is {build['attributes']['processingState']}")
    patch("appStoreVersions", version, relationships={"build": one("builds", build["id"])})
    print("build:", number)
