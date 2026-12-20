#!/usr/bin/env python3
"""Sets up what the app sells in App Store Connect, once the app record exists: two consumable in-app purchases,
20 aliases (4,99 €) and 100 aliases (14,99 €), with names, prices, availability and the review screenshot
(AppStore/iap-review.png, if there). Every step looks first and only creates what is missing, so it can run again.
Nothing is sent to App Review.
    python3 Scripts/asc_purchases.py        reads ~/.appstoreconnect/asc.env (ASC_KEY_ID, ASC_ISSUER_ID)
"""
import hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asc_api import call, configure, find, pages, upload  # noqa: E402

env = dict(line.strip().split("=", 1) for line in open(os.path.expanduser("~/.appstoreconnect/asc.env")) if "=" in line)
env = {k: v.strip('"') for k, v in env.items()}
configure(env["ASC_KEY_ID"], env["ASC_ISSUER_ID"], os.path.expanduser(f"~/.appstoreconnect/private_keys/AuthKey_{env['ASC_KEY_ID']}.p8"))
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "AppStore")
BUNDLE_ID = os.environ.get("BUNDLE_ID", "de.mailcover.app")
V2 = "https://api.appstoreconnect.apple.com/v2"
BASE_TERRITORY = "DEU"
REVIEW_NOTE = ("mailcover makes email aliases that forward to the user's own address. One credit makes one alias. "
               "The purchase adds credits to the account, which is the device's own key; the server checks Apple's "
               "signed transaction. Buy screen: first launch, or Account › Buy aliases.")

# product ID suffix: (reference name, German price, US price, {locale: (name, description)})
PRODUCTS = {
    "credits20": ("20 Aliases", "4.99", "4.99", {"en-US": ("20 Aliases", "Credits for 20 email aliases"),
                                                  "de-DE": ("20 Aliasse", "Guthaben für 20 E-Mail-Aliasse")}),
    "credits100": ("100 Aliases", "14.99", "14.99", {"en-US": ("100 Aliases", "Credits for 100 email aliases"),
                                                      "de-DE": ("100 Aliasse", "Guthaben für 100 E-Mail-Aliasse")}),
}


def ref(kind, identifier):
    return {"data": {"type": kind, "id": identifier}}


def screenshot(identifier):
    path = os.path.join(ROOT, "iap-review.png")
    if not os.path.exists(path) or find(f"{V2}/inAppPurchases/{identifier}/appStoreReviewScreenshot"):
        return
    data = open(path, "rb").read()
    kind = "inAppPurchaseAppStoreReviewScreenshots"
    asset = call("POST", f"/{kind}", {"data": {"type": kind, "attributes": {"fileName": "iap-review.png", "fileSize": len(data)},
                 "relationships": {"inAppPurchaseV2": ref("inAppPurchases", identifier)}}}, fatal=False)
    if not asset:
        return
    upload(asset["data"]["attributes"]["uploadOperations"], data)
    call("PATCH", f"/{kind}/{asset['data']['id']}", {"data": {"type": kind, "id": asset["data"]["id"],
         "attributes": {"uploaded": True, "sourceFileChecksum": hashlib.md5(data).hexdigest()}}}, fatal=False)


app = call("GET", f"/apps?filter[bundleId]={BUNDLE_ID}")["data"][0]["id"]
territories = [t["id"] for t in pages("/territories?limit=200")[0]]
existing = {p["attributes"]["productId"]: p for p in pages(f"/apps/{app}/inAppPurchasesV2?limit=50")[0]}

for suffix, (name, price_de, price_us, texts) in PRODUCTS.items():
    product_id = f"{BUNDLE_ID}.{suffix}"
    print(f"• {product_id}", flush=True)
    purchase = existing.get(product_id) or call("POST", f"{V2}/inAppPurchases", {"data": {"type": "inAppPurchases", "attributes": {
        "name": name, "productId": product_id, "inAppPurchaseType": "CONSUMABLE", "reviewNote": REVIEW_NOTE},
        "relationships": {"app": ref("apps", app)}}})["data"]
    identifier = purchase["id"]
    v2 = f"{V2}/inAppPurchases/{identifier}"
    named = {l["attributes"]["locale"] for l in pages(f"{v2}/inAppPurchaseLocalizations?limit=50")[0]}
    for locale, (title, description) in texts.items():
        if locale not in named:
            call("POST", "/inAppPurchaseLocalizations", {"data": {"type": "inAppPurchaseLocalizations", "attributes": {
                "name": title, "locale": locale, "description": description},
                "relationships": {"inAppPurchaseV2": ref("inAppPurchases", identifier)}}}, fatal=False)
    if not find(f"{v2}/inAppPurchaseAvailability"):
        call("POST", "/inAppPurchaseAvailabilities", {"data": {"type": "inAppPurchaseAvailabilities", "attributes": {"availableInNewTerritories": True},
             "relationships": {"inAppPurchase": ref("inAppPurchases", identifier),
                               "availableTerritories": {"data": [{"type": "territories", "id": t} for t in territories]}}}}, fatal=False)
    if not call("GET", f"/inAppPurchasePriceSchedules/{identifier}/manualPrices?limit=1", fatal=False) or \
            not call("GET", f"/inAppPurchasePriceSchedules/{identifier}/manualPrices?limit=1")["data"]:
        manual = []
        for territory, price in {BASE_TERRITORY: price_de, "USA": price_us}.items():
            points, _ = pages(f"{v2}/pricePoints?filter[territory]={territory}&limit=200")
            manual.append(next(p for p in points if float(p["attributes"]["customerPrice"]) == float(price))["id"])
        call("POST", "/inAppPurchasePriceSchedules", {"data": {"type": "inAppPurchasePriceSchedules", "relationships": {
            "inAppPurchase": ref("inAppPurchases", identifier), "baseTerritory": ref("territories", BASE_TERRITORY),
            "manualPrices": {"data": [{"type": "inAppPurchasePrices", "id": f"${{p{i}}}"} for i in range(len(manual))]}}},
            "included": [{"type": "inAppPurchasePrices", "id": f"${{p{i}}}", "attributes": {"startDate": None},
                          "relationships": {"inAppPurchaseV2": ref("inAppPurchases", identifier),
                                            "inAppPurchasePricePoint": ref("inAppPurchasePricePoints", point)}}
                         for i, point in enumerate(manual)]})
    screenshot(identifier)
    print(f"  state: {call('GET', v2)['data']['attributes']['state']}")
