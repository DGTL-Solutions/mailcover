#!/usr/bin/env python3
"""After an upload with release-appstore.sh: waits until Apple has processed the build, then makes sure the internal
TestFlight group "Internal" exists (it gets every build) and holds the named team members as testers.
    python3 Scripts/testflight.py <build number> [last name …]   reads ~/.appstoreconnect/asc.env"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import asc_api as a  # noqa: E402

env = dict(line.strip().split("=", 1) for line in open(os.path.expanduser("~/.appstoreconnect/asc.env")) if "=" in line)
env = {k: v.strip('"') for k, v in env.items()}
a.configure(env["ASC_KEY_ID"], env["ASC_ISSUER_ID"], os.path.expanduser(f"~/.appstoreconnect/private_keys/AuthKey_{env['ASC_KEY_ID']}.p8"))
BUNDLE_ID = os.environ.get("BUNDLE_ID", "de.mailcover.app")
build_number, names = sys.argv[1], set(sys.argv[2:])
log = lambda m: print(time.strftime("%H:%M:%S"), m, flush=True)

app = a.call("GET", f"/apps?filter[bundleId]={BUNDLE_ID}")["data"][0]["id"]
build = None
for _ in range(60):
    items = (a.call("GET", f"/builds?filter[app]={app}&filter[version]={build_number}", fatal=False) or {}).get("data", [])
    state = items[0]["attributes"].get("processingState") if items else "not there yet"
    if state == "VALID":
        build = items[0]["id"]
        break
    log(f"processing: {state}")
    time.sleep(60)
if not build:
    sys.exit("The build was not processed within an hour.")
log(f"build {build_number} processed")

groups = (a.call("GET", f"/apps/{app}/betaGroups", fatal=False) or {}).get("data", [])
group = next((g["id"] for g in groups if g["attributes"].get("isInternalGroup")), None)
if not group:
    group = a.call("POST", "/betaGroups", {"data": {"type": "betaGroups", "attributes": {
        "name": "Internal", "isInternalGroup": True, "hasAccessToAllBuilds": True},
        "relationships": {"app": {"data": {"type": "apps", "id": app}}}}})["data"]["id"]
for u in (a.call("GET", "/users?limit=200", fatal=False) or {}).get("data", []):
    attrs = u["attributes"]
    if attrs.get("lastName") not in names:
        continue
    r = a.call("POST", "/betaTesters", {"data": {"type": "betaTesters", "attributes": {
        "email": attrs["username"], "firstName": attrs.get("firstName") or "", "lastName": attrs.get("lastName") or ""},
        "relationships": {"betaGroups": {"data": [{"type": "betaGroups", "id": group}]}}}}, fatal=False)
    log(f"tester {attrs.get('firstName', '')} {attrs.get('lastName', '')}: {'added' if r else 'already there'}")
in_group = [x["id"] for x in (a.call("GET", f"/betaGroups/{group}/builds?limit=50", fatal=False) or {}).get("data", [])]
log("ready in TestFlight" if build in in_group else "processed, but not in the internal group yet: check App Store Connect › TestFlight")
