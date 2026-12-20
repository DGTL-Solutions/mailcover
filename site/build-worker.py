#!/usr/bin/env python3
"""Builds a Cloudflare Worker (one module, no dependencies) from index.html, impressum.html, datenschutz.html, agb.html
and the signed Apple Shortcuts in dl/ (made by deploy/ios/build.py --sign).

    python3 site/build-worker.py > /tmp/worker.js
"""
import base64, hashlib, json, pathlib, re

here = pathlib.Path(__file__).parent
pages = {"/": (here / "index.html").read_text()}
pages.update({"/" + n: (here / (n + ".html")).read_text() for n in ("impressum", "datenschutz", "agb")})
# Downloads, served as files: path -> base64
files = {"/dl/" + f.name: base64.b64encode(f.read_bytes()).decode() for f in sorted((here / "dl").glob("*.shortcut"))}
# Old paths redirect
moved = {"/privacy": "/datenschutz", "/imprint": "/impressum", "/terms": "/agb"}
# Only our own inline scripts are allowed, via their hash in the CSP
hashes = sorted({"'sha256-" + base64.b64encode(hashlib.sha256(m.encode()).digest()).decode() + "'"
                 for html in pages.values() for m in re.findall(r"<script>(.*?)</script>", html, re.S)})
script_src = "script-src " + " ".join(hashes) + "; " if hashes else ""
print("""const PAGES = %s;
const FILES = %s;
const MOVED = %s;
const HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "content-security-policy": "default-src 'none'; %sstyle-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "strict-transport-security": "max-age=31536000",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "permissions-policy": "interest-cohort=()",
  "cache-control": "public, max-age=300",
};
export default {
  async fetch(req) {
    const url = new URL(req.url);
    if (url.protocol !== "https:" || url.hostname !== "mailcover.de") {
      url.protocol = "https:";
      url.hostname = "mailcover.de";
      return Response.redirect(url.toString(), 301);
    }
    if (MOVED[url.pathname]) return Response.redirect("https://mailcover.de" + MOVED[url.pathname], 301);
    if (req.method !== "GET" && req.method !== "HEAD") return new Response(null, { status: 405 });
    const file = FILES[url.pathname];
    if (file !== undefined) {
      const bytes = Uint8Array.from(atob(file), (c) => c.charCodeAt(0));
      return new Response(req.method === "HEAD" ? null : bytes, { headers: {
        "content-type": "application/octet-stream",
        "content-disposition": 'attachment; filename="' + url.pathname.slice(4) + '"',
        "x-content-type-options": "nosniff",
        "strict-transport-security": "max-age=31536000",
        "cache-control": "public, max-age=300",
      } });
    }
    const body = PAGES[url.pathname];
    if (body === undefined) return new Response("Not found", { status: 404, headers: { "content-type": "text/plain" } });
    return new Response(req.method === "HEAD" ? null : body, { headers: HEADERS });
  },
};""" % (json.dumps(pages), json.dumps(files), json.dumps(moved), script_src))
