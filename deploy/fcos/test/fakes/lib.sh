# Shared by the fakes. $FIX has one line per tag: "tag object feature ...".
# Features: signed (signed by the owner), assets (release files there), sigstore (bundle valid),
# badhash (SHA256SUMS does not match the build), fetchfail (git fetch fails).
has() { awk -v t="$1" -v f="$2" '$1==t{for(i=3;i<=NF;i++) if($i==f) found=1} END{exit !found}' "$FIX"; }
