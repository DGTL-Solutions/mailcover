# Gemeinsam für die Fakes. $FIX hat je Tag eine Zeile "tag objekt merkmal ...".
# Merkmale: signed (vom Owner signiert), assets (Release-Dateien da), sigstore (Bundle gültig),
# badhash (SHA256SUMS passt nicht zum Build), fetchfail (git fetch schlägt fehl).
has() { awk -v t="$1" -v f="$2" '$1==t{for(i=3;i<=NF;i++) if($i==f) found=1} END{exit !found}' "$FIX"; }
