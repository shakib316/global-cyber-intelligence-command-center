#!/usr/bin/env python3
"""Build and deliver a compact notification from the canonical latest GCI snapshot."""
import json, os, urllib.request
from pathlib import Path

root=Path(__file__).resolve().parents[1]
pointer=json.loads((root/"intel/latest.json").read_text(encoding="utf-8"))
snapshot=root/"intel"/pointer["snapshot"]
data=json.loads(snapshot.read_text(encoding="utf-8"))
date=pointer["date_ist"]
kev=[x for x in data.get("cisa_kev_added_last_7_days",[]) if x.get("dateAdded")==date]
items=data.get("items",[])
business=data.get("business_items",[])
summary=f"{len(items)} threat/advisory records reviewed; {len(kev)} new CISA KEV addition(s); {len(business)} cybersecurity business developments."
if kev:
    names="; ".join(f"{x.get('cveID','CVE')} — {x.get('vendorProject','vendor unknown')} {x.get('product','')}" for x in kev[:3])
    summary += " New KEV: "+names
payload={
    "event_id":f"gci-daily-{date}",
    "date_ist":date,
    "title":f"GCI Daily Intelligence — {date}",
    "summary":summary[:900],
    "dashboard_url":"https://shakib316.github.io/global-cyber-intelligence-command-center/",
    "kev_count":len(kev),
    "new_kev":[{"cve":x.get("cveID",""),"title":x.get("vulnerabilityName","")[:180],"due":x.get("dueDate","")} for x in kev[:15]]
}
url=os.environ.get("GCI_NOTIFY_URL","").strip()
token=os.environ.get("GCI_NOTIFY_TOKEN","").strip()
if not url or not token:
    print("GCI notifications are not configured; skipping delivery without failing collection.")
    raise SystemExit(0)
request=urllib.request.Request(url,data=json.dumps(payload).encode(),headers={"Authorization":f"Bearer {token}","Content-Type":"application/json"},method="POST")
try:
    with urllib.request.urlopen(request,timeout=20) as response:
        result=json.loads(response.read().decode())
        print(json.dumps(result,indent=2))
except Exception as exc:
    print(f"::error::GCI notification gateway delivery failed: {exc}")
    raise
