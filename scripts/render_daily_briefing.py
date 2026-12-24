#!/usr/bin/env python3
"""Canonical daily briefing renderer; source-health detail stays in the JSON snapshot."""
import datetime as dt, json, re, sys
from pathlib import Path
IST=dt.timezone(dt.timedelta(hours=5,minutes=30))
SECTIONS=("## Executive assessment","## 1) YESTERDAY'S THREATS","## 2) TODAY'S THREATS","## 3) CYBERSECURITY BUSINESS & INDUSTRY NEWS","## 4) ACTION CHECKLIST","## 5) QUIET-DAY / VERIFICATION NOTE")
HEADER="| Threat/name | Short description | CVE(s) | Affected products/versions | Urgency/verified exploit or KEV status | How to detect (telemetry/fields/behaviour) | How to fix (patch/workaround/containment) | Sigma rule reference | Source links/confidence |"
def c(v,n=800):
 s=re.sub(r"\s+"," ",str(v or "")).strip();return s[:n]+("…" if len(s)>n else "")
def dateof(x):
 try:
  d=dt.datetime.fromisoformat(str(x.get("published") or "").replace("Z","+00:00"))
  if d.tzinfo is None:d=d.replace(tzinfo=dt.timezone.utc)
  return d.astimezone(IST).date()
 except (ValueError,TypeError):return None
def source(x):
 u=str(x.get("url") or "");return f"[{c(x.get('source') or 'Source',60)}]({u})" if u.startswith("https://") else "Unavailable"
def priority(x,kev):
 if set(x.get("cves") or []) & kev:return "CISA KEV-listed; verify asset exposure and remediation deadline."
 if x.get("priority")=="critical":return "Critical-source advisory; confirm severity/exploitation with vendor."
 if re.search(r"actively exploited|exploited in the wild|zero.day|ransomware",str(x),re.I):return "Reported exploitation; verify affected versions and scope."
 return "Review priority; no exploitation claim inferred."
def detect(x):
 t=(str(x.get("details") or "")+" "+str(x.get("summary") or "")).lower();h=[]
 if any(k in t for k in ("login","authentication","credential","sso","token")):h.append("Identity logs: sign-ins, sessions/tokens, privilege changes and unusual source IPs.")
 if any(k in t for k in ("remote code execution","command injection","http","web request")):h.append("WAF/proxy and endpoint logs: unusual requests, service child-process launches and outbound connections.")
 if any(k in t for k in ("cloud","aws","azure","storage","iam")):h.append("Cloud audit: unexpected API calls, role changes, secret reads and unfamiliar principals.")
 if any(k in t for k in ("malware","rat","trojan","ransomware")):h.append("EDR: suspicious process trees, persistence, unsigned binaries and command-and-control traffic.")
 return " ".join(h) or "Use affected-product audit logs and endpoint/network telemetry; hunt for the documented exploit behaviour."
def fix(x):return c(x.get("remediation_guidance") or x.get("remediation_status") or "Check the linked vendor advisory for fixed versions/workarounds. Restrict exposure, preserve logs and assess for compromise; do not assume a patch.",750)
def table(x,kev):
 vals=[c(x.get("title") or "Untitled").replace("|",r"\|"),c(x.get("summary") or x.get("details") or "No summary").replace("|",r"\|"),", ".join(x.get("cves") or []) or "Not stated",c(x.get("affected_products") or "See vendor advisory; versions not confirmed."),priority(x,kev),detect(x),fix(x),"No directly matched Sigma rule; review the categorized library and map telemetry before use.",source(x)]
 return "| "+" | ".join(v.replace("|",r"\|") for v in vals)+" |"
def render(d,path):
 day=dt.date.fromisoformat(d["date_ist"]);yday=day-dt.timedelta(days=1);stamp=d.get("retrieved_at_ist","timestamp unavailable")
 items=d.get("items") or [];kev=d.get("cisa_kev_catalog") or [];recent=d.get("cisa_kev_added_last_7_days") or [];kev_ids={v.get("cveID") for v in kev}
 y=[x for x in items if dateof(x)==yday][:30];today=[x for x in items if dateof(x)==day][:35];undated=sum(dateof(x) is None for x in items);biz=(d.get("business_items") or [])[:20]
 L=[f"# Global Cyber Threat Radar — {day.strftime('%d %B %Y')}","",f"**Prepared:** {stamp}",f"**Coverage:** {yday.isoformat()}–{day.isoformat()}, with active CISA KEV carry-forwards from the prior 7 days","**Analyst focus:** SIEM/SOAR, Google SecOps, Splunk, Microsoft Sentinel, cloud, identity, detection engineering and incident response","","## Executive assessment",""]
 if recent:L.append(f"**Overall posture: HIGH ATTENTION.** {len(recent)} CISA KEV additions were collected in the last seven days. Prioritise asset matching, vendor remediation and overdue/near-term deadlines.")
 elif items:L.append(f"**Overall posture: REVIEW REQUIRED.** {len(items)} threat/advisory/research items were retrieved. Prioritise critical advisories, verified exploitation and exposed assets; a CVE listing alone is not proof of exploitation.")
 else:L.append("**Overall posture: NO VERIFIED NEW SIGNAL.** This is not proof of a quiet threat environment; review feed health and carry-forwards.")
 L += ["",f"**Collection status:** {d.get('successful_sources',0)}/{d.get('total_sources',0)} sources healthy; {len(items)} threat items; {len(kev)} CISA KEV records; {len(recent)} KEV additions in seven days. Automated collection is not independent human verification.","","## 1) YESTERDAY'S THREATS","",f"Items with source publication date {yday.isoformat()} (IST); publication date is not assumed to be incident date.","",HEADER,"|---|---|---|---|---|---|---|---|---|"]
 if y:L.extend(table(x,kev_ids) for x in y)
 else:L.append("| No dated items identified | No collected item had a verified publication date matching yesterday. | — | — | Check source health and undated items. | Review primary advisories. | No remediation inferred. | No direct Sigma rule match. | — |")
 L += ["","## 2) TODAY'S THREATS",""]
 if today:
  for i,x in enumerate(today,1):
   L += [f"### 2.{i} {c(x.get('title') or 'Untitled',180)}","",f"- **Date/status:** Published {dateof(x)} (IST date); source: {c(x.get('source'))}.",f"- **Impact / technical details:** {c(x.get('details') or x.get('summary'),1500)}",f"- **CVE(s):** {', '.join(x.get('cves') or []) or 'None identified in retrieved evidence.'}",f"- **Affected products/versions:** {c(x.get('affected_products') or 'See vendor advisory; versions not confirmed.')}",f"- **Priority / exploitation:** {priority(x,kev_ids)}",f"- **Detection:** {detect(x)}", "- **Sigma rule:** No direct rule match assigned automatically; review the use-case library and confirm telemetry/field mapping.",f"- **Remediation:** {fix(x)}",f"- **Source:** {source(x)}",""]
 else:L += ["No items with a verified publication date of today were identified. Review carry-forwards and source health; absence of dated items is not proof of no threats.",""]
 L += ["### 2.1 CISA KEV carry-forward — remediation deadlines and active exploitation",""]
 if recent:
  for v in recent[:25]:L += [f"- **{v.get('cveID')} — {c(v.get('vulnerabilityName'),160)}** | {c(v.get('vendorProject'))} / {c(v.get('product'))} | added {v.get('dateAdded')} | due {v.get('dueDate','not stated')}. [CISA/vendor evidence]({v.get('notes') or 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'})",f"  - **Action:** {c(v.get('requiredAction') or 'Verify fixed release in vendor advisory and remediate affected assets.')}", "  - **Fix verification:** Confirm the product-specific patch/workaround with the vendor; CISA catalogue action is not itself a patch."]
 else:L.append("- No KEV additions were returned in the seven-day window; the complete catalogue remains in the snapshot.")
 L += ["","### 2.2 Sigma detection rules — portable YAML",""]
 sigma_root=Path(__file__).resolve().parents[1]/"detection-queries"/"sigma"
 generated=[
     sigma_root/"network"/"generated"/f"candidate_network_iocs_{day.isoformat()}.yml",
     sigma_root/"endpoint"/"generated"/f"candidate_file_hashes_{day.isoformat()}.yml"
 ]
 found=[]
 for rule_path in generated:
  if rule_path.is_file():
   rule_text=rule_path.read_text(encoding="utf-8").strip()
   title=next((line.split(":",1)[1].strip() for line in rule_text.splitlines() if line.startswith("title:")),rule_path.stem)
   found.append((title,rule_text))
 if found:
  for title,rule_text in found:
   L += [f"#### {c(title,180)}","",
         "**Maturity:** Draft — extracted IOC candidates; verify against original source and local telemetry.",
         "**Format:** Sigma YAML; backend conversion and tenant testing have not been performed.",
         "",
         chr(96)*3+"yaml",
         rule_text,
         chr(96)*3,
         ""]
 else:
  L.append("No candidate IOC set justified an automatically generated Sigma rule today. This is not a reason to create a placeholder rule; review the curated Sigma library for applicable behaviour-based detections.")
 L += ["","## 3) CYBERSECURITY BUSINESS & INDUSTRY NEWS","",f"**Collection timestamp:** {stamp}. **Window:** 7 days. Reported leads require primary-source verification.",""]
 if biz:
  for x in biz:L += [f"### {c(x.get('title') or 'Untitled',180)}","",f"- **Category / status:** {c(x.get('category'))} / {c(x.get('deal_status'))}. **Publisher:** {c(x.get('publisher'))}.",f"- **What happened:** {c(x.get('details') or x.get('summary'),900)}","- **Why it matters:** Assess vendor, product and security-operations implications only where supported.","- **Verification:** Confirm material claims against company announcements, regulatory filings or official notices.",f"- **Sources:** [Original report]({x.get('url')})",""]
 else:L.append("No business items collected in the seven-day window. Check business-feed health.")
 L += ["## 4) ACTION CHECKLIST","","### Immediate — today",""]
 if recent:
  for v in recent[:10]:L.append(f"- [ ] Check asset inventory for **{v.get('cveID')}** ({c(v.get('vendorProject'))} / {c(v.get('product'))}); verify fixed version and due date {v.get('dueDate','not stated')}.")
 else:L.append("- [ ] Review critical vendor advisories and internet-facing assets; confirm applicability.")
 L += ["- [ ] Validate affected versions against primary vendor advisories.","- [ ] Hunt documented exploit behaviour in identity, endpoint, network, cloud and application telemetry.","- [ ] Preserve logs and investigate signs of compromise where exploitation is reported.","","### This week","","- [ ] Map KEV/advisories to asset inventory, internet exposure, business criticality and controls.","- [ ] Confirm required endpoint, identity, network, cloud and application telemetry is ingested; map Sigma fields to actual tenant schemas during backend conversion.","- [ ] Review material vendor/business developments with procurement and security architecture.","","## 5) QUIET-DAY / VERIFICATION NOTE","",f"- **Freshness:** {stamp}; threat window {d.get('window_hours',72)} hours; business window {d.get('business_window_hours',168)} hours.",f"- **Source health:** {d.get('successful_sources',0)}/{d.get('total_sources',0)} successful. Failed feeds: {', '.join(x.get('source','unknown') for x in d.get('source_health',[]) if x.get('status')!='success') or 'None reported'}.",f"- **Undated records:** {undated} threat items lacked usable publication timestamps; they are not assigned to yesterday/today without evidence.","- **IOC handling:** Candidates must be checked against original reports and local telemetry before blocking.","- **Fix / remediation:** Each threat item carries remediation guidance or an explicit instruction to verify the vendor fix.","- **Business background / implications:** Business items carry source context and a verification note.","- **Sigma status:** Rules remain Draft unless explicit schema, Sigma parser, backend conversion and lab-test evidence is recorded. No tenant execution or deployment is implied.","- **Attribution:** No actor attribution unless explicitly supported by source evidence.","- **Limitations:** Public feeds are not exhaustive; a successful request does not prove all advisories were returned or independently verified.","",f"Raw evidence: [JSON snapshot](../../../snapshots/{day.year}/{day.month:02d}/{day.day:02d}.json).","","---","","**Publication validation:** All five numbered briefing sections, the nine-column yesterday table, today's threat details, business news, action checklist and verification note are mandatory. Source-health telemetry belongs in the JSON snapshot/dashboard and must not replace the briefing."]
 p=Path(path);p.parent.mkdir(parents=True,exist_ok=True);p.write_text("\n".join(L)+"\n",encoding="utf-8")
def main():
 if len(sys.argv)!=3:raise SystemExit("Usage: render_daily_briefing.py SNAPSHOT REPORT")
 snap,path=map(Path,sys.argv[1:]);render(json.loads(snap.read_text(encoding="utf-8")),path);out=path.read_text(encoding="utf-8")
 missing=[x for x in SECTIONS if x not in out]
 if missing or HEADER not in out:raise SystemExit("Baseline report structure failed: "+", ".join(missing or ["missing table"]))
 print(f"Rendered canonical daily briefing: {path} ({len(out)} characters)")
if __name__=="__main__":raise SystemExit(main())

# The daily workflow also watches this file so an explicit renderer update can trigger collection.
