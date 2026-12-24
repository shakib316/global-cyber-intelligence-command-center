import asyncio
import hmac
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from pywebpush import WebPushException, webpush

DB_PATH = os.getenv("GCI_NOTIFY_DB", "/data/gci-notifications.sqlite3")
API_TOKEN = os.getenv("GCI_NOTIFY_TOKEN", "")
PAIRING_CODE = os.getenv("GCI_DEVICE_PAIRING_CODE", "")
VAPID_PUBLIC_KEY = os.getenv("VAPID_PUBLIC_KEY", "")
VAPID_PRIVATE_KEY = os.getenv("VAPID_PRIVATE_KEY", "")
VAPID_SUBJECT = os.getenv("VAPID_SUBJECT", "mailto:admin@example.com")
CORS_ORIGINS = [x.strip() for x in os.getenv("GCI_CORS_ORIGINS", "https://shakib316.github.io").split(",") if x.strip()]
WA_TOKEN = os.getenv("WHATSAPP_ACCESS_TOKEN", "")
WA_PHONE_ID = os.getenv("WHATSAPP_PHONE_NUMBER_ID", "")
WA_TO = os.getenv("WHATSAPP_TO", "")
WA_TEMPLATE = os.getenv("WHATSAPP_TEMPLATE_NAME", "gci_daily_briefing")
WA_LANGUAGE = os.getenv("WHATSAPP_TEMPLATE_LANGUAGE", "en_US")
WA_GRAPH_VERSION = os.getenv("WHATSAPP_GRAPH_VERSION", "v23.0")

app = FastAPI(title="GCI Notification Gateway", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_credentials=False, allow_methods=["GET", "POST", "DELETE"], allow_headers=["Content-Type", "X-GCI-Pairing-Code", "Authorization"])

class DeviceRegistration(BaseModel):
    pairing_code: str = Field(min_length=12, max_length=256)
    subscription: dict[str, Any]

class NotificationPayload(BaseModel):
    event_id: str = Field(min_length=8, max_length=160)
    date_ist: str
    title: str = Field(max_length=180)
    summary: str = Field(max_length=900)
    dashboard_url: str
    kev_count: int = Field(ge=0, le=10000)
    new_kev: list[dict[str, str]] = Field(default_factory=list, max_length=15)

def db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE IF NOT EXISTS devices (endpoint TEXT PRIMARY KEY, subscription_json TEXT NOT NULL, created_at TEXT NOT NULL, last_seen TEXT NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS deliveries (event_id TEXT NOT NULL, channel TEXT NOT NULL, sent_at TEXT NOT NULL, status TEXT NOT NULL, detail TEXT, PRIMARY KEY(event_id, channel))")
    return con

def already_sent(con, event_id: str, channel: str) -> bool:
    return con.execute("SELECT 1 FROM deliveries WHERE event_id=? AND channel=? AND status='sent'", (event_id, channel)).fetchone() is not None

def record_delivery(con, event_id: str, channel: str, status: str, detail: str = ""):
    con.execute("INSERT INTO deliveries(event_id,channel,sent_at,status,detail) VALUES(?,?,?,?,?) ON CONFLICT(event_id,channel) DO UPDATE SET sent_at=excluded.sent_at,status=excluded.status,detail=excluded.detail", (event_id, channel, datetime.now(timezone.utc).isoformat(), status, detail[:1000]))
    con.commit()

@app.get("/health")
def health():
    return {"status": "ok", "service": "gci-notification-gateway"}

@app.get("/api/v1/config")
def public_config():
    if not VAPID_PUBLIC_KEY:
        raise HTTPException(503, "Phone push is not configured yet")
    return {"vapid_public_key": VAPID_PUBLIC_KEY}

@app.post("/api/v1/devices/register")
def register_device(payload: DeviceRegistration):
    if not PAIRING_CODE or not hmac.compare_digest(payload.pairing_code, PAIRING_CODE):
        raise HTTPException(403, "Invalid device pairing code")
    endpoint = payload.subscription.get("endpoint")
    keys = payload.subscription.get("keys")
    if not isinstance(endpoint, str) or not endpoint.startswith("https://") or not isinstance(keys, dict) or not keys.get("p256dh") or not keys.get("auth"):
        raise HTTPException(400, "Invalid browser push subscription")
    now = datetime.now(timezone.utc).isoformat()
    with closing(db()) as con:
        con.execute("INSERT INTO devices(endpoint,subscription_json,created_at,last_seen) VALUES(?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET subscription_json=excluded.subscription_json,last_seen=excluded.last_seen", (endpoint, json.dumps(payload.subscription), now, now))
        con.commit()
    return {"registered": True}

@app.delete("/api/v1/devices/unregister")
def unregister_device(endpoint: str, x_gci_pairing_code: str = Header(default="")):
    if not PAIRING_CODE or not hmac.compare_digest(x_gci_pairing_code, PAIRING_CODE):
        raise HTTPException(403, "Invalid device pairing code")
    with closing(db()) as con:
        con.execute("DELETE FROM devices WHERE endpoint=?", (endpoint,))
        con.commit()
    return {"unregistered": True}

async def send_whatsapp(payload: NotificationPayload):
    if not all([WA_TOKEN, WA_PHONE_ID, WA_TO]):
        return "not_configured"
    # Configure an approved WhatsApp template with three body placeholders:
    # {{1}} report date, {{2}} short summary, {{3}} dashboard URL.
    body = {
        "messaging_product": "whatsapp", "to": WA_TO, "type": "template",
        "template": {"name": WA_TEMPLATE, "language": {"code": WA_LANGUAGE}, "components": [{"type": "body", "parameters": [
            {"type": "text", "text": payload.date_ist[:80]},
            {"type": "text", "text": payload.summary[:900]},
            {"type": "text", "text": payload.dashboard_url[:900]}
        ]}]}
    }
    async with httpx.AsyncClient(timeout=15) as client:
        response = await client.post(f"https://graph.facebook.com/{WA_GRAPH_VERSION}/{WA_PHONE_ID}/messages", headers={"Authorization": f"Bearer {WA_TOKEN}"}, json=body)
        response.raise_for_status()
        return "sent"

def send_web_push(subscription: dict, payload: NotificationPayload):
    data = {
        "title": payload.title[:100],
        "body": (payload.summary + (f" · {len(payload.new_kev)} new KEV item(s)" if payload.new_kev else ""))[:220],
        "url": payload.dashboard_url
    }
    webpush(subscription_info=subscription, data=json.dumps(data), vapid_private_key=VAPID_PRIVATE_KEY, vapid_claims={"sub": VAPID_SUBJECT}, ttl=3600)

@app.post("/api/v1/notify")
async def notify(payload: NotificationPayload, authorization: str = Header(default="")):
    if not API_TOKEN or not hmac.compare_digest(authorization, f"Bearer {API_TOKEN}"):
        raise HTTPException(401, "Unauthorized")
    results = {}
    with closing(db()) as con:
        if not already_sent(con, payload.event_id, "whatsapp"):
            try:
                result = await send_whatsapp(payload)
                if result == "sent":
                    record_delivery(con, payload.event_id, "whatsapp", "sent")
                results["whatsapp"] = result
            except Exception as exc:
                record_delivery(con, payload.event_id, "whatsapp", "failed", str(exc))
                results["whatsapp"] = "failed"
        else:
            results["whatsapp"] = "already_sent"
        if not already_sent(con, payload.event_id, "webpush"):
            rows = con.execute("SELECT endpoint,subscription_json FROM devices").fetchall()
            delivered = 0
            for endpoint, raw in rows:
                try:
                    await asyncio.to_thread(send_web_push, json.loads(raw), payload)
                    delivered += 1
                except WebPushException as exc:
                    status = getattr(getattr(exc, "response", None), "status_code", None)
                    if status in (404, 410):
                        con.execute("DELETE FROM devices WHERE endpoint=?", (endpoint,))
            if delivered:
                record_delivery(con, payload.event_id, "webpush", "sent", f"{delivered} device(s)")
                results["webpush"] = f"sent_to_{delivered}_device(s)"
            else:
                results["webpush"] = "no_registered_devices"
        else:
            results["webpush"] = "already_sent"
    return {"event_id": payload.event_id, "results": results}
