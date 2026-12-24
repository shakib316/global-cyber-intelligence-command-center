# GCI notification gateway

This service delivers GCI collection summaries to WhatsApp Cloud API and Android-compatible browser Web Push. It is intentionally separate from the public GitHub Pages site; credentials and registered push endpoints stay on the Ubuntu host.

## Requirements

- Ubuntu 22.04 server with Docker Compose.
- A DNS name (for example `notify.your-domain.example`) whose A record points to the server's public IP. Caddy obtains and renews HTTPS certificates automatically. Do not expose the API over plain HTTP to browsers.
- Meta WhatsApp Business Platform / Cloud API, a registered sender, a permanent access token, recipient opt-in, and an approved outbound message template.
- Web Push VAPID key pair and a device pairing code.

## Server setup

1. Copy this directory to the server, then run `cp .env.example .env`.
2. Generate secrets on the server:
   - `openssl rand -hex 32` for `GCI_NOTIFY_TOKEN`.
   - `openssl rand -hex 24` for `GCI_DEVICE_PAIRING_CODE`.
   - Run `python notifications/generate_vapid.py` from this directory (install `cryptography` if needed). Copy the printed `VAPID_PUBLIC_KEY` into `.env`. The private key is written to `vapid_private.pem` and mounted read-only at `/run/secrets/vapid_private.pem`; never commit or share it.
3. Set `GCI_NOTIFY_DOMAIN`, point DNS to the server, and set WhatsApp Cloud API values. `WHATSAPP_TO` must be in international digits-only format.
4. Create and get approval for a WhatsApp template named by `WHATSAPP_TEMPLATE_NAME`, with language `en_US` and exactly three body placeholders: report date, short summary, dashboard URL. The gateway sends template messages because business-initiated WhatsApp messages outside the customer-service window require approved templates. Obtain the recipient's explicit opt-in before messaging.
5. Start with `docker compose up -d --build`; check `https://YOUR_DOMAIN/health`.
6. Add GitHub repository Actions secrets:
   - `GCI_NOTIFY_URL`: `https://YOUR_DOMAIN/api/v1/notify`
   - `GCI_NOTIFY_TOKEN`: same value as server `GCI_NOTIFY_TOKEN`.

## Android push registration

Open the GCI dashboard in Chrome on Android. Select **Enable phone notifications**, grant notification permission, and enter `GCI_DEVICE_PAIRING_CODE` from the server's `.env`. The dashboard registers a browser PushSubscription with this gateway. Chrome Android supports standards-based Web Push; install the dashboard to the home screen if desired. Keep the device subscription private.

To disable push, use the dashboard's **Disable phone notifications** control or revoke the site's notification permission in Android Chrome settings.

## Delivery behaviour

- The daily workflow sends one event after successful collection and Pages deployment.
- The gateway independently attempts WhatsApp and Web Push delivery.
- An event/channel pair is idempotent; retrying the same event will not send duplicate successful deliveries.
- Expired Web Push endpoints (HTTP 404/410) are removed.
- If no device is registered or a channel is not configured, the API reports that state; it does not claim delivery.
- This first implementation sends the daily briefing summary and counts of new KEV additions in the snapshot. Immediate per-CVE alerts, richer severity thresholds, and quiet-hour preferences are follow-on work.

## Security notes

- Never commit `.env`, VAPID private keys, WhatsApp tokens, pairing codes, or subscription JSON.
- The device pairing code is required to register/unregister subscriptions. Rotate it if exposed.
- Only the authenticated GitHub Actions webhook can trigger outbound messages.
- CORS is restricted to the GitHub Pages origin; CORS is not an authentication mechanism.
- WhatsApp template approval and recipient opt-in are Meta requirements; do not message a recipient who has not opted in.
