# Secure Email Authentication Gateway (SPF, DKIM, DMARC)

SMTP gateway jo har incoming email ko check karke accept, quarantine ya reject karta hai.

## Run (Python 3.8+)
    pip install -r requirements.txt
    python demo.py     # 4 test emails
    python app.py      # http://127.0.0.1:5000

## Flow
SMTP (port 8025) -> SPF + DKIM -> DMARC alignment and policy -> log -> dashboard

## Files
- `auth.py`: SPF, DKIM sign/verify, DMARC
- `gateway.py`: SMTP server
- `demo.py`: mock DNS and test cases
- `app.py`, `templates/`: dashboard

## Limitations
- Demo DNS records and sender IPs are simulated; no live DNS lookup.
- SPF supports ip4, ip6, a, mx, include, all, redirect (no macros, ptr, exists, CIDR on a/mx).
- DKIM: first signature only, rsa-sha256, relaxed/relaxed.
- Organisational domain detection is approximate. DMARC `pct` and reports are not implemented.
- Quarantine is only marked in the log. No TLS. Local learning project, not for production.
