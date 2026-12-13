"""Sends four test emails through the gateway using mock DNS records."""
import base64, json, os, smtplib, threading
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from auth import sign
from gateway import Gateway, LOG

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public = base64.b64encode(key.public_key().public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo)).decode()

ZONE = {
    ("example.test", "TXT"): ["v=spf1 ip4:192.0.2.10 -all"],
    ("s1._domainkey.example.test", "TXT"): [f"v=DKIM1; k=rsa; p={public}"],
    ("_dmarc.example.test", "TXT"): ["v=DMARC1; p=reject"],
    ("attacker.test", "TXT"): ["v=spf1 ip4:198.51.100.66 -all"],
}


def dns(name, rtype):
    return ZONE.get((name.lower(), rtype), [])


def mail(subject, body="Hello,\r\nYour fee receipt is ready.\r\n"):
    return (f"From: Accounts <admin@example.test>\r\nTo: user@local.test\r\n"
            f"Subject: {subject}\r\n\r\n{body}").encode()


def signed(subject):
    return sign(mail(subject), "example.test", "s1", key)


CASES = [  # name, sender IP, MAIL FROM, message, expected action
    ("Genuine mail", "192.0.2.10", "admin@example.test", signed("Genuine"), "accept"),
    ("Fake IP, unsigned", "203.0.113.5", "admin@example.test", mail("Fake IP"), "reject"),
    ("Body tampered", "203.0.113.5", "admin@example.test",
     signed("Tampered").replace(b"receipt", b"refund"), "reject"),
    ("Spoofed From", "198.51.100.66", "bad@attacker.test", mail("Spoofed"), "reject"),
]

if __name__ == "__main__":
    if os.path.exists(LOG):
        os.remove(LOG)
    with Gateway(dns) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for name, ip, sender, raw, expected in CASES:
            server.simulated_ip = ip
            try:
                with smtplib.SMTP("127.0.0.1", 8025) as smtp:
                    smtp.sendmail(sender, ["user@local.test"], raw)
            except smtplib.SMTPDataError:
                pass  # 550 is expected for rejected mail
            with open(LOG) as f:
                r = json.loads(f.readlines()[-1])
            status = "OK" if r["action"] == expected else "UNEXPECTED"
            print(f"{name:20} spf={r['spf']:5} dkim={r['dkim']:5} "
                  f"dmarc={r['dmarc']:5} -> {r['action']:7} [{status}]")
        server.shutdown()
