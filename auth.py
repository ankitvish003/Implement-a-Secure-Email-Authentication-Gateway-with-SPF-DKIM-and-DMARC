"""SPF, DKIM (rsa-sha256) and DMARC checks. A learning subset of the RFCs."""
import base64, hashlib, ipaddress, re, time
from email import message_from_bytes
from email.utils import getaddresses

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def tags(text):
    pairs = (p.split("=", 1) for p in text.split(";") if "=" in p)
    return {k.strip(): v.strip() for k, v in pairs}


# ---------- SPF ----------
def check_spf(ip, domain, dns, count=None):
    count = count if count is not None else [0]
    records = [r for r in dns(domain, "TXT") if r.split(" ")[0].lower() == "v=spf1"]
    if len(records) != 1:
        return "permerror" if records else "none"
    addr = ipaddress.ip_address(ip)
    results = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}
    redirect = None
    for term in records[0].split()[1:]:
        if term.startswith("redirect="):
            redirect = term[9:]
            continue
        qual = "+"
        if term[0] in results:
            qual, term = term[0], term[1:]
        name, _, value = term.partition(":")
        if name in ("a", "mx", "include") or redirect:
            count[0] += 1
            if count[0] > 10:
                return "permerror"
        if name == "all":
            match = True
        elif name in ("ip4", "ip6"):
            match = addr in ipaddress.ip_network(value, strict=False)
        elif name in ("a", "mx"):
            hosts = [value or domain]
            if name == "mx":
                hosts = dns(hosts[0], "MX")
            match = any(ip in dns(h, "A") for h in hosts)
        elif name == "include":
            inner = check_spf(ip, value, dns, count)
            if inner in ("none", "permerror"):
                return "permerror"
            match = inner == "pass"
        else:
            return "permerror"
        if match:
            return results[qual]
    if redirect:
        count[0] += 1
        return "permerror" if count[0] > 10 else check_spf(ip, redirect, dns, count)
    return "neutral"


# ---------- DKIM ----------
def split_message(raw):
    head, _, body = raw.partition(b"\r\n\r\n")
    headers = re.split(rb"\r\n(?![ \t])", head)
    return headers, body


def canon_header(line):
    name, _, value = line.partition(b":")
    value = re.sub(rb"[ \t\r\n]+", b" ", value).strip()
    return name.strip().lower() + b":" + value


def canon_body(body):
    lines = [re.sub(rb"[ \t]+", b" ", l).rstrip(b" ") for l in body.split(b"\r\n")]
    while lines and lines[-1] == b"":
        lines.pop()
    return b"".join(l + b"\r\n" for l in lines)


def body_hash(body):
    return base64.b64encode(hashlib.sha256(canon_body(body)).digest()).decode()


def signed_data(headers, names, sig_line):
    pool = list(headers)
    out = b""
    for name in names:
        for i in range(len(pool) - 1, -1, -1):
            if pool[i].split(b":")[0].strip().lower() == name.strip().lower().encode():
                out += canon_header(pool.pop(i)) + b"\r\n"
                break
    empty = re.sub(rb"([;:]\s*b=)[^;]*", rb"\1", sig_line)
    return out + canon_header(empty)


def sign(raw, domain, selector, private_key):
    headers, body = split_message(raw)
    names = ["from", "to", "subject"]
    sig = (f"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; "
           f"s={selector}; h={':'.join(names)}; bh={body_hash(body)}; b=").encode()
    value = private_key.sign(signed_data(headers, names, sig),
                             padding.PKCS1v15(), hashes.SHA256())
    return sig + base64.b64encode(value) + b"\r\n" + raw


def check_dkim(raw, dns):
    """Returns (result, signing_domain) for the first DKIM signature."""
    headers, body = split_message(raw)
    sig_line = next((h for h in headers if h.lower().startswith(b"dkim-signature:")), None)
    if not sig_line:
        return "none", None
    domain = None
    try:
        t = tags(sig_line.split(b":", 1)[1].decode())
        domain = t["d"].lower()
        names = [n.strip().lower() for n in t["h"].split(":")]
        if (t["a"] != "rsa-sha256" or t.get("c") != "relaxed/relaxed"
                or "from" not in names or "l" in t):
            return "permerror", domain
        if "x" in t and int(t["x"]) < time.time():
            return "fail", domain
        if body_hash(body) != "".join(t["bh"].split()):
            return "fail", domain
        key_record = dns(f"{t['s']}._domainkey.{domain}", "TXT")[0]
        key = serialization.load_der_public_key(base64.b64decode(tags(key_record)["p"]))
        if key.key_size < 1024:
            return "permerror", domain
        key.verify(base64.b64decode(t["b"]), signed_data(headers, names, sig_line),
                   padding.PKCS1v15(), hashes.SHA256())
        return "pass", domain
    except InvalidSignature:
        return "fail", domain
    except (KeyError, IndexError, ValueError):
        return "permerror", domain


# ---------- DMARC ----------
def org_domain(domain):
    """Simplified: real gateways should use the Public Suffix List."""
    parts = domain.lower().split(".")
    size = 3 if len(parts) > 2 and parts[-2] in ("co", "ac", "com", "org", "gov") else 2
    return ".".join(parts[-size:])


def aligned(a, b, mode):
    if not a or not b:
        return False
    return a.lower() == b.lower() if mode == "s" else org_domain(a) == org_domain(b)


def evaluate(ip, mail_from, raw, dns):
    msg = message_from_bytes(raw)
    froms = msg.get_all("From", [])
    addresses = getaddresses(froms)
    spf_domain = mail_from.rpartition("@")[2].lower()
    result = {"ip": ip, "mail_from": mail_from, "from": ", ".join(map(str, froms)),
              "subject": str(msg.get("Subject", "")),
              "spf": check_spf(ip, spf_domain, dns) if spf_domain else "none"}
    result["dkim"], dkim_domain = check_dkim(raw, dns)
    if len(froms) != 1 or len(addresses) != 1 or "@" not in addresses[0][1]:
        return {**result, "dmarc": "permerror", "action": "reject"}

    domain = addresses[0][1].rpartition("@")[2].lower()
    records, subdomain = dns(f"_dmarc.{domain}", "TXT"), False
    if not records and domain != org_domain(domain):
        records, subdomain = dns(f"_dmarc.{org_domain(domain)}", "TXT"), True
    records = [r for r in records if r.startswith("v=DMARC1")]
    if len(records) != 1:
        return {**result, "dmarc": "none", "action": "accept (no policy)"}

    t = tags(records[0])
    ok = ((result["spf"] == "pass" and aligned(spf_domain, domain, t.get("aspf", "r"))) or
          (result["dkim"] == "pass" and aligned(dkim_domain, domain, t.get("adkim", "r"))))
    policy = (t.get("sp") if subdomain else None) or t.get("p", "none")
    action = "accept" if ok or policy == "none" else policy
    return {**result, "dmarc": "pass" if ok else "fail", "action": action}
