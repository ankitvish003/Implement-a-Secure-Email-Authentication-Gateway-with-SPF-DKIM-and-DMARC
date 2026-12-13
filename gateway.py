"""Minimal SMTP gateway for local demos (no TLS; do not expose to the internet)."""
import json, socketserver, time
from auth import evaluate

LOG = "results.jsonl"
MAX_BYTES = 1_000_000


class Handler(socketserver.StreamRequestHandler):
    timeout = 30

    def reply(self, text):
        self.wfile.write(text.encode() + b"\r\n")

    def handle(self):
        self.reply("220 auth-gateway ready")
        sender, recipients = None, []
        while line := self.rfile.readline(2048):
            cmd = line.decode(errors="replace").strip()
            verb = cmd.upper()
            if verb.startswith(("EHLO", "HELO")):
                self.reply("250 auth-gateway")
            elif verb.startswith("MAIL FROM:"):
                sender, recipients = cmd[10:].split()[0].strip("<>"), []
                self.reply("250 OK")
            elif verb.startswith("RCPT TO:") and sender is not None:
                recipients.append(cmd[8:])
                self.reply("250 OK")
            elif verb == "DATA" and recipients:
                self.receive(sender)
                sender, recipients = None, []
            elif verb == "QUIT":
                self.reply("221 Bye")
                return
            else:
                self.reply("502 Command not supported or out of order")

    def receive(self, sender):
        self.reply("354 End with <CRLF>.<CRLF>")
        data = bytearray()
        while (line := self.rfile.readline(65536)) != b".\r\n":
            if not line:
                return
            data += line[1:] if line.startswith(b".") else line
            if len(data) > MAX_BYTES:
                self.reply("552 Message too large")
                self.rfile.close()
                return
        ip = self.server.simulated_ip or self.client_address[0]
        result = evaluate(ip, sender, bytes(data), self.server.dns)
        result["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(LOG, "a") as f:
            f.write(json.dumps(result) + "\n")
        self.reply("550 Rejected by DMARC policy" if result["action"] == "reject"
                   else f"250 {result['action']}")


class Gateway(socketserver.TCPServer):
    allow_reuse_address = True

    def __init__(self, dns, port=8025):
        self.dns, self.simulated_ip = dns, None
        super().__init__(("127.0.0.1", port), Handler)
