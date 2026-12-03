import random, math
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles

app = FastAPI(title="NFSU TLS Lab API")
META = {"institution": "NFSU, Gandhinagar",
        "course": "MTAI26-PC-104L: Fundamentals of Data Science for Cybersecurity Laboratory",
        "authors": ["Jeet Pandya", "Haard Mehta"],
        "reference": "https://www.elastic.co/docs/reference/logstash/secure-connection"}
CHAIN = [
 {"id": "ca", "name": "NFSU Lab Root CA", "files": ["ca.key", "ca.crt"], "subject": "CN=NFSU Lab Root CA, O=NFSU, C=IN",
  "issuer": "CN=NFSU Lab Root CA (self-signed)", "san": "-", "eku": "- (CA:TRUE, keyCertSign)", "valid": "3650 days", "perm": "ca.key 600 / ca.crt 644"},
 {"id": "server", "name": "Logstash server", "files": ["logstash.crt", "logstash.pkcs8.key"], "subject": "CN=logstash.lab.local",
  "issuer": "CN=NFSU Lab Root CA", "san": "DNS:logstash.lab.local, IP:127.0.0.1", "eku": "serverAuth", "valid": "365 days", "perm": "key 600 / crt 644"},
 {"id": "client", "name": "Beat client", "files": ["beat-client.crt", "beat-client.key"], "subject": "CN=beat-client",
  "issuer": "CN=NFSU Lab Root CA", "san": "DNS:beat-client.lab.local", "eku": "clientAuth", "valid": "365 days", "perm": "key 600 / crt 644"}]

@app.get("/api/health")
def health(): return {"status": "ok"}
@app.get("/api/meta")
def meta(): return META
@app.get("/api/chain")
def chain(): return CHAIN

@app.get("/api/certificate-chain.md", response_class=PlainTextResponse)
def md():
    o = [f"# Certificate Chain\n\n{META['institution']} | {META['course']}\nAuthors: {', '.join(META['authors'])}\nReference: {META['reference']}\n",
         "## Why this file exists\nTrust audit, SAN/IP matching, expiry tracking, private key protection.\n"]
    for c in CHAIN:
        o.append(f"## {c['name']}\n- Files: {', '.join(c['files'])}\n- Subject: {c['subject']}\n- Issuer: {c['issuer']}\n- SAN: {c['san']}\n- EKU: {c['eku']}\n- Validity: {c['valid']}\n- Permissions: {c['perm']}\n")
    o.append("## Verify\n```\nopenssl verify -CAfile ca.crt logstash.crt beat-client.crt\n```")
    return "\n".join(o)

@app.get("/api/telemetry")
def telemetry(n: int = 50000, reject_rate: float = 0.06):
    n = max(1000, min(n, 100000)); random.seed(7)
    bins = [0]*12; acc = rej = 0; plain = tls = 0
    reasons = {"missing_client_cert": 0, "expired_cert": 0, "untrusted_ca": 0}
    for _ in range(n):
        ms = random.lognormvariate(math.log(28), 0.45)
        bins[min(11, int(ms // 15))] += 1
        if random.random() < reject_rate:
            rej += 1; reasons[random.choice(list(reasons))] += 1
        else: acc += 1
        b = random.randint(120, 900); plain += b; tls += b + 29 + random.randint(0, 16)
    return {"rows": n, "histogram": [{"bucket": f"{i*15}-{i*15+15}ms", "count": c} for i, c in enumerate(bins)],
            "accepted": acc, "rejected": rej, "reasons": reasons,
            "bytes": [{"mode": "Plaintext", "bytes": plain}, {"mode": "TLS", "bytes": tls}]}

app.mount("/", StaticFiles(directory="static", html=True), name="static")
