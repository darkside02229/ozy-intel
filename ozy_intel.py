#!/usr/bin/env python3
"""OZY INTEL: local-first intelligence, diagnostics, and reporting toolkit."""
import argparse, csv, datetime as dt, hashlib, html, json, os, platform, re, socket, ssl, subprocess, sys, urllib.parse, urllib.request
import shutil
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer

APP = "OZY INTEL"
ROOT = Path(os.environ.get("OZY_HOME", Path.home() / "ozy-intel")).expanduser()
DATA = ROOT / "data"
REPORTS = ROOT / "reports"
CASES = ROOT / "cases"
for p in (DATA, REPORTS, CASES):
    p.mkdir(parents=True, exist_ok=True)

def stamp():
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")

def safe_name(s):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", s)[:70] or "item"

def save_report(kind, payload):
    name = f"{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}_{safe_name(kind)}"
    suffix = 1
    while (REPORTS / (name + ".json")).exists() or (REPORTS / (name + ".md")).exists():
        name = f"{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}_{safe_name(kind)}_{suffix}"
        suffix += 1
    payload = {"tool": APP, "created": stamp(), "type": kind, "results": payload}
    (REPORTS / (name + ".json")).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    lines = [f"# {APP} — {kind}", "", f"Created: {payload['created']}", "", "## Results", ""]
    for k, v in payload["results"].items():
        lines += [f"### {k}", "", "```json", json.dumps(v, indent=2, ensure_ascii=False), "```", ""]
    (REPORTS / (name + ".md")).write_text("\n".join(lines), encoding="utf-8")
    return name

def resolve_host(host):
    host = host.strip()
    if not host or any(c in host for c in "/ @"):
        raise ValueError("Enter a hostname only, without a URL path or credentials.")
    return socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)

def osint_domain(host):
    info = resolve_host(host)
    ips = sorted({x[4][0] for x in info})
    result = {"hostname": host, "resolved_addresses": ips}
    try:
        result["reverse_dns"] = {ip: socket.gethostbyaddr(ip)[0] for ip in ips}
    except Exception as e:
        result["reverse_dns_note"] = str(e)
    return result

def network_check(host, port=443, timeout=5):
    result = {"host": host, "port": port, "checked_at": stamp()}
    try:
        addrs = sorted({x[4][0] for x in resolve_host(host)})
        result["addresses"] = addrs
        with socket.create_connection((host, port), timeout=timeout) as sock:
            result["tcp_connection"] = "reachable"
            if port == 443:
                ctx = ssl.create_default_context()
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    cert = ss.getpeercert()
                    result["tls_version"] = ss.version()
                    result["certificate_subject"] = cert.get("subject", [])
                    result["certificate_expiry"] = cert.get("notAfter")
    except Exception as e:
        result["error"] = str(e)
    return result

def file_forensics(path):
    target = Path(path).expanduser()
    if not target.exists():
        raise FileNotFoundError(str(target))
    items = [target] if target.is_file() else sorted(x for x in target.rglob("*") if x.is_file())
    results = []
    for f in items[:5000]:
        try:
            h = hashlib.sha256()
            size = 0
            with f.open("rb") as stream:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk: break
                    size += len(chunk); h.update(chunk)
            st = f.stat()
            results.append({"path": str(f), "size": size, "sha256": h.hexdigest(),
                            "modified": dt.datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds")})
        except Exception as e:
            results.append({"path": str(f), "error": str(e)})
    return {"root": str(target), "files_examined": len(results), "items": results,
            "note": "Read-only hashing and metadata inventory; no files were changed."}

def analyze_text(text):
    words = re.findall(r"\b[\w'-]+\b", text.lower())
    counts = {}
    for w in words:
        if len(w) > 3: counts[w] = counts.get(w, 0) + 1
    top = sorted(counts.items(), key=lambda x: (-x[1], x[0]))[:20]
    indicators = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))
    urls = sorted(set(re.findall(r"https?://[^\s<>'\"]+", text)))
    return {"characters": len(text), "words": len(words), "top_terms": top,
            "ipv4_like_strings": indicators, "urls": urls,
            "assessment": "Heuristic summary only; findings require human verification."}

def threat_check(text_or_path):
    p = Path(text_or_path).expanduser()
    text = p.read_text(errors="replace") if p.is_file() else text_or_path
    iocs = load_iocs()
    found = []
    lower = text.lower()
    for item in iocs:
        value = item.get("value", "")
        if value and value.lower() in lower:
            found.append(item)
    return {"matches": found, "indicator_count": len(found),
            "note": "Matches are only leads. A match does not prove compromise."}

def load_iocs():
    path = DATA / "iocs.json"
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("IOC data must be a JSON array.")
    return data

def add_ioc(value, kind="unknown", note=""):
    value = value.strip()
    if not value:
        raise ValueError("Indicator value cannot be empty.")
    path = DATA / "iocs.json"
    data = load_iocs()
    if not any(isinstance(x, dict) and str(x.get("value", "")).lower() == value.lower() for x in data):
        data.append({"value": value, "type": kind, "note": note, "added": stamp()})
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return len(data)

def system_info():
    return {"platform": platform.platform(), "python": sys.version, "machine": platform.machine(),
            "hostname": socket.gethostname(), "home": str(Path.home()), "project": str(ROOT),
            "free_space_bytes": shutil.disk_usage(str(ROOT)).free}

def dashboard_html():
    reports = sorted(REPORTS.glob("*.md"), reverse=True)[:20]
    report_list = "".join(f'<li><a href="/report/{html.escape(x.name)}">{html.escape(x.name)}</a></li>' for x in reports)
    return f"""<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OZY INTEL</title><style>
body{{margin:0;background:#101820;color:#e8f0f2;font:16px system-ui}}header{{padding:24px;background:#172a36;border-bottom:1px solid #31505e}}
main{{max-width:900px;margin:auto;padding:18px}}h1{{margin:0;color:#65e6b1}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}}
.card{{background:#1a2b35;padding:16px;border:1px solid #31505e;border-radius:12px}}input,button{{box-sizing:border-box;width:100%;padding:12px;margin:6px 0;border-radius:8px;border:1px solid #456;background:#0f1c24;color:#fff}}
button{{background:#176b55;font-weight:bold}}a{{color:#75dfba}}small{{color:#a9bdc4}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}
</style></head><body><header><h1>OZY INTEL</h1><small>Local-first intelligence & analysis console</small></header><main>
<div class="grid">
<section class="card"><h2>OSINT · Domain lookup</h2><form action="/osint"><input name="host" placeholder="example.com" required><button>Resolve domain</button></form></section>
<section class="card"><h2>Network · TCP/TLS check</h2><form action="/network"><input name="host" placeholder="example.com" required><input name="port" type="number" value="443" min="1" max="65535"><button>Test connection</button></form></section>
<section class="card"><h2>Forensics · File hash</h2><form action="/forensics"><input name="path" placeholder="/path/to/file-or-folder" required><button>Inventory & SHA-256</button></form></section>
<section class="card"><h2>Threat · IOC check</h2><form action="/threat"><input name="text" placeholder="Text to compare against local IOCs" required><button>Check indicators</button></form></section>
<section class="card"><h2>AI · Heuristic analysis</h2><form action="/analyze"><input name="text" placeholder="Paste text for analysis" required><button>Analyze text</button></form></section>
<section class="card"><h2>System</h2><pre>{html.escape(json.dumps(system_info(), indent=2))}</pre></section>
</div><section class="card" style="margin-top:14px"><h2>Recent reports</h2><ul>{report_list or '<li>No reports yet.</li>'}</ul></section>
<p><small>Runs on this device. Bind address is 127.0.0.1; not exposed to your Wi-Fi network.</small></p></main></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def respond(self, body, code=200, content_type="text/html; charset=utf-8"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        try:
            if u.path == "/": return self.respond(dashboard_html())
            if u.path.startswith("/report/"):
                name = Path(urllib.parse.unquote(u.path.split("/",2)[2])).name
                f = REPORTS / name
                if not f.exists(): return self.respond("Report not found",404)
                return self.respond("<pre>"+html.escape(f.read_text(errors="replace"))+"</pre>")
            if u.path == "/osint": data = osint_domain(q.get("host",[""])[0]); kind="osint"
            elif u.path == "/network": data = network_check(q.get("host",[""])[0], int(q.get("port",["443"])[0])); kind="network"
            elif u.path == "/forensics": data = file_forensics(q.get("path",[""])[0]); kind="forensics"
            elif u.path == "/threat": data = threat_check(q.get("text",[""])[0]); kind="threat"
            elif u.path == "/analyze": data = analyze_text(q.get("text",[""])[0]); kind="analysis"
            else: return self.respond("Not found",404)
            report = save_report(kind,data)
            return self.respond(f'<main><h1>{kind.upper()} RESULTS</h1><pre>{html.escape(json.dumps(data,indent=2))}</pre><p>Saved report: {html.escape(report)}</p><a href="/">Back to dashboard</a></main>')
        except Exception as e:
            return self.respond(f'<main><h2>Request error</h2><pre>{html.escape(str(e))}</pre><a href="/">Back</a></main>',400)
    def log_message(self, fmt, *args): pass

def serve(port):
    server = HTTPServer(("127.0.0.1", port), Handler)
    print(f"{APP} dashboard: http://127.0.0.1:{port}")
    print("Keep this process running. Press Ctrl+C to stop.")
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()

def main():
    ap = argparse.ArgumentParser(description=APP)
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("dashboard"); s.add_argument("--port",type=int,default=8765)
    s = sub.add_parser("osint"); s.add_argument("host")
    s = sub.add_parser("network"); s.add_argument("host"); s.add_argument("--port",type=int,default=443)
    s = sub.add_parser("forensics"); s.add_argument("path")
    s = sub.add_parser("analyze"); s.add_argument("text")
    s = sub.add_parser("threat"); s.add_argument("text_or_path")
    s = sub.add_parser("add-ioc"); s.add_argument("value"); s.add_argument("--type",default="unknown"); s.add_argument("--note",default="")
    sub.add_parser("system")
    a = ap.parse_args()
    if not a.cmd:
        print(f"\n{APP}\n1 Dashboard\n2 System information\n3 OSINT domain lookup\n4 Network check\n5 File forensics\n6 Text analysis\n7 Threat IOC check\n8 Add IOC\n0 Exit")
        choice=input("ozy-intel> ").strip()
        if choice=="1": serve(8765); return
        if choice=="2": result=system_info()
        elif choice=="3": result=osint_domain(input("Hostname: "))
        elif choice=="4": result=network_check(input("Hostname: "),int(input("Port [443]: ") or "443"))
        elif choice=="5": result=file_forensics(input("File/folder path: "))
        elif choice=="6": result=analyze_text(input("Text: "))
        elif choice=="7": result=threat_check(input("Text or file path: "))
        elif choice=="8":
            n=add_ioc(input("Indicator: "),input("Type [unknown]: ") or "unknown",input("Note: "))
            print("IOC count:",n); return
        else: return
        print(json.dumps(result,indent=2,ensure_ascii=False))
        print("Report:",save_report(a.cmd or "interactive",result)); return
    if a.cmd=="dashboard": serve(a.port); return
    if a.cmd=="osint": result=osint_domain(a.host)
    elif a.cmd=="network": result=network_check(a.host,a.port)
    elif a.cmd=="forensics": result=file_forensics(a.path)
    elif a.cmd=="analyze": result=analyze_text(a.text)
    elif a.cmd=="threat": result=threat_check(a.text_or_path)
    elif a.cmd=="add-ioc":
        print("IOC entries:",add_ioc(a.value,a.type,a.note)); return
    elif a.cmd=="system": result=system_info()
    else: ap.print_help(); return
    print(json.dumps(result,indent=2,ensure_ascii=False))
    print("Saved report:",save_report(a.cmd,result))

if __name__=="__main__":
    main()
