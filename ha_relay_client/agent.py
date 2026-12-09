#!/usr/bin/env python3
"""HA Relay Client agent.

One-click remote access for Home Assistant:
  * registers this install with our service on first start (no settings to type);
  * keeps the install secret in /data AND in the HA config dir, so removing and
    re-adding the add-on returns to the same account, address and subscription;
  * turns on HA's reverse-proxy trust for this add-on (with HA's own auto-revert);
  * runs Caddy (TLS lives here: end-to-end encryption) and frpc (tunnel to the relay);
  * serves the "Удалённый доступ" panel in the HA sidebar (ingress).
"""
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
import unicodedata
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import websocket  # py3-websocket-client

OPTIONS = json.load(open("/data/options.json"))
API = OPTIONS.get("api", "https://ha.ssn.am").rstrip("/")
SUP_TOKEN = os.environ.get("SUPERVISOR_TOKEN", "")
HA_CONFIG = "/homeassistant" if os.path.isdir("/homeassistant") else "/config"
SECRET_FILES = ["/data/install_secret", os.path.join(HA_CONFIG, ".ha_relay")]
STATE_FILE = "/data/state.json"
PROXY_NET = "172.30.33.0/24"

state = {"svc": None, "tunnel": "starting", "tunnel_msg": "", "proxy_trust": "checking", "error": ""}
lock = threading.Lock()
procs = {}


def log(msg):
    print(f"[agent] {msg}", flush=True)


# ---------------- HTTP helpers ----------------
def api(path, body):
    req = urllib.request.Request(API + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "ha-relay-client/0.4"},
                                 method="POST")
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())


def core_api(path, body=None):
    req = urllib.request.Request("http://supervisor/core/api" + path,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + SUP_TOKEN, "Content-Type": "application/json"},
                                 method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read() or b"null")


# ---------------- usage: is the owner really using remote access? ----------------
USAGE_POS = "/data/access.pos"


def collect_usage():
    """Count real sessions only: an app/browser websocket that stayed open ≥30 s.
    Scanners and failed logins never get there. Only counts and times leave this HA, no content."""
    path = "/data/access.log"
    try:
        pos = int(open(USAGE_POS).read())
    except Exception:
        pos = 0
    try:
        size = os.path.getsize(path)
    except OSError:
        return {"sessions": 0, "requests": 0, "bytes": 0, "last_use": None}
    if size < pos:  # log rolled
        pos = 0
    sessions = requests = nbytes = 0
    last = None
    with open(path, "rb") as f:
        f.seek(pos)
        for raw in f:
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            status = int(e.get("status") or 0)
            uri = (e.get("request") or {}).get("uri", "")
            is_ws = uri.startswith("/api/websocket") and status in (0, 101)  # hijacked conns may log 0
            if 200 <= status < 400 or is_ws:
                requests += 1
                nbytes += int(e.get("size") or 0)
            if is_ws and float(e.get("duration") or 0) >= 30:
                sessions += 1
                last = max(last or 0, float(e.get("ts") or 0))
        pos = f.tell()
    open(USAGE_POS, "w").write(str(pos))
    return {"sessions": sessions, "requests": requests, "bytes": nbytes, "last_use": int(last) if last else None}



# ---------------- reminders: end of trial / subscription ----------------
NOTIFY_DAYS = (7, 3, 1, 0)
NOTE_ID = "ha_relay_subscription"


def remind(svc):
    """Tell the owner in HA (bell + phone push) a few days before access ends; clear it after payment."""
    status, days, trial = svc.get("status"), int(svc.get("days_left") or 0), bool(svc.get("trial"))
    sent = {}
    try:
        sent = json.load(open("/data/reminders.json"))
    except Exception:
        pass
    if status == "active" and days > max(NOTIFY_DAYS):
        if sent:  # renewed: remove the old reminder
            try:
                core_api("/services/persistent_notification/dismiss", {"notification_id": NOTE_ID})
            except Exception:
                pass
            json.dump({}, open("/data/reminders.json", "w"))
        return
    secs = int(svc.get("seconds_left") if svc.get("seconds_left") is not None else days * 86400)
    if status != "active":
        stage = "expired"
    elif secs <= 6 * 3600:
        stage = "h6"  # last reminder a few hours before the end
    else:
        stage = min(d for d in NOTIFY_DAYS if d >= days)
    mark = f"{svc.get('paid_until')}:{stage}"
    if sent.get("last") == mark:
        return
    pay = svc.get("pay_url", "")
    if status != "active":
        title = "Удалённый доступ приостановлен"
        text = "Бесплатный месяц закончился." if trial else "Подписка закончилась."
    else:
        title = "Удалённый доступ скоро закончится"
        if secs < 86400:
            hours = max(1, -(-secs // 3600))
            when = f"через {hours} ч."
        else:
            when = f"через {-(-secs // 86400)} дн."
        text = ("Бесплатный месяц" if trial else "Подписка") + f" заканчивается {when}".rstrip(".") + "."
    text += " Чтобы продолжить, оплатите $2 в месяц или $20 в год — доступ продлится автоматически."
    try:
        core_api("/services/persistent_notification/create",
                 {"notification_id": NOTE_ID, "title": title, "message": f"{text}\n\n[Оплатить]({pay})"})
    except Exception as e:
        log(f"notification failed: {e}")
    push(title, text, admins_only=True, url=pay)  # payment reminders: only the owner's (admins') phones
    json.dump({"last": mark}, open("/data/reminders.json", "w"))
    log(f"reminder sent: {title}")


def _slug(s):
    s = unicodedata.normalize("NFKD", s or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "_", s).strip("_")


def phones(admins_only):
    """notify services of the household's phones (HA companion app).
    admins_only: phones of HA administrators (the one who pays); falls back to all phones if owners aren't linked."""
    try:
        ws = ha_ws()
        try:
            svcs = sorted(s for s in ws_call(ws, 1, {"type": "get_services"})["result"].get("notify", {})
                          if s.startswith("mobile_app_"))
            if not admins_only or not svcs:
                return svcs
            users = ws_call(ws, 2, {"type": "config/auth/list"})["result"]
            admins = {u["id"] for u in users if u.get("is_admin") or "system-admin" in (u.get("group_ids") or [])}
            ents = {e["entity_id"]: e for e in ws_call(ws, 3, {"type": "config/entity_registry/list"})["result"]}
            devs = {d["id"]: d for d in ws_call(ws, 4, {"type": "config/device_registry/list"})["result"]}
            mine = set()
            for s in ws_call(ws, 5, {"type": "get_states"})["result"]:
                a = s["attributes"]
                if s["entity_id"].startswith("person.") and a.get("user_id") in admins:
                    for t in a.get("device_trackers") or []:
                        d = devs.get((ents.get(t) or {}).get("device_id")) or {}
                        for nm in (d.get("name_by_user"), d.get("name")):
                            if nm and "mobile_app_" + _slug(nm) in svcs:
                                mine.add("mobile_app_" + _slug(nm))
            return sorted(mine) or svcs
        finally:
            ws.close()
    except Exception as e:
        log(f"phone lookup failed: {e}")
        return []


def push(title, text, admins_only, url=None):
    data = {"url": url, "clickAction": url} if url else None
    targets = phones(admins_only) or ["notify"]  # no companion app phones: HA's default notify
    for svc in targets:
        try:
            core_api(f"/services/notify/{svc}", {"title": title, "message": text, **({"data": data} if data else {})})
        except Exception:
            pass
    log(f"push → {', '.join(targets)}")


def show_message(m):
    """A message from the service admin: bell in HA + push to phones with the HA app."""
    title = str(m.get("title") or "Удалённый доступ")[:80]
    text = str(m.get("text") or "")[:1000]
    try:
        core_api("/services/persistent_notification/create",
                 {"notification_id": f"ha_relay_msg_{int(m['id'])}", "title": title, "message": text})
    except Exception as e:
        log(f"message notification failed: {e}")
    push(title, text, admins_only=False)  # service messages: everyone in the house
    log(f"message shown: {title}")


# ---------------- install identity ----------------
def install_secret():
    for f in SECRET_FILES:
        try:
            s = open(f).read().strip()
            if re.fullmatch(r"[A-Za-z0-9_-]{40,128}", s):
                break
        except OSError:
            continue
    else:
        s = secrets.token_urlsafe(48)
        log("new install: generated install secret")
    for f in SECRET_FILES:  # keep both copies in sync (restores the one that was lost)
        try:
            if not os.path.exists(f) or open(f).read().strip() != s:
                with open(f, "w") as fh:
                    fh.write(s)
                os.chmod(f, 0o600)
        except OSError as e:
            log(f"cannot write {f}: {e}")
    return s


def instance_id():
    try:
        return json.load(open(os.path.join(HA_CONFIG, ".storage/core.uuid")))["data"]["uuid"]
    except Exception:
        return ""


def register():
    info = {}
    try:
        info = core_api("/config")
    except Exception as e:
        log(f"core config not available yet: {e}")
    return api("/api/register.php", {
        "install_secret": install_secret(),
        "instance_id": instance_id(),
        "location_name": info.get("location_name", ""),
        "ha_version": info.get("version", ""),
    })


# ---------------- reverse proxy trust in HA ----------------
def ws_call(ws, n, msg):
    msg["id"] = n
    ws.send(json.dumps(msg))
    while True:
        r = json.loads(ws.recv())
        if r.get("id") == n:
            return r


def ha_ws():
    ws = websocket.create_connection("ws://supervisor/core/websocket", timeout=20)
    ws.recv()
    ws.send(json.dumps({"type": "auth", "access_token": SUP_TOKEN}))
    if json.loads(ws.recv()).get("type") != "auth_ok":
        raise RuntimeError("HA websocket auth failed")
    return ws


def my_ip():
    return socket.gethostbyname(socket.gethostname())


def trusted(cfg):
    if not cfg or not cfg.get("use_x_forwarded_for"):
        return False
    ip = ipaddress.ip_address(my_ip())
    return any(ip in ipaddress.ip_network(p, strict=False) for p in cfg.get("trusted_proxies") or [])


def ensure_proxy_trust():
    """HA 2026.12+: http settings live in the UI. Apply with HA's own pending/auto-revert, then promote."""
    try:
        ws = ha_ws()
        r = ws_call(ws, 1, {"type": "http/config"})
        if not r.get("success"):
            raise RuntimeError(r.get("error"))
        cur = r["result"]
        if trusted(cur.get("stable")):
            state["proxy_trust"] = "ok"
            return
        if cur.get("pending") and trusted(cur["pending"]):
            ws_call(ws, 2, {"type": "http/config/promote"})
            state["proxy_trust"] = "ok"
            log("proxy trust: promoted pending config")
            return
        new = {k: v for k, v in (cur.get("stable") or {}).items() if k not in ("created_at", "error", "error_message")}
        new["use_x_forwarded_for"] = True
        new["trusted_proxies"] = sorted(set((new.get("trusted_proxies") or []) + [PROXY_NET]))
        log("proxy trust: applying (HA reverts automatically if it is not confirmed)")
        r = ws_call(ws, 2, {"type": "http/config/configure", "config": new})
        if not r.get("success"):
            raise RuntimeError(r.get("error"))
        try:
            ws.close()
        except Exception:
            pass
        for _ in range(20):  # HA restarts its web server with the pending config
            time.sleep(3)
            try:
                ws = ha_ws()
                cur = ws_call(ws, 1, {"type": "http/config"})["result"]
                if cur.get("pending") and trusted(cur["pending"]):
                    r = ws_call(ws, 2, {"type": "http/config/promote"})
                    if r.get("success"):
                        state["proxy_trust"] = "ok"
                        log("proxy trust: confirmed")
                        return
                if trusted(cur.get("stable")):
                    state["proxy_trust"] = "ok"
                    return
            except Exception:
                continue
        raise RuntimeError("HA did not confirm the new settings")
    except Exception as e:
        state["proxy_trust"] = "manual"
        log(f"proxy trust: could not set automatically ({e})")


# ---------------- tunnel + TLS ----------------
def write_configs(svc, key):
    host = f"{svc['subdomain']}.{svc['domain']}"
    os.makedirs("/data/caddy", exist_ok=True)
    open("/tmp/Caddyfile", "w").write(f"""{{
	admin off
	auto_https disable_redirects
	https_port 8443
	storage file_system /data/caddy
	servers {{
		listener_wrappers {{
			proxy_protocol {{
				allow 127.0.0.1/32
			}}
			tls
		}}
	}}
}}

{host} {{
	tls {{
		issuer acme {{
			disable_http_challenge
		}}
	}}
	reverse_proxy homeassistant:8123
	log {{
		output file /data/access.log {{
			roll_size 2mb
			roll_keep 1
		}}
		format json
	}}
}}
""")
    open("/tmp/frpc.toml", "w").write(f"""serverAddr = "{svc['server']}"
serverPort = {int(svc['port'])}
auth.method = "token"
auth.token = "{svc['token']}"
transport.tls.enable = true
loginFailExit = false
metadatas.key = "{key}"
log.to = "console"
log.level = "info"

[[proxies]]
name = "ha-{svc['subdomain']}"
type = "https"
localIP = "127.0.0.1"
localPort = 8443
subdomain = "{svc['subdomain']}"
transport.proxyProtocolVersion = "v2"
""")


STATUS_EVERY = 600
CHECK_NOW = threading.Event()


def watch_frpc(p):
    for line in p.stdout:
        line = line.rstrip()
        print(line, flush=True)
        if "start proxy success" in line:
            state["tunnel"], state["tunnel_msg"] = "up", ""
        elif "login to the server failed" in line or "start error" in line or "register control error" in line:
            m = re.search(r"(subscription expired|client blocked|no subscription|unknown client key|auth service unavailable)", line)
            state["tunnel"], state["tunnel_msg"] = "down", (m.group(1) if m else "нет связи с сервером")
            if "only own subdomain" in line:  # address was changed on the server: fetch the new one now
                CHECK_NOW.set()
        elif "try to reconnect" in line or "work connection closed" in line:
            if state["tunnel"] == "up":
                state["tunnel"] = "reconnecting"


def start(name, cmd):
    if name == "frpc":
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        threading.Thread(target=watch_frpc, args=(p,), daemon=True).start()
    else:
        p = subprocess.Popen(cmd)
    procs[name] = p


def stop_all():
    for p in procs.values():
        p.terminate()
    for p in procs.values():
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()


def run_services(svc, key):
    stop_all()
    write_configs(svc, key)
    start("caddy", ["caddy", "run", "--config", "/tmp/Caddyfile", "--adapter", "caddyfile"])
    start("frpc", ["frpc", "-c", "/tmp/frpc.toml"])
    log(f"remote address: https://{svc['subdomain']}.{svc['domain']}")


# ---------------- panel (ingress) ----------------
STATUS_TXT = {"active": "Активна", "expired": "Истекла", "blocked": "Заблокирован", "unpaid": "Не оплачена"}
TUNNEL_TXT = {"up": ("На связи", "ok"), "starting": ("Подключается…", "wait"), "reconnecting": ("Переподключается…", "wait"), "down": ("Нет связи", "bad")}


def page():
    s = state.get("svc") or {}
    url = s.get("url", "")
    st = s.get("status", "")
    days = s.get("days_left", 0)
    tun, tcls = TUNNEL_TXT.get(state["tunnel"], ("—", "wait"))
    reason = {"subscription expired": "подписка закончилась", "client blocked": "доступ приостановлен",
              "no subscription": "подписка не оформлена"}.get(state["tunnel_msg"], state["tunnel_msg"])
    big = (f'<b class="num">{days}</b><span>дней доступа{" · бесплатный месяц" if s.get("trial") else ""}</span>'
           if st == "active" else f'<b class="num">0</b><span>{html.escape(STATUS_TXT.get(st, "Нет данных"))}</span>')
    trust = "" if state["proxy_trust"] in ("ok", "checking") else (
        '<div class="note">Home Assistant пока не доверяет прокси. Откройте <b>Настройки → Система → Сеть</b>, включите '
        '<b>X-Forwarded-For</b> и добавьте <code>172.30.33.0/24</code> в доверенные прокси.</div>')
    err = f'<div class="note">{html.escape(state["error"])}</div>' if state["error"] else ""
    return f"""<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Удалённый доступ</title><meta http-equiv="refresh" content="30">
<style>
:root{{--paper:#F2EFE8;--sheet:#FBFAF6;--ink:#1A1F1C;--ink-2:#55605A;--ink-3:#8B948E;--rule:#DDD8CC;--green:#0D6B57;--wash:#DDEEE7;--amber:#A3600A;--awash:#F7E9D2;--brick:#B23A2E}}
@media (prefers-color-scheme:dark){{:root{{--paper:#121614;--sheet:#181D1A;--ink:#E7ECE8;--ink-2:#A3AEA7;--ink-3:#6F7A73;--rule:#2A322E;--green:#4CC3A2;--wash:#163229;--amber:#E7A94B;--awash:#33270F;--brick:#F07A6C}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:640px;margin:0 auto;padding:28px 18px 60px}}
.num{{font-family:ui-monospace,Consolas,monospace;font-variant-numeric:tabular-nums}}
h1{{font-size:22px;margin:0 0 4px;letter-spacing:-.01em}}.sub{{color:var(--ink-2);margin:0 0 22px}}
.addr{{display:flex;justify-content:space-between;align-items:center;gap:12px;background:var(--sheet);border:1px solid var(--rule);border-radius:12px;padding:16px 18px;margin-bottom:14px}}
.addr a{{font:500 16px ui-monospace,Consolas,monospace;color:var(--green);text-decoration:none;word-break:break-all}}
.pill{{font-size:13px;font-weight:600;padding:3px 10px;border-radius:999px;white-space:nowrap}}
.ok{{background:var(--wash);color:var(--green)}}.wait{{background:var(--awash);color:var(--amber)}}.bad{{background:var(--awash);color:var(--brick)}}
.days{{background:var(--sheet);border:1px solid var(--rule);border-radius:12px;padding:18px;margin-bottom:14px}}
.days b{{display:block;font-size:44px;line-height:1;margin-bottom:4px}}.days span{{color:var(--ink-2)}}
.why{{color:var(--brick);font-size:14px;margin-top:6px}}
.btns{{display:flex;gap:10px;flex-wrap:wrap;margin:18px 0}}
.btn{{display:inline-flex;align-items:center;min-height:42px;padding:0 18px;border-radius:9px;border:1px solid var(--rule);background:var(--sheet);color:var(--ink);text-decoration:none;font-weight:500}}
.btn.p{{background:var(--green);border-color:var(--green);color:#fff}}
.note{{background:var(--awash);border-radius:10px;padding:12px 14px;margin:12px 0;font-size:14px}}
.foot{{color:var(--ink-3);font-size:13px;margin-top:26px}}
code{{font-family:ui-monospace,Consolas,monospace}}
</style></head><body><main>
<h1>Удалённый доступ</h1><p class="sub">Ваш Home Assistant доступен из интернета по защищённому адресу.</p>
<div class="addr">{f'<a href="{html.escape(url)}" target="_blank" rel="noopener">{html.escape(url.replace("https://", ""))}</a>' if url else '<span>Регистрация…</span>'}<span class="pill {tcls}">{tun}</span></div>
<div class="days">{big}{f'<div class="why">{html.escape(reason)}</div>' if state["tunnel"] == "down" and reason else ''}</div>
{trust}{err}
<div class="btns">
{f'<a class="btn p" href="{html.escape(s["pay_url"])}" target="_blank" rel="noopener">{"Продлить" if st == "active" else "Оплатить"} · $2/мес или $20/год</a>' if s.get("pay_url") else ''}
{f'<a class="btn" href="{html.escape(s["pay_url"])}#name" target="_blank" rel="noopener">Свой адрес</a>' if s.get("pay_url") else ''}
</div>
<p class="foot">Шифрование сквозное: сертификат хранится только в этом Home Assistant, сервер-посредник не видит ваши данные.</p>
</main></body></html>"""


class Panel(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.client_address[0] not in ("172.30.32.2", "127.0.0.1"):  # ingress gateway only
            self.send_error(403)
            return
        CHECK_NOW.set()  # owner is looking: refresh status/address now
        body = page().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


# ---------------- main loop ----------------
def main():
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", 8099), Panel).serve_forever, daemon=True).start()
    threading.Thread(target=ensure_proxy_trust, daemon=True).start()

    saved = {}
    try:
        saved = json.load(open(STATE_FILE))
    except Exception:
        pass
    key = saved.get("key")
    while True:  # register (or recover the same account) until it works
        try:
            reg = register()
            key = reg["key"]
            break
        except Exception as e:
            state["error"] = "Не удаётся связаться с сервером, пробуем снова…"
            log(f"register failed: {e}")
            if key and saved.get("svc"):  # offline start with the last known settings
                reg = dict(saved["svc"], key=key)
                break
            time.sleep(30)
    svc = {k: v for k, v in reg.items() if k != "key"}
    state["svc"], state["error"] = svc, ""
    json.dump({"key": key, "svc": svc}, open(STATE_FILE, "w"))
    run_services(svc, key)
    remind(svc)

    last = time.time()
    acked = []
    while True:
        time.sleep(5)
        for name, cmd in (("caddy", None), ("frpc", None)):
            p = procs.get(name)
            if p and p.poll() is not None:
                log(f"{name} stopped (code {p.returncode}), restarting")
                run_services(svc, key)
                break
        # every 10 min, or right away (≥20 s apart) when the owner opens the panel or the relay rejects our address
        if time.time() - last >= STATUS_EVERY or (CHECK_NOW.is_set() and time.time() - last >= 20):
            last = time.time()
            CHECK_NOW.clear()
            try:
                usage = collect_usage()
            except Exception as e:
                usage = None
                log(f"usage collect failed: {e}")
            try:
                new = api("/api/status.php", {"key": key, "usage": usage, "ack": acked})
                acked = []
                state["error"] = ""
                for m in new.pop("messages", None) or []:
                    show_message(m)
                    acked.append(m["id"])
                if acked:
                    CHECK_NOW.set()  # confirm delivery soon, so the admin sees "Доставлено"
                if (new["subdomain"], new["server"], new["port"], new["token"]) != (svc["subdomain"], svc["server"], svc["port"], svc["token"]):
                    log("connection settings changed, restarting tunnel")
                    svc = new
                    run_services(svc, key)
                svc = new
                state["svc"] = svc
                json.dump({"key": key, "svc": svc}, open(STATE_FILE, "w"))
                remind(svc)
            except Exception as e:
                log(f"status check failed: {e}")
            if state["proxy_trust"] == "manual":
                threading.Thread(target=ensure_proxy_trust, daemon=True).start()


if __name__ == "__main__":
    main()
