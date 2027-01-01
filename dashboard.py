
from flask import Flask, request, redirect, session, render_template_string, jsonify, send_file, abort
import os, sys, subprocess, socket, re, statistics, json, secrets, urllib.request, urllib.error, time, shutil, threading, tempfile, ipaddress, base64, http.cookiejar, http.client, csv, io
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode, quote
from datetime import datetime, timedelta
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

app = Flask(__name__)

_T12_RX = re.compile(r"(?<![\d:])([01]?\d|2[0-3]):([0-5]\d)(?::[0-5]\d)?(?![\d:])")

def clock12_text(s, ar=False):
    """Every 24-hour time in a text in 12-hour form: "18:05" -> "6:05 PM"
    ("6:05 م" in Arabic)."""
    def one(m):
        h = int(m.group(1))
        return f"{h % 12 or 12}:{m.group(2)} {('ص' if h < 12 else 'م') if ar else ('AM' if h < 12 else 'PM')}"
    return _T12_RX.sub(one, "" if s is None else str(s))

app.jinja_env.filters["t12"] = clock12_text

# Secrets must be supplied by the service environment; never commit credentials.
def required_secret(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required secret: {name}")
    return value

def fallback_secret(name, default):
    val = os.environ.get(name, "").strip()
    return val if val else default

app.secret_key = fallback_secret("DASHBOARD_SECRET_KEY", "fallback-secret-key-32-bytes-long-here")
PASSWORD = required_secret("DASHBOARD_PASSWORD")
PIHOLE_PW = os.environ.get("PIHOLE_PASSWORD", "").strip()
app.config.update(
    SESSION_COOKIE_SECURE=os.environ.get("DASHBOARD_COOKIE_SECURE", "0") == "1",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=64 * 1024,
)
PIHOLE_API = "http://127.0.0.1/api"

# Bearer tokens for the native mobile app. Signed with the dashboard secret,
# so a stored token is only as sensitive as the session cookie. Rotating
# DASHBOARD_SECRET_KEY invalidates every issued token.
API_TOKEN_MAX_AGE = 90 * 86400

def _api_serializer():
    return URLSafeTimedSerializer(app.secret_key, salt="dashboard-api-token")

def issue_api_token():
    return _api_serializer().dumps({"app": "mobile", "iat": int(time.time())})

def _bearer_token_valid():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return False
    try:
        _api_serializer().loads(auth[7:].strip(), max_age=API_TOKEN_MAX_AGE)
        return True
    except (BadSignature, SignatureExpired, ValueError):
        return False
VERSION = "v16.2"
GITHUB_REPO_FILE = "/home/saif/.dashboard_repo_url"
DEFAULT_REPO_URL = "https://github.com/sars87/dashboard-v3.git"
DEPLOY_REPO_ALIASES = {DEFAULT_REPO_URL, "git@github.com:sars87/dashboard-v3.git"}
ROLLBACK_DIR = "/home/saif/backup"
# dashboard_manager.sh rollback-latest restores this file.
ROLLBACK_FILE = os.path.join(ROLLBACK_DIR, "dashboard_latest.py")
# Written by /usr/local/bin/run_speedtest.sh (speedtest.timer); kept out of
# /tmp so the history survives the weekly reboot.
SPEEDTEST_LATEST_FILE = "/home/saif/.dashboard_speedtest/latest.txt"
SPEEDTEST_HISTORY_FILE = "/home/saif/.dashboard_speedtest/history.txt"
INTERNET_STATE_FILE = os.environ.get("DASHBOARD_INTERNET_STATE_FILE", "/home/saif/.dashboard_internet_outages.json")
YOUTUBE_POLICY_FILE = os.environ.get("YOUTUBE_POLICY_CONFIG", "/etc/dashboard/youtube_policy.json")
YOUTUBE_POLICY_BIN = "/usr/local/bin/youtube_policy.py"


def get_repo_url():
    try:
        if os.path.exists(GITHUB_REPO_FILE):
            with open(GITHUB_REPO_FILE, "r") as f:
                val = f.read().strip()
                if val:
                    return val
    except Exception:
        pass
    return DEFAULT_REPO_URL

def set_repo_url(url):
    try:
        with open(GITHUB_REPO_FILE, "w") as f:
            f.write(url.strip())
    except Exception:
        pass


# --- Router (Huawei EG8145X6 ONT): connected devices, block / unblock ---
# The router allows one admin web session at a time, so every operation logs
# in, does its work and logs out again; a browser session on the router is
# only interrupted for that moment. Blocking uses the router's Wi-Fi MAC
# filter in blacklist mode on both bands (and the LAN MAC filter for wired
# devices): a blocked device cannot join Wi-Fi at all.
ROUTER_URL = os.environ.get("ROUTER_URL", "").strip().rstrip("/")
ROUTER_USER = os.environ.get("ROUTER_USER", "").strip()
ROUTER_PASSWORD = os.environ.get("ROUTER_PASSWORD", "")
ROUTER_SSIDS = ("SSID-1", "SSID-5")
ROUTER_WLAN_PAGE = "html/bbsp/wlanmacfilter/wlanmacfilter.asp"
ROUTER_LAN_PAGE = "html/bbsp/macfilter/macfilter.asp"
ROUTER_LOGIN_BACKOFF = 600   # the router locks the account after 3 bad logins
ROUTER_CACHE_SECONDS = 20
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_ROUTER_LOCK = threading.Lock()
_ROUTER_STATE = {"login_failed_at": 0.0, "model": ""}

class RouterError(Exception):
    pass

class RouterSessionExpired(RouterError):
    """The router dropped our login (it answers 403); log in again."""

def _unjs(value):
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), value)

class RouterSession:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.opener.addheaders = [("User-Agent", "Mozilla/5.0"), ("Referer", ROUTER_URL + "/")]
        self.logged_in = False

    def request(self, path, fields=None, timeout=10):
        body = None
        if fields is not None:
            body = urllib.parse.urlencode(fields).encode() if isinstance(fields, dict) else fields
        try:
            with self.opener.open(ROUTER_URL + "/" + path.lstrip("/"), data=body, timeout=timeout) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            if exc.code == 403 and self.logged_in:
                self.logged_in = False
                raise RouterSessionExpired("Router session expired.")
            raise

    def __enter__(self):
        if not (ROUTER_URL and ROUTER_USER and ROUTER_PASSWORD):
            raise RouterError("Router login is not configured on the server.")
        wait = ROUTER_LOGIN_BACKOFF - (time.time() - _ROUTER_STATE["login_failed_at"])
        if wait > 0:
            raise RouterError(f"Router login failed recently; next try in {int(wait // 60) + 1} min.")
        try:
            if not _ROUTER_STATE["model"]:
                m = re.search(r"ProductName = '([^']+)'", self.request("/"))
                _ROUTER_STATE["model"] = _unjs(m.group(1)) if m else "Router"
            token = self.request("/asp/GetRandCount.asp", b"").strip().lstrip("﻿")
            host = urllib.parse.urlparse(ROUTER_URL).hostname
            self.jar.set_cookie(http.cookiejar.Cookie(0, "Cookie", "body:Language:english:id=-1", None, False,
                                                      host, False, False, "/", True, False, None, False, None, None, {}))
            page = self.request("/login.cgi", {"UserName": ROUTER_USER,
                                               "PassWord": base64.b64encode(ROUTER_PASSWORD.encode()).decode(),
                                               "Language": "english", "x.X_HW_Token": token})
        except (OSError, ValueError) as exc:
            raise RouterError(f"Router unreachable: {exc}")
        if "index.asp" not in page:
            _ROUTER_STATE["login_failed_at"] = time.time()
            raise RouterError("Router rejected the login. Check ROUTER_USER / ROUTER_PASSWORD.")
        self.logged_in = True
        return self

    def __exit__(self, *exc):
        if not self.logged_in:
            return False
        self.logged_in = False
        try:
            token = self.request("/html/ssmp/common/GetRandToken.asp", b"").strip().lstrip("﻿")
            self.request("/logout.cgi?RequestFile=html/logout.html", {"x.X_HW_Token": token}, timeout=5)
        except OSError:
            pass
        return False

    def page_token(self, html):
        # Attribute order differs between pages (some put name= between id= and value=).
        tag = re.search(r'<input\b[^>]*\bid="hwonttoken"[^>]*>', html)
        m = re.search(r'\bvalue="([^"]+)"', tag.group(0)) if tag else None
        if not m:
            raise RouterError("Router page had no form token.")
        return m.group(1)

    def devices(self):
        html = self.request("/html/bbsp/common/GetLanUserDevInfo.asp", b"")
        rows = {}
        for args in re.findall(r"new USERDevice\(([^)]*)\)", html):
            f = [_unjs(x) for x in re.findall(r'"([^"]*)"', args)]
            if len(f) < 16:
                continue
            mac = f[2].lower()
            if mac in rows or not MAC_RE.match(mac):
                continue
            port = f[3]
            band = "2.4 GHz" if port == "SSID1" else "5 GHz" if port == "SSID5" else ("Wired" if port.startswith("LAN") else port)
            rows[mac] = {
                "mac": mac,
                "ipv4": "" if f[1] in ("", "--") else f[1],
                "hostname": "" if f[9] in ("", "--") else f[9],
                "alias": "" if f[13] in ("", "--") else f[13],
                "online": f[6].lower() == "online",
                "port": port,
                "band": band,
                "wired": port.startswith("LAN"),
                "connected_for": f[8] if f[6].lower() == "online" else "",
                "dhcp_vendor": f[5],
            }
        return list(rows.values())

    def wifi_stations(self):
        """MAC -> Wi-Fi link details (signal, link speed, standard) for associated stations."""
        html = _unjs(self.request("/html/amp/wlaninfo/getassociateddeviceinfo.asp", b""))
        out = {}
        for args in re.findall(r"new stAssociatedDevice\(([^)]*)\)", html):
            f = re.findall(r'"([^"]*)"', args)
            if len(f) < 10:
                continue
            idx = re.search(r"WLANConfiguration\.(\d+)\.", f[0])
            out[f[1].lower()] = {
                "band": "5 GHz" if idx and int(idx.group(1)) >= 5 else "2.4 GHz",
                "connected_seconds": _inum(f[2]),
                # Rates are the PHY link speed, not traffic: TxRate is router -> device.
                "down_rate_mbps": _inum(f[4]),
                "up_rate_mbps": _inum(f[3]),
                "rssi_dbm": _inum(f[5]),
                "snr_db": _inum(f[7]),
                "quality": _inum(f[8]),
                "mode": f[9],
            }
        return out

    def wan_counters(self):
        """(bytes sent, bytes received) of the PPPoE link; 32-bit counters that wrap."""
        f = [_unjs(x) for x in re.findall(r'"([^"]*)"', self.request("/html/bbsp/common/get_wan_list_pppwanstat.asp", b""))]
        if len(f) < 3:
            raise RouterError("Router gave no WAN counters.")
        return int(f[1]), int(f[2])

    def _filter(self, page):
        html = self.request("/" + page)
        if page == ROUTER_WLAN_PAGE:
            entries = [{"domain": _unjs(d), "ssid": _unjs(ss), "name": _unjs(n), "mac": _unjs(m).lower()}
                       for d, ss, n, m in re.findall(r'new stMacFilter\("([^"]*)","([^"]*)","([^"]*)","([^"]*)"\)', html)]
            policies = re.findall(r'stAttachConf\("[^"]+","(\d)"\)', html)
        else:
            entries = [{"domain": _unjs(d), "mac": _unjs(m).lower(), "name": _unjs(n)}
                       for d, m, n in re.findall(r'new stMacFilter\("([^"]*)","([^"]*)","([^"]*)"\)', html)]
            policies = re.findall(r"var Mode = '(\d*)'", html)
        enabled = (re.search(r"var enableFilter = '(\d*)'", html) or [None, ""])[1] == "1"
        return {"html": html, "entries": entries, "policies": policies, "enabled": enabled}

    def blocked_macs(self):
        macs = {e["mac"] for e in self._filter(ROUTER_WLAN_PAGE)["entries"]}
        macs |= {e["mac"] for e in self._filter(ROUTER_LAN_PAGE)["entries"]}
        return macs

    def block(self, mac, name, wired):
        name = re.sub(r"[^A-Za-z0-9 ._-]", "", name or "")[:30] or "blocked"
        wlan = self._filter(ROUTER_WLAN_PAGE)
        # Never touch a filter that is in whitelist mode: adding to it would
        # allow only the listed devices and cut everyone else off.
        if any(p != "0" for p in wlan["policies"]):
            raise RouterError("The router's Wi-Fi MAC filter is in whitelist mode; not changing it.")
        have = {e["ssid"] for e in wlan["entries"] if e["mac"] == mac}
        for ssid in ROUTER_SSIDS:
            if ssid in have:
                continue
            self.request("/add.cgi?x=InternetGatewayDevice.X_HW_Security.WLANMacFilter&RequestFile=" + ROUTER_WLAN_PAGE,
                         {"x.SourceMACAddress": mac, "x.SSIDName": ssid, "x.DeviceName": name, "x.Enable": "1",
                          "x.X_HW_Token": self.page_token(self.request("/" + ROUTER_WLAN_PAGE))})
        if not wlan["enabled"]:
            self.request("/set.cgi?x=InternetGatewayDevice.X_HW_Security&RequestFile=" + ROUTER_WLAN_PAGE,
                         {"x.WlanMacFilterRight": "1", "x.X_HW_Token": self.page_token(self.request("/" + ROUTER_WLAN_PAGE))})
        if wired:
            lan = self._filter(ROUTER_LAN_PAGE)
            if any(p != "0" for p in lan["policies"]):
                raise RouterError("The router's LAN MAC filter is in whitelist mode; not changing it.")
            if not any(e["mac"] == mac for e in lan["entries"]):
                self.request("/add.cgi?x=InternetGatewayDevice.X_HW_Security.MacFilter&RequestFile=" + ROUTER_LAN_PAGE,
                             {"x.SourceMACAddress": mac, "x.DeviceAlias": name,
                              "x.X_HW_Token": self.page_token(lan["html"])})
            if not lan["enabled"]:
                self.request("/set.cgi?x=InternetGatewayDevice.X_HW_Security&RequestFile=" + ROUTER_LAN_PAGE,
                             {"x.MacFilterRight": "1", "x.X_HW_Token": self.page_token(self.request("/" + ROUTER_LAN_PAGE))})
        after = {e["ssid"] for e in self._filter(ROUTER_WLAN_PAGE)["entries"] if e["mac"] == mac}
        if not set(ROUTER_SSIDS) <= after:
            raise RouterError("The router did not accept the block (its filter holds at most 8 devices).")

    def unblock(self, mac):
        for page, cls in ((ROUTER_WLAN_PAGE, "WLANMacFilter"), (ROUTER_LAN_PAGE, "MacFilter")):
            f = self._filter(page)
            mine = [e["domain"] for e in f["entries"] if e["mac"] == mac]
            if mine:
                fields = {d: "" for d in mine}
                fields["x.X_HW_Token"] = self.page_token(f["html"])
                self.request(f"/del.cgi?x=InternetGatewayDevice.X_HW_Security.{cls}&RequestFile=" + page, fields)
            rest = self._filter(page)
            if not rest["entries"] and rest["enabled"]:
                key = "x.WlanMacFilterRight" if page == ROUTER_WLAN_PAGE else "x.MacFilterRight"
                self.request("/set.cgi?x=InternetGatewayDevice.X_HW_Security&RequestFile=" + page,
                             {key: "0", "x.X_HW_Token": self.page_token(rest["html"])})
        if mac in self.blocked_macs():
            raise RouterError("The router still lists this device as blocked.")

# One shared router login. The router allows a single admin session, so every
# caller reuses it; it is logged out after ROUTER_IDLE_SECONDS without use.
ROUTER_IDLE_SECONDS = 45
_ROUTER_HUB = {"s": None, "last": 0.0}

def _router_hub_close():
    s, _ROUTER_HUB["s"] = _ROUTER_HUB["s"], None
    if s is not None:
        s.__exit__(None, None, None)

def router_call(fn):
    """Run fn(session) on the shared router login, logging in again once if it expired."""
    with _ROUTER_LOCK:
        for attempt in (0, 1):
            if _ROUTER_HUB["s"] is None:
                _ROUTER_HUB["s"] = RouterSession().__enter__()
            try:
                result = fn(_ROUTER_HUB["s"])
                _ROUTER_HUB["last"] = time.time()
                return result
            except RouterSessionExpired:
                _ROUTER_HUB["s"] = None
                if attempt:
                    raise
            except OSError:
                _router_hub_close()
                raise

def _router_hub_reap():
    if _ROUTER_HUB["s"] is not None and time.time() - _ROUTER_HUB["last"] > ROUTER_IDLE_SECONDS:
        with _ROUTER_LOCK:
            if _ROUTER_HUB["s"] is not None and time.time() - _ROUTER_HUB["last"] > ROUTER_IDLE_SECONDS:
                _router_hub_close()

def _pihole_network_devices():
    """MAC -> {'ipv6': [...], 'vendor': str} from Pi-hole's network table."""
    out = {}
    j = _ph_get("/network/devices?max_devices=150&max_addresses=12") or {}
    cutoff = time.time() - 86400
    for d in j.get("devices", []) if isinstance(j, dict) else []:
        mac = str(d.get("hwaddr", "")).lower()
        if not MAC_RE.match(mac):
            continue
        v6 = []
        for ip in d.get("ips", []):
            addr = str(ip.get("ip", ""))
            if ":" in addr and float(ip.get("lastSeen") or 0) >= cutoff:
                v6.append(addr)
        out[mac] = {"ipv6": v6, "vendor": str(d.get("macVendor") or "")}
    return out

def _neighbor_ipv6():
    out = {}
    for line in sh("ip -6 neigh show 2>/dev/null").splitlines():
        m = re.match(r"^(\S+) dev \S+ lladdr ([0-9a-f:]{17}) (\S+)", line.strip())
        if m and m.group(3) not in ("FAILED", "INCOMPLETE"):
            out.setdefault(m.group(2).lower(), []).append(m.group(1))
    return out

def _sort_ipv6(addrs):
    """Global addresses first, then unique-local, then link-local; no duplicates."""
    def rank(a):
        a = a.lower()
        return 2 if a.startswith("fe80") else 1 if a.startswith(("fc", "fd")) else 0
    return sorted(dict.fromkeys(addrs), key=lambda a: (rank(a), a))

def _server_macs():
    try:
        links = json.loads(subprocess.run(["ip", "-j", "link", "show"], capture_output=True, text=True, timeout=3).stdout or "[]")
        return {str(l.get("address", "")).lower() for l in links if MAC_RE.match(str(l.get("address", "")).lower())}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return set()

def _router_devices():
    def fetch(r):
        try:
            wifi = r.wifi_stations()
        except (OSError, ValueError):
            wifi = {}
        return r.devices(), r.blocked_macs(), wifi
    devices, blocked, wifi = router_call(fetch)
    ph = cached("pihole_network_devices", 60, _pihole_network_devices)
    neigh = _neighbor_ipv6()
    server = _server_macs()
    known = set()
    for d in devices:
        known.add(d["mac"])
        extra = ph.get(d["mac"], {})
        d["ipv6"] = _sort_ipv6(neigh.get(d["mac"], []) + extra.get("ipv6", []))
        d["vendor"] = extra.get("vendor", "")
        d["name"] = d["alias"] or d["hostname"] or d["vendor"] or ""
        d["blocked"] = d["mac"] in blocked
        d["is_server"] = d["mac"] in server
        d["wifi"] = wifi.get(d["mac"])
    # A blocked device may drop out of the router's list; keep it visible so
    # it can still be unblocked.
    for mac in blocked - known:
        extra = ph.get(mac, {})
        devices.append({"mac": mac, "ipv4": "", "hostname": "", "alias": "", "online": False, "port": "",
                        "band": "", "wired": False, "connected_for": "", "dhcp_vendor": "",
                        "ipv6": _sort_ipv6(extra.get("ipv6", [])), "vendor": extra.get("vendor", ""),
                        "name": extra.get("vendor", ""), "blocked": True, "is_server": mac in server, "wifi": None})
    def ipkey(d):
        try:
            return tuple(int(x) for x in d["ipv4"].split("."))
        except ValueError:
            return (999,)
    devices.sort(key=lambda d: (not d["blocked"], not d["online"], ipkey(d)))
    _apply_device_meta(devices)
    _apply_dns_activity(devices)
    _note_new_devices(devices)
    meta = device_meta()
    return {"ok": True, "groups": sorted({m.get("group") for m in meta.values() if m.get("group")}), "router": _ROUTER_STATE["model"] or "Router", "devices": devices,
            "online": sum(1 for d in devices if d["online"]), "blocked": len(blocked),
            "updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

def router_devices(fresh=False):
    if fresh:
        _CACHE.pop("router_devices", None)
    try:
        return cached("router_devices", ROUTER_CACHE_SECONDS, _router_devices)
    except RouterError as exc:
        return {"ok": False, "error": str(exc), "devices": []}

# The router's own "Save and Reboot" (System Tools > Configuration File):
# saves the running config, then restarts. The router drops the connection
# as it goes down, so a timeout or reset after sending counts as sent.
ROUTER_REBOOT_PAGE = "html/ssmp/cfgfile/cfgfile.asp"
ROUTER_REBOOT_CGI = ("set.cgi?x=InternetGatewayDevice.X_HW_DEBUG.SSP.DBSave"
                     "&y=InternetGatewayDevice.X_HW_DEBUG.SMP.DM.ResetBoard&RequestFile=" + ROUTER_REBOOT_PAGE)
SERVER_REBOOT_DELAY = 5   # seconds between the router and the server reboot

def router_reboot():
    """Restart the router and return when the command was sent (time.time()).
    Raises RouterError if it could not be sent. The router never answers a
    successful reboot, so waiting longer than SERVER_REBOOT_DELAY for it would
    only delay the server's own reboot."""
    def go(s):
        token = s.page_token(s.request("/" + ROUTER_REBOOT_PAGE))
        sent_at = time.time()
        try:
            s.request("/" + ROUTER_REBOOT_CGI, {"x.X_HW_Token": token}, timeout=SERVER_REBOOT_DELAY)
        except urllib.error.HTTPError as exc:
            raise RouterError(f"Router refused the reboot (HTTP {exc.code}).")
        except (TimeoutError, socket.timeout, ConnectionError, urllib.error.URLError, http.client.RemoteDisconnected):
            pass   # the router went down mid-answer
        return sent_at
    sent_at = router_call(go)
    with _ROUTER_LOCK:
        _ROUTER_HUB["s"] = None   # that login died with the router; no logout
    _DOCTOR["rebooted_at"] = sent_at
    log_event("router", "Router restarting", "Back in about 2-3 minutes", level="warn", auto=False)
    return sent_at

REBOOT_ANSWER_DELAY = 1.5   # lets the HTTP answer reach the phone before Wi-Fi drops

def _router_went_down(wait=60):
    """True once the router stops answering on its web port (it is restarting)."""
    host = urllib.parse.urlparse(ROUTER_URL).hostname
    port = urllib.parse.urlparse(ROUTER_URL).port or 80
    end = time.time() + wait
    while time.time() < end:
        try:
            socket.create_connection((host, port), timeout=2).close()
        except OSError:
            return True
        time.sleep(2)
    return False

def _reboot_worker(both):
    time.sleep(REBOOT_ANSWER_DELAY)
    try:
        sent_at = router_reboot()
    except (RouterError, OSError) as exc:
        log_event("router", "Router reboot failed", f"{exc}. The server was not restarted." if both else str(exc),
                  level="critical", auto=False)
        return
    if both:
        log_event("server", "Server rebooting", f"{SERVER_REBOOT_DELAY} s after the router", level="warn", auto=False)
        time.sleep(max(0, sent_at + SERVER_REBOOT_DELAY - time.time()))
        subprocess.run(["sudo", "reboot"], check=False, timeout=60)
    elif not _router_went_down():
        log_event("router", "Router did not restart", "It accepted the command but kept answering for 60 s.",
                  level="warn", auto=False)

def start_reboot(both):
    """Checks the router login now (so a failure is reported to the caller),
    then reboots in the background: the router, and for both=True the server
    SERVER_REBOOT_DELAY seconds after the router command went out."""
    log_event("router", "Reboot requested", "Router and server" if both else "Router only", auto=False)
    router_call(lambda s: s.page_token(s.request("/" + ROUTER_REBOOT_PAGE)))
    threading.Thread(target=_reboot_worker, args=(both,), name="reboot", daemon=True).start()
    return True

def reboot_router_and_server():
    return start_reboot(True)

def router_set_blocked(mac, block, name=""):
    mac = (mac or "").strip().lower().replace("-", ":")
    if not MAC_RE.match(mac):
        raise RouterError("Invalid MAC address.")
    if block and mac in _server_macs():
        raise RouterError("Refusing to block the server itself.")
    def change(r):
        if block:
            wired = any(d["mac"] == mac and d["wired"] for d in r.devices())
            r.block(mac, name, wired)
        else:
            r.unblock(mac)
    router_call(change)
    _CACHE.pop("router_devices", None)

# --- Router / ONU status (fiber signal, hardware, WAN) ---
ROUTER_STATUS_SECONDS = 60
ROUTER_HISTORY_FILE = "/home/saif/.dashboard_router_history.json"
ROUTER_SAMPLE_SECONDS = 600
ROUTER_HISTORY_DAYS = 7
ROUTER_RX_WARN = -25.0      # dBm: alert when the received fiber signal drops below this
ROUTER_NOTIFY_BIN = "/usr/local/bin/tg_notify.sh"
_ROUTER_HISTORY_LOCK = threading.Lock()
_ROUTER_ALERT = {"level": "ok"}

def _js_args(html, ctor):
    """Quoted arguments of the first `new ctor(...)` in a router page."""
    m = re.search(r"new " + ctor + r"\((.*?)\)\s*,\s*null\)", html, re.S)
    return [_unjs(x) for x in re.findall(r'"([^"]*)"', m.group(1))] if m else []

def _js_var(html, name):
    m = re.search(r"var " + name + r"\s*=\s*'([^']*)'", html)
    return _unjs(m.group(1)) if m else ""

def _fnum(value):
    try:
        return float(str(value).strip())
    except ValueError:
        return None

def _inum(value):
    v = _fnum(value)
    return int(v) if v is not None else None

def _is_private_v4(addr):
    try:
        ip = ipaddress.ip_address(addr)
        return ip.is_private or ip in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False

def _signal_level(value, low, high, warn=None):
    if value is None:
        return "unknown"
    if value < low or value > high:
        return "bad"
    if warn is not None and value < warn:
        return "warn"
    return "ok"

def _router_status_from(s):
    optic = s.request("/html/amp/opticinfo/opticinfo.asp")
    dev = s.request("/html/ssmp/deviceinfo/deviceinfo.asp")
    wan_js = s.request("/html/bbsp/common/wan_list_cache_wan.asp", b"")
    ont = s.request("/html/bbsp/common/ontstate.asp")

    o = _js_args(optic, "stOpticInfo")
    st = _js_args(optic, "stStats")
    ref = _js_var(optic, "opticTxRxRef")       # '0.5 to 5.0dBm:-27.0 to -8.0dBm'
    rng = [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?", ref)]
    tx_range = tuple(rng[0:2]) if len(rng) >= 4 else (0.5, 5.0)
    rx_range = tuple(rng[2:4]) if len(rng) >= 4 else (-27.0, -8.0)
    rx = _fnum(o[3]) if len(o) > 3 else None
    tx = _fnum(o[2]) if len(o) > 2 else None
    volt = _inum(o[4]) if len(o) > 4 else None
    ont_state = (re.search(r'new OntStateInfo\("[^"]*","[^"]*","([^"]*)"\)', ont) or [None, ""])[1]
    fiber = {
        "rx_dbm": rx, "tx_dbm": tx,
        "rx_range": list(rx_range), "tx_range": list(tx_range), "rx_warn": ROUTER_RX_WARN,
        "rx_level": _signal_level(rx, *rx_range, warn=ROUTER_RX_WARN),
        "tx_level": _signal_level(tx, *tx_range),
        "temperature_c": _inum(o[5]) if len(o) > 5 else None,
        "voltage_v": round(volt / 1000, 2) if volt else None,
        "bias_ma": _inum(o[6]) if len(o) > 6 else None,
        "module_vendor": o[9].strip() if len(o) > 9 else "",
        "wavelength_tx_nm": _inum(o[12]) if len(o) > 12 else None,
        "wavelength_rx_nm": _inum(o[13]) if len(o) > 13 else None,
        "pon_mode": _js_var(optic, "ontPonMode").upper(),
        "ont_state": ont_state,
        "online": ont_state.upper().startswith("O5"),
        "link_seconds": _inum(_js_var(optic, "LinkTime")),
        "tx_bytes": _inum(st[4]) if len(st) > 7 else None,
        "rx_bytes": _inum(st[5]) if len(st) > 7 else None,
    }

    d = _js_args(dev, "stDeviceInfo")
    device = {
        "model": d[4] if len(d) > 4 else _ROUTER_STATE["model"],
        "hardware": d[2] if len(d) > 2 else "",
        "firmware": d[3] if len(d) > 3 else "",
        "vendor": d[5] if len(d) > 5 else "",
        "firmware_date": d[6].strip() if len(d) > 6 else "",
        "mac": d[7].lower() if len(d) > 7 else "",
        "description": d[8] if len(d) > 8 else "",
        "uptime_seconds": _inum(_js_var(dev, "dev_uptime")),
        "cpu_pct": _inum(_js_var(dev, "cpuUsed").rstrip("%")),
        "mem_pct": _inum(_js_var(dev, "memUsed").rstrip("%")),
    }

    # WanPPP arguments follow the router's own constructor order. The PPPoE
    # username and password (indexes 19 and 20) are deliberately never read.
    w = _js_args(wan_js, "WanPPP")
    wan = {}
    if len(w) > 40:
        wan = {
            "type": "PPPoE", "name": w[8], "status": w[12] or w[5], "last_error": w[6],
            "ipv4": w[14], "gateway": w[15], "dns": [x for x in w[18].split(",") if x],
            "vlan": w[23], "mtu": w[37], "bras": w[38], "uptime_seconds": _inum(w[40]),
            "private_ip": _is_private_v4(w[14]),
        }
    return {"ok": True, "fiber": fiber, "device": device, "wan": wan,
            "updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

def _router_status():
    data = router_call(_router_status_from)
    _record_router_usage(data.get("fiber", {}))
    _record_router_sample(data)
    return data

def load_router_history():
    try:
        with open(ROUTER_HISTORY_FILE) as f:
            rows = json.load(f)
        return rows if isinstance(rows, list) else []
    except (OSError, ValueError):
        return []

def _record_router_sample(data):
    f = data.get("fiber", {})
    if f.get("rx_dbm") is None:
        return
    now = time.time()
    with _ROUTER_HISTORY_LOCK:
        rows = load_router_history()
        if rows and now - rows[-1].get("t", 0) < ROUTER_SAMPLE_SECONDS / 2:
            return
        rows.append({"t": int(now), "rx": f["rx_dbm"], "tx": f.get("tx_dbm"), "temp": f.get("temperature_c")})
        cutoff = now - ROUTER_HISTORY_DAYS * 86400
        rows = [r for r in rows if r.get("t", 0) >= cutoff]
        tmp = ROUTER_HISTORY_FILE + ".tmp"
        try:
            with open(tmp, "w") as fh:
                json.dump(rows, fh)
            os.replace(tmp, ROUTER_HISTORY_FILE)
        except OSError:
            pass
    _check_router_alert(f)

def _router_notify(text):
    try:
        subprocess.Popen([ROUTER_NOTIFY_BIN, text], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass

def _check_router_alert(f):
    level = "down" if not f.get("online") else ("weak" if f.get("rx_level") in ("warn", "bad") else "ok")
    prev = _ROUTER_ALERT["level"]
    _ROUTER_ALERT["level"] = level
    if level == prev:
        return
    if level == "weak":
        log_event("fiber", f"Fiber signal weak: Rx {f['rx_dbm']} dBm", f"Normal range {f['rx_range'][0]} to {f['rx_range'][1]} dBm", level="warn")
        _router_notify(f"Fiber signal weak: Rx {f['rx_dbm']} dBm (normal {f['rx_range'][0]} to {f['rx_range'][1]})")
    elif level == "down":
        log_event("fiber", "Fiber link down", f"ONU state {f.get('ont_state') or 'unknown'}", level="critical")
        _router_notify(f"Fiber link DOWN (ONU state {f.get('ont_state') or 'unknown'})")
    elif prev in ("weak", "down"):
        log_event("fiber", f"Fiber back to normal: Rx {f['rx_dbm']} dBm")
        _router_notify(f"Fiber signal back to normal: Rx {f['rx_dbm']} dBm")

def router_status(fresh=False):
    if fresh:
        _CACHE.pop("router_status", None)
    try:
        data = dict(cached("router_status", ROUTER_STATUS_SECONDS, _router_status))
    except RouterError as exc:
        data = {"ok": False, "error": str(exc)}
    except (OSError, ValueError) as exc:
        data = {"ok": False, "error": f"Router status failed: {exc}"}
    data["router"] = _ROUTER_STATE["model"] or "Router"
    return data

def router_history(hours=24):
    cutoff = time.time() - max(1, min(hours, ROUTER_HISTORY_DAYS * 24)) * 3600
    return [r for r in load_router_history() if r.get("t", 0) >= cutoff]

def router_sampler():
    time.sleep(30)
    while True:
        if ROUTER_URL and ROUTER_USER and ROUTER_PASSWORD:
            router_status(fresh=True)
        time.sleep(ROUTER_SAMPLE_SECONDS)

# --- Router traffic: live speed (while someone watches) and usage history ---
ROUTER_LIVE_INTERVAL = 2.0
ROUTER_LIVE_KEEP = 20          # seconds one viewer request keeps live polling on
ROUTER_LIVE_POINTS = 90
ROUTER_MAX_BYTES_PER_SEC = 2.5e8   # above 2 Gb/s a delta is a counter reset, not traffic
_ROUTER_LIVE = {"wanted": 0.0, "prev": None, "points": [], "error": ""}
_ROUTER_LIVE_LOCK = threading.Lock()

ROUTER_USAGE_FILE = "/home/saif/.dashboard_router_usage.json"
ROUTER_USAGE_DAYS = 90
_ROUTER_USAGE_LOCK = threading.Lock()

def _router_live_tick():
    try:
        sent, recv = router_call(lambda s: s.wan_counters())
    except (RouterError, OSError, ValueError) as exc:
        with _ROUTER_LIVE_LOCK:
            _ROUTER_LIVE["error"] = str(exc)
            _ROUTER_LIVE["prev"] = None
        return
    now = time.time()
    with _ROUTER_LIVE_LOCK:
        prev = _ROUTER_LIVE["prev"]
        _ROUTER_LIVE["prev"] = (now, sent, recv)
        _ROUTER_LIVE["error"] = ""
        if not prev:
            return
        dt = now - prev[0]
        up = ((sent - prev[1]) % 2 ** 32) / dt if dt > 0 else -1
        down = ((recv - prev[2]) % 2 ** 32) / dt if dt > 0 else -1
        if 0 <= up <= ROUTER_MAX_BYTES_PER_SEC and 0 <= down <= ROUTER_MAX_BYTES_PER_SEC:
            pts = _ROUTER_LIVE["points"]
            pts.append({"t": round(now, 1), "down_bps": int(down * 8), "up_bps": int(up * 8)})
            del pts[:-ROUTER_LIVE_POINTS]

def router_live_loop():
    while True:
        time.sleep(ROUTER_LIVE_INTERVAL)
        if time.time() - _ROUTER_LIVE["wanted"] < ROUTER_LIVE_KEEP:
            _router_live_tick()
        elif _ROUTER_LIVE["prev"] is not None:
            with _ROUTER_LIVE_LOCK:
                _ROUTER_LIVE["prev"] = None
                _ROUTER_LIVE["points"] = []
        _router_hub_reap()

def router_live():
    """Whole-router speed. Each call keeps sampling on for ROUTER_LIVE_KEEP seconds."""
    _ROUTER_LIVE["wanted"] = time.time()
    with _ROUTER_LIVE_LOCK:
        pts = list(_ROUTER_LIVE["points"])
        err = _ROUTER_LIVE["error"]
    last = pts[-1] if pts else {}
    return {"ok": not err, "error": err, "interval": ROUTER_LIVE_INTERVAL, "points": pts,
            "down_bps": last.get("down_bps"), "up_bps": last.get("up_bps"),
            "peak_down_bps": max((p["down_bps"] for p in pts), default=None),
            "peak_up_bps": max((p["up_bps"] for p in pts), default=None),
            "starting": not pts and not err}

def load_router_usage():
    try:
        with open(ROUTER_USAGE_FILE) as f:
            u = json.load(f)
        if isinstance(u, dict) and isinstance(u.get("hours"), dict):
            return u
    except (OSError, ValueError):
        pass
    return {"hours": {}, "last": None}

def _record_router_usage(f):
    """Add the fiber byte counters' growth since the last reading to the current hour."""
    rx, tx = f.get("rx_bytes"), f.get("tx_bytes")
    if not isinstance(rx, int) or not isinstance(tx, int):
        return
    with _ROUTER_USAGE_LOCK:
        u = load_router_usage()
        last = u.get("last") or {}
        if "rx" in last:
            d_rx, d_tx = rx - last["rx"], tx - last["tx"]
            if d_rx < 0 or d_tx < 0:          # the router restarted and its counters reset
                d_rx, d_tx = rx, tx
            if d_rx or d_tx:
                key = datetime.now().strftime("%Y-%m-%d %H")
                cur = u["hours"].get(key, [0, 0])
                u["hours"][key] = [cur[0] + d_rx, cur[1] + d_tx]
        u["last"] = {"rx": rx, "tx": tx, "t": int(time.time())}
        cutoff = (datetime.now() - timedelta(days=ROUTER_USAGE_DAYS)).strftime("%Y-%m-%d %H")
        u["hours"] = {k: v for k, v in u["hours"].items() if k >= cutoff}
        tmp = ROUTER_USAGE_FILE + ".tmp"
        try:
            with open(tmp, "w") as fh:
                json.dump(u, fh)
            os.replace(tmp, ROUTER_USAGE_FILE)
        except OSError:
            pass

def router_usage(days=30):
    days = max(1, min(int(days), ROUTER_USAGE_DAYS))
    hours = load_router_usage()["hours"]
    now = datetime.now()
    first = min(hours) if hours else None
    hourly = []
    for i in range(47, -1, -1):
        key = (now - timedelta(hours=i)).strftime("%Y-%m-%d %H")
        if first and key >= first:
            v = hours.get(key, [0, 0])
            hourly.append({"hour": key, "down": v[0], "up": v[1]})
    per_day = {}
    for k, v in hours.items():
        d = per_day.setdefault(k[:10], [0, 0])
        d[0] += v[0]
        d[1] += v[1]
    daily = []
    for i in range(days - 1, -1, -1):
        key = (now - timedelta(days=i)).strftime("%Y-%m-%d")
        if first and key >= first[:10]:
            v = per_day.get(key, [0, 0])
            daily.append({"day": key, "down": v[0], "up": v[1]})
    def total(keys):
        return {"down": sum(per_day[k][0] for k in keys), "up": sum(per_day[k][1] for k in keys)}
    today = now.strftime("%Y-%m-%d")
    yesterday = (now - timedelta(days=1)).strftime("%Y-%m-%d")
    month = now.strftime("%Y-%m")
    last30 = (now - timedelta(days=29)).strftime("%Y-%m-%d")
    return {"ok": True, "tracking_since": first, "hourly": hourly, "daily": daily,
            "today": total([k for k in per_day if k == today]),
            "yesterday": total([k for k in per_day if k == yesterday]),
            "month": total([k for k in per_day if k.startswith(month)]),
            "last_30_days": total([k for k in per_day if k >= last30])}

# --- Event log: one timeline of what happened (fiber, internet, devices,
#     schedules, services). The app polls it for phone notifications. ---
EVENTS_FILE = "/home/saif/.dashboard_events.json"
EVENTS_KEEP = 1500
EVENTS_DAYS = 30
_EVENTS_LOCK = threading.Lock()

def _load_json(path, default):
    try:
        with open(path) as fh:
            value = json.load(fh)
        return value if isinstance(value, type(default)) else default
    except (OSError, ValueError):
        return default

def _save_json(path, value):
    tmp = path + ".tmp"
    try:
        with open(tmp, "w") as fh:
            json.dump(value, fh)
        os.replace(tmp, path)
    except OSError:
        pass

def log_event(kind, title, detail="", level="info", **extra):
    """level: info, warn or critical. Returns the stored event."""
    now = time.time()
    with _EVENTS_LOCK:
        rows = _load_json(EVENTS_FILE, [])
        next_id = (rows[-1].get("id", 0) + 1) if rows else 1
        event = {"id": next_id, "t": int(now), "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                 "kind": kind, "level": level, "title": title, "detail": detail}
        event.update({k: v for k, v in extra.items() if v is not None})
        rows.append(event)
        cutoff = now - EVENTS_DAYS * 86400
        rows = [r for r in rows if r.get("t", 0) >= cutoff][-EVENTS_KEEP:]
        _save_json(EVENTS_FILE, rows)
    push_event_async(event)
    if kind in WIDGET_KINDS:
        widget_ping()
    telegram_event_async(event)
    return event

def list_events(since=0, limit=100, kinds=None):
    rows = _load_json(EVENTS_FILE, [])
    last_id = rows[-1].get("id", 0) if rows else 0
    if since:
        rows = [r for r in rows if r.get("id", 0) > since]
    if kinds:
        rows = [r for r in rows if r.get("kind") in kinds]
    limit = max(1, min(int(limit), 500))
    rules = notify_rules()
    out = [dict(r, notify=event_should_notify(r, rules)) for r in reversed(rows[-limit:])]
    return {"ok": True, "last_id": last_id, "events": out, "notify": {"unreachable": rules["unreachable"]}}

# --- Phone notifications are decided here, on the server: each event in
#     /api/v1/events carries notify=true/false and the app only follows it.
#     Edited from the web dashboard (Event Log -> Phone notifications). ---
NOTIFY_FILE = "/home/saif/.dashboard_notify.json"
NOTIFY_CATEGORIES = [   # key, event kinds, label, on by default
    ("youtube", {"youtube"}, "YouTube block turning on or off", True),
    ("blocklists", {"blocklist"}, "Other Pi-hole block groups on or off (games, Google Play…)", True),
    ("pihole", {"pihole"}, "Pi-hole ad blocking on or off", True),
    ("services", {"service"}, "Services starting or stopping (Tailscale, VPN, Jellyfin…)", True),
    ("schedules", {"schedule"}, "Device block schedules", True),
    ("devices", {"device_new"}, "New device on the network", True),
    ("fiber", {"fiber", "internet"}, "Fiber and internet", True),
    ("system", {"disk", "temperature", "server", "router"}, "Disk, temperature and reboots", True),
    ("sound", {"sound", "sound_hour"}, "Sounds at home: a summary every hour, a siren right away", True),
    ("power", {"power"}, "Power source changes (national grid or generator)", True),
    ("genbal", {"genbal"}, "Generator balance: ask for the reading, warn when it is running low or a period used more than usual", True),
    ("summary", {"summary"}, "Daily summary at 10 PM", True),
    ("heal", {"heal"}, "Self-repair: services, disk and battery", True),
    ("app", {"app_update"}, "New version of the phone app", True),
]
NOTIFY_FLAGS = [        # key, label, default
    ("manual", "Also notify for changes made by hand from the dashboard or app", False),
    ("unreachable", "Phone: server unreachable for 30 minutes, and back", False),
]
_NOTIFY_LOCK = threading.Lock()

def notify_rules():
    saved = _load_json(NOTIFY_FILE, {})
    saved = saved if isinstance(saved, dict) else {}
    rules = {k: bool(saved.get(k, d)) for k, _, _, d in NOTIFY_CATEGORIES}
    rules.update({k: bool(saved.get(k, d)) for k, _, d in NOTIFY_FLAGS})
    return rules

def save_notify_rules(data):
    with _NOTIFY_LOCK:
        rules = notify_rules()
        for k in rules:
            if k in data:
                rules[k] = bool(data[k])
        _save_json(NOTIFY_FILE, rules)
    return rules

def notify_rules_payload():
    rules = notify_rules()
    return {"ok": True, "rules": rules,
            "categories": [{"key": k, "label": label, "on": rules[k]} for k, _, label, _ in NOTIFY_CATEGORIES],
            "flags": [{"key": k, "label": label, "on": rules[k]} for k, label, _ in NOTIFY_FLAGS]}

def event_should_notify(e, rules=None):
    rules = rules or notify_rules()
    kind = e.get("kind")
    if kind == "server" and str(e.get("title", "")).startswith("Dashboard"):
        return False                      # dashboard restart, not a reboot
    if e.get("quiet"):                    # a loud sound: told in the hourly summary
        return False
    if kind in ("device_block", "wol"):  # always done by hand
        return rules["manual"]
    cat = next((k for k, kinds, _, _ in NOTIFY_CATEGORIES if kind in kinds), None)
    if not cat or not rules.get(cat):
        return False
    if e.get("auto") is False and not rules["manual"]:
        return False
    return True

# Changes started from the dashboard or app are marked by hand, so the watcher
# can tell them apart from cron jobs, timers and Pi-hole's own pause timer.
_MANUAL_AT = {}
MANUAL_WINDOW = 180

def note_manual(*keys):
    now = time.time()
    for k in keys:
        _MANUAL_AT[k] = now

def recent_manual(key):
    return time.time() - _MANUAL_AT.get(key, 0) < MANUAL_WINDOW

# --- Device names and groups chosen in the app (the router's own names are
#     often empty or cryptic). ---
DEVICE_META_FILE = "/home/saif/.dashboard_device_meta.json"
KNOWN_DEVICES_FILE = "/home/saif/.dashboard_known_devices.json"
_DEVICE_META_LOCK = threading.Lock()
DEVICE_GROUP_MAX = 32

def _norm_mac(mac):
    mac = str(mac or "").strip().lower().replace("-", ":")
    return mac if MAC_RE.match(mac) else ""

def device_meta():
    return _load_json(DEVICE_META_FILE, {})

def set_device_meta(mac, name=None, group=None):
    mac = _norm_mac(mac)
    if not mac:
        raise ValueError("Invalid MAC address.")
    with _DEVICE_META_LOCK:
        meta = device_meta()
        entry = dict(meta.get(mac, {}))
        if name is not None:
            entry["name"] = str(name).strip()[:48]
        if group is not None:
            entry["group"] = str(group).strip()[:DEVICE_GROUP_MAX]
        entry = {k: v for k, v in entry.items() if v}
        if entry:
            meta[mac] = entry
        else:
            meta.pop(mac, None)
        _save_json(DEVICE_META_FILE, meta)
    _CACHE.pop("router_devices", None)
    return entry

def _apply_device_meta(devices):
    meta = device_meta()
    for d in devices:
        m = meta.get(d["mac"], {})
        d["router_name"] = d.get("name", "")
        d["custom_name"] = m.get("name", "")
        d["group"] = m.get("group", "")
        if d["custom_name"]:
            d["name"] = d["custom_name"]

def _note_new_devices(devices):
    """Log an event the first time a MAC shows up. The first run only learns."""
    known = _load_json(KNOWN_DEVICES_FILE, {})
    first_run = not known
    now = int(time.time())
    changed = False
    for d in devices:
        if d["mac"] in known:
            continue
        known[d["mac"]] = now
        changed = True
        if not first_run:
            label = d.get("name") or d.get("vendor") or "Unknown device"
            log_event("device_new", f"New device joined: {label}",
                      f"{d['mac']} · {d.get('ipv4') or 'no IPv4'}{' · ' + d['band'] if d.get('band') else ''}",
                      level="warn", mac=d["mac"])
    if changed:
        _save_json(KNOWN_DEVICES_FILE, known)

# --- DNS activity per device from Pi-hole (the router has no per-device
#     traffic counters, so query counts are the best per-device signal). ---
def _pihole_client_activity():
    """IPv4 -> {'queries': n, 'blocked': n} over Pi-hole's 24 h window."""
    out = {}
    for blocked in (False, True):
        j = _ph_get(f"/stats/top_clients?count=200{'&blocked=true' if blocked else ''}") or {}
        for c in j.get("clients", []) if isinstance(j, dict) else []:
            ip = str(c.get("ip") or "")
            if ip:
                out.setdefault(ip, {"queries": 0, "blocked": 0})["blocked" if blocked else "queries"] = int(c.get("count") or 0)
    if out:
        return out
    try:
        sql = ("SELECT client, count(*), sum(status IN (1,4,5,6,7,8,9,10,11,15,16)) FROM queries "
               "WHERE timestamp >= strftime('%s','now','-1 day') GROUP BY client;")
        for line in _pihole_sql(sql).splitlines():
            p = line.split("|")
            if len(p) == 3:
                out[p[0]] = {"queries": int(p[1] or 0), "blocked": int(p[2] or 0)}
    except Exception:
        pass
    return out

def _apply_dns_activity(devices):
    try:
        activity = cached("pihole_client_activity", 120, _pihole_client_activity)
    except Exception:
        activity = {}
    for d in devices:
        d["dns"] = activity.get(d.get("ipv4") or "")

# --- Block schedules (bedtime etc.): block devices or a whole group during a
#     time window on chosen weekdays, then unblock them again. ---
SCHEDULES_FILE = "/home/saif/.dashboard_schedules.json"
SCHEDULE_STATE_FILE = "/home/saif/.dashboard_schedule_state.json"
SCHEDULE_TICK = 60
_SCHEDULE_LOCK = threading.Lock()
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")

def load_schedules():
    return _load_json(SCHEDULES_FILE, [])

def _clean_schedule(data, existing=None):
    s = dict(existing or {})
    name = str(data.get("name", s.get("name", ""))).strip()[:40]
    start = str(data.get("start", s.get("start", ""))).strip()
    end = str(data.get("end", s.get("end", ""))).strip()
    days = data.get("days", s.get("days", list(range(7))))
    macs = data.get("macs", s.get("macs", []))
    group = str(data.get("group", s.get("group", ""))).strip()[:DEVICE_GROUP_MAX]
    if not name:
        raise ValueError("Give the schedule a name.")
    if not (_TIME_RE.match(start) and _TIME_RE.match(end)) or start == end:
        raise ValueError("Start and end must be different HH:MM times.")
    if not isinstance(days, list) or not days or any(not isinstance(x, int) or x < 0 or x > 6 for x in days):
        raise ValueError("Pick at least one day (0 = Monday … 6 = Sunday).")
    if not isinstance(macs, list):
        raise ValueError("macs must be a list.")
    macs = sorted({m for m in (_norm_mac(x) for x in macs) if m})
    if not macs and not group:
        raise ValueError("Pick at least one device or a group.")
    server = _server_macs()
    if any(m in server for m in macs):
        raise ValueError("The server itself cannot be scheduled for blocking.")
    s.update({"name": name, "start": start, "end": end, "days": sorted(set(days)), "macs": macs,
              "group": group, "enabled": bool(data.get("enabled", s.get("enabled", True)))})
    return s

def save_schedule(data, sid=None):
    with _SCHEDULE_LOCK:
        rows = load_schedules()
        if sid:
            for i, row in enumerate(rows):
                if row.get("id") == sid:
                    rows[i] = _clean_schedule(data, row)
                    saved = rows[i]
                    break
            else:
                raise KeyError(sid)
        else:
            saved = _clean_schedule(data)
            saved["id"] = secrets.token_hex(4)
            rows.append(saved)
        _save_json(SCHEDULES_FILE, rows)
    threading.Thread(target=schedule_tick, name="schedule-apply", daemon=True).start()
    return saved

def delete_schedule(sid):
    with _SCHEDULE_LOCK:
        rows = load_schedules()
        kept = [r for r in rows if r.get("id") != sid]
        if len(kept) == len(rows):
            raise KeyError(sid)
        _save_json(SCHEDULES_FILE, kept)
    threading.Thread(target=schedule_tick, name="schedule-apply", daemon=True).start()

def schedule_active(s, now=None):
    """True while now falls in the window. A window that crosses midnight
    belongs to the day it starts on."""
    if not s.get("enabled", True):
        return False
    now = now or datetime.now()
    hm = now.strftime("%H:%M")
    start, end = s["start"], s["end"]
    if start < end:
        return now.weekday() in s["days"] and start <= hm < end
    if hm >= start:
        return now.weekday() in s["days"]
    if hm < end:
        return (now.weekday() - 1) % 7 in s["days"]
    return False

def _schedule_targets(s, meta):
    macs = set(s.get("macs", []))
    if s.get("group"):
        macs |= {mac for mac, m in meta.items() if m.get("group") == s["group"]}
    return macs - _server_macs()

def schedule_tick(now=None):
    """Block what an active schedule covers and unblock what this scheduler
    blocked once no schedule covers it. A device the user blocked by hand is
    never unblocked here."""
    if not (ROUTER_URL and ROUTER_USER and ROUTER_PASSWORD):
        return
    with _SCHEDULE_LOCK:
        meta = device_meta()
        wanted = {}
        for s in load_schedules():
            if schedule_active(s, now):
                for mac in _schedule_targets(s, meta):
                    wanted.setdefault(mac, s["name"])
        state = _load_json(SCHEDULE_STATE_FILE, {})   # mac -> schedule name it blocked for
        to_block = [m for m in wanted if m not in state]
        to_unblock = [m for m in state if m not in wanted]
        if not to_block and not to_unblock:
            return
        try:
            blocked_now = router_call(lambda r: r.blocked_macs())
        except (RouterError, OSError) as exc:
            print(f"schedule: router unavailable: {exc}", flush=True)
            return
        for mac in to_block:
            label = meta.get(mac, {}).get("name") or mac
            if mac in blocked_now:
                continue   # already blocked by hand: leave it to the user
            try:
                router_set_blocked(mac, True, label)
                state[mac] = wanted[mac]
                log_event("schedule", f"{label} blocked by schedule", wanted[mac], mac=mac)
            except (RouterError, OSError) as exc:
                log_event("schedule", f"Schedule could not block {label}", str(exc), level="warn", mac=mac)
        for mac in to_unblock:
            label = meta.get(mac, {}).get("name") or mac
            try:
                if mac in blocked_now:
                    router_set_blocked(mac, False)
                log_event("schedule", f"{label} unblocked, schedule ended", state.get(mac, ""), mac=mac)
                state.pop(mac, None)
            except (RouterError, OSError) as exc:
                log_event("schedule", f"Schedule could not unblock {label}", str(exc), level="warn", mac=mac)
        _save_json(SCHEDULE_STATE_FILE, state)

def schedule_forget(mac):
    """A manual unblock ends the scheduler's claim on that device."""
    with _SCHEDULE_LOCK:
        state = _load_json(SCHEDULE_STATE_FILE, {})
        if state.pop(mac, None) is not None:
            _save_json(SCHEDULE_STATE_FILE, state)

def schedules_payload():
    meta = device_meta()
    state = _load_json(SCHEDULE_STATE_FILE, {})
    rows = []
    for s in load_schedules():
        row = dict(s)
        row["active"] = schedule_active(s)
        row["targets"] = sorted(_schedule_targets(s, meta))
        rows.append(row)
    groups = sorted({m.get("group") for m in meta.values() if m.get("group")})
    return {"ok": True, "schedules": rows, "groups": groups, "blocked_by_schedule": state}

def schedule_loop():
    time.sleep(20)
    while True:
        try:
            schedule_tick()
        except Exception as exc:   # never let the loop die
            print(f"schedule loop: {exc}", flush=True)
        time.sleep(SCHEDULE_TICK)

# --- Wake-on-LAN ---
def wake_on_lan(mac):
    mac = _norm_mac(mac)
    if not mac:
        raise ValueError("Invalid MAC address.")
    packet = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16
    targets = {"255.255.255.255"}
    for a in server_ips().get("ipv4", []):
        if a.get("kind") == "LAN" and a.get("prefix"):
            try:
                targets.add(str(ipaddress.ip_network(f"{a['address']}/{a['prefix']}", strict=False).broadcast_address))
            except ValueError:
                pass
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for host in targets:
            for port in (9, 7):
                try:
                    sock.sendto(packet, (host, port))
                except OSError:
                    pass
    return sorted(targets)

# --- Watcher: turns state changes into events (internet, services, disk,
#     temperature) and checks for new devices every few minutes. ---
WATCH_SECONDS = 60
WATCH_DEVICES_EVERY = 5      # minutes
WATCH_SERVICES = {           # unit -> (label, level when it stops)
    "pihole-FTL": ("Pi-hole DNS", "critical"),
    "tailscaled": ("Tailscale", "critical"),
    "jellyfin": ("Jellyfin", "info"),
    "filebrowser": ("File Browser", "info"),
    "openvpn-client@proton": ("Proton VPN", "info"),
    "docker": ("Docker", "warn"),
}
DISK_WARN_PCT = 90
TEMP_WARN_C = 80
_WATCH = {}

def _watch_change(key, value, on_change):
    prev = _WATCH.get(key)
    _WATCH[key] = value
    if prev is not None and prev != value:
        on_change(prev, value)

def watch_tick(n=0):
    # Internet down/back events come from doctor_tick(), with the cause.
    for unit, (label, level) in WATCH_SERVICES.items():
        state = svc(unit)
        if state == "unknown":    # systemctl gave no answer (slow or busy), not a real stop
            continue
        _watch_change(f"svc:{unit}", state, lambda p, v, label=label, level=level, unit=unit: (
            log_event("service", f"{label} stopped", f"{unit}: {v}", level=level, unit=unit, auto=not recent_manual(f"svc:{unit}")) if p == "active"
            else log_event("service", f"{label} is running", unit, unit=unit, auto=not recent_manual(f"svc:{unit}")) if v == "active" else None))
    watch_pihole()
    d = disk()
    _watch_change("disk_high", d >= DISK_WARN_PCT, lambda p, v: log_event(
        "disk", f"Disk {d}% full" if v else f"Disk back to {d}%", "Free some space on the server." if v else "",
        level="warn" if v else "info"))
    t = temp()
    _watch_change("temp_high", t >= TEMP_WARN_C, lambda p, v: log_event(
        "temperature", f"Server hot: {t}°C" if v else f"Server temperature normal: {t}°C", level="warn" if v else "info"))
    if ROUTER_URL and ROUTER_USER and ROUTER_PASSWORD and n % WATCH_DEVICES_EVERY == 0:
        router_devices(fresh=True)
    if _TG_QUEUE:
        telegram_retry_tick()

def _group_event(name, on):
    auto = not recent_manual("groups")
    if "youtube" in name.lower():
        log_event("youtube", "YouTube blocked" if on else "YouTube unblocked", f"Pi-hole group {name}",
                  level="info", group=name, auto=auto)
    else:
        log_event("blocklist", f"{name} turned on" if on else f"{name} turned off", f"Pi-hole group {name}",
                  level="info", group=name, auto=auto)

def watch_pihole():
    """Block groups switched by cron jobs, timers or by hand, and ad blocking."""
    for g in pihole_groups():
        if str(g.get("id")) in ("", "0") or g.get("enabled") not in ("0", "1"):
            continue
        name = str(g.get("name") or g.get("id"))
        _watch_change(f"grp:{g['id']}", g["enabled"] == "1", lambda p, v, name=name: _group_event(name, v))
    state = pihole()
    if state in ("Enabled", "Disabled"):
        def changed(p, v):
            pause = (pihole_pause_state() if v == "Disabled" else None) or {}
            mins = max(1, round((pause.get("ends_at", 0) - time.time()) / 60)) if pause.get("ends_at") else 0
            log_event("pihole", "Pi-hole blocking on" if v == "Enabled" else "Pi-hole blocking off",
                      f"Paused for {mins} min" if mins else "", level="info" if v == "Enabled" else "warn",
                      auto=not recent_manual("pihole"))
        _watch_change("pihole_blocking", state, changed)

def event_watcher():
    time.sleep(15)
    try:
        boot = float(open("/proc/uptime").read().split()[0])
    except (OSError, ValueError):
        boot = 9999
    log_event("server", "Server started" if boot < 600 else f"Dashboard {VERSION} started",
              f"Up {int(boot // 60)} min" if boot < 600 else "")
    n = 0
    while True:
        try:
            watch_tick(n)
        except Exception as exc:
            print(f"event watcher: {exc}", flush=True)
        n += 1
        time.sleep(WATCH_SECONDS)

# --- Small status digest for the phone's home-screen widget and background
#     checks: cheap, cached values only. ---
_UNIT_INSTALLED = {}

def _unit_installed(unit):
    """False for services this server does not have (e.g. Docker not installed)."""
    if unit not in _UNIT_INSTALLED:
        _UNIT_INSTALLED[unit] = sh(f"systemctl show -p LoadState --value {unit}").strip() not in ("not-found", "")
    return _UNIT_INSTALLED[unit]

def widget_payload():
    f = {}
    try:
        st = cached("router_status", 600, _router_status) if (ROUTER_URL and ROUTER_USER and ROUTER_PASSWORD) else {}
        f = st.get("fiber", {}) if isinstance(st, dict) else {}
    except (RouterError, OSError, ValueError):
        f = {}
    usage = router_usage(1)
    devices = _CACHE.get("router_devices")
    online = None
    if isinstance(devices, tuple) and len(devices) == 2 and isinstance(devices[1], dict):
        online = devices[1].get("online")
    rows = _load_json(EVENTS_FILE, [])
    groups = {str(g.get("name")): g.get("enabled") == "1" for g in pihole_groups() if str(g.get("id")) != "0"}
    last = rows[-1] if rows else {}
    down = [label for unit, (label, level) in WATCH_SERVICES.items()
            if level != "info" and _unit_installed(unit) and svc(unit) not in ("active", "unknown")]
    return {"ok": True, "version": VERSION, "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "uptime": uptime(),
            "youtube_blocked": groups.get("YouTube_Block"),
            "blocklists_on": sorted(n for n, on in groups.items() if on and "youtube" not in n.lower()),
            "pihole_blocking": {"Enabled": True, "Disabled": False}.get(pihole()),
            "tailscale": svc("tailscaled") == "active",
            "services_down": down,
            "last_event": {k: last.get(k) for k in ("id", "time", "kind", "level", "title", "detail", "auto")} if last else None,
            "internet": internet(), "cpu": cpu(), "ram": ram(), "disk": disk(), "temp": temp(),
            "pihole": svc("pihole-FTL") == "active",
            "rx_dbm": f.get("rx_dbm"), "rx_level": f.get("rx_level"), "fiber_online": f.get("online"),
            "today_down": usage["today"]["down"], "today_up": usage["today"]["up"],
            "devices_online": online, "last_event_id": rows[-1].get("id", 0) if rows else 0,
            "power": {k: v for k, v in power_payload().items() if k in ("source", "label", "changed_at", "ac", "on_battery_since", "battery", "suspect")},
            "generator_today": _widget_generator_today(),
            "genbal": _widget_genbal()}

def _widget_generator_today():
    """Seconds on the generator since midnight, or None."""
    try:
        return power_report(1)["today"]["generator"]
    except Exception as exc:
        print("widget generator hours failed:", exc, flush=True)
        return None

def _widget_genbal():
    """Just what the widget needs about the generator balance, or not
    configured. Never lets a balance error break the whole widget."""
    try:
        g = genbal_payload()
        if not g.get("configured"):
            return {"configured": False}
        pend = g.get("pending") or []
        target = pend[-1] if pend else g.get("current")  # oldest period waiting, else the one now
        out = {"configured": True, "balance": g.get("balance"), "balance_kwh": g.get("balance_kwh"),
               "days_left": g.get("days_left"), "low": g.get("low", False), "pending": len(pend),
               "spent_today": g["today"]["spent"], "spent_month": round(g["month"]["spent"], 3),
               # Lets the phone know which period it is while it is offline.
               "slots": [f"{s['from']}-{s['to']}" for s in g.get("slots") or []],
               "last_slot": next((r["key"] for r in g.get("rows") or [] if r["status"] != "upcoming"), None)}
        if target:
            out["entry_key"] = target.get("key")
            out["entry_from"] = target.get("from")
            out["entry_to"] = target.get("to")
            out["entry_day"] = target.get("day")
        return out
    except Exception as exc:
        print("widget genbal failed:", exc, flush=True)
        return {"configured": False}

# --- Server IP addresses (IPv4 and IPv6) ---
# Interface name prefix -> what the address is for. Docker bridges are left out.
IFACE_KINDS = (("tailscale", "Tailscale"), ("tun", "VPN"), ("wg", "VPN"),
               ("docker", None), ("br-", None), ("veth", None))
PUBLIC_IP_SOURCES = {
    "4": ("https://ipv4.icanhazip.com", "https://api.ipify.org"),
    "6": ("https://ipv6.icanhazip.com", "https://api6.ipify.org"),
}
PUBLIC_IP_TTL = 600
_PUBLIC_IP = {"ipv4": None, "ipv6": None, "checked": 0.0}
_PUBLIC_IP_LOCK = threading.Lock()

def _lookup_public_ip(version):
    for url in PUBLIC_IP_SOURCES[version]:
        try:
            out = subprocess.run(["curl", f"-{version}", "-s", "-m", "4", url],
                                 capture_output=True, text=True, timeout=6).stdout.strip()
            ipaddress.ip_address(out)
            return out
        except (OSError, subprocess.TimeoutExpired, ValueError):
            continue
    return None

def _refresh_public_ips():
    try:
        _PUBLIC_IP.update(ipv4=_lookup_public_ip("4"), ipv6=_lookup_public_ip("6"), checked=time.time())
    finally:
        _PUBLIC_IP_LOCK.release()

def public_ips():
    """Addresses the internet sees. Looked up in the background every 10
    minutes, so a page load never waits on an outside service."""
    if time.time() - _PUBLIC_IP["checked"] > PUBLIC_IP_TTL and _PUBLIC_IP_LOCK.acquire(blocking=False):
        threading.Thread(target=_refresh_public_ips, name="public-ip", daemon=True).start()
    return {"ipv4": _PUBLIC_IP["ipv4"], "ipv6": _PUBLIC_IP["ipv6"]}

def server_ips():
    """Every global IPv4/IPv6 address on the server's interfaces, plus the
    public addresses, grouped for display."""
    try:
        links = json.loads(subprocess.run(["ip", "-j", "addr", "show"], capture_output=True,
                                          text=True, timeout=3).stdout or "[]")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        links = []
    rows = []
    for link in links if isinstance(links, list) else []:
        name = str(link.get("ifname", ""))
        if not name or name == "lo":
            continue
        kind = next((label for prefix, label in IFACE_KINDS if name.startswith(prefix)), "LAN")
        if kind is None:
            continue
        for info in link.get("addr_info", []):
            if info.get("scope") != "global" or info.get("family") not in ("inet", "inet6"):
                continue
            v6 = info["family"] == "inet6"
            temporary = bool(info.get("temporary"))
            if kind == "LAN" and v6:
                label = "Temporary (privacy)" if temporary else "Global (stable)"
            else:
                label = kind
            rows.append({"iface": name, "kind": kind, "label": label,
                         "family": "IPv6" if v6 else "IPv4", "address": info.get("local", ""),
                         "prefix": info.get("prefixlen"), "temporary": temporary})
    order = {"LAN": 0, "Tailscale": 1, "VPN": 2}
    rows.sort(key=lambda r: (order.get(r["kind"], 3), r["temporary"]))
    public = public_ips()
    gateway = sh("ip -4 route show default 2>/dev/null | awk '{print $3; exit}'")
    return {
        "ipv4": [r for r in rows if r["family"] == "IPv4"],
        "ipv6": [r for r in rows if r["family"] == "IPv6"],
        "public_ipv4": public["ipv4"],
        "public_ipv6": public["ipv6"],
        "gateway": gateway,
        "hostname": socket.gethostname(),
    }

def parse_tailscale_nodes():
    out = sh("tailscale status 2>/dev/null")
    nodes = []
    if not out:
        return nodes
    lines = out.splitlines()
    for line in lines:
        parts = line.split()
        if len(parts) >= 4 and not line.startswith(("Logged", "#")):
            # Typical format: IP DNS Host OS Status
            # e.g. 100.x.x.x hostname user linux active
            nodes.append({
                "ip": parts[0],
                "host": parts[1] if len(parts) > 1 else "",
                "user": parts[2] if len(parts) > 2 else "",
                "os": parts[3] if len(parts) > 3 else "",
                "status": parts[4] if len(parts) > 4 else ("active" if "active" in line else "connected")
            })
    return nodes

def tailscale_status_details():
    # Get tailscale status details
    out = sh("tailscale status 2>/dev/null")
    return out if out else "Tailscale status unavailable or not logged in."

def run_custom_command(cmd):
    # Arbitrary shell execution from the browser is intentionally disabled.
    return "Web terminal disabled for security. Use a predefined dashboard action."


def run_action_sequence(sequences, log_path):
    try:
        with open(log_path, "ab") as log_file:
            for argv in sequences:
                subprocess.run(argv, stdout=log_file, stderr=subprocess.STDOUT,
                               check=False, timeout=900)
    except (OSError, subprocess.TimeoutExpired):
        pass

def open_ports_scan():
    # Scan listening ports on server
    out = sh("ss -tulpn 2>/dev/null | head -n 15")
    return out if out else "Open ports list unavailable."

def systemd_services_list():
    # List key services status
    services = ["ssh", "ufw", "cron", "networking", "rsyslog"]
    results = []
    for s in services:
        status = sh(f"systemctl is-active {s} 2>/dev/null")
        results.append({"name": s, "active": status == "active"})
    return results

def active_connections():
    # Active network TCP connections count & list
    out = sh("ss -tunp 2>/dev/null | head -n 15")
    return out if out else "Active connections unavailable."

def top_heavy_processes():
    # Top 5 CPU/RAM consuming processes
    out = sh("ps -eo pid,ppid,cmd,%mem,%cpu --sort=-%cpu | head -n 6")
    return out if out else "Process list unavailable."

def system_kernel_info():
    return sh("uname -r -o && uptime -p")

NOTES_FILE = "/tmp/dashboard_secure_notes.json"

def get_secure_notes():
    default_notes = [
        {"id": "1", "title": "Home Wi-Fi Details", "content": "SSID: HomeNetwork / Pass: sars87_home"},
        {"id": "2", "title": "Router Access", "content": "IP: 192.168.100.1 / Admin: admin"}
    ]
    try:
        if os.path.exists(NOTES_FILE):
            with open(NOTES_FILE, "r") as f:
                data = json.load(f)
                if data:
                    return data
    except:
        pass
    return default_notes

def save_secure_notes(notes):
    try:
        with open(NOTES_FILE, "w") as f:
            json.dump(notes, f)
    except:
        pass

def firewall_status():
    res = sh("sudo ufw status")
    return res if res else "UFW Status Unavailable"

def ssh_failed_attempts():
    out = sh("grep 'Failed password' /var/log/auth.log 2>/dev/null | tail -n 10")
    if not out:
        out = sh("journalctl -u ssh -n 20 --no-pager 2>/dev/null | grep 'Failed' | tail -n 10")
    return out if out else "No recent failed SSH login attempts recorded."

def lan_arp_scan():
    # Scan local network devices via arp table or ip neighbor
    out = sh("ip neigh show 2>/dev/null || arp -a 2>/dev/null")
    if not out:
        out = sh("cat /proc/net/arp 2>/dev/null")
    return out if out else "ARP table unavailable."
PIHOLE_PAUSE_STATE = "/tmp/pihole_pause_timer.json"

# ==================================================
# HELPERS
# ==================================================
def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=1).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""

# Simple TTL cache so the 10s auto-refresh doesn't rerun expensive commands.
_CACHE = {}
def cached(key, ttl, fn):
    now = time.time()
    hit = _CACHE.get(key)
    if hit and now - hit[0] < ttl:
        return hit[1]
    val = fn()
    _CACHE[key] = (now, val)
    return val

def net_counters():
    # rx/tx byte counters for the busiest physical interface, plus a timestamp.
    # The client polls this and computes deltas to show live throughput.
    best = {"iface": "", "rx": 0, "tx": 0, "t": time.time()}
    bestbytes = -1
    try:
        with open("/proc/net/dev") as f:
            for line in f.readlines()[2:]:
                name, _, data = line.partition(":")
                name = name.strip()
                if name == "lo" or name.startswith(("veth", "docker", "br-", "tailscale", "tun", "wg")):
                    continue
                p = data.split()
                rx, tx = int(p[0]), int(p[8])
                if rx + tx > bestbytes:
                    bestbytes = rx + tx
                    best = {"iface": name, "rx": rx, "tx": tx, "t": time.time()}
    except:
        pass
    return best

def fmt_bytes(b):
    if b < 1024:
        return f"{b} B"
    elif b < 1024 * 1024:
        return f"{b / 1024:.2f} KB"
    elif b < 1024 * 1024 * 1024:
        return f"{b / (1024 * 1024):.2f} MB"
    else:
        return f"{b / (1024 * 1024 * 1024):.2f} GB"

def tailscale_traffic():
    rx_bytes, tx_bytes = 0, 0
    try:
        with open("/proc/net/dev") as f:
            for line in f.readlines()[2:]:
                name, _, data = line.partition(":")
                name = name.strip()
                if name.startswith("tailscale") or name == "tailscale0":
                    p = data.split()
                    if len(p) >= 9:
                        rx_bytes += int(p[0])
                        tx_bytes += int(p[8])
    except:
        pass
    return {
        "rx": fmt_bytes(rx_bytes),
        "tx": fmt_bytes(tx_bytes),
        "combined": fmt_bytes(rx_bytes + tx_bytes),
        "raw_rx": rx_bytes,
        "raw_tx": tx_bytes
    }

TRAFFIC_HISTORY_FILE = "/home/saif/.dashboard_traffic_history.json"
TRAFFIC_STATE_FILE = "/home/saif/.dashboard_traffic_state.json"
VIRTUAL_INTERFACES = ("lo", "docker", "br-", "veth", "tailscale", "tun", "wg")

def network_traffic_quota():
    """Read the physical LAN/WAN counters, without double-counting virtual links."""
    total_rx = 0
    total_tx = 0
    interfaces = []
    try:
        with open("/proc/net/dev") as f:
            for line in f.readlines()[2:]:
                name, _, data = line.partition(":")
                name = name.strip()
                if name.startswith(VIRTUAL_INTERFACES):
                    continue
                p = data.split()
                if len(p) >= 9:
                    rx, tx = int(p[0]), int(p[8])
                    total_rx += rx
                    total_tx += tx
                    interfaces.append({"iface": name, "rx": fmt_bytes(rx), "tx": fmt_bytes(tx)})
    except:
        pass
    log_traffic_history(total_rx, total_tx)
    return {
        "total_rx": fmt_bytes(total_rx),
        "total_tx": fmt_bytes(total_tx),
        "total_combined": fmt_bytes(total_rx + total_tx),
        "raw_rx": total_rx,
        "raw_tx": total_tx,
        "interfaces": interfaces
    }

def load_traffic_history():
    """Load v2 daily totals; preserve pre-v2 cumulative data as a backup once."""
    try:
        with open(TRAFFIC_HISTORY_FILE, "r") as f:
            data = json.load(f)
        if data.get("version") == 2 and isinstance(data.get("days"), dict):
            return data
        # Older releases saved boot-since counters, which cannot be converted
        # into reliable daily usage. Preserve them instead of presenting them as usage.
        legacy = TRAFFIC_HISTORY_FILE + ".legacy"
        if not os.path.exists(legacy):
            shutil.copy2(TRAFFIC_HISTORY_FILE, legacy)
    except (OSError, ValueError, AttributeError, json.JSONDecodeError):
        pass
    return {"version": 2, "days": {}}

def load_traffic_state():
    try:
        with open(TRAFFIC_STATE_FILE, "r") as f:
            data = json.load(f)
        if isinstance(data.get("rx"), int) and isinstance(data.get("tx"), int):
            return data
    except (OSError, ValueError, AttributeError, json.JSONDecodeError):
        pass
    return None

_TRAFFIC_LOCK = threading.Lock()
TRAFFIC_SAMPLE_SECONDS = 600

def log_traffic_history(total_rx, total_tx):
    """Add counter deltas to today's usage; handles interface/server counter resets."""
    with _TRAFFIC_LOCK:
        _log_traffic_history(total_rx, total_tx)

def traffic_sampler():
    # Page loads used to be the only samples, so days nobody opened the
    # dashboard were missing and their traffic landed on the next visit.
    while True:
        network_traffic_quota()
        time.sleep(TRAFFIC_SAMPLE_SECONDS)

def _log_traffic_history(total_rx, total_tx):
    try:
        import datetime
        today = datetime.date.today().isoformat()
        history = load_traffic_history()
        previous = load_traffic_state()
        if previous and total_rx >= previous["rx"] and total_tx >= previous["tx"]:
            current = history["days"].setdefault(today, {"rx": 0, "tx": 0})
            current["rx"] += total_rx - previous["rx"]
            current["tx"] += total_tx - previous["tx"]
        with open(TRAFFIC_HISTORY_FILE, "w") as f:
            json.dump(history, f)
        with open(TRAFFIC_STATE_FILE, "w") as f:
            json.dump({"rx": total_rx, "tx": total_tx, "sampled_at": int(time.time())}, f)
    except Exception:
        pass

def svc(name):
    x = sh(f"systemctl is-active {name}")
    return x if x else "unknown"

def internet():
    """Use the persistent monitor result first; never block the dashboard on WAN."""
    try:
        with open(INTERNET_STATE_FILE, "r", encoding="utf-8") as handle:
            state = json.load(handle)
        checked_at = float(state.get("checked_at", 0))
        if time.time() - checked_at <= 60 and isinstance(state.get("online"), bool):
            return state["online"]
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        pass
    try:
        with socket.create_connection(("1.1.1.1", 443), 1.5):
            return True
    except OSError:
        return False

def pihole():
    """Live blocking state. FTL's API is authoritative and instant; the CLI is
    only a fallback and must run as root: without it `pihole status` cannot
    read pihole.toml and always claims blocking is enabled."""
    state = str((_ph_get("/dns/blocking") or {}).get("blocking", "")).lower()
    if state == "enabled":
        return "Enabled"
    if state == "disabled":
        return "Disabled"
    x = sh("sudo -n pihole status").lower()
    if "blocking is disabled" in x:
        return "Disabled"
    if "blocking is enabled" in x:
        return "Enabled"
    return "Unknown"

def drop_status_cache():
    """Forget the short-lived quick-status values after an action, so the next
    poll shows the new state instead of a value cached just before it."""
    for key in [k for k in _CACHE if k.startswith("quick_")]:
        _CACHE.pop(key, None)

def pihole_pause_state():
    """Return the timed-disable state, removing it once it has expired."""
    try:
        with open(PIHOLE_PAUSE_STATE) as f:
            ends_at = int(json.load(f)["ends_at"])
        remaining = ends_at - int(time.time())
        if remaining > 0:
            return {"ends_at": ends_at, "remaining": remaining}
        os.remove(PIHOLE_PAUSE_STATE)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        pass
    return None

def clear_pihole_pause_state():
    try:
        os.remove(PIHOLE_PAUSE_STATE)
    except FileNotFoundError:
        pass

def youtube_policy_state():
    try:
        result = subprocess.run(["sudo", "python3", YOUTUBE_POLICY_BIN, "status"], capture_output=True, text=True, timeout=5, check=False)
        data = json.loads(result.stdout.strip() or "{}")
        return data if isinstance(data, dict) else {}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {}


def youtube_status():
    state = youtube_policy_state()
    if state.get("effective_enabled") is True or state.get("group_enabled") is True:
        return "Blocked"
    if state:
        return "Enabled"
    x = sh("sudo sqlite3 /etc/pihole/gravity.db \"select enabled from 'group' where name='YouTube_Block';\"").strip()
    if x == "0":
        return "Enabled"
    if x == "1":
        return "Blocked"
    return "Unknown"


def youtube_lan_devices():
    found = {}
    raw = sh("ip neigh show 2>/dev/null")
    for line in raw.splitlines():
        match = re.match(r"^((?:\d{1,3}\.){3}\d{1,3})\s+dev\s+(\S+)(?:\s+lladdr\s+(\S+))?\s+(\S+)", line.strip())
        if match and match.group(4) not in {"FAILED", "INCOMPLETE"}:
            ip, iface, mac, state = match.groups()
            found[ip] = {"ip": ip, "mac": mac or "", "iface": iface, "state": state}
    return sorted(found.values(), key=lambda item: tuple(int(x) for x in item["ip"].split(".")))


def youtube_target_groups():
    return [g for g in pihole_groups() if str(g.get("name", "")) != "YouTube_Block"]


_CPU_PREV = {"idle": None, "total": None, "pct": 0}

def _cpu_sample():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    return v[3] + (v[4] if len(v) > 4 else 0), sum(v)

CPU_SAMPLE_SECONDS = 5

def _cpu_tick():
    idle, total = _cpu_sample()
    if _CPU_PREV["total"] is not None:
        d_idle, d_total = idle - _CPU_PREV["idle"], total - _CPU_PREV["total"]
        if d_total > 0:
            _CPU_PREV["pct"] = int(round((1 - d_idle / d_total) * 100))
    _CPU_PREV["idle"], _CPU_PREV["total"] = idle, total

def cpu_sampler():
    # Measured in the background, so the figure is the average of the last
    # few seconds *before* a request, not the spike caused by building the
    # page itself (`top -bn1` at render time read 70-100% on every load).
    while True:
        try:
            _cpu_tick()
        except (OSError, ValueError, IndexError, ZeroDivisionError):
            pass
        time.sleep(CPU_SAMPLE_SECONDS)

def cpu():
    return max(0, min(100, _CPU_PREV["pct"]))

def system_details():
    """Numbers behind the Resources Health cards: load, memory and disk sizes."""
    details = {}
    try:
        with open("/proc/loadavg") as f:
            details["load"] = f"{float(f.read().split()[0]):.2f}"
        details["cores"] = os.cpu_count() or 1
    except (OSError, ValueError, IndexError):
        pass
    try:
        mem = {}
        with open("/proc/meminfo") as f:
            for line in f:
                key, _, value = line.partition(":")
                mem[key] = int(value.split()[0])
        total = mem["MemTotal"]
        available = mem.get("MemAvailable", mem.get("MemFree", 0))
        details["ram_used_gb"] = round((total - available) / 1048576, 1)
        details["ram_total_gb"] = round(total / 1048576, 1)
    except (OSError, ValueError, KeyError, IndexError):
        pass
    try:
        st = os.statvfs("/")
        gib = 1024 ** 3
        details["disk_total_gb"] = round(st.f_blocks * st.f_frsize / gib)
        details["disk_used_gb"] = round((st.f_blocks - st.f_bfree) * st.f_frsize / gib)
        details["disk_free_gb"] = round(st.f_bavail * st.f_frsize / gib)
    except OSError:
        pass
    return details

def ram():
    try:
        return int(sh("free | awk '/Mem:/ {print ($3/$2)*100}' | cut -d. -f1") or 0)
    except:
        return 0

def disk():
    try:
        return int(sh("df / | awk 'NR==2 {print $5}'").replace("%", ""))
    except:
        return 0

def temp():
    t = sh("cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null")
    if t.isdigit():
        return round(int(t) / 1000, 1)
    return 0

def uptime():
    return sh("uptime -p").replace("up ", "")

def battery():
    try:
        # Check standard Linux sysfs ACPI battery paths
        bat_path = ""
        for b in ["BAT0", "BAT1", "BAT"]:
            if os.path.exists(f"/sys/class/power_supply/{b}"):
                bat_path = f"/sys/class/power_supply/{b}"
                break
        
        ac_online = False
        for ac in ["AC", "ACAD", "ADP1", "ADP0"]:
            ac_file = f"/sys/class/power_supply/{ac}/online"
            if os.path.exists(ac_file):
                with open(ac_file) as f:
                    if f.read().strip() == "1":
                        ac_online = True
                        break
        
        # If no explicit AC online file, check status
        if not bat_path:
            return {"status": "Plugged (AC)", "percent": 100, "charging": True, "has_battery": False}

        capacity = 100
        cap_file = f"{bat_path}/capacity"
        if os.path.exists(cap_file):
            with open(cap_file) as f:
                capacity = int(f.read().strip() or 100)

        status_str = "Unknown"
        status_file = f"{bat_path}/status"
        if os.path.exists(status_file):
            with open(status_file) as f:
                status_str = f.read().strip()

        is_charging = status_str in ["Charging", "Full"] or ac_online
        
        if is_charging:
            status_text = "Plugged (Charging)" if status_str == "Charging" else ("Plugged (Full)" if status_str == "Full" else "Plugged (AC)")
        else:
            status_text = f"Battery ({capacity}%)"

        return {
            "status": status_text,
            "percent": capacity,
            "charging": is_charging,
            "has_battery": True
        }
    except:
        return {"status": "Plugged (AC)", "percent": 100, "charging": True, "has_battery": False}

def reboot_info():
    return sh("who -b | awk '{print $3\" \"$4}'")

def disk_info():
    try:
        out = sh("df / | tail -1")
        parts = out.split()
        if len(parts) >= 5:
            used_pct = int(parts[4].replace('%', ''))
            total = parts[1]
            used = parts[2]
            free = parts[3]
            return {"percent": used_pct, "total": total, "used": used, "free": free}
    except:
        pass
    return {"percent": 0, "total": "0", "used": "0", "free": "0"}

def docker_containers():
    try:
        check = sh("docker info >/dev/null 2>&1 && echo OK")
        if check != "OK":
            return None
        containers = []
        raw = sh("docker ps -a --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.State}}' 2>/dev/null")
        for line in raw.splitlines():
            parts = line.split('|')
            if len(parts) >= 5:
                containers.append({
                    "id": parts[0],
                    "name": parts[1],
                    "image": parts[2],
                    "status": parts[3],
                    "state": parts[4].lower()
                })
        return containers
    except:
        return None

def explain_cron_schedule(sched):
    s = sched.strip()
    parts = s.split()
    if len(parts) != 5:
        return f"Custom schedule: {s} (توقيت مخصص)"
    
    m, h, dom, mon, dow = parts
    
    dow_map = {
        "0": "Sunday (الأحد)", "1": "Monday (الإثنين)", "2": "Tuesday (الثلاثاء)",
        "3": "Wednesday (الأربعاء)", "4": "Thursday (الخميس)", "5": "Friday (الجمعة)",
        "6": "Saturday (السبت)", "7": "Sunday (الأحد)"
    }
    
    # Parse Days of Week
    dow_desc = "Every day (كل يوم)"
    if dow != "*":
        if dow in ["0-4", "1-5"]:
            if dow == "0-4":
                dow_desc = "Sunday to Thursday (من الأحد إلى الخميس - أيام الدوام)"
            else:
                dow_desc = "Monday to Friday (من الإثنين إلى الجمعة)"
        elif "-" in dow:
            p = dow.split("-")
            start = dow_map.get(p[0], p[0])
            end = dow_map.get(p[1], p[1])
            dow_desc = f"From {start} to {end} (من {start} إلى {end})"
        elif "," in dow:
            days = [dow_map.get(d.strip(), d.strip()) for d in dow.split(",")]
            dow_desc = f"On days: {', '.join(days)} (في أيام: {', '.join(days)})"
        else:
            d_name = dow_map.get(dow, dow)
            dow_desc = f"Every week on {d_name} (كل أسبوع يوم {d_name})"

    # Parse Time (Hour & Minute)
    time_desc = ""
    if h == "*" and m == "*":
        time_desc = "Every minute (كل دقيقة)"
    elif h == "*":
        if m.startswith("*/"):
            val = m.split("/")[1]
            time_desc = f"Every {val} minutes of every hour (كل {val} دقائق من كل ساعة)"
        else:
            time_desc = f"At minute {m} of every hour (في الدقيقة {m} من كل ساعة)"
    else:
        # Specific hour(s)
        if h.isdigit() and m.isdigit():
            hr = int(h)
            mn = int(m)
            am_pm = "AM (صباحاً)" if hr < 12 else "PM (مساءً)"
            hr12 = hr if hr <= 12 else hr - 12
            if hr12 == 0: hr12 = 12
            time_desc = f"At {hr12:02d}:{mn:02d} {am_pm} (الساعة {hr:02d}:{mn:02d} بنظام 24 ساعة)"
        elif m.startswith("*/"):
            val = m.split("/")[1]
            time_desc = f"Every {val} minutes at hour {h} (كل {val} دقائق في الساعة {h})"
        else:
            time_desc = f"At hour {h}, minute {m} (في الساعة {h} والدقيقة {m})"

    if dom != "*":
        return f"{time_desc}, on day {dom} of the month (في اليوم {dom} من الشهر)"
    
    if dow == "*":
        return f"{time_desc}, Daily (بشكل يومي)"
    else:
        return f"{time_desc}, {dow_desc}"

_CRON_FIELD = r"(?:[0-9*/,-]+|[A-Za-z]{3}(?:[-,][A-Za-z]{3})*)"
CRON_ENTRY_RE = re.compile(
    rf"^(?:@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)|{_CRON_FIELD}(?:\s+{_CRON_FIELD}){{4}})\s+\S")
CRON_SAMPLE_ENTRY = "tar -zcf /var/backups/home.tgz /home/"

def cron_jobs():
    jobs = []
    try:
        cron_svc_status = sh("systemctl is-active cron") == "active"
        
        for user in ["saif", "root"]:
            raw = read_crontab(user)
            for idx, line in enumerate(raw.splitlines()):
                orig_line = line
                line = line.strip()
                if not line:
                    continue
                
                is_disabled = line.startswith("#")
                if is_disabled:
                    line = line.lstrip("#").strip()

                # Only real (or commented-out) cron entries are jobs; skip the
                # crontab's explanatory comments, VAR=value lines and the
                # sample entry from Ubuntu's default crontab header.
                if not CRON_ENTRY_RE.match(line) or CRON_SAMPLE_ENTRY in line:
                    continue

                if line.startswith("@"):
                    sched, _, cmd = line.partition(" ")
                    cmd = cmd.strip()
                else:
                    parts = line.split(None, 5)
                    sched = " ".join(parts[:5])
                    cmd = parts[5]
                
                desc = "Scheduled system task (مهمة نظام مجدولة)"
                long_desc = "Executes automated system operations in the background."
                if "battery_alert.py" in cmd:
                    desc = "Battery & Power Monitor (مراقبة البطارية والطاقة)"
                    long_desc = "Checks battery level every 5 minutes. If running on battery and charge drops to 25% or below, sends an instant Telegram alert."
                elif "speedtest" in cmd:
                    desc = "Internet Speed Test (فحص سرعة الإنترنت)"
                    long_desc = "Performs periodic download, upload and ping tests to log connection performance history."
                elif "pihole" in cmd:
                    desc = "Pi-hole Maintenance & Updates (صيانة وتحديث بايهول)"
                    long_desc = "Updates ad-blocking gravity lists and database records to ensure secure and up-to-date filtering."
                elif "backup" in cmd:
                    desc = "System Backup (نسخ احتياطي للنظام)"
                    long_desc = "Creates automated backups of critical files and configurations."
                else:
                    long_desc = f"Executes command: {cmd}"

                jobs.append({
                    "id": f"{user}_{idx}",
                    "user": user,
                    "line_idx": idx,
                    "schedule": sched,
                    "schedule_desc": explain_cron_schedule(sched),
                    "command": cmd,
                    "description": desc,
                    "long_description": long_desc,
                    "active": cron_svc_status and not is_disabled,
                    "raw": orig_line
                })
    except:
        pass
    return jobs

def crontab_command(user, *args):
    command = ["crontab", "-u", user, *args]
    return ["sudo", *command] if user == "root" else command

def read_crontab(user):
    try:
        return subprocess.run(crontab_command(user, "-l"), capture_output=True,
                              text=True, check=False).stdout
    except OSError:
        return ""

def write_crontab(user, content):
    try:
        return subprocess.run(crontab_command(user, "-"), input=content,
                              text=True, capture_output=True, check=False).returncode == 0
    except OSError:
        return False

def logged():
    return "ok" in session or _bearer_token_valid()

def pihole_groups():
    try:
        out = sh("sudo sqlite3 /etc/pihole/gravity.db \"select id,name,enabled from 'group' order by id;\"")
        rows = []
        for line in out.splitlines():
            x = line.split("|")
            if len(x) == 3:
                rows.append({"id": x[0], "name": x[1], "enabled": x[2]})
        return rows
    except:
        return []

# --- Pi-hole real-time API (FTL keeps live data in memory; the on-disk DB only
#     flushes every DBinterval=60s, so the API is the source for live numbers) ---
_PH_SID = {"sid": None}

def _ph_auth():
    try:
        req = urllib.request.Request(
            PIHOLE_API + "/auth",
            data=json.dumps({"password": PIHOLE_PW}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=1.5) as r:
            _PH_SID["sid"] = json.load(r).get("session", {}).get("sid")
    except:
        _PH_SID["sid"] = None
    return _PH_SID["sid"]

def _ph_get(path):
    # reuse the cached session; re-authenticate once if it is missing/expired
    for _ in range(2):
        sid = _PH_SID["sid"] or _ph_auth()
        if not sid:
            return None
        try:
            # Pi-hole v6 expects X-FTL-SID; older builds accept sid.
            # Send both forms so the dashboard works with either API generation.
            req = urllib.request.Request(
                PIHOLE_API + path,
                headers={"X-FTL-SID": sid, "sid": sid, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=1.5) as r:
                payload = json.load(r)
                if isinstance(payload, dict) and payload.get("error"):
                    raise RuntimeError(str(payload["error"]))
                return payload
        except:
            _PH_SID["sid"] = None
    return None

PIHOLE_SQL_TIMEOUT = 3

def _pihole_sql(sql, database="/etc/pihole/pihole-FTL.db"):
    """Run a Pi-hole SQLite read without shell quoting problems."""
    # `timeout` runs under sudo so it can kill the root-owned sqlite3 itself.
    # Killing only the sudo wrapper left orphaned full-table scans thrashing
    # the disk long after the request gave up.
    try:
        result = subprocess.run(
            ["sudo", "timeout", "-k", "1", str(PIHOLE_SQL_TIMEOUT),
             "sqlite3", "-separator", "|", database, sql],
            capture_output=True, text=True, timeout=PIHOLE_SQL_TIMEOUT + 2, check=False)
        return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""

def _gravity_count():
    try:
        return int(_pihole_sql("SELECT count(*) FROM gravity;", "/etc/pihole/gravity.db") or 0)
    except (TypeError, ValueError):
        return 0

def pihole_stats():
    return cached("phstats", 15, _pihole_stats)

def _pihole_stats():
    # Live home-screen numbers from the FTL API, with a DB fallback if it is down.
    try:
        j = _ph_get("/stats/summary")
        q = (j or {}).get("queries", {})
        total = int(q.get("total", 0) or 0)
        blocked = int(q.get("blocked", 0) or 0)
        pct = round(float(q.get("percent_blocked", q.get("percentBlocked", 0)) or 0), 1)
        domains = int((j or {}).get("gravity", {}).get("domains_being_blocked") or 0) or _gravity_count()
        clients = int((j or {}).get("clients", {}).get("active") or 0)
        # The screenshot showed a valid API response with zero queries while
        # the local FTL database had live records. Prefer the local source in
        # that inconsistent case so the cards match Recent DNS Query Search.
        if total == 0 and _pihole_sql("SELECT 1 FROM queries LIMIT 1;"):
            return _pihole_stats_db()
        return {"total": f"{total:,}", "blocked": f"{blocked:,}", "pct": pct,
                "domains": f"{domains:,}", "clients": clients}
    except:
        return _pihole_stats_db()

def _pihole_stats_db():
    # Fallback: read the on-disk FTL DB (up to ~60s stale). Blocked status set
    # matches Pi-hole's own definition (excludes 17=cache-stale).
    try:
        row = _pihole_sql("SELECT count(*), sum(CASE WHEN status IN (1,4,5,6,7,8,9,10,11,15,16,18) THEN 1 ELSE 0 END), count(DISTINCT client) FROM queries WHERE timestamp >= strftime('%s','now','start of day');")
        p = row.split("|")
        total = int(p[0] or 0)
        blocked = int((p[1] or "0").strip() or 0)
        clients = int(p[2] or 0)
        domains = _gravity_count()
        pct = round(blocked / total * 100, 1) if total else 0.0
        return {"total": f"{total:,}", "blocked": f"{blocked:,}", "pct": pct,
                "domains": f"{domains:,}", "clients": clients}
    except:
        return {"total": "N/A", "blocked": "N/A", "pct": 0, "domains": "N/A", "clients": "N/A"}

def top_blocked(n=5):
    return cached("topdom", 120, lambda: _top_blocked(n))

def _top_blocked(n):
    try:
        j = _ph_get(f"/stats/top_domains?blocked=true&count={n}")
        if j and j.get("domains"):
            return [{"domain": d.get("domain", ""), "count": d.get("count", 0)} for d in j["domains"]]
    except Exception:
        pass
    try:
        sql = f"SELECT domain, count(*) FROM queries WHERE timestamp >= strftime('%s','now','start of day') AND status IN (1,4,5,6,7,8,9,10,11,15,16,18) GROUP BY domain ORDER BY count(*) DESC LIMIT {int(n)};"
        out = _pihole_sql(sql)
        return [{"domain": p[0], "count": int(p[1])} for p in (line.split('|') for line in out.splitlines()) if len(p) == 2]
    except Exception:
        return []

def top_clients(n=5):
    return cached("topcli", 120, lambda: _top_clients(n))

def _top_clients(n):
    try:
        j = _ph_get(f"/stats/top_clients?count={n}")
        if j and j.get("clients"):
            return [{"name": (c.get("name") or c.get("ip") or "Unknown"), "count": c.get("count", 0)} for c in j["clients"]]
    except Exception:
        pass
    try:
        sql = f"SELECT client, count(*) FROM queries WHERE timestamp >= strftime('%s','now','start of day') GROUP BY client ORDER BY count(*) DESC LIMIT {int(n)};"
        out = _pihole_sql(sql)
        return [{"name": p[0], "count": int(p[1])} for p in (line.split('|') for line in out.splitlines()) if len(p) == 2]
    except Exception:
        return []

def query_counts_24h(domain_filter="", client_filter=""):
    domain_filter = re.sub(r"[^a-zA-Z0-9._:-]", "", domain_filter or "")[:100]
    client_filter = re.sub(r"[^a-zA-Z0-9._:-]", "", client_filter or "")[:100]
    if not domain_filter and not client_filter:
        # Unfiltered totals come straight from FTL; the 1 GB on-disk scan is
        # only worth it when a domain/client filter is applied.
        counts = cached("query_counts_24h:api", 15, _query_counts_24h_api)
        if counts:
            return counts
    else:
        counts = _query_counts_filtered_api(domain_filter, client_filter)
        if counts:
            return counts
    key = f"query_counts_24h:{domain_filter.lower()}:{client_filter.lower()}"
    return cached(key, 60, lambda: _query_counts_24h(domain_filter, client_filter))

# FTL answers filtered searches from memory in well under a second; the same
# search on the 1 GB on-disk database takes seconds and can hit the SQL timeout.
_FTL_BLOCKED_PREFIXES = ("GRAVITY", "REGEX", "DENYLIST", "EXTERNAL_BLOCKED", "SPECIAL_DOMAIN")

def _ftl_query_params(domain_filter, client_filter, **extra):
    params = {"from": int(time.time()) - 86400}
    if domain_filter:
        params["domain"] = f"*{domain_filter}*"
    if client_filter:
        params["client_ip"] = f"*{client_filter}*"
    params.update(extra)
    return urlencode(params)

def _query_counts_filtered_api(domain_filter, client_filter):
    try:
        total = _ph_get("/queries?" + _ftl_query_params(domain_filter, client_filter, length=1))
        blocked = _ph_get("/queries?" + _ftl_query_params(domain_filter, client_filter, length=1, upstream="blocklist"))
        if total is None or blocked is None:
            return None
        n_total, n_blocked = int(total["recordsFiltered"]), int(blocked["recordsFiltered"])
        return {"blocked": n_blocked, "allowed": max(0, n_total - n_blocked)}
    except (KeyError, TypeError, ValueError):
        return None

def _recent_queries_api(domain_filter, client_filter, n):
    j = _ph_get("/queries?" + _ftl_query_params(domain_filter, client_filter, length=int(n)))
    if not isinstance(j, dict) or not isinstance(j.get("queries"), list):
        return None
    rows = []
    for q in j["queries"]:
        try:
            client = q.get("client") or {}
            rows.append({
                "time": datetime.fromtimestamp(float(q["time"])).strftime("%Y-%m-%d %H:%M:%S"),
                "domain": str(q.get("domain", "")),
                "client": str(client.get("ip") or client.get("name") or ""),
                "status": "Blocked" if str(q.get("status", "")).startswith(_FTL_BLOCKED_PREFIXES) else "Allowed",
            })
        except (KeyError, TypeError, ValueError):
            continue
    return rows

def _query_counts_24h_api():
    try:
        q = (_ph_get("/stats/summary") or {}).get("queries", {})
        total, blocked = int(q.get("total", 0) or 0), int(q.get("blocked", 0) or 0)
        if total:
            return {"blocked": blocked, "allowed": max(0, total - blocked)}
    except (TypeError, ValueError):
        pass
    return None

def _query_counts_24h(domain_filter="", client_filter=""):
    # Count every matching DNS query in the last 24 hours, not just the five
    # newest results displayed in the table.
    blocked_statuses = "1,4,5,6,7,8,9,10,11,15,16,18"
    clauses = ["timestamp >= strftime('%s','now','-1 day')"]
    if domain_filter:
        clauses.append("lower(domain) LIKE '%" + domain_filter.lower() + "%'")
    if client_filter:
        clauses.append("lower(client) LIKE '%" + client_filter.lower() + "%'")
    sql = f"""
SELECT
  sum(CASE WHEN status IN ({blocked_statuses}) THEN 1 ELSE 0 END),
  sum(CASE WHEN status IN ({blocked_statuses}) THEN 0 ELSE 1 END)
FROM queries WHERE {' AND '.join(clauses)};
"""
    try:
        values = _pihole_sql(sql).split("|")
        return {"blocked": int(values[0] or 0), "allowed": int(values[1] or 0)}
    except (ValueError, IndexError):
        return {"blocked": 0, "allowed": 0}

def recent_queries(domain_filter="", client_filter="", n=5):
    """Return recent Pi-hole DNS queries, optionally filtered by domain/client."""
    domain_filter = re.sub(r"[^a-zA-Z0-9._:-]", "", domain_filter or "")[:100]
    client_filter = re.sub(r"[^a-zA-Z0-9._:-]", "", client_filter or "")[:100]
    if not domain_filter and not client_filter:
        return [], domain_filter, client_filter
    n = max(1, min(int(n), 100))
    live = _recent_queries_api(domain_filter, client_filter, n)
    if live is not None:
        return live, domain_filter, client_filter
    clauses = ["q.timestamp >= strftime('%s','now','-1 day')"]
    if domain_filter:
        clauses.append("lower(q.domain) LIKE '%" + domain_filter.lower() + "%'")
    if client_filter:
        clauses.append("lower(q.client) LIKE '%" + client_filter.lower() + "%'")
    sql = """
SELECT datetime(q.timestamp, 'unixepoch', 'localtime'), q.domain, q.client, q.status
FROM queries q WHERE %s ORDER BY q.timestamp DESC LIMIT %d;
""" % (" AND ".join(clauses), n)
    try:
        out = _pihole_sql(sql)
        blocked = {1, 4, 5, 6, 7, 8, 9, 10, 11, 15, 16, 18}
        rows = []
        for line in out.splitlines():
            values = line.split("|", 3)
            if len(values) == 4:
                status = int(values[3]) if values[3].isdigit() else -1
                rows.append({"time": values[0], "domain": values[1], "client": values[2],
                             "status": "Blocked" if status in blocked else "Allowed"})
        return rows, domain_filter, client_filter
    except ValueError:
        return [], domain_filter, client_filter

def speedtest():
    try:
        with open(SPEEDTEST_LATEST_FILE) as f:
            x = f.read().strip().split("|")
        if len(x) >= 4:
            return {
                "down": x[0],
                "up": x[1],
                "ping": x[2],
                "time": x[3]
            }
    except:
        pass
    return {
        "down":"N/A",
        "up":"N/A",
        "ping":"N/A",
        "time":"Unavailable"
    }

def speed_history(n=4):
    # Last n speed tests (newest first) from the history log written by run_speedtest.sh
    try:
        with open(SPEEDTEST_HISTORY_FILE) as f:
            lines = [l.strip() for l in f if l.strip()]
        rows = []
        for line in reversed(lines[-n:]):
            x = line.split("|")
            if len(x) >= 4:
                rows.append({"down": x[0], "up": x[1],
                             "ping": x[2].split(".")[0], "time": x[3]})
        return rows
    except:
        return []

REBOOT_REQUIRED_FILE = "/var/run/reboot-required"
OS_UPDATE_UNIT = "dashboard-os-update"
# Runs as its own transient systemd unit so apt survives a dashboard restart
# (e.g. needrestart bouncing dashboard.service after a python3 upgrade).
OS_UPDATE_COMMAND = [
    "sudo", "systemd-run", f"--unit={OS_UPDATE_UNIT}", "--collect",
    "--description=Dashboard OS update", "--setenv=DEBIAN_FRONTEND=noninteractive",
    "/bin/sh", "-c",
    "apt-get update && apt-get -y -o Dpkg::Options::=--force-confold "
    "-o Dpkg::Options::=--force-confdef upgrade --with-new-pkgs",
]

def _upgradable_count():
    try:
        out = subprocess.run(["apt", "list", "--upgradable"], capture_output=True,
                             text=True, timeout=20, check=False).stdout
        return sum(1 for line in out.splitlines() if "[upgradable from:" in line)
    except (OSError, subprocess.TimeoutExpired):
        return None

PIHOLE_VERSIONS_FILE = "/etc/pihole/versions"
PIHOLE_UPDATE_UNIT = "dashboard-pihole-update"
PIHOLE_UPDATE_COMMAND = [
    "sudo", "systemd-run", f"--unit={PIHOLE_UPDATE_UNIT}", "--collect",
    "--description=Dashboard Pi-hole update", "/usr/local/bin/pihole", "-up",
]

def _job_running(unit):
    return svc(unit) in ("active", "activating")

def _start_job(unit, command):
    if _job_running(unit):
        return True
    try:
        # systemd-run refuses a second job with the same unit name.
        return subprocess.run(command, capture_output=True,
                              timeout=15, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False

def os_update_running():
    return _job_running(OS_UPDATE_UNIT)

def update_status():
    """State for the OS update button: running, reboot, available, current or unknown."""
    if os_update_running():
        # Recount once the job finishes instead of showing the stale number.
        _CACHE.pop("updates", None)
        return {"state": "running", "label": "Updating...", "count": 0}
    if os.path.exists(REBOOT_REQUIRED_FILE):
        return {"state": "reboot", "label": "Reboot Required", "count": 0}
    n = cached("updates", 1800, _upgradable_count)
    if n is None:
        return {"state": "unknown", "label": "Update OS", "count": 0}
    if n <= 0:
        return {"state": "current", "label": "System Up To Date", "count": 0}
    return {"state": "available", "label": f"Updates Available ({n})", "count": n}

def start_os_update():
    return _start_job(OS_UPDATE_UNIT, OS_UPDATE_COMMAND)

def pihole_update_status():
    """State for the Pi-hole update button, from the versions file that
    Pi-hole's own daily updatechecker (and `pihole -up`) keeps current."""
    if _job_running(PIHOLE_UPDATE_UNIT):
        return {"state": "running", "label": "Updating Pi-hole...", "count": 0, "detail": ""}
    versions = {}
    try:
        with open(PIHOLE_VERSIONS_FILE, "r", encoding="utf-8") as handle:
            for line in handle:
                key, _, value = line.strip().partition("=")
                versions[key] = value
    except OSError:
        return {"state": "unknown", "label": "Update Pi-hole", "count": 0, "detail": ""}
    outdated, details = [], []
    for key, name in (("CORE", "Core"), ("WEB", "Web"), ("FTL", "FTL")):
        current = versions.get(f"{key}_VERSION", "")
        latest = versions.get(f"GITHUB_{key}_VERSION", "")
        if latest.lower() in ("null", "none", "n/a"):
            latest = ""
        if current and latest and current != latest:
            outdated.append(name)
            details.append(f"{name} {current} → {latest}")
        elif current:
            details.append(f"{name} {current}")
    detail = " · ".join(details)
    if outdated:
        return {"state": "available", "label": f"Pi-hole Update ({len(outdated)})",
                "count": len(outdated), "detail": detail}
    return {"state": "current", "label": "Pi-hole Up To Date", "count": 0, "detail": detail}

def start_pihole_update():
    return _start_job(PIHOLE_UPDATE_UNIT, PIHOLE_UPDATE_COMMAND)

def _format_outage_duration(total_seconds):
    try:
        total = max(0, int(round(float(total_seconds))))
    except (TypeError, ValueError):
        total = 0
    days, remainder = divmod(total, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, seconds = divmod(remainder, 60)
    return f"{days} يوم، {hours} ساعة، {minutes} دقيقة، {seconds} ثانية"


def internet_outage_rows(limit=5):
    """Read outage history written by internet_monitor.py without blocking on WAN."""
    try:
        with open(INTERNET_STATE_FILE, "r", encoding="utf-8") as handle:
            state = json.load(handle)
        if not isinstance(state, dict):
            return []
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return []

    rows = []
    for item in state.get("outages", []) if isinstance(state.get("outages"), list) else []:
        if not isinstance(item, dict):
            continue
        started = item.get("started_ts")
        ended = item.get("ended_ts")
        try:
            duration = max(0, float(item.get("duration_seconds", float(ended) - float(started))))
        except (TypeError, ValueError):
            duration = 0
        rows.append({
            "started_at": item.get("started_at") or "—",
            "ended_at": item.get("ended_at") or "—",
            "duration": _format_outage_duration(duration),
            "ongoing": False,
        })

    current = state.get("current")
    if isinstance(current, dict) and current.get("started_ts"):
        try:
            duration = max(0, time.time() - float(current["started_ts"]))
        except (TypeError, ValueError):
            duration = 0
        rows.insert(0, {
            "started_at": current.get("started_at") or "—",
            "ended_at": "مستمر حالياً",
            "duration": _format_outage_duration(duration),
            "ongoing": True,
        })
    return rows[:max(1, min(int(limit), 5))]


# ==================================================
# HTML - MODERN DESIGN
# ==================================================
HTML = '''
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>{{version}}</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Alexandria:wght@400;500;600;700&family=Geist+Mono:wght@500;600&display=swap" rel="stylesheet">
    <style>

        /* Aurora theme: soft pink/blue/mint mesh behind translucent white cards,
           one violet accent for the hero and primary actions, pastel chips for
           state. Semantic text colors are darkened so they read on white. */
        :root {
            --au-ink: #1b1f2a;
            --au-mute: #6b7280;
            --au-card: rgba(255, 255, 255, 0.82);
            --au-card-solid: #ffffff;
            --au-tint: #f3f1fb;
            --au-line: rgba(27, 31, 42, 0.08);
            --au-violet: #6d5dfc;
            --au-violet-2: #9b7bff;
            --au-violet-3: #c9a7ff;
            --au-mint: #d9f7e6;
            --au-rose: #fde2e2;
            --au-amber: #fff1d6;
            --au-sky: #dcefff;
            --au-shadow: 0 18px 40px -22px rgba(60, 40, 120, 0.35);
            --au-shadow-lg: 0 30px 60px -28px rgba(60, 40, 120, 0.45);
            --au-font-display: "Manrope", "IBM Plex Sans Arabic", system-ui, sans-serif;
            --au-font-body: "Manrope", "IBM Plex Sans Arabic", system-ui, -apple-system, sans-serif;
            --au-font-mono: "Geist Mono", ui-monospace, Menlo, monospace;

            --bg-primary: #f6f4ff;
            --bg-secondary: var(--au-tint);
            --bg-card: var(--au-card);
            --bg-glass: var(--au-card);
            --bg: var(--au-card-solid);
            --primary: var(--au-violet);
            --primary-light: #5547d9;
            --primary-glow: rgba(109, 93, 252, 0.28);
            --success: #16a34a;
            --success-glow: rgba(22, 163, 74, 0.25);
            --danger: #dc2626;
            --danger-glow: rgba(220, 38, 38, 0.25);
            --warning: #b45309;
            --warning-glow: rgba(217, 119, 6, 0.25);
            --purple: var(--au-violet-2);
            --cyan: #0e7490;
            --text: var(--au-ink);
            --text-secondary: #3f4455;
            --text-muted: var(--au-mute);
            --border: var(--au-line);
            --border-light: rgba(27, 31, 42, 0.16);
            --shadow: var(--au-shadow);
            --radius: 26px;
            --radius-sm: 20px;
            color-scheme: light;
        }

        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            background: var(--bg-primary);
            color: var(--text);
            min-height: 100vh;
            overflow-x: hidden;
        }

        /* Animated Background */
        body::before {
            content: '';
            position: fixed;
            top: -10%;
            left: -10%;
            width: 120%;
            height: 120%;
            background:
                radial-gradient(ellipse 80% 60% at 15% 8%, rgba(79, 140, 255, 0.18) 0%, transparent 55%),
                radial-gradient(ellipse 70% 55% at 88% 18%, rgba(139, 92, 246, 0.15) 0%, transparent 55%),
                radial-gradient(ellipse 90% 70% at 50% 105%, rgba(34, 211, 238, 0.09) 0%, transparent 60%);
            pointer-events: none;
            z-index: -1;
            animation: auroraShift 20s ease-in-out infinite alternate;
        }

        @keyframes auroraShift {
            0%   { transform: translate3d(0, 0, 0) scale(1); }
            100% { transform: translate3d(0, -2.5%, 0) scale(1.08); }
        }

        .container {
            max-width: 1400px;
            margin: 0 auto;
            padding: 24px;
        }

        /* Header */
        header {
            background: var(--bg-glass);
            backdrop-filter: blur(20px);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 28px 32px;
            margin-bottom: 32px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 24px;
            box-shadow: var(--shadow);
            position: relative;
            overflow: hidden;
        }

        header::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 1px;
            background: linear-gradient(90deg, transparent, var(--primary-glow), transparent);
        }

        .header-left {
            display: flex;
            align-items: center;
            gap: 16px;
        }

        .logo-icon {
            width: 56px;
            height: 56px;
            background: linear-gradient(135deg, var(--primary), var(--purple));
            border-radius: 16px;
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 8px 32px var(--primary-glow);
        }

        .logo-icon svg {
            width: 32px;
            height: 32px;
            fill: white;
        }

        .header-info h1 {
            font-size: 26px;
            font-weight: 800;
            letter-spacing: -0.5px;
            background: linear-gradient(135deg, #fff, #e5e7eb);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }

        .header-meta {
            display: flex;
            align-items: center;
            gap: 16px;
            margin-top: 4px;
        }

        .version-badge {
            background: var(--bg-secondary);
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 600;
            color: var(--text-secondary);
            border: 1px solid var(--border);
        }

        .uptime-text {
            font-size: 13px;
            color: var(--text-muted);
            font-weight: 500;
        }

        .status-indicator {
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .status-dot {
            width: 10px;
            height: 10px;
            border-radius: 50%;
            animation: pulse 2s infinite;
        }

        .status-dot.online {
            background: var(--success);
            box-shadow: 0 0 12px var(--success-glow);
        }

        .status-dot.offline {
            background: var(--danger);
            box-shadow: 0 0 12px var(--danger-glow);
            animation: none;
        }

        @keyframes pulse {
            0%, 100% { opacity: 1; transform: scale(1); }
            50% { opacity: 0.7; transform: scale(1.1); }
        }

        .speed-panel {
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            padding: 20px 24px;
            min-width: 240px;
        }

        .speed-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 16px;
            margin-bottom: 16px;
        }

        .speed-item {
            text-align: center;
        }

        .speed-label {
            font-size: 11px;
            font-weight: 600;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 4px;
        }

        .speed-value {
            font-size: 22px;
            font-weight: 800;
        }

        .speed-value.download {
            color: var(--primary-light);
        }

        .speed-value.upload {
            color: var(--success);
        }

        .speed-meta {
            display: flex;
            justify-content: space-between;
            font-size: 11px;
            color: var(--text-muted);
            margin-bottom: 12px;
        }

        .btn-speedtest {
            width: 100%;
            padding: 12px;
            border: none;
            border-radius: 12px;
            background: linear-gradient(135deg, var(--primary), var(--purple));
            color: white;
            font-weight: 700;
            font-size: 13px;
            cursor: pointer;
            transition: all 0.3s ease;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
        }

        .btn-speedtest:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 24px var(--primary-glow);
        }

        .btn-speedtest:active {
            transform: scale(0.98);
        }

        /* Section Styles */
        .section {
            margin-bottom: 32px;
        }

        .section-header {
            display: flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 20px;
        }

        .section-icon {
            width: 40px;
            height: 40px;
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
        }

        .section-icon.blue { background: rgba(59, 130, 246, 0.15); }
        .section-icon.green { background: rgba(16, 185, 129, 0.15); }
        .section-icon.purple { background: rgba(139, 92, 246, 0.15); }
        .section-icon.orange { background: rgba(245, 158, 11, 0.15); }

        .section-icon svg {
            width: 22px;
            height: 22px;
        }

        .section-title {
            font-size: 18px;
            font-weight: 700;
        }

        /* Services Grid */
        .services-grid {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 16px;
        }

        @media (min-width: 768px) {
            .services-grid { grid-template-columns: repeat(3, 1fr); }
        }

        @media (min-width: 1024px) {
            .services-grid { grid-template-columns: repeat(6, 1fr); }
        }

        .service-card {
            background: var(--bg-glass);
            backdrop-filter: blur(16px);
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            padding: 20px;
            transition: all 0.3s ease;
            position: relative;
            overflow: hidden;
        }

        .service-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 3px;
            background: linear-gradient(90deg, var(--primary), var(--purple));
            opacity: 0;
            transition: opacity 0.3s ease;
        }

        .service-card:hover {
            border-color: var(--border-light);
            transform: translateY(-4px);
            box-shadow: var(--shadow);
        }

        .service-card:hover::before {
            opacity: 1;
        }

        /* Show Pi-hole first in the service controls grid. */
        .pihole-card { order: -1; }

        .service-icon {
            width: 48px;
            height: 48px;
            border-radius: 14px;
            display: flex;
            align-items: center;
            justify-content: center;
            margin-bottom: 14px;
        }

        .service-icon svg {
            width: 26px;
            height: 26px;
        }

        .service-icon.youtube { background: rgba(255, 0, 0, 0.15); }
        .service-icon.pihole { background: rgba(142, 92, 246, 0.15); }
        .service-icon.vpn { background: rgba(59, 130, 246, 0.15); }
        .service-icon.bot { background: rgba(16, 185, 129, 0.15); }
        .service-icon.media { background: rgba(245, 158, 11, 0.15); }
        .service-icon.mesh { background: rgba(236, 72, 153, 0.15); }

        .service-name {
            font-size: 14px;
            font-weight: 700;
            margin-bottom: 6px;
            color: var(--text);
        }

        .service-status {
            display: flex;
            align-items: center;
            gap: 6px;
            margin-bottom: 14px;
        }

        .status-badge {
            padding: 4px 10px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.3px;
        }

        .status-badge.on {
            background: rgba(16, 185, 129, 0.15);
            color: var(--success);
        }

        .status-badge.off {
            background: rgba(239, 68, 68, 0.15);
            color: var(--danger);
        }

        .service-actions {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 8px;
        }

        .btn-service {
            padding: 10px;
            border-radius: 10px;
            font-size: 11px;
            font-weight: 700;
            text-align: center;
            text-decoration: none;
            transition: all 0.2s ease;
            text-transform: uppercase;
            letter-spacing: 0.3px;
        }

        .btn-service.on {
            background: rgba(16, 185, 129, 0.1);
            color: var(--success);
            border: 1px solid rgba(16, 185, 129, 0.2);
        }

        .btn-service.off {
            background: rgba(239, 68, 68, 0.1);
            color: var(--danger);
            border: 1px solid rgba(239, 68, 68, 0.2);
        }

        .btn-service:hover {
            transform: scale(1.05);
        }

        .btn-service.on:hover {
            background: var(--success);
            color: white;
        }

        .btn-service.off:hover {
            background: var(--danger);
            color: white;
        }

        .pihole-timer {
            display: flex;
            gap: 8px;
            margin-top: 10px;
        }

        .pihole-timer input {
            min-width: 0;
            width: 72px;
            padding: 9px 8px;
            border: 1px solid var(--border);
            border-radius: 10px;
            background: var(--bg-secondary);
            color: var(--text);
            font: inherit;
            font-size: 12px;
            text-align: center;
        }

        .pihole-timer button {
            flex: 1;
            padding: 9px 8px;
            border: 1px solid rgba(245, 158, 11, 0.28);
            border-radius: 10px;
            background: rgba(245, 158, 11, 0.12);
            color: var(--warning);
            font-size: 11px;
            font-weight: 700;
            cursor: pointer;
            text-transform: uppercase;
            letter-spacing: 0.3px;
        }

        .pihole-timer button:hover {
            background: var(--warning);
            color: #1f1300;
        }

        .timer-hint {
            margin-top: 8px;
            color: var(--text-muted);
            font-size: 10px;
            line-height: 1.35;
        }

        /* Sub Groups */
        .groups-grid {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 12px;
        }

        @media (min-width: 768px) {
            .groups-grid { grid-template-columns: repeat(3, 1fr); }
        }

        /* Health Cards */
        .health-grid {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 16px;
        }

        @media (min-width: 768px) {
            .health-grid { grid-template-columns: repeat(4, 1fr); }
        }

        .health-card {
            background: var(--bg-glass);
            backdrop-filter: blur(16px);
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            padding: 24px;
            position: relative;
            overflow: hidden;
        }

        .health-card::after {
            content: '';
            position: absolute;
            bottom: 0;
            left: 0;
            right: 0;
            height: 4px;
            background: var(--bar-color, var(--primary));
            opacity: 0.6;
        }

        .health-label {
            font-size: 12px;
            font-weight: 600;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 8px;
        }

        .health-value {
            font-size: 32px;
            font-weight: 800;
            margin-bottom: 16px;
            font-variant-numeric: tabular-nums;
        }

        .health-bar {
            height: 8px;
            background: rgba(255, 255, 255, 0.05);
            border-radius: 10px;
            overflow: hidden;
        }

        .health-fill {
            height: 100%;
            border-radius: 10px;
            transition: width 0.8s ease;
        }

        .health-fill.cpu { background: linear-gradient(90deg, var(--primary), var(--primary-light)); }
        .health-fill.ram { background: linear-gradient(90deg, var(--warning), #fbbf24); }
        .health-fill.disk { background: linear-gradient(90deg, var(--danger), #f87171); }
        .health-fill.temp { background: linear-gradient(90deg, var(--success), #34d399); }

        /* Games List */
        .games-card {
            background: var(--bg-glass);
            backdrop-filter: blur(16px);
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            padding: 24px;
        }

        .games-list {
            display: flex;
            flex-direction: column;
            gap: 12px;
        }

        .game-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 14px 16px;
            background: var(--bg-secondary);
            border-radius: 12px;
            border: 1px solid var(--border);
            transition: all 0.2s ease;
        }

        .game-item:hover {
            border-color: var(--border-light);
            transform: translateX(4px);
        }

        .game-domain {
            font-size: 13px;
            font-weight: 600;
            color: var(--text);
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            max-width: 200px;
        }

        .game-count {
            font-size: 14px;
            font-weight: 800;
            color: var(--danger);
            background: rgba(239, 68, 68, 0.1);
            padding: 4px 12px;
            border-radius: 20px;
        }

        /* DNS Query Search */
        .query-card { padding: 20px; }
        .query-form { display: grid; grid-template-columns: 1fr 1fr auto; gap: 10px; margin-bottom: 16px; }
        .query-form input {
            min-width: 0; padding: 12px 14px; border: 1px solid var(--border);
            border-radius: 10px; background: var(--bg-secondary); color: var(--text); font: inherit;
        }
        .query-form button, .query-action {
            border: 1px solid rgba(79, 140, 255, .3); border-radius: 10px; background: rgba(79, 140, 255, .15);
            color: var(--primary-light); font: inherit; font-weight: 700; cursor: pointer;
        }
        .query-form button { padding: 0 18px; }
        .query-summary { display: flex; gap: 8px; margin: 0 0 14px; }
        .query-summary span { padding: 5px 10px; border-radius: 20px; font-size: 11px; font-weight: 700; }
        .query-summary .blocked { color: var(--danger); background: rgba(239, 68, 68, .12); }
        .query-summary .allowed { color: var(--success); background: rgba(16, 185, 129, .12); }
        .query-results { overflow-x: auto; }
        .query-table { width: 100%; border-collapse: collapse; min-width: 680px; }
        .query-table th, .query-table td { padding: 11px 10px; border-bottom: 1px solid var(--border); text-align: left; font-size: 12px; }
        .query-table th { color: var(--text-muted); font-size: 10px; text-transform: uppercase; letter-spacing: .4px; }
        .query-domain { font-weight: 700; color: var(--text); max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .query-status { font-weight: 700; color: var(--success); }
        .query-status.blocked { color: var(--danger); }
        .query-actions { display: flex; gap: 6px; }
        .query-action { padding: 6px 9px; font-size: 10px; }
        .query-action.block { color: var(--danger); border-color: rgba(239, 68, 68, .3); background: rgba(239, 68, 68, .1); }
        @media (max-width: 640px) { .query-form { grid-template-columns: 1fr; } .query-form button { padding: 12px; } }

        /* System Actions */
        .actions-grid {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 12px;
        }

        @media (min-width: 768px) {
            .actions-grid { grid-template-columns: repeat(4, 1fr); }
        }

        .action-btn {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 10px;
            padding: 18px;
            border-radius: var(--radius-sm);
            font-size: 13px;
            font-weight: 700;
            text-decoration: none;
            transition: all 0.3s ease;
            border: 1px solid var(--border);
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .action-btn svg {
            width: 20px;
            height: 20px;
        }

        .action-btn.restart {
            background: linear-gradient(135deg, var(--primary), var(--purple));
            color: white;
        }

        .action-btn.reboot {
            background: linear-gradient(135deg, var(--danger), #dc2626);
            color: white;
        }

        .action-btn.update {
            background: linear-gradient(135deg, var(--success), #059669);
            color: white;
        }

        .action-btn.update.needs-reboot {
            background: linear-gradient(135deg, #f59e0b, #d97706);
        }

        .action-btn.update.is-running {
            opacity: 0.8;
            cursor: progress;
        }

        .action-btn.update.is-running svg {
            animation: upd-spin 1.2s linear infinite;
        }

        .action-btn.pihole.is-current {
            background: var(--bg-secondary);
            color: var(--text);
        }

        .action-btn.pihole.is-running {
            opacity: 0.8;
            cursor: progress;
        }

        .action-btn.pihole.is-running svg {
            animation: upd-spin 1.2s linear infinite;
        }

        @keyframes upd-spin { to { transform: rotate(360deg); } }

        .action-btn.pihole {
            background: linear-gradient(135deg, #f60d1a, #b91c1c);
            color: white;
        }

        .action-btn.rollback {
            background: var(--bg-secondary);
            color: var(--text);
            border-color: var(--border);
        }

        .action-btn.logout {
            background: var(--bg-secondary);
            color: var(--text-muted);
            border-color: var(--border);
        }

        .action-btn:hover {
            transform: translateY(-3px);
            box-shadow: var(--shadow);
        }

        .action-btn:active {
            transform: scale(0.98);
        }

        /* Footer */
        .footer {
            text-align: center;
            padding: 32px;
            color: var(--text-muted);
            font-size: 13px;
            font-weight: 500;
            border-top: 1px solid var(--border);
            margin-top: 48px;
        }

        .footer span {
            color: var(--success);
            font-weight: 700;
        }

        .footer span.offline {
            color: var(--danger);
        }

        /* Toast */
        .toast {
            position: fixed;
            top: 24px;
            left: 50%;
            transform: translateX(-50%) translateY(-100px);
            background: linear-gradient(135deg, var(--bg-secondary), var(--bg-primary));
            color: var(--text);
            padding: 16px 28px;
            border-radius: 16px;
            border: 1px solid var(--border);
            z-index: 9999;
            font-size: 14px;
            font-weight: 700;
            box-shadow: var(--shadow);
            transition: all 0.4s cubic-bezier(0.175, 0.885, 0.32, 1.275);
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .toast.show {
            transform: translateX(-50%) translateY(0);
        }

        .toast svg {
            width: 20px;
            height: 20px;
            fill: var(--success);
        }

        /* Sub Section Card */
        .card {
            background: var(--bg-glass);
            backdrop-filter: blur(16px);
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            padding: 24px;
            margin-top: 16px;
        }

        /* Mobile Optimizations */
        @media (max-width: 640px) {
            .container {
                padding: 16px;
            }

            header {
                padding: 20px;
                flex-direction: column;
                align-items: stretch;
            }

            .header-left {
                justify-content: center;
            }

            .header-info {
                text-align: center;
            }

            .header-meta {
                justify-content: center;
                flex-wrap: wrap;
            }

            .speed-panel {
                min-width: 100%;
            }

            .health-value {
                font-size: 26px;
            }

            .action-btn {
                padding: 14px;
                font-size: 11px;
            }
        }

        /* ===================== v14 design refresh ===================== */
        @keyframes fadeUp {
            from { opacity: 0; transform: translateY(18px); }
            to   { opacity: 1; transform: translateY(0); }
        }
        header, .section { animation: fadeUp .55s cubic-bezier(.2,.7,.2,1) both; }
        .section:nth-of-type(1) { animation-delay: .05s; }
        .section:nth-of-type(2) { animation-delay: .11s; }
        .section:nth-of-type(3) { animation-delay: .17s; }
        .section:nth-of-type(4) { animation-delay: .23s; }
        .section:nth-of-type(5) { animation-delay: .29s; }

        /* refined glass + subtle top sheen */
        header, .service-card, .health-card, .games-card, .card {
            background:
                linear-gradient(180deg, rgba(255,255,255,0.05), rgba(255,255,255,0) 60%),
                var(--bg-card);
            backdrop-filter: blur(22px) saturate(125%);
            -webkit-backdrop-filter: blur(22px) saturate(125%);
        }

        /* auto-refresh countdown bar (top of page) */
        #refreshbar {
            position: fixed; top: 0; left: 0; height: 3px; width: 0%;
            background: linear-gradient(90deg, var(--primary), var(--purple), var(--cyan));
            box-shadow: 0 0 14px var(--primary-glow);
            z-index: 10000; border-radius: 0 3px 3px 0;
            animation: refill 10s linear infinite;
        }
        @keyframes refill { from { width: 0; } to { width: 100%; } }

        /* live clock */
        .clock {
            font-variant-numeric: tabular-nums;
            font-size: 15px; font-weight: 800; color: var(--text);
            letter-spacing: .5px;
            padding: 4px 12px; border-radius: 20px;
            background: rgba(255,255,255,0.04); border: 1px solid var(--border);
        }

        /* health value takes its metric color + smoother hover */
        .health-value { color: var(--bar-color, var(--text)); }
        .health-card { transition: transform .3s ease, border-color .3s ease, box-shadow .3s ease; }
        .health-card:hover { transform: translateY(-4px); border-color: var(--border-light); box-shadow: var(--shadow); }

        /* logo glow pulse */
        .logo-icon { animation: logoGlow 4s ease-in-out infinite; }
        @keyframes logoGlow {
            0%,100% { box-shadow: 0 8px 32px var(--primary-glow); }
            50%     { box-shadow: 0 8px 44px var(--primary-glow), 0 0 22px rgba(139,92,246,0.35); }
        }

        /* refined scrollbar */
        ::-webkit-scrollbar { width: 10px; height: 10px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.09); border-radius: 10px; }
        ::-webkit-scrollbar-thumb:hover { background: rgba(255,255,255,0.18); }

        /* speed test history table */
        .sthist { width: 100%; border-collapse: collapse; }
        .sthist th {
            text-align: left; padding: 10px 14px; font-size: 11px; font-weight: 700;
            text-transform: uppercase; letter-spacing: .5px; color: var(--text-muted);
            border-bottom: 1px solid var(--border);
        }
        .sthist td {
            padding: 14px; font-size: 14px; font-weight: 700;
            border-bottom: 1px solid var(--border); font-variant-numeric: tabular-nums;
        }
        .sthist tr:last-child td { border-bottom: none; }
        .sthist tbody tr { transition: background .2s ease; }
        .sthist tbody tr:hover { background: rgba(255,255,255,0.03); }
        .sthist .t  { color: var(--text-secondary); font-weight: 600; }
        .sthist .dl { color: var(--primary-light); }
        .sthist .ul { color: var(--success); }
        .sthist .pg { color: var(--text-secondary); }
        .sthist small { color: var(--text-muted); font-weight: 500; font-size: 11px; }
        @media (max-width: 640px) {
            .sthist th, .sthist td { padding: 10px 8px; font-size: 12px; }
        }

        /* top lists (two columns) */
        .toplists-grid { display: grid; grid-template-columns: 1fr; gap: 16px; }
        @media (min-width: 768px) { .toplists-grid { grid-template-columns: 1fr 1fr; } }
        .toplist-title {
            font-size: 12px; font-weight: 700; color: var(--text-secondary);
            text-transform: uppercase; letter-spacing: .5px; margin-bottom: 14px;
        }

        @media (prefers-reduced-motion: reduce) {
            *, body::before { animation: none !important; }
        }

        /* v8.0 Multi-Tabbed Navigation Styles */
        .tabs-nav {
            display: flex;
            gap: 10px;
            margin: 24px 0 32px 0;
            overflow-x: auto;
            padding-bottom: 4px;
            border-bottom: 1px solid var(--border);
        }
        .tab-btn {
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            color: var(--text-secondary);
            padding: 10px 18px;
            border-radius: 10px;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s ease;
            white-space: nowrap;
            display: flex;
            align-items: center;
            gap: 8px;
            text-decoration: none;
        }
        .tab-btn:hover {
            border-color: var(--primary);
            color: var(--text);
            background: rgba(79,140,255,0.05);
        }
        .tab-btn.active {
            background: linear-gradient(135deg, var(--primary), #1d4ed8);
            border-color: var(--primary);
            color: white;
            box-shadow: 0 0 20px rgba(79,140,255,0.4);
        }
        .tab-content {
            display: none;
        }
        .tab-content.active {
            display: block;
            animation: fadeIn 0.3s ease;
        }
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(6px); }
            to { opacity: 1; transform: translateY(0); }
        }

        /* ===================== Aurora theme layer =====================
           Restyles existing classes only; markup and behaviour are untouched.
           !important is used solely to beat inline styles left over from the
           old dark theme. */
        body {
            font-family: var(--au-font-body);
            background-color: #f6f4ff;
            color: var(--au-ink);
        }
        body::before {
            display: block;
            top: 0; left: 0; width: 100%; height: 100%;
            background:
                radial-gradient(70% 60% at 10% 0%, #ffd6e8 0%, transparent 60%),
                radial-gradient(60% 50% at 95% 10%, #cfe9ff 0%, transparent 60%),
                radial-gradient(70% 60% at 50% 110%, #d9f7e6 0%, transparent 60%);
            animation: auroraShift 24s ease-in-out infinite alternate;
        }

        h1, h2, h3, .section-title, .header-info h1, .toplist-title, .speed-value, .health-value, .service-name {
            font-family: var(--au-font-display);
            font-weight: 800;
            letter-spacing: -0.02em;
        }

        /* --- cards --- */
        header, .service-card, .health-card, .games-card, .card, .speed-panel {
            background: var(--au-card);
            backdrop-filter: blur(18px) saturate(130%);
            -webkit-backdrop-filter: blur(18px) saturate(130%);
            border: 1px solid rgba(255, 255, 255, 0.95);
            border-radius: var(--radius-sm);
            box-shadow: var(--au-shadow);
        }
        .service-card, .health-card { transition: transform 0.2s ease, box-shadow 0.2s ease; }
        .service-card:hover, .health-card:hover {
            transform: translateY(-3px);
            border-color: rgba(255, 255, 255, 0.95);
            box-shadow: var(--au-shadow-lg);
        }
        .service-card::before, .health-card::after, header::before { display: none; }

        header {
            background: linear-gradient(135deg, var(--au-violet), var(--au-violet-2) 60%, var(--au-violet-3));
            border: none;
            border-radius: var(--radius);
            color: #fff;
            box-shadow: 0 30px 60px -24px rgba(109, 93, 252, 0.7);
        }
        .header-info h1 {
            font-size: 30px;
            background: none;
            -webkit-background-clip: border-box;
            background-clip: border-box;
            -webkit-text-fill-color: currentColor;
            color: #fff;
        }
        .logo-icon {
            flex: none; align-self: center; width: 56px; height: 56px;
            background: rgba(255, 255, 255, 0.22);
            border: 1px solid rgba(255, 255, 255, 0.5);
            border-radius: 18px;
            box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.5);
            animation: none;
        }
        .logo-icon svg { fill: #fff; }
        .version-badge, .clock {
            background: rgba(255, 255, 255, 0.2);
            color: #fff;
            border: 1px solid rgba(255, 255, 255, 0.4);
            border-radius: 999px;
            font-weight: 700;
        }
        .uptime-text { color: rgba(255, 255, 255, 0.85); font-weight: 600; }
        .status-indicator { color: #fff; font-weight: 700; }
        .status-dot { width: 10px; height: 10px; border: none; }
        .status-dot.online { background: #7dffb3; box-shadow: 0 0 12px rgba(125, 255, 179, 0.8); }
        .status-dot.offline { background: #ffb4b4; box-shadow: 0 0 12px rgba(255, 180, 180, 0.8); }

        .speed-panel { background: var(--au-card-solid); color: var(--au-ink); border: none; }
        .speed-label { color: var(--au-mute); font-weight: 700; }
        .speed-value { font-size: 28px; }
        .speed-value.download { color: var(--primary-light); }
        .speed-value.upload { color: var(--success); }
        .speed-meta { color: var(--au-mute); font-weight: 600; }
        .btn-speedtest {
            background: var(--au-ink);
            color: #fff;
            border: none;
            border-radius: 14px;
            font-family: var(--au-font-display);
            font-weight: 800;
            box-shadow: 0 10px 24px -10px rgba(27, 31, 42, 0.6);
        }
        .btn-speedtest:hover { transform: translateY(-2px); box-shadow: 0 14px 28px -10px rgba(27, 31, 42, 0.6); }
        .btn-speedtest svg { fill: #fff; }

        /* --- sections --- */
        .section-header { gap: 14px; }
        .section-title { font-size: 20px; color: var(--au-ink) !important; text-wrap: balance; }
        .section-icon {
            background: var(--au-card-solid) !important;
            color: var(--au-violet) !important;
            border: 1px solid rgba(255, 255, 255, 0.95);
            border-radius: 14px;
            box-shadow: var(--au-shadow) !important;
        }
        .section-icon.blue { color: #2563eb !important; }
        .section-icon.green { color: #16a34a !important; }
        .section-icon.purple { color: var(--au-violet) !important; }
        .section-icon.orange { color: #ea580c !important; }
        .section-icon.cyan { color: #0e7490 !important; }
        .section-icon.mesh { color: #db2777 !important; }
        .section-icon svg { color: inherit; stroke: currentColor; }

        /* sections the old theme painted as dark panels become white cards */
        .section[style] {
            background: var(--au-card) !important;
            backdrop-filter: blur(18px) saturate(130%);
            -webkit-backdrop-filter: blur(18px) saturate(130%);
            border: 1px solid rgba(255, 255, 255, 0.95) !important;
            border-radius: var(--radius) !important;
            box-shadow: var(--au-shadow) !important;
            padding: 22px !important;
        }

        /* --- service tiles --- */
        .service-icon { border: none; border-radius: 14px; color: var(--au-ink); }
        .service-icon.youtube { background: var(--au-rose); color: #dc2626; }
        .service-icon.pihole { background: #ece7ff; color: var(--au-violet); }
        .service-icon.vpn { background: var(--au-sky); color: #2563eb; }
        .service-icon.bot { background: var(--au-mint); color: #16a34a; }
        .service-icon.media { background: var(--au-amber); color: #d97706; }
        .service-icon.mesh { background: #fde2f3; color: #db2777; }
        .service-name { font-size: 15px; }

        .status-badge { border: none; font-weight: 800; }
        .status-badge.on { background: var(--au-mint); color: #15803d; }
        .status-badge.off { background: var(--au-rose); color: #b91c1c; }

        .btn-service,
        .btn-service[style] {
            border: none !important;
            border-radius: 12px;
            color: var(--au-ink) !important;
            background: var(--au-tint) !important;
            font-weight: 800;
            transition: transform 0.15s ease, box-shadow 0.15s ease, background 0.15s ease;
        }
        .btn-service.on { background: var(--au-mint) !important; color: #15803d !important; }
        .btn-service.off { background: var(--au-rose) !important; color: #b91c1c !important; }
        .btn-service:hover { transform: translateY(-1px); box-shadow: 0 8px 18px -8px rgba(60, 40, 120, 0.45); }
        .btn-service.on:hover { background: #16a34a !important; color: #fff !important; }
        .btn-service.off:hover { background: #dc2626 !important; color: #fff !important; }

        .pihole-timer input { border: 1px solid var(--au-line); background: var(--au-card-solid); color: var(--au-ink); font-weight: 700; border-radius: 12px; }
        .pihole-timer button {
            border: none;
            background: var(--au-amber);
            color: #92400e;
            border-radius: 12px;
            font-weight: 800;
        }
        .pihole-timer button:hover { background: #d97706; color: #fff; }
        .timer-hint { color: var(--au-mute); font-weight: 600; }

        /* --- health meters --- */
        .health-label { color: var(--au-mute); font-weight: 700; letter-spacing: 0.06em; }
        .health-sub { font-size: 12px; font-weight: 600; color: var(--au-mute); margin: -10px 0 12px; font-variant-numeric: tabular-nums; }
        .health-value, .health-value[style] { color: var(--au-ink) !important; }
        .health-bar { height: 10px; background: var(--au-tint); border: none; border-radius: 99px; }
        .health-fill { border-radius: 99px; border: none; }
        .health-fill.cpu { background: linear-gradient(90deg, var(--au-violet), var(--au-violet-2)); }
        .health-fill.ram { background: linear-gradient(90deg, #f59e0b, #fbbf24); }
        .health-fill.disk { background: linear-gradient(90deg, #f97316, #fb923c); }
        .health-fill.temp { background: linear-gradient(90deg, #16a34a, #4ade80); }

        /* --- lists & tables --- */
        .game-item { background: var(--au-tint); border: none; border-radius: 14px; }
        .game-item:hover { transform: translateX(3px); border: none; background: #ece7ff; }
        .game-domain { color: var(--au-ink); font-weight: 700; }
        .game-count, .game-count[style] {
            color: #b91c1c !important;
            background: var(--au-rose) !important;
            border: none;
        }

        .query-table th, .sthist th { color: var(--au-mute); font-weight: 800; border-bottom: 1px solid var(--au-line); }
        .query-table td, .sthist td { border-bottom: 1px solid var(--au-line); }
        .sthist tbody tr:hover, .query-table tbody tr:hover { background: var(--au-tint); }
        .query-domain { color: var(--au-ink); }
        .sthist .t, .sthist .pg { color: var(--text-secondary); }
        .sthist .dl { color: var(--primary-light); }
        .sthist .ul { color: var(--success); }
        .toplist-title { color: var(--au-mute); font-size: 13px; }

        .query-summary span { border: none; font-weight: 800; }
        .query-summary .blocked { background: var(--au-rose); color: #b91c1c; }
        .query-summary .allowed { background: var(--au-mint); color: #15803d; }

        /* --- form controls (including inline-styled ones) --- */
        input, select, textarea,
        input[style], select[style], textarea[style] {
            background: var(--au-card-solid) !important;
            color: var(--au-ink) !important;
            border: 1px solid var(--au-line) !important;
            border-radius: 12px !important;
            box-shadow: none !important;
            font-weight: 600;
        }
        input:focus, select:focus, textarea:focus {
            outline: none;
            border-color: var(--au-violet) !important;
            box-shadow: 0 0 0 4px var(--primary-glow) !important;
        }
        input::placeholder, textarea::placeholder { color: var(--au-mute); opacity: 1; }

        .query-form button, .query-action {
            border: none;
            background: var(--au-ink);
            color: #fff;
            font-weight: 800;
            border-radius: 12px;
        }
        .query-action.block { background: var(--au-rose); color: #b91c1c; }
        .query-form button:hover, .query-action:hover { transform: translateY(-1px); }

        /* other buttons the old theme styled inline */
        button[style], a[style*="border-radius"] {
            border: none !important;
            box-shadow: 0 8px 18px -10px rgba(60, 40, 120, 0.4) !important;
            font-weight: 800 !important;
        }
        button[type="submit"][style*="gradient"] {
            background: var(--au-ink) !important;
            color: #fff !important;
        }

        code, pre, kbd { font-family: var(--au-font-mono); }
        code[style] { background: var(--au-tint) !important; border: none; }
        pre[style] { background: #1b1f2a !important; color: #c7f9dd !important; border: none !important; border-radius: 14px !important; }

        .section-kicker { font-family: var(--au-font-mono); font-size: 12px; font-weight: 600; letter-spacing: 0.12em; color: var(--au-mute); }
        .section-subtitle { color: var(--au-mute); font-weight: 600; font-size: 14px; }

        /* --- system actions --- */
        .action-btn {
            border: none;
            border-radius: 18px;
            color: var(--au-ink);
            font-family: var(--au-font-display);
            font-weight: 800;
            letter-spacing: 0.02em;
            box-shadow: var(--au-shadow);
            transition: transform 0.2s ease, box-shadow 0.2s ease;
        }
        .action-btn svg { fill: currentColor; }
        .action-btn.restart, .action-btn.restart[style] { background: linear-gradient(135deg, var(--au-violet), var(--au-violet-2)) !important; color: #fff !important; border: none !important; }
        .action-btn.reboot { background: var(--au-rose); color: #b91c1c; }
        .action-btn.update { background: var(--au-mint); color: #15803d; }
        .action-btn.update.needs-reboot { background: var(--au-amber); color: #92400e; }
        .action-btn.pihole { background: #fde2f3; color: #be185d; }
        .action-btn.pihole.is-current { background: var(--au-card-solid); color: var(--au-ink); }
        .action-btn.rollback { background: var(--au-card-solid); color: var(--au-ink); border: none; }
        .action-btn.logout { background: var(--au-tint); color: var(--au-mute); border: none; }
        .action-btn:hover { transform: translateY(-3px); box-shadow: var(--au-shadow-lg); }
        .action-btn:active { transform: scale(0.98); }

        /* --- tabs --- */
        .tabs-nav { border-bottom: none; padding-bottom: 4px; gap: 10px; }
        .tab-btn {
            background: var(--au-card);
            border: 1px solid rgba(255, 255, 255, 0.95);
            color: var(--au-ink);
            font-weight: 800;
            border-radius: 999px;
            box-shadow: var(--au-shadow);
        }
        .tab-btn:hover { background: var(--au-card-solid); border-color: rgba(255, 255, 255, 0.95); color: var(--au-violet); }
        .tab-btn.active {
            background: var(--au-ink);
            border-color: var(--au-ink);
            color: #fff;
            box-shadow: 0 12px 24px -12px rgba(27, 31, 42, 0.7);
        }

        /* --- chrome --- */
        .footer { border-top: 1px solid var(--au-line); color: var(--au-mute); font-weight: 600; }
        .footer span { color: var(--success); font-weight: 800; }
        .footer span.offline { color: var(--danger); }

        .toast {
            background: var(--au-ink);
            color: #fff;
            border: none;
            border-radius: 999px;
            box-shadow: 0 20px 40px -16px rgba(27, 31, 42, 0.7);
        }
        .toast svg { fill: #7dffb3; }

        #refreshbar { background: linear-gradient(90deg, var(--au-violet), #ff8cc6, #7dd3fc); box-shadow: none; height: 3px; border-radius: 0; }

        ::-webkit-scrollbar-thumb { background: rgba(60, 40, 120, 0.25); border-radius: 10px; border: 2px solid #f6f4ff; }
        ::-webkit-scrollbar-thumb:hover { background: rgba(60, 40, 120, 0.4); }

        /* popups and the progress overlay */
        #cronModal, #cronLogsModal { background: rgba(246, 244, 255, 0.75) !important; backdrop-filter: blur(10px); }
        #cronModal > div, #cronLogsModal > div, #loadingOverlay > div {
            background: var(--au-card-solid) !important;
            border: 1px solid rgba(255, 255, 255, 0.95) !important;
            border-radius: 24px !important;
            box-shadow: var(--au-shadow-lg) !important;
        }
        #loadingOverlay { background: rgba(246, 244, 255, 0.8) !important; }
        #loaderFill { background: linear-gradient(90deg, var(--au-violet), var(--au-violet-3)) !important; box-shadow: none !important; }

        a:focus-visible, button:focus-visible, .tab-btn:focus-visible, .action-btn:focus-visible {
            outline: 3px solid var(--au-violet);
            outline-offset: 3px;
        }
    
        /* Server IP addresses */
        .ip-grid { display:grid; grid-template-columns:1fr 1fr; gap:14px; }
        @media (max-width: 760px) { .ip-grid { grid-template-columns:1fr; } }
        .ip-col { background:var(--au-card, rgba(255,255,255,0.6)); border:1px solid var(--border, rgba(0,0,0,0.08)); border-radius:16px; padding:14px; min-width:0; }
        .ip-head { font-weight:800; font-size:13px; letter-spacing:.04em; color:var(--text-muted); margin-bottom:8px; }
        .ip-row { display:flex; align-items:center; gap:8px; flex-wrap:wrap; padding:7px 0; border-top:1px dashed var(--border, rgba(0,0,0,0.08)); }
        .ip-row:first-of-type { border-top:none; }
        .ip-tag { font-size:11px; font-weight:700; padding:3px 9px; border-radius:99px; background:rgba(124,92,255,0.12); color:var(--primary); white-space:nowrap; }
        .ip-tag.pub { background:rgba(22,182,122,0.14); color:#0e8a5c; }
        .ip-addr { font-family:"Geist Mono", ui-monospace, monospace; font-size:13px; font-weight:600; color:var(--text); word-break:break-all; flex:1 1 180px; min-width:0; }
        .ip-pfx { color:var(--text-muted); font-weight:500; }
        .ip-if { font-size:11px; color:var(--text-muted); }
        .ip-copy { font-size:11px; font-weight:700; border:1px solid var(--border, rgba(0,0,0,0.12)); background:transparent; color:var(--text); border-radius:8px; padding:3px 9px; cursor:pointer; }
        .ip-copy.done { color:#0e8a5c; border-color:#0e8a5c; }
        .ip-note { font-size:12px; color:var(--text-muted); margin-top:6px; word-break:break-all; }
        /* Router / ONU */
        .rt-tiles { display:grid; grid-template-columns:repeat(4, minmax(0,1fr)); gap:12px; }
        @media (max-width: 760px) { .rt-tiles { grid-template-columns:repeat(2, minmax(0,1fr)); } }
        .rt-tile { background:var(--au-card, rgba(255,255,255,0.6)); border:1px solid var(--border, rgba(0,0,0,0.08)); border-radius:16px; padding:12px 14px; min-width:0; border-top:4px solid var(--border, rgba(0,0,0,0.08)); }
        .rt-tile.ok { border-top-color:#16b67a; } .rt-tile.warn { border-top-color:#f59e0b; } .rt-tile.bad { border-top-color:#ef4444; }
        .rt-k { font-size:11px; font-weight:700; letter-spacing:.04em; color:var(--text-muted); text-transform:uppercase; }
        .rt-v { font-size:22px; font-weight:800; color:var(--text); margin-top:2px; font-variant-numeric:tabular-nums; }
        .rt-s { font-size:12px; color:var(--text-muted); margin-top:2px; }
        .rt-chart svg { width:100%; height:120px; display:block; }
        .rt-live { display:flex; gap:24px; margin-bottom:6px; }
        .rt-usage-tot { display:grid; grid-template-columns:repeat(4, minmax(0,1fr)); gap:8px; margin-bottom:8px; }
        @media (max-width: 520px) { .rt-usage-tot { grid-template-columns:repeat(2, minmax(0,1fr)); } }
        .rt-usage-tot div { font-size:11px; color:var(--text-muted); }
        .rt-usage-tot b { display:block; font-size:14px; color:var(--text); font-variant-numeric:tabular-nums; }
        .rt-seg { float:right; display:inline-flex; border:1px solid var(--border, rgba(0,0,0,0.12)); border-radius:8px; overflow:hidden; }
        .rt-seg button { font-size:11px; font-weight:700; border:0; background:transparent; color:var(--text-muted); padding:3px 9px; cursor:pointer; }
        .rt-seg button.on { background:rgba(124,92,255,0.14); color:var(--primary); }
        .ev-list { max-height:340px; overflow-y:auto; }
        .ev-row { display:flex; gap:10px; align-items:flex-start; padding:8px 0; border-top:1px dashed var(--border, rgba(0,0,0,0.08)); font-size:13px; }
        .ev-row:first-child { border-top:none; }
        .ev-notify { margin-top:12px; font-size:13px; }
        .ev-notify summary { cursor:pointer; font-weight:600; }
        .ev-nrow { display:flex; gap:8px; align-items:center; padding:5px 0; }
        .ev-notify hr { border:none; border-top:1px dashed var(--border, rgba(0,0,0,0.1)); margin:6px 0; }
        .tg-card { border:1px solid var(--border, rgba(0,0,0,0.1)); border-radius:10px; padding:10px; margin:8px 0; }
        .tg-head { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
        .tg-head b { font-size:14px; }
        .tg-id { font-family:monospace; opacity:.7; }
        .tg-err { color:#d03b3b; margin:6px 0; }
        .tg-cats { display:grid; grid-template-columns:repeat(auto-fill,minmax(230px,1fr)); gap:0 12px; margin-top:6px; }
        .tg-form { display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin:8px 0; }
        .tg-form input[type=text] { padding:7px 9px; border-radius:8px; border:1px solid var(--border, rgba(0,0,0,0.2)); background:transparent; color:inherit; min-width:0; flex:1 1 160px; }
        .tg-btns { display:flex; gap:6px; margin-inline-start:auto; }
        .ev-dot { width:9px; height:9px; border-radius:50%; margin-top:5px; flex:none; background:#16b67a; }
        .ev-dot.warn { background:#f5a524; } .ev-dot.critical { background:#ef4565; }
        .ev-t { font-weight:700; color:var(--text); } .ev-d { color:var(--text-muted); font-size:12px; }
        .ev-time { margin-inline-start:auto; color:var(--text-muted); font-size:11.5px; white-space:nowrap; font-family:"Geist Mono", ui-monospace, monospace; }
        .rt-kv { display:flex; gap:10px; padding:6px 0; border-top:1px dashed var(--border, rgba(0,0,0,0.08)); font-size:13px; }
        .rt-kv:first-child { border-top:none; }
        .rt-kv b { color:var(--text-muted); font-weight:600; min-width:96px; }
        .rt-kv span { color:var(--text); font-weight:600; word-break:break-all; font-family:"Geist Mono", ui-monospace, monospace; }
            /* ===================== Live channels theme (v15.6) =====================
           Dark page; the six tabs are cards that always show their live number. */
        :root {
            color-scheme: dark;
            --au-ink: #f1f2f5; --au-mute: #a9aebb; --au-card: #22252d; --au-card-solid: #22252d; --au-tint: #2d3340;
            --au-line: #363a45; --au-violet: #a8c7ff; --au-violet-2: #8db4ff; --au-violet-3: #c9dcff;
            --au-mint: #1f3b30; --au-rose: #452a2e; --au-amber: #46331f; --au-sky: #263a55;
            --au-shadow: none; --au-shadow-lg: none;
            --au-font-display: "Alexandria", system-ui, sans-serif; --au-font-body: "Alexandria", system-ui, sans-serif;
            --bg-primary: #17191f; --primary-light: #a8c7ff; --primary-glow: rgba(168, 199, 255, 0.25);
            --success: #8fddb4; --danger: #ff9a9a; --warning: #ffb07a; --cyan: #8fd3e8;
            --text-secondary: #c9cdd6; --border-light: #4a4f5c;
            --nat: #a8c7ff; --gen: #ffb07a; --on-accent: #10203f;
        }
        html, body { background: #17191f; }
        body { background-color: #17191f; text-align: start; }
        body::before { display: none; }
        h1, h2, h3, .section-title, .health-value, .service-name, .speed-value { font-weight: 600; letter-spacing: 0; }
        .container { max-width: 1336px; padding: 16px 28px 40px; }
        header, .service-card, .health-card, .games-card, .card, .speed-panel, .ip-col, .rt-tile, .section[style] {
            background: var(--au-card) !important; border-color: transparent !important; border-radius: 18px !important;
            box-shadow: none !important; backdrop-filter: none; -webkit-backdrop-filter: none;
        }
        .service-card:hover, .health-card:hover { transform: none; }
        .rt-tile { border-top: 4px solid var(--au-line) !important; }
        .rt-tile.ok { border-top-color: #8fddb4 !important; } .rt-tile.warn { border-top-color: #ffb07a !important; } .rt-tile.bad { border-top-color: #ff9a9a !important; }
        header { background: transparent !important; padding: 0 0 14px; margin: 0; border: 0; border-radius: 0 !important; }
        .logo-icon { width: 44px; height: 44px; border-radius: 13px; background: var(--au-tint); border: 0; box-shadow: none; }
        .logo-icon svg { width: 24px; height: 24px; }
        .header-info h1 { font-size: 21px; font-weight: 700; color: var(--au-ink); }
        .version-badge, .clock { background: var(--au-tint); border: 0; font-weight: 500; }
        .section { margin: 0; }
        .section-header { margin-bottom: 14px; }
        .section-title { font-size: 18px; }
        .section-icon { background: var(--au-tint) !important; border: 0; box-shadow: none !important; }
        .section-icon.blue, .section-icon.green, .section-icon.purple, .section-icon.orange, .section-icon.cyan, .section-icon.mesh { color: var(--nat) !important; }
        .health-label, .rt-k { text-transform: none; letter-spacing: 0; font-size: 13px !important; font-weight: 500; }
        .ip-if, .rt-s, .ev-time { font-size: 12px; }
        .status-badge.on, .btn-service.on, .query-summary .allowed, .action-btn.update { background: var(--au-mint) !important; color: #9fe7c0 !important; }
        .status-badge.off, .btn-service.off, .query-summary .blocked, .action-btn.reboot, .query-action.block, .game-count, .game-count[style] { background: var(--au-rose) !important; color: #ffadad !important; }
        .action-btn.update.needs-reboot, .pihole-timer button { background: var(--au-amber) !important; color: #ffc398 !important; }
        .action-btn.pihole { background: var(--au-sky); color: #bcd4ff; }
        .action-btn.restart, .action-btn.restart[style], .btn-speedtest, .query-form button, .query-action:not(.block), button[type="submit"][style*="gradient"], .gb-primary, .ch-btn {
            background: var(--nat) !important; color: var(--on-accent) !important;
        }
        .btn-speedtest svg { fill: currentColor; }
        .btn-service { min-height: 44px; display: flex; align-items: center; justify-content: center; font-size: 13px !important; }
        .service-icon.pihole, .service-icon.mesh { background: var(--au-tint); }
        .game-item:hover { background: #363d4c; transform: none; }
        .health-fill.cpu, .health-fill.ram, .health-fill.disk, .health-fill.temp { background: var(--nat); }
        .toast { background: #f1f2f5; color: #17191f; }
        .toast svg { fill: #147a52; }
        #refreshbar { background: var(--nat); }
        #cronModal, #cronLogsModal, #loadingOverlay { background: rgba(10, 11, 14, 0.8) !important; }
        pre[style] { background: #111318 !important; }
        .ip-tag { background: var(--au-sky); color: #bcd4ff; } .ip-tag.pub { background: var(--au-mint); color: #9fe7c0; }
        .rt-seg button.on { background: var(--au-sky); }
        ::-webkit-scrollbar-thumb { background: #4a4f5c; border-color: #17191f; }
        [style*="color:#0a7ea4"], [style*="color:#2b44d4"], [style*="color:#4b3fd6"], [style*="color:#7a2fd0"] { color: #a8c7ff !important; }
        [style*="color:#0b8550"], [style*="color:#0e8a5c"] { color: #8fddb4 !important; }
        [style*="color:#c2185b"], [style*="color:#d3203a"] { color: #ff9a9a !important; }
        .btn[id^="pw_b_"] { min-height: 44px; color: var(--au-ink); }
        input[type="checkbox"] { accent-color: var(--nat); width: 18px; height: 18px; }
        table { text-align: start; } th, td { text-align: start; }

        /* the channel band */
        .ch-band { position: sticky; top: 0; z-index: 30; background: #17191f; padding: 10px 0 14px; margin: 0 0 8px; }
        .ch-tabs { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 10px; }
        .ch-tab {
            min-height: 80px; border: 0; border-radius: 16px; background: #2b2f39; color: var(--au-ink); padding: 11px 15px;
            font-family: inherit; text-align: start; cursor: pointer; display: flex; flex-direction: column; justify-content: center; gap: 4px; min-width: 0;
        }
        .ch-tab span { display: flex; align-items: center; gap: 8px; font-size: 13.5px; }
        .ch-tab svg { width: 19px; height: 19px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.9; stroke-linecap: round; stroke-linejoin: round; }
        .ch-tab b { font-size: 19px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; unicode-bidi: plaintext; font-variant-numeric: tabular-nums; }
        .ch-tab:hover { background: #363c49; }
        .ch-tab[aria-selected="true"] { background: var(--nat); color: var(--on-accent); }
        .ch-tab.alarm b { color: #ff9a9a; } .ch-tab.alarm[aria-selected="true"] b { color: #8a1226; }
        .ch-tab:focus-visible { outline: 3px solid #fff; outline-offset: 2px; }
        [data-tab] { display: none; }
        .ch-main { grid-auto-flow: dense; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 26px 18px; align-items: start; }
        .ch-main > .on { display: block; } .ch-main > * { grid-column: span 2; min-width: 0; } .ch-main > .half { grid-column: span 1; }
        .service-card.on { display: block; }
        .services-grid { grid-template-columns: repeat(auto-fit, minmax(min(100%, 230px), 1fr)) !important; }

        /* home */
        .hm { display: grid; grid-template-columns: minmax(0, 3fr) minmax(0, 2fr); gap: 16px; align-items: start; }
        .hm > div { display: grid; gap: 16px; }
        .hm-card { background: var(--au-card); border-radius: 18px; padding: 18px; min-width: 0; }
        .hm-card h2 { font-size: 16px; margin: 0 0 12px; font-weight: 600; }
        .hm-k { color: var(--au-mute); font-size: 14.5px; } .hm-big { font-size: 40px; font-weight: 700; line-height: 1.6; }
        .hm-big.national { color: var(--nat); } .hm-big.generator { color: var(--gen); }
        .hm-num { font-size: 32px; font-weight: 700; direction: ltr; unicode-bidi: isolate; display: inline-block; font-variant-numeric: tabular-nums; }
        .hm-num.low { color: #ff9a9a; }
        .hm-tr { display: grid; grid-template-columns: 62px minmax(0, 1fr); align-items: center; gap: 10px; font-size: 13px; color: var(--au-mute); margin-top: 8px; }
        .hm-strip { position: relative; height: 32px; border-radius: 7px; overflow: hidden; background: var(--au-tint); direction: ltr; }
        .hm-strip i { position: absolute; top: 0; bottom: 0; }
        .hm-ax { display: flex; justify-content: space-between; direction: ltr; font-size: 12px; color: var(--au-mute); margin-right: 72px; margin-top: 5px; } .hm-ax span { direction: rtl; }
        .hm-leg { display: flex; flex-wrap: wrap; gap: 6px 16px; font-size: 13px; color: var(--au-mute); margin-top: 12px; }
        .hm-leg i { display: inline-block; width: 12px; height: 12px; border-radius: 3px; margin-inline-end: 6px; vertical-align: -1px; }
        .hm-stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-top: 12px; }
        .hm-stats div { font-size: 13px; color: var(--au-mute); } .hm-stats b { display: block; color: var(--au-ink); font-size: 21px; font-weight: 600; unicode-bidi: plaintext; text-align: right; font-variant-numeric: tabular-nums; }
        .hm-ev { display: flex; gap: 12px; align-items: center; min-height: 50px; padding: 6px 0; border-bottom: 1px solid var(--au-line); font-size: 14.5px; }
        .hm-ev:last-child { border: 0; } .hm-ev div { flex: 1; min-width: 0; overflow-wrap: anywhere; } .hm-ev small { display: block; font-size: 13px; color: var(--au-mute); } .hm-ev time { font-size: 13.5px; white-space: nowrap; }
        .hm-warn { background: #46331f; color: #ffc398; border-radius: 14px; padding: 12px 16px; font-size: 14.5px; margin-bottom: 16px; }
        .hm-warn[hidden] { display: none; }
        .hm-build { margin-bottom: 16px; } .hm-build[hidden] { display: none; }
        .hm-build > div:first-child { display: flex; justify-content: space-between; gap: 12px; font-weight: 600; }
        .hm-bar { height: 10px; border-radius: 5px; background: rgba(128,128,128,.25); overflow: hidden; margin: 10px 0 8px; }
        .hm-bar i { display: block; height: 100%; border-radius: 5px; background: var(--nat); transition: width .6s; }
        .hm-build.bad .hm-bar i { background: #ff9a9a; } .hm-build.bad .hm-k { color: #ff9a9a; }
        .hm-q { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; }
        .hm-q button { border: 0; background: none; box-shadow: none; color: var(--au-ink); font: 500 13px var(--au-font-body); display: flex; flex-direction: column; align-items: center; gap: 6px; cursor: pointer; padding: 0; }
        .hm-q button span { width: 52px; height: 52px; border-radius: 16px; background: var(--au-tint); display: grid; place-items: center; }
        .hm-q button:hover span { background: #3a4252; } .hm-q button:disabled { opacity: .55; }
        .hm-q small { color: var(--au-mute); font-size: 12.5px; font-weight: 400; }
        .hm-q svg, .ch-btn svg { width: 23px; height: 23px; fill: none; stroke: currentColor; stroke-width: 1.9; stroke-linecap: round; stroke-linejoin: round; }
        .hm input[type="text"] { width: 100%; height: 46px; padding: 0 14px; font: 500 16px var(--au-font-body); background: #17191f !important; border-color: #757b8a !important; margin-top: 6px; }
        .ch-btn { min-height: 44px; border: 0; border-radius: 13px; padding: 0 16px; font: 600 14px var(--au-font-body); cursor: pointer; display: inline-flex; align-items: center; gap: 8px; }
        .ch-btn.soft { background: var(--au-tint) !important; color: var(--au-ink) !important; } .ch-btn:disabled { opacity: .6; }
        .ch-btn:focus-visible, .hm-q button:focus-visible { outline: 3px solid var(--nat); outline-offset: 3px; }
        .hm-msg { font-size: 13.5px; margin-top: 8px; min-height: 20px; }
        @media (max-width: 1000px) { .ch-tabs { grid-template-columns: repeat(3, minmax(0, 1fr)); } .hm { grid-template-columns: minmax(0, 1fr); } .ch-main > .half { grid-column: span 2; } }
        @media (max-width: 560px) {
            .container { padding: 12px 14px 32px; } .ch-tabs { gap: 7px; } .ch-tab { min-height: 62px; padding: 8px 10px; border-radius: 13px; }
            .ch-tab span { font-size: 12px; gap: 5px; } .ch-tab svg { width: 16px; height: 16px; } .ch-tab b { font-size: 15px; }
            .hm-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        }

        /* right-to-left page: numbers with units keep their own direction, charts stay left to right */
        body { text-align: right; }
        .ch-main :not(svg, svg *, input, select, textarea) { unicode-bidi: plaintext; }
        .ch-main div, .ch-main p, .ch-main label, .ch-main th, .ch-main td, .ch-main summary, .ch-main h2, .ch-main option { text-align: right; }
        .ch-main td.n, .ch-main th.n { text-align: right !important; }
        .ch-main input, .ch-main select, .ch-main textarea { text-align: right; }
        canvas, .ch-main svg { direction: ltr; }
        .health-bar, .perf-bar { direction: rtl; }
        .ch-main button, .ch-main .btn-service, .ch-main .action-btn { text-align: center; text-transform: none; letter-spacing: 0; }
        .section-title, th, .status-badge, .games-title, .speed-label, .top-list-title, .section-kicker { text-transform: none !important; letter-spacing: 0 !important; }
        .section-kicker:empty { display: none; }
        .btn, a.btn, .ip-copy { background: var(--au-tint) !important; color: var(--au-ink) !important; border: 0 !important; box-shadow: none !important; }
        .ip-copy { min-height: 36px; padding: 0 12px; }
        #pw_b_national[style*="168, 199, 255"], #pw_b_generator[style*="255, 176, 122"] { color: #10203f !important; }
        #pw_b_national[style*="168, 199, 255"] { background: var(--nat) !important; } #pw_b_generator[style*="255, 176, 122"] { background: var(--gen) !important; }
        .cards-grid { min-width: 0; }
        #events-section .ev-list, #events-section .ev-notify { background: var(--au-card); border-radius: 18px; padding: 8px 18px; }
        .ev-list { max-height: 460px !important; } .ev-row { border-top: 1px solid var(--au-line); font-size: 14.5px; min-height: 48px; align-items: center; } .ev-row .ev-dot { margin-top: 0; }
        .ev-time { margin-inline-start: auto !important; margin-left: 0 !important; font-family: inherit; }
        .ev-notify { margin-top: 12px; } .ev-notify summary { min-height: 44px; display: flex; align-items: center; cursor: pointer; }
        .ch-main .game-name { max-width: none; direction: ltr; flex: 0 1 auto; }
        .health-grid { grid-template-columns: repeat(auto-fit, minmax(min(100%, 200px), 1fr)); }
        .btn-service { white-space: normal; line-height: 1.35; }
        #doctor_section button, #doctor_section a, a[href="/usage"] { background: var(--au-tint) !important; color: var(--au-ink) !important; border: 0 !important; box-shadow: none !important; border-radius: 12px !important; min-height: 44px; display: inline-flex; align-items: center; padding: 0 16px !important; font-size: 14px !important; }
        #doctor_section button[style*="none"] { display: none; }
    </style>
    <script>
// "18:05" or "2026-12-18 18:05:09" -> "6:05 PM", "2026-12-18 6:05 PM" (12-hour clock everywhere).
function t12(s) {
    return String(s == null ? '' : s).replace(/(^|[^0-9:])([01]?[0-9]|2[0-3]):([0-5][0-9])(:[0-5][0-9])?(?![0-9:])/g,
        function (m, pre, h, mm) { h = +h; return pre + ((h % 12) || 12) + ':' + mm + ' ' + (h < 12 ? 'AM' : 'PM'); });
}
function t12d(d) { return t12(d.getHours() + ':' + String(d.getMinutes()).padStart(2, '0')); }
function fmtDur(sec) {
    if (sec == null) return '—';
    const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
    return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}
function fmtGB(b) { return b == null ? '—' : (b / 1e9 >= 1 ? (b / 1e9).toFixed(1) + ' GB' : (b / 1e6).toFixed(0) + ' MB'); }
function rtEsc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function rtKv(rows) { return rows.filter(r => r[1] !== '' && r[1] != null).map(r => `<div class="rt-kv"><b>${rtEsc(r[0])}</b><span>${rtEsc(r[1])}</span></div>`).join(''); }
function rtChart(hist, f) {
    const el = document.getElementById('rt_chart');
    const pts = (hist || []).filter(p => p.rx != null);
    document.getElementById('rt_hist_note').textContent = pts.length ? `(${pts.length} samples, every 10 min)` : '';
    if (pts.length < 2) { el.innerHTML = '<div class="ip-note">Collecting samples… the chart fills in over the next hours.</div>'; return; }
    const W = 600, H = 120, P = 6;
    const lo = Math.min(f.rx_range[0], ...pts.map(p => p.rx)) - 1, hi = Math.max(f.rx_warn + 6, ...pts.map(p => p.rx)) + 1;
    const t0 = pts[0].t, t1 = pts[pts.length - 1].t || t0 + 1;
    const x = t => P + (W - 2 * P) * (t - t0) / Math.max(1, t1 - t0);
    const y = v => P + (H - 2 * P) * (hi - v) / (hi - lo);
    const line = pts.map((p, i) => `${i ? 'L' : 'M'}${x(p.t).toFixed(1)},${y(p.rx).toFixed(1)}`).join('');
    const last = pts[pts.length - 1];
    el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Fiber Rx signal history">
        <line x1="0" x2="${W}" y1="${y(f.rx_warn)}" y2="${y(f.rx_warn)}" stroke="#ffb07a" stroke-dasharray="4 4" stroke-width="1"/>
        <text x="${W - 4}" y="${y(f.rx_warn) - 4}" text-anchor="end" font-size="10" fill="#ffb07a">alert ${f.rx_warn} dBm</text>
        <path d="${line}" fill="none" stroke="var(--primary, #7c5cff)" stroke-width="2" vector-effect="non-scaling-stroke"/>
        <circle cx="${x(last.t)}" cy="${y(last.rx)}" r="3" fill="var(--primary, #7c5cff)"/>
        <text x="4" y="12" font-size="10" fill="currentColor" opacity=".6">${hi.toFixed(0)} dBm</text>
        <text x="4" y="${H - 4}" font-size="10" fill="currentColor" opacity=".6">${lo.toFixed(0)} dBm</text>
    </svg>`;
}
let _rtBusy = false;
function loadRouterStatus(fresh) {
    if (_rtBusy || !document.getElementById('router-section')) return;
    _rtBusy = true;
    fetch('/api/router-status' + (fresh ? '?fresh=1' : ''), {credentials: 'same-origin'}).then(r => r.json()).then(j => {
        const err = document.getElementById('rt_error');
        document.getElementById('rt_model').textContent = j.router ? '· ' + j.router : '';
        if (!j.ok) { err.style.display = 'block'; err.textContent = j.error || 'Router unavailable'; return; }
        err.style.display = 'none';
        const f = j.fiber || {}, d = j.device || {}, w = j.wan || {};
        const tile = (id, lvl) => { const t = document.getElementById(id); t.classList.remove('ok', 'warn', 'bad'); if (lvl && lvl !== 'unknown') t.classList.add(lvl); };
        document.getElementById('rt_rx').textContent = f.rx_dbm != null ? f.rx_dbm.toFixed(2) + ' dBm' : '—';
        document.getElementById('rt_rx_s').textContent = `normal ${f.rx_range[0]} to ${f.rx_range[1]}`;
        tile('rt_rx_tile', f.rx_level);
        document.getElementById('rt_tx').textContent = f.tx_dbm != null ? f.tx_dbm.toFixed(2) + ' dBm' : '—';
        document.getElementById('rt_tx_s').textContent = `normal ${f.tx_range[0]} to ${f.tx_range[1]}`;
        tile('rt_tx_tile', f.tx_level);
        document.getElementById('rt_temp').textContent = f.temperature_c != null ? f.temperature_c + ' °C' : '—';
        document.getElementById('rt_volt').textContent = [f.voltage_v != null ? f.voltage_v + ' V' : '', f.bias_ma != null ? f.bias_ma + ' mA' : ''].filter(Boolean).join(' · ');
        document.getElementById('rt_link').textContent = f.online ? fmtDur(f.link_seconds) : 'DOWN';
        document.getElementById('rt_link_s').textContent = `${f.pon_mode || 'PON'} · state ${f.ont_state || '?'}`;
        tile('rt_link_tile', f.online ? 'ok' : 'bad');
        rtChart(j.history, f);
        document.getElementById('rt_wan').innerHTML = w.status ? rtKv([
            ['Status', w.status + (w.last_error && w.last_error !== 'ERROR_NONE' ? ' (' + w.last_error + ')' : '')],
            ['Type', w.type], ['WAN IPv4', w.ipv4 + (w.private_ip ? '  (ISP private / CGNAT)' : '')], ['Gateway', w.gateway],
            ['DNS', (w.dns || []).join(', ')], ['VLAN', w.vlan], ['MTU', w.mtu], ['ISP BRAS', w.bras], ['Connected', fmtDur(w.uptime_seconds)],
            ['Fiber traffic', `↓ ${fmtGB(f.rx_bytes)}  ↑ ${fmtGB(f.tx_bytes)}`]
        ]) : '<div class="ip-note">No WAN details.</div>';
        document.getElementById('rt_dev').innerHTML = rtKv([
            ['Model', d.model], ['Firmware', d.firmware], ['Hardware', d.hardware], ['Uptime', fmtDur(d.uptime_seconds)],
            ['CPU / Memory', (d.cpu_pct != null ? d.cpu_pct + '%' : '—') + ' / ' + (d.mem_pct != null ? d.mem_pct + '%' : '—')],
            ['MAC', d.mac], ['Optics', [f.module_vendor, f.wavelength_tx_nm && `${f.wavelength_tx_nm}/${f.wavelength_rx_nm} nm`].filter(Boolean).join(' · ')],
            ['Updated', j.updated]
        ]);
    }).catch(() => {}).finally(() => { _rtBusy = false; });
}
function fmtBps(b) {
    if (b == null) return '—';
    if (b >= 1e6) return (b / 1e6).toFixed(b >= 1e8 ? 0 : 1) + ' Mb/s';
    if (b >= 1e3) return (b / 1e3).toFixed(0) + ' Kb/s';
    return b + ' b/s';
}
function rtBars(el, rows, labelOf) {
    if (!rows.length) { el.innerHTML = '<div class="ip-note">Counting starts now; usage appears here within the hour.</div>'; return; }
    const W = 600, H = 120, B = 14, n = rows.length, bw = (W - 4) / n;
    const max = Math.max(1, ...rows.map(r => r.down + r.up));
    const y = v => (H - B) * v / max;
    let bars = '';
    rows.forEach((r, i) => {
        const x = 2 + i * bw, hd = y(r.down), hu = y(r.up), w = Math.max(1, bw - 2);
        bars += `<rect x="${x}" y="${H - B - hd}" width="${w}" height="${hd}" fill="#8fddb4" rx="1"><title>${rtEsc(labelOf(r))}: ↓ ${fmtGB(r.down)} ↑ ${fmtGB(r.up)}</title></rect>`;
        bars += `<rect x="${x}" y="${H - B - hd - hu}" width="${w}" height="${hu}" fill="#8fd3e8" rx="1"><title>${rtEsc(labelOf(r))}: ↑ ${fmtGB(r.up)}</title></rect>`;
    });
    const first = labelOf(rows[0]), last = labelOf(rows[n - 1]);
    el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Data usage">${bars}
        <text x="2" y="${H - 2}" font-size="10" fill="currentColor" opacity=".6">${rtEsc(first)}</text>
        <text x="${W - 2}" y="${H - 2}" font-size="10" text-anchor="end" fill="currentColor" opacity=".6">${rtEsc(last)}</text>
        <text x="${W - 2}" y="10" font-size="10" text-anchor="end" fill="currentColor" opacity=".6">max ${fmtGB(max)}</text></svg>`;
}
let _rtUsage = null, _rtUsageMode = 'days';
function rtUsageMode(m) {
    _rtUsageMode = m;
    document.getElementById('rt_u_days').classList.toggle('on', m === 'days');
    document.getElementById('rt_u_hours').classList.toggle('on', m === 'hours');
    rtRenderUsage();
}
function rtRenderUsage() {
    const u = _rtUsage; if (!u) return;
    const t = (k, v) => `<div>${k}<b>↓ ${fmtGB(v.down)}</b><b style="font-size:12px;color:var(--text-muted)">↑ ${fmtGB(v.up)}</b></div>`;
    document.getElementById('rt_usage_tot').innerHTML = t('Today', u.today) + t('Yesterday', u.yesterday) + t('This month', u.month) + t('Last 30 days', u.last_30_days);
    const el = document.getElementById('rt_usage_chart');
    if (_rtUsageMode === 'days') rtBars(el, u.daily || [], r => r.day.slice(5));
    else rtBars(el, u.hourly || [], r => r.hour.slice(5) + ':00');
}
function loadRouterUsage() {
    fetch('/api/router-usage', {credentials: 'same-origin'}).then(r => r.json()).then(j => { if (j.ok) { _rtUsage = j; rtRenderUsage(); } }).catch(() => {});
}
let _rtLiveBusy = false, _rtVisible = false;
function loadRouterLive() {
    if (_rtLiveBusy || document.hidden || !_rtVisible) return;
    _rtLiveBusy = true;
    fetch('/api/router-live', {credentials: 'same-origin'}).then(r => r.json()).then(j => {
        const note = document.getElementById('rt_live_note');
        if (!j.ok) { note.textContent = '(' + (j.error || 'unavailable') + ')'; return; }
        note.textContent = j.starting ? '(starting…)' : `(peak ↓ ${fmtBps(j.peak_down_bps)})`;
        document.getElementById('rt_live_down').textContent = fmtBps(j.down_bps);
        document.getElementById('rt_live_up').textContent = fmtBps(j.up_bps);
        const pts = j.points || [], el = document.getElementById('rt_live_chart');
        if (pts.length < 2) { el.innerHTML = ''; return; }
        const W = 600, H = 120, max = Math.max(1e5, ...pts.map(p => Math.max(p.down_bps, p.up_bps)));
        const x = i => W * i / (pts.length - 1), y = v => H - 4 - (H - 8) * v / max;
        const path = k => pts.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p[k]).toFixed(1)}`).join('');
        el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Live router speed">
            <path d="${path('down_bps')}" fill="none" stroke="#8fddb4" stroke-width="2" vector-effect="non-scaling-stroke"/>
            <path d="${path('up_bps')}" fill="none" stroke="#8fd3e8" stroke-width="2" vector-effect="non-scaling-stroke"/>
            <text x="${W - 2}" y="10" font-size="10" text-anchor="end" fill="currentColor" opacity=".6">${fmtBps(max)}</text></svg>`;
    }).catch(() => {}).finally(() => { _rtLiveBusy = false; });
}
function loadEvents() {
    const box = document.getElementById('ev_list');
    if (!box) return;
    fetch('/api/events').then(r => r.json()).then(j => {
        const ev = (j && j.events) || [];
        box.innerHTML = ev.length ? ev.map(e => `<div class="ev-row"><span class="ev-dot ${rtEsc(e.level)}"></span><div><div class="ev-t">${rtEsc(e.title_ar || e.title)}</div>${e.detail_ar || e.detail ? `<div class="ev-d">${rtEsc(e.detail_ar || e.detail)}</div>` : ''}</div><span class="ev-time">${rtEsc(t12(String(e.time || '').slice(5, 16)))}</span></div>`).join('')
            : '<div class="ip-note">No events yet. Fiber, internet, service, disk and new-device changes appear here.</div>';
    }).catch(() => {});
}
function rebootAction(name, question) {
    if (!confirm(question)) return;
    fetch('/action/' + name, {method: 'POST', headers: {'X-Requested-With': 'XMLHttpRequest'}})
        .then(r => r.json()).then(j => alert(j.message || j.error || 'Done'))
        .catch(() => alert('Could not reach the server, so nothing was restarted. Check the Event Log.'));
}
let _tg = null;
function tgCall(path, body) {
    const opts = body ? {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)} : {};
    return fetch('/api/telegram' + path, opts).then(r => r.json()).then(j => { if (j.recipients) { _tg = j; tgDraw(); } return j; });
}
function loadTelegram() { tgCall('').catch(() => { document.getElementById('tg_status').textContent = 'Could not load the Telegram list.'; }); }
function tgDraw() {
    const j = _tg, st = document.getElementById('tg_status'), box = document.getElementById('tg_list');
    if (!j || !box) return;
    st.innerHTML = j.configured ? (j.bot ? `Bot: <b>@${rtEsc(j.bot)}</b>` : '')
        : '<span class="tg-err">Telegram is not set up on the server: TELEGRAM_BOT_TOKEN is missing in dashboard.env.</span>';
    box.innerHTML = j.recipients.length ? j.recipients.map(r => `<div class="tg-card">
        <div class="tg-head"><label class="ev-nrow"><input type="checkbox" ${r.on ? 'checked' : ''} onchange="tgCall('', {id: '${rtEsc(r.id)}', on: this.checked})" aria-label="Send to ${rtEsc(r.name)}"></label>
            <b>${rtEsc(r.name)}</b><span class="tg-id">${rtEsc(r.chat_id)}</span>
            <span class="tg-btns"><button type="button" class="ip-copy" onclick="tgTest('${rtEsc(r.id)}', this)">Send test message</button>
            <button type="button" class="ip-copy" onclick="tgDelete('${rtEsc(r.id)}', '${rtEsc(r.name)}')">Remove</button></span></div>
        ${r.on ? '' : '<div class="ip-note"><b>Paused: nothing is sent to this person.</b></div>'}
        ${r.error ? `<div class="tg-err">${rtEsc(r.error)}</div>` : ''}
        ${r.waiting ? `<div class="ip-note">${r.waiting} waiting for the internet to come back</div>` : ''}
        ${r.cats.length ? '' : '<div class="ip-note">Nothing ticked yet, so nothing is sent.</div>'}
        <div class="tg-cats">${j.categories.map(c => `<label class="ev-nrow"><input type="checkbox" ${r.cats.includes(c.key) ? 'checked' : ''} onchange="tgCats('${rtEsc(r.id)}', this)" value="${rtEsc(c.key)}"> ${rtEsc(c.label)}</label>`).join('')}</div>
    </div>`).join('') : '<div class="ip-note">No one yet.</div>';
}
function tgCats(id, el) {
    const cats = [...el.closest('.tg-cats').querySelectorAll('input:checked')].map(x => x.value);
    tgCall('', {id, cats}).then(j => { if (j.error) alert(j.error); }).catch(() => alert('Not saved: the server did not answer.'));
}
function tgAdd(f) {
    tgCall('', {name: f.name.value, chat_id: f.chat_id.value}).then(j => {
        if (j.error) { alert(j.error); return; }
        f.reset();
    }).catch(() => alert('Not added: the server did not answer.'));
}
function tgDelete(id, name) {
    if (!confirm(`Stop Telegram notifications to ${name} and remove them from the list?`)) return;
    tgCall('/delete', {id}).then(j => { if (j.error) alert(j.error); }).catch(() => alert('Not removed: the server did not answer.'));
}
function tgTest(id, btn) {
    btn.disabled = true; const old = btn.textContent; btn.textContent = 'Sending…';
    tgCall('/test', {id}).then(j => { btn.textContent = j.sent ? 'Sent' : old; if (!j.sent) alert(j.error || 'Not sent.'); })
        .catch(() => { btn.textContent = old; alert('Not sent: the server did not answer.'); })
        .finally(() => { btn.disabled = false; setTimeout(() => { btn.textContent = old; }, 2500); });
}
function loadNotifyRules(save) {
    const box = document.getElementById('ev_notify_list');
    if (!box) return;
    const opts = save ? {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(save)} : {};
    fetch('/api/notify-rules', opts).then(r => r.json()).then(j => {
        const row = (x) => `<label class="ev-nrow"><input type="checkbox" ${x.on ? 'checked' : ''} onchange="loadNotifyRules({'${rtEsc(x.key)}': this.checked})"> ${rtEsc(x.label)}</label>`;
        box.innerHTML = (j.categories || []).map(row).join('') + '<hr>' + (j.flags || []).map(row).join('');
    }).catch(() => {});
}
window.addEventListener('DOMContentLoaded', () => {
    loadEvents();
    setInterval(() => { if (!document.hidden) loadEvents(); }, 60000);
});
window.addEventListener('DOMContentLoaded', () => {
    loadRouterStatus(false); loadRouterUsage();
    setInterval(() => { if (!document.hidden) loadRouterStatus(false); }, 60000);
    setInterval(() => { if (!document.hidden) loadRouterUsage(); }, 300000);
    // Live speed keeps a router login open, so poll only while the card is on screen.
    const sec = document.getElementById('router-section');
    if (sec && 'IntersectionObserver' in window) {
        new IntersectionObserver(es => { _rtVisible = es.some(e => e.isIntersecting) || document.body.dataset.now === 'home'; if (_rtVisible) loadRouterLive(); }).observe(sec);
    } else { _rtVisible = true; }
    setInterval(loadRouterLive, 2000);
});

function copyIp(btn) {
    const text = btn.getAttribute('data-ip') || '';
    const done = () => { const old = btn.textContent; btn.textContent = 'Copied'; btn.classList.add('done'); setTimeout(() => { btn.textContent = old; btn.classList.remove('done'); }, 1400); };
    // The dashboard is served over plain HTTP, where navigator.clipboard is
    // unavailable; fall back to a hidden textarea.
    if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(done).catch(() => {}); return; }
    const t = document.createElement('textarea'); t.value = text; t.setAttribute('readonly', ''); t.style.position = 'fixed'; t.style.opacity = '0';
    document.body.appendChild(t); t.select(); try { document.execCommand('copy'); done(); } catch (e) {} document.body.removeChild(t);
}

        function switchTab(tabId, btnElement) {
            document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
            document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
            document.getElementById(tabId).classList.add('active');
            if(btnElement) btnElement.classList.add('active');
            localStorage.setItem('active_dashboard_tab', tabId);
        }
        window.addEventListener('DOMContentLoaded', () => {
            const savedTab = localStorage.getItem('active_dashboard_tab');
            if(savedTab && document.getElementById(savedTab)) {
                const btn = Array.from(document.querySelectorAll('.tab-btn')).find(b => b.getAttribute('onclick')?.includes(savedTab));
                switchTab(savedTab, btn);
            }
        });
    </script>
    <script>
    /* Live channels: tabs, the home page, and Arabic labels. It listens to the
       answers the sections below already fetch, so nothing is polled twice. */
    (function () {
        const $ = id => document.getElementById(id);
        const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
        const put = (id, v) => { const e = $(id); if (e && e.textContent !== v) e.textContent = v; };
        const TABS = ['home', 'net', 'pow', 'snd', 'ph', 'srv'];
        const S = {down: 0, alerts: []};
        const ltr = s => '\\u2066' + s + '\\u2069';
        const clock = d => ltr((d.getHours() % 12 || 12) + ':' + String(d.getMinutes()).padStart(2, '0')) + ' ' + (d.getHours() < 12 ? 'ص' : 'م');
        function when(ts) {
            const d = new Date(ts * 1000), n = new Date(), y = new Date(n); y.setDate(n.getDate() - 1);
            if (d.toDateString() === n.toDateString()) return clock(d);
            return (d.toDateString() === y.toDateString() ? 'أمس' : ltr(d.getDate() + '/' + (d.getMonth() + 1))) + ' ' + clock(d);
        }
        function dur(s) { const m = Math.round(s / 60), h = Math.floor(m / 60); return (h ? h + ' س ' : '') + (m % 60 || !h ? m % 60 + ' د' : ''); }
        const midnight = () => new Date().setHours(0, 0, 0, 0) / 1000;
        const parseT = s => { const d = new Date(String(s).replace(' ', 'T')); return isNaN(d) ? null : d / 1000; };
        const bar = (a, b, c, t) => '<i title="' + esc(t || '') + '" style="left:' + Math.max(0, a / 864) + '%;width:' + Math.max(0.35, (b - a) / 864) + '%;background:' + c + '"></i>';

        function warn() {
            const w = [];
            if (S.net === false) w.push('الإنترنت مقطوع هسه');
            if (S.phOff) w.push('الحجب واكف');
            if (S.down) w.push('Tailscale واكف');
            if (S.disk >= 85) w.push('الهارد ممتلي ' + S.disk + '%');
            if (S.low) w.push('رصيد المولدة قليل');
            if (S.pending) w.push(S.pending === 1 ? 'فترة وحدة تنتظر الرصيد' : S.pending + ' فترات تنتظر الرصيد');
            $('hm_warn').hidden = !w.length; put('hm_warn', w.join(' · '));
            const bad = S.net === false || S.phOff || S.down || S.disk >= 85 || S.low;
            put('ch_home', S.net == null ? '…' : bad ? 'يحتاج انتباه' : 'كلشي تمام');
            document.querySelector('[data-go=home]').classList.toggle('alarm', !!bad);
        }
        function netStrip() {
            const now = Date.now() / 1000 - midnight();
            $('hm_s_net').innerHTML = bar(0, now, '#8fddb4', 'شغال') + (S.outages || []).map(o => {
                const a = parseT(o.started_at), b = o.ongoing ? Date.now() / 1000 : parseT(o.ended_at);
                return a && b && b > midnight() ? bar(Math.max(0, a - midnight()), b - midnight(), '#ff9a9a', 'انقطاع') : '';
            }).join('');
        }
        function speed() {
            const fresh = S.live && Date.now() - S.liveAt < 8000;
            put('ch_net', S.net === false ? 'مقطوع' : fresh ? ltr(fmtBps(S.live.down_bps)) : S.net ? 'شغال' : '…');
            document.querySelector('[data-go=net]').classList.toggle('alarm', S.net === false);
        }
        const ON = ['active', 'Enabled'];
        const FEED = {
            '/api/quick-status': d => {
                const s = d.services || {}; S.phOff = s.ph !== 'Enabled'; const keys = ['vpn', 'bot', 'jelly', 'fb', 'ts'].filter(k => s[k] !== undefined);
                S.net = d.internet; S.outages = d.outages; S.disk = Number(d.disk) || 0;
                S.down = s.ts !== undefined && s.ts !== 'active' ? 1 : 0;   /* the others may be off on purpose */
                put('ch_srv', keys.filter(k => s[k] === 'active').length + ' من ' + keys.length);
                S.yt = s.yt; S.ph = s.ph;
                put('hm_yt', s.yt === 'Blocked' ? 'محجوب' : 'مسموح');
                put('hm_ph', s.ph === 'Enabled' ? 'يحجب' : 'واكف');
                if (s.ph !== 'Enabled') put('ch_ph', 'واكف'); else if (S.pct) put('ch_ph', S.pct);
                document.querySelector('[data-go=ph]').classList.toggle('alarm', s.ph !== 'Enabled');
                if (d.speedtest && d.speedtest.down) put('hm_sp', ltr(d.speedtest.down + ' Mb/s'));
                netStrip(); warn(); speed();
            },
            '/api/router-live': d => {
                if (!d.ok || d.down_bps == null) return;
                S.live = d; S.liveAt = Date.now(); speed();
                put('hm_down', ltr(fmtBps(d.down_bps))); put('hm_up', ltr(fmtBps(d.up_bps)));
                const p = d.points || []; if (p.length < 2) return;
                const max = Math.max(1e5, ...p.map(x => x.down_bps)), X = i => 600 * i / (p.length - 1), Y = v => 106 - 100 * v / max;
                const line = p.map((x, i) => X(i).toFixed(1) + ',' + Y(x.down_bps).toFixed(1)).join(' ');
                $('hm_live').innerHTML = '<svg viewBox="0 0 600 110" preserveAspectRatio="none" style="width:100%;height:110px;display:block" role="img" aria-label="سرعة التنزيل المباشرة"><polygon points="0,110 ' + line + ' 600,110" fill="#a8c7ff" opacity=".2"/><polyline points="' + line + '" fill="none" stroke="#a8c7ff" stroke-width="2.5" vector-effect="non-scaling-stroke"/></svg>';
            },
            '/api/router-usage': d => { if (d.ok) put('hm_today', ltr(fmtGB(d.today.down))); },
            '/api/router-status': d => { const f = d.fiber || {}; put('hm_rx', f.online === false ? 'مقطوع' : f.rx_dbm != null ? ltr(f.rx_dbm.toFixed(1) + ' dBm') : '—'); },
            '/api/power': d => {
                if (!d.ok) return;
                const n = d.source === 'national' ? 'وطنية' : 'مولدة';
                put('ch_pow', n); put('hm_pow', n); $('hm_pow').className = 'hm-big ' + d.source;
                put('hm_since', 'من ' + when(d.changed_at) + '، صار ' + dur(Date.now() / 1000 - d.changed_at) + (d.ac === false ? '، اللابتوب على البطارية' : ''));
            },
            '/api/power/report': d => {
                if (!d.ok) return;
                put('hm_h_nat', dur(d.today.national)); put('hm_h_gen', dur(d.today.generator));
                const t = d.days[d.days.length - 1];
                $('hm_s_pow').innerHTML = (t ? t.parts : []).map(p => bar(p.from, p.to, p.source === 'national' ? 'var(--nat)' : 'var(--gen)', (p.source === 'national' ? 'وطنية ' : 'مولدة ') + dur(p.to - p.from))).join('');
            },
            '/api/sound': d => {
                const off = d.settings && !d.settings.enabled;
                put('ch_snd', off ? 'مطفي' : d.running && typeof d.level === 'number' ? ltr(d.level.toFixed(0) + ' dB') : '…');
                if (d.settings) S.thr = typeof d.threshold_now === 'number' ? d.threshold_now : d.settings.threshold;
                document.querySelector('[data-go=snd]').classList.toggle('alarm', !off && typeof d.level === 'number' && S.thr != null && d.level >= S.thr);
            },
            '/api/events': d => {
                const ev = d.events || [];
                $('hm_ev').innerHTML = ev.slice(0, 5).map(e => '<div class="hm-ev"><span class="ev-dot ' + esc(e.level) + '" style="margin:0"></span><div>' + esc(e.title_ar || e.title) + (e.detail_ar || e.detail ? '<small>' + esc(e.detail_ar || e.detail) + '</small>' : '') + '</div><time>' + when(e.t) + '</time></div>').join('') || '<div class="hm-k">ماكو أحداث بعد.</div>';
                $('hm_s_snd').innerHTML = ev.filter(e => e.kind === 'sound' && e.t >= midnight()).map(e => bar(e.t - midnight(), e.t - midnight() + 300, '#ff9a9a', e.title_ar || e.title)).join('');
            },
            '/api/genbal': d => {
                if (!d.ok) return;
                $('hm_gb').hidden = !d.configured; if (!d.configured) return;
                S.gb = d; S.low = !!d.low; S.pending = (d.pending || []).length;
                put('hm_bal', gbFmt(d.balance)); $('hm_bal').classList.toggle('low', !!d.low);
                put('hm_left', d.days_left != null ? 'يكفي حوالي ' + Math.floor(d.days_left) + ' يوم. معدل الصرف ' + ltr(gbFmt(Math.round(d.avg_day))) + ' باليوم' : '');
                const r = target(); $('hm_end').disabled = $('hm_save').disabled = !r;
                put('hm_lbl', r ? 'الرصيد بعد فترة ' + ltr(r.day.slice(8) + '/' + r.day.slice(5, 7)) + '، ' + ltr(t12(r.from).replace(/ .M/, '') + '–' + t12(r.to).replace(/ .M/, '')) + ' ' + (parseInt(r.to) < 12 ? 'ص' : 'م') : 'ماكو فترة تنتظر الرصيد');
                warn();
            }
        };
        function target() { const d = S.gb || {}; return (d.pending || [])[0] || d.current || (d.rows || []).find(r => r.status !== 'upcoming'); }
        const real = window.fetch;
        window.fetch = async function (u, o) {
            const r = await real.apply(this, arguments);
            try {
                const path = new URL(typeof u === 'string' ? u : u.url, location.href).pathname, k = path.startsWith('/api/genbal') ? '/api/genbal' : path;
                if (r.ok && FEED[k]) r.clone().json().then(FEED[k]).catch(e => console.error('home', k, e));
            } catch (e) {}
            return r;
        };

        function go(tab, keep) {
            if (!TABS.includes(tab)) tab = 'home';
            S.tab = tab; document.body.dataset.now = tab;
            document.querySelectorAll('[data-tab]').forEach(e => e.classList.toggle('on', e.dataset.tab.split(' ').includes(tab)));
            document.querySelectorAll('.ch-tab').forEach(b => { const on = b.dataset.go === tab; b.setAttribute('aria-selected', on); b.tabIndex = on ? 0 : -1; });
            try { localStorage.setItem('dash_tab', tab); } catch (e) {}
            if (!keep) { history.replaceState(null, '', '#' + tab); window.scrollTo(0, 0); }
            window.dispatchEvent(new Event('resize'));       /* canvases redraw at their real width */
            if (tab === 'snd' && window.pollSound) pollSound(true);
            _rtVisible = tab === 'home' || tab === 'net';     /* live speed keeps a router login open */
            if (_rtVisible) loadRouterLive();
        }
        window.goTab = go;

        /* Labels of the older sections, by exact text. Data is never touched. */
        const AR = {
            "Online": "متصل",
            "Download": "تنزيل",
            "Upload": "رفع",
            "Public": "عام",
            "Copy": "نسخ",
            "Refresh": "تحديث",
            "Today": "اليوم",
            "Yesterday": "أمس",
            "This month": "هذا الشهر",
            "Last 30 days": "آخر 30 يوم",
            "Internet (WAN)": "الإنترنت (WAN)",
            "Connected": "متصل",
            "Type": "النوع",
            "Gateway": "البوابة",
            "ISP BRAS": "BRAS مزود الخدمة",
            "Fiber traffic": "مرور الفايبر",
            "Router": "الراوتر",
            "Firmware": "السوفتوير",
            "Hardware": "الهاردوير",
            "Uptime": "مدة التشغيل",
            "Optics": "وحدة الضوء",
            "Internet is down": "الإنترنت مقطوع",
            "The server cannot reach the internet.": "السيرفر ما يوصل للإنترنت.",
            "Free some space on the server.": "فضّي مساحة على السيرفر.",
            "Add person": "إضافة شخص",
            "Power source": "مصدر الكهرباء",
            "Generator": "مولدة",
            "National grid": "وطنية",
            "Last 7 days": "آخر 7 أيام",
            "Generator balance": "رصيد المولدة",
            "Enter the balance on the generator meter now to start tracking.": "اكتب رصيد عداد المولدة هسه حتى تبدي المتابعة.",
            "Opening balance": "رصيد البداية",
            "Start tracking": "ابدي المتابعة",
            "Period": "الفترة",
            "Current balance": "الرصيد الحالي",
            "Added balance": "الرصيد المضاف",
            "Note": "ملاحظة",
            "Save balance": "احفظ الرصيد",
            "Add balance": "أضف رصيد",
            "Spent today": "المصروف اليوم",
            "Spent this month": "المصروف هذا الشهر",
            "Added this month": "المضاف هذا الشهر",
            "Average a day": "المعدل باليوم",
            "last 14 full days": "آخر 14 يوم كامل",
            "Spent per month": "المصروف بالشهر",
            "Start": "تشغيل",
            "Waiting for the balance": "ينتظر الرصيد",
            "Entered": "مسجّل",
            "No generator": "بدون مولدة",
            "Tracking settings": "إعدادات المتابعة",
            "From day": "من يوم",
            "Balance per kWh": "الرصيد لكل كيلوواط ساعة",
            "Cut periods": "أوقات القطع",
            "Save settings": "احفظ الإعدادات",
            "Internet doctor": "طبيب الإنترنت",
            "Check now": "افحص هسه",
            "PDF report": "تقرير PDF",
            "Below the threshold": "تحت الحد",
            "Threshold": "الحد",
            "Who was loud today": "منو علّى صوته اليوم",
            "Father": "الأب",
            "Mother": "الأم",
            "Children": "الأطفال",
            "Other sounds": "أصوات ثانية",
            "YouTube Block": "حظر يوتيوب",
            "Enable": "تفعيل",
            "Disable": "إيقاف",
            "Enabled": "مفعّل",
            "inactive": "متوقف",
            "Stop": "إيقاف",
            "Telegram Bot": "بوت تيليكرام",
            "active": "شغّال",
            "Restart": "إعادة تشغيل",
            "Top Blocked Domains": "أكثر الدومينات المحظورة",
            "Top Clients": "أكثر الأجهزة طلباً",
            "Search": "بحث",
            "Blocked": "محظور",
            "Ping": "البنك",
            "failed": "خربانة",
            "running": "شغّال",
            "All": "الكل",
            "Cancel": "إلغاء",
            "Close": "إغلاق",
            "System Up To Date": "النظام محدّث",
            "Pi-hole Up To Date": "Pi-hole محدّث",
            "Rollback": "الرجوع للنسخة السابقة",
            "Not checked yet": "ما انفحص بعد",
            "restart": "إعادة تشغيل",
            "It did not answer, the server restarted it": "جان ما يجاوب والسيرفر شغله من جديد",
            "It still does not answer after a restart": "بعده ما يجاوب حتى بعد إعادة التشغيل",
            "This check is too old. Run the check again.": "هذا الفحص قديم. افحص مرة ثانية.",
            "Router is restarting. Internet is back in about 2-3 minutes.": "الراوتر دا يسوي ريستارت. الإنترنت يرجع بعد 2-3 دقايق تقريباً.",
            "YouTube block turning on or off": "حجب اليوتيوب يشتغل أو ينطفي",
            "Other Pi-hole block groups on or off (games, Google Play…)": "مجموعات حجب ثانية بـ Pi-hole تشتغل أو تنطفي، مثل الألعاب وGoogle Play",
            "Pi-hole ad blocking on or off": "حجب الإعلانات بـ Pi-hole يشتغل أو ينطفي",
            "Services starting or stopping (Tailscale, VPN, Jellyfin…)": "خدمات تشتغل أو توكف، مثل Tailscale وJellyfin والـ VPN",
            "Device block schedules": "جداول حظر الأجهزة",
            "New device on the network": "جهاز جديد على الشبكة",
            "Fiber and internet": "الفايبر والإنترنت",
            "server": "سيرفر",
            "Disk, temperature and reboots": "الهارد، الحرارة وإعادة التشغيل",
            "Sounds at home: a summary every hour, a siren right away": "أصوات البيت: ملخص كل ساعة، وصافرة الإنذار فوراً",
            "Power source changes (national grid or generator)": "تغيّر مصدر الكهرباء (وطنية أو مولدة)",
            "Daily summary at 10 PM": "ملخص يومي الساعة 10 بالليل",
            "New version of the phone app": "نسخة جديدة من تطبيق الموبايل",
    "Self-repair: services, disk and battery": "التصليح الذاتي: الخدمات والهارد والبطارية",
            "Also notify for changes made by hand from the dashboard or app": "نبّهني حتى على التغييرات اللي أسويها بإيدي من الداشبورد أو التطبيق",
            "Phone: server unreachable for 30 minutes, and back": "الموبايل: السيرفر ما يوصل 30 دقيقة، ومن يرجع",
            "Home Server": "داشبورد البيت",
            "Offline": "مقطوع",
            "Run Speed Test": "افحص السرعة",
            "Gateway 192.168.100.1": "البوابة 192.168.100.1",
            "LAN": "البيت",
            "Global (stable)": "عام ثابت",
            "Temporary (privacy)": "مؤقت للخصوصية",
            "Fiber Rx": "استقبال الفايبر",
            "Fiber Tx": "إرسال الفايبر",
            "ONU temp": "حرارة الراوتر",
            "Fiber link": "خط الفايبر",
            "Live speed, whole router": "السرعة المباشرة لكل البيت",
            "Data usage, whole router": "الاستهلاك لكل البيت",
            "30 days": "30 يوم",
            "48 h": "48 ساعة",
            "48 hours": "48 ساعة",
            "Rx signal, last 24 h": "إشارة الاستقبال، آخر 24 ساعة",
            "Status": "الحالة",
            "WAN IPv4": "عنوان WAN",
            "Model": "الموديل",
            "CPU / Memory": "المعالج / الذاكرة",
            "Updated": "آخر تحديث",
            "Loading…": "جاي التحميل…",
            "Live Bandwidth": "مرور السيرفر المباشر",
            "↓ Download": "↓ تنزيل",
            "↑ Upload": "↑ رفع",
            "Loud sound at home": "صوت عالي بالبيت",
            "The app sends a notification only for what is ticked here. It checks about every 15 minutes.": "التطبيق يرسل إشعار بس للي مأشّر هنا.",
            "Notifications only, to the people listed here: each gets just the kinds ticked for them and cannot control anything. They first open the bot in Telegram and press Start.": "إشعارات بس، للأشخاص المكتوبين هنا. كل شخص توصله الأنواع المأشّرة إله وما يكدر يتحكم بشي. أول شي يفتح البوت بتلكرام ويضغط Start.",
            "To find a chat ID, that person sends any message to @userinfobot in Telegram; it answers with the number.": "حتى تعرف رقم المحادثة، خلي الشخص يرسل أي رسالة لـ @userinfobot بتلكرام ويجاوبه بالرقم.",
            "Last 7 days, hour by hour": "آخر 7 أيام، ساعة بساعة",
            "Enter the balance after a cut period": "سجّل الرصيد بعد فترة القطع",
            "Top up the meter": "شحن العداد",
            "No generator in this period": "ما اشتغلت المولدة بهالفترة",
            "Spent per day, last 31 days": "المصروف باليوم، آخر 31 يوم",
            "Periods (last 60)": "الفترات (آخر 60)",
            "Month": "الشهر",
            "Spent": "المصروف",
            "Added": "المضاف",
            "Days": "أيام",
            "End": "النهاية",
            "Edit": "تعديل",
            "Cut period now": "فترة القطع هسه",
            "Next": "الجاية",
            "Not set up": "مو مفعّل بعد",
            "Could not load": "ما كدرت أحمّله",
            "Numbers only.": "أرقام بس.",
            "Enter the current balance.": "اكتب الرصيد الحالي.",
            "Balance saved.": "انحفظ الرصيد.",
            "Saved as no generator.": "انحفظت: ما اشتغلت المولدة.",
            "Settings saved.": "انحفظت الإعدادات.",
            "Enter the amount you added.": "اكتب المبلغ اللي ضفته.",
            "Could not reach the server.": "السيرفر ما جاوب.",
            "Higher than the balance before this period. If you topped up, enter it in Added balance.": "أعلى من الرصيد قبل الفترة. إذا شحنت، اكتبه بخانة الرصيد المضاف.",
            "Warn when it lasts fewer than (days)": "نبّهني إذا بقى أقل من (أيام)",
            "The balance is asked for 15 minutes after the national grid comes back. A period with no generator at all is set to 0 by itself. A low-balance warning is sent once when the reading will last the set number of days or fewer (0 turns it off).": "ينطلب الرصيد بعد 15 دقيقة من رجوع الوطنية. الفترة اللي ما اشتغلت بيها المولدة تنحسب صفر وحدها. تنبيه الرصيد القليل يوصل مرة وحدة (0 يطفيه).",
            "Restart router": "إعادة تشغيل الراوتر",
            "Checking…": "دا يفحص…",
            "Fiber": "الفايبر",
            "Sign-in to provider": "الدخول لمزود الخدمة",
            "Internet": "الإنترنت",
            "Response": "الاستجابة",
            "Sound Level": "مستوى الصوت",
            "(microphone on)": "(المايك شغال)",
            "(alerts off)": "(التنبيهات مطفية)",
            "(starting microphone…)": "(دا يشتغل المايك…)",
            "Off": "مطفي",
            "Above the threshold": "فوق الحد",
            "· level only; short clips of non-human sounds are kept so you can play them back, voices never are": "· يقيس المستوى بس. تنحفظ مقاطع قصيرة من الأصوات غير البشرية، وأصوات الناس ما تنحفظ أبداً",
            "Last 2 minutes (live, every second)": "آخر دقيقتين (مباشر)",
            "Last 24 hours (per minute: loudest second and average)": "آخر 24 ساعة (أعلى ثانية والمعدل لكل دقيقة)",
            "Loudest second": "أعلى ثانية",
            "Average": "المعدل",
            "Alert threshold": "حد التنبيه",
            "(voice pitch and a local AI sound model, a rough guide)": "(تقدير تقريبي من نبرة الصوت)",
            "(man voice)": "(صوت رجال)",
            "(woman voice)": "(صوت مرة)",
            "(son or daughter)": "(ابن أو بنت)",
            "(not a voice)": "(مو صوت إنسان)",
            "times today": "مرة اليوم",
            "Other sounds today:": "أصوات ثانية اليوم:",
            "TV": "تلفزيون",
            "Nothing above the threshold yet today.": "ماكو صوت فوق الحد اليوم.",
            "Network Quota & Traffic Tracker": "مرور شبكة السيرفر",
            "Device usage (24h)": "استهلاك الأجهزة (24 ساعة)",
            "↓ Total RX": "↓ المستلم",
            "↑ Total TX": "↑ المرسل",
            "📊 Combined": "المجموع",
            "↓ Tailscale RX": "↓ مستلم Tailscale",
            "↑ Tailscale TX": "↑ مرسل Tailscale",
            "📊 Combined TS": "مجموع Tailscale",
            "From:": "من:",
            "To:": "إلى:",
            "Download (RX)": "التنزيل",
            "Upload (TX)": "الرفع",
            "Download (RX):": "التنزيل:",
            "Upload (TX):": "الرفع:",
            "Combined Total:": "المجموع:",
            "No traffic consumption records found for the selected date range.": "ماكو سجل استهلاك لهالتواريخ.",
            "Loading traffic history...": "جاي التحميل…",
            "Failed to load traffic report.": "ما كدرت أحمّل التقرير.",
            "Service Controls": "التحكم بالخدمات",
            "Pi-hole Adblock": "حجب الإعلانات (Pi-hole)",
            "Disabled": "متوقف",
            "Disable for time": "أوقفه مؤقتاً",
            "Disables blocking, then enables it automatically after the chosen minutes.": "يوقف الحجب ويرجع يشتغل وحده بعد الدقايق اللي تختارها.",
            "Blocking re-enables in": "الحجب يرجع بعد",
            "Pi-hole should now be re-enabled.": "الحجب المفروض رجع يشتغل.",
            "Jellyfin & FTP": "Jellyfin و FTP",
            "Jelly ⏻ ON": "تشغيل Jelly",
            "Jelly ⏻ OFF": "إيقاف Jelly",
            "FTP ⏻ ON": "تشغيل FTP",
            "FTP ⏻ OFF": "إيقاف FTP",
            "Tailscale Mesh": "Tailscale",
            "unknown": "مو معروف",
            "Pi-hole Statistics": "إحصائيات الحجب",
            "Total Queries (Today)": "كل الطلبات اليوم",
            "Queries Blocked": "الطلبات المحجوبة",
            "Percent Blocked": "نسبة الحجب",
            "Domains on Blocklist": "دومينات بقوائم الحجب",
            "Pi-hole Top Lists (Today)": "الأكثر اليوم",
            "Recent DNS Query Search": "البحث بطلبات DNS",
            "Time": "الوقت",
            "Domain": "الدومين",
            "Device": "الجهاز",
            "List action": "إجراء",
            "Allow": "سماح",
            "Block": "حظر",
            "Not blocked": "مسموح",
            "Allowed": "مسموح",
            "Search a domain or device to see its five most recent queries.": "ابحث عن دومين أو جهاز حتى تشوف آخر خمس طلبات.",
            "No recent queries found.": "ماكو طلبات حديثة.",
            "Sub Control Groups": "مجموعات الحجب",
            "Active": "فعّال",
            "Inactive": "متوقف",
            "ON": "حظر",
            "OFF": "فتح",
            "Recent Speed Tests": "آخر فحوصات السرعة",
            "● Live · every 10 s": "مباشر · كل 10 ثواني",
            "Plugged (Full)": "على الكهرباء (ممتلية)",
            "Charging": "دا تشحن",
            "On battery": "على البطارية",
            "▶ Connect (Up)": "اتصال",
            "🔄 Reconnect": "إعادة اتصال",
            "⏹ Disconnect": "قطع الاتصال",
            "IP Address": "العنوان",
            "Hostname / Device": "اسم الجهاز",
            "User": "المستخدم",
            "OS": "النظام",
            "offline,": "مو متصل",
            "offline": "مو متصل",
            "idle;": "خامل",
            "idle": "خامل",
            "active;": "نشط",
            "-": "متصل",
            "● Secure Root Shell": "محمي",
            "⚡ Execute": "نفّذ",
            "Quick Diagnostic Presets:": "أوامر جاهزة:",
            "Disk Usage (df -h)": "مساحة الهارد (df -h)",
            "Memory (free -m)": "الذاكرة (free -m)",
            "Listening Ports": "المنافذ المفتوحة",
            "Scheduled Cron Jobs & Management": "المهام المجدولة",
            "Schedule & Meaning": "التوقيت",
            "Task Description": "المهمة",
            "Actions": "إجراءات",
            "Edit Time": "عدّل الوقت",
            "📋 View Logs": "السجل",
            "-- Custom Schedule --": "توقيت مخصص",
            "Cron Schedule Expression:": "صيغة التوقيت:",
            "Cron Schedule Expression (e.g. */5 * * * *)": "صيغة التوقيت (مثلاً */5 * * * *)",
            "Edit Cron Schedule": "تعديل التوقيت",
            "Save Schedule": "احفظ التوقيت",
            "Updates ad-blocking gravity lists and database records to ensure secure and up-to-date filtering.": "يحدّث قوائم حجب الإعلانات.",
            "Checks battery level every 5 minutes. If running on battery and charge drops to 25% or below, sends an instant Telegram alert.": "يفحص البطارية كل 5 دقايق وينبّه بتلكرام إذا نزلت إلى 25% أو أقل.",
            "Web Deployer & GitHub Repository": "التحديث من GitHub",
            "GitHub Repository URL:": "رابط المستودع:",
            "🚀 Deploy Now from GitHub": "حدّث الداشبورد من GitHub",
            "System Actions": "إجراءات النظام",
            "Restart All": "إعادة تشغيل الخدمات",
            "Reboot OS": "إعادة تشغيل السيرفر",
            "Reboot Router": "إعادة تشغيل الراوتر",
            "Reboot Router + Server": "الراوتر والسيرفر سوا",
            "Logout Admin": "تسجيل الخروج",
            "NETWORK RELIABILITY": "",
            "Internet:": "الإنترنت:",
            "Done": "تم",
            "Processing Operation...": "دا ينفّذ…",
            "Please wait while the server executes the requested action.": "انتظر لحد ما السيرفر يخلّص.",
            "Name, like Mom's iPhone": "الاسم، مثل موبايل البيت",
            "Chat ID, like 123456789": "رقم المحادثة، مثل 123456789",
            "Amount": "المبلغ",
            "Search domain, e.g. youtube": "ابحث عن دومين، مثل youtube",
            "Search device / IP": "ابحث عن جهاز أو IP",
            "Enter shell command e.g. df -h, free -m, uptime, systemctl status...": "اكتب أمر، مثل df -h",
            "Testing...": "دا يفحص…",
            "↻": "↻",
            "Testing... (~30s)": "دا يفحص… (30 ثانية)",
            "Running speedtest-cli... Please wait": "دا يفحص السرعة، انتظر",
            "Measuring bandwidth": "",
            "Speed test completed successfully!": "خلص فحص السرعة",
            "Speed test finished": "خلص فحص السرعة",
            "Speed test failed": "فحص السرعة ما نجح",
            "Pi-hole list updated": "تحدّثت القائمة",
            "Pi-hole action failed": "ما نجحت العملية",
            "Query search failed": "ما نجح البحث",
            "Pi-hole paused": "الحجب واكف",
            "Reboot server?": "تعيد تشغيل السيرفر؟",
            "Restart the router? Internet and Wi-Fi go down for about 2-3 minutes.": "تعيد تشغيل الراوتر؟ الإنترنت والواي فاي ينقطعن 2 إلى 3 دقايق.",
            "Restart the router, then the server 5 seconds later? Everything is down for a few minutes.": "تعيد تشغيل الراوتر وبعده السيرفر؟ كلشي يوكف كم دقيقة.",
            "Restart the router? The internet stops for about 2-3 minutes.": "تعيد تشغيل الراوتر؟ الإنترنت ينقطع 2 إلى 3 دقايق.",
            "Updates are installed. Reboot the server now?": "التحديثات تنصبت. تعيد تشغيل السيرفر هسه؟",
            "System looks up to date. Check for updates anyway?": "النظام محدّث. تريد تفحص مع ذلك؟",
            "Pi-hole is up to date. Run the updater anyway?": "Pi-hole محدّث. تشغّل التحديث مع ذلك؟",
            "Update Pi-hole now? DNS will restart for a few seconds.": "تحدّث Pi-hole هسه؟ الـ DNS يعيد التشغيل كم ثانية.",
            "The server did not answer.": "السيرفر ما جاوب."
            };
        const RX = [[/^up (.+)$/, 'شغال من $1'], [/^Ping (.+)$/, 'البنك $1'], [/^load (.+) · (.+) cores$/, 'الحمل $1 · $2 أنوية'], [/^normal (.+) to (.+)$/, 'الطبيعي $1 إلى $2'],
            [/^(.+) GB used$/, '$1 GB مستعمل'], [/^(.+) · (.+) GB free$/, '$1 · فارغ $2 GB'], [/^Normal · limit (.+)$/, 'طبيعية · الحد $1'], [/^Hot · limit (.+)$/, 'حارة · الحد $1'],
            [/^(\\d+)% · charging$/, '$1% · دا تشحن'], [/^(\\d+)% · on battery$/, '$1% · على البطارية'], [/^\\(peak ↓ (.+)\\)$/, '(الذروة ↓ $1)'], [/^alert (.+)$/, 'حد التنبيه $1'], [/^max (.+)$/, 'الأعلى $1'],
            [/^\\((\\d+) samples, every (\\d+) min\\)$/, '($1 قراءة، كل $2 دقايق)'], [/^Outgoing IPv6: (.+)$/, 'عنوان الخروج: $1'], [/^Since (.+)$/, 'من $1'], [/^• Last Boot: (.+)$/, '• آخر تشغيل: $1'],
            [/^(.+) kWh · enough for about (.+) days at (.+) a day$/, 'يكفي حوالي $2 يوم · الصرف باليوم $3 · $1 kWh'], [/^(.+) kWh · ⚠ running low: about (.+) days at (.+) a day$/, '⚠ قليل: حوالي $2 يوم · الصرف باليوم $3 · $1 kWh'],
            [/^(.+) kWh an hour$/, '$1 kWh بالساعة'], [/^(.+) kWh an hour · more than usual \\((.+)\\)$/, '$1 kWh بالساعة · أكثر من المعتاد ($2)'], [/^(.+) kWh · (.+) a day$/, '$1 kWh · $2 باليوم'], [/^(\\d+) periods? (?:is|are) waiting for the balance:$/, 'فترات تنتظر الرصيد ($1):'], [/^Balance before this period: ([\\d,.]+)(.*)$/, 'الرصيد قبل الفترة: $1'],
            [/^(Blocked|Not blocked)(, matching search)? \\(24h\\): (.+)$/, (m, a, b, c) => (a === 'Blocked' ? 'المحجوب' : 'المسموح') + (b ? ' من نتائج البحث' : '') + ' (24 ساعة): ' + c],
            [/^Last 30 days: (\\d+) outages, (.+) in total$/, 'آخر 30 يوم: $1 انقطاع، المجموع $2'], [/^Balance added\\. New balance: (.+)$/, 'انضاف الرصيد. الرصيد الجديد: $1'], [/^Command: (.+)$/, 'الأمر: $1'], [/^Executes command: (.+)$/, 'ينفّذ: $1'],
            [/^: Every .*\\(([^()]+)\\)$/, ': $1'], [/^(Jelly|FTP): (active|inactive|failed|unknown)$/, (m, a, b) => a + ': ' + (AR[b] || b)],
            [/^Enabling (.+?)(\\.\\.\\.| completed!| executed)$/, 'تفعيل $1'], [/^Disabling (.+?)(\\.\\.\\.| completed!| executed)$/, 'إيقاف $1'], [/^Starting (.+?)(\\.\\.\\.| completed!| executed)$/, 'تشغيل $1'], [/^Stopping (.+?)(\\.\\.\\.| completed!| executed)$/, 'إيقاف $1'], [/^Restarting (.+?)(\\.\\.\\.| completed!| executed)$/, 'إعادة تشغيل $1'],
            [/^([\\u0600-\\u06FF].*?)( completed!| executed)$/, 'تم: $1']];
        const PAREN = /\\(([^()]*[\\u0600-\\u06FF][^()]*)\\)/g;
        function say(s) {
            if (Object.prototype.hasOwnProperty.call(AR, s)) return AR[s];
            for (const [r, a] of RX) if (r.test(s)) { s = s.replace(r, a); break; }
            /* "Event Log (سجل الأحداث)": keep the Arabic half */
            const got = [...s.matchAll(PAREN)].map(m => m[1].trim());
            if (got.length && !/[\\u0600-\\u06FF]/.test(s.replace(PAREN, '').replace(PAREN, ''))) s = [...new Set(got)].join('، ');
            return s.replace(/(\\d:\\d\\d(?::\\d\\d)?|\\b\\d{1,2}) ?(AM|PM)\\b/g, (m, a, b) => a + (b === 'AM' ? ' ص' : ' م'))
                .replace(/(\\d+) h (\\d+) min\\b/g, '$1 س $2 د').replace(/(\\d+) h(?= |$)/g, '$1 س').replace(/(\\d+) min(utes?)?\\b/g, '$1 د')
                .replace(/\\b(\\d+)d (\\d+)h\\b/g, '$1 يوم $2 س').replace(/\\b(\\d+)h (\\d+)m\\b/g, '$1 س $2 د')
                .replace(/ — (Waiting for the balance|Entered|No generator|Cut period now)$/, (m, a) => ' — ' + (AR[a] || a));
        }
        function tr(n) {
            const raw = n.nodeValue, s = raw.trim(); if (!s || s.length > 420) return;
            const p = n.parentElement, t = p.id === 'st_yt' ? {Blocked: 'محجوب', Enabled: 'مسموح', Unknown: 'مو معروف'}[s] || s
                : p.tagName === 'TH' && s === 'Start' ? 'البداية' : say(s);
            if (t !== s) n.nodeValue = raw.replace(s, () => t);
        }
        for (const k of ['confirm', 'alert']) { const f = window[k].bind(window); window[k] = m => f(say(String(m))); }
        const SKIP = 'script,style,pre,code,textarea,.ch-band,[data-tab=home],svg,.ev-t,.ev-d,.game-name,#query_rows td:not([colspan]),#internet_outage_rows .status-badge';
        function walk(root) {
            if (root.nodeType === 3) { if (root.parentElement && !root.parentElement.closest(SKIP)) tr(root); return; }
            if (root.nodeType !== 1 || root.closest(SKIP)) return;
            const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT); let n;
            while ((n = w.nextNode())) if (!n.parentElement.closest(SKIP)) tr(n);
            root.querySelectorAll('[placeholder]').forEach(e => { if (AR[e.placeholder]) e.placeholder = AR[e.placeholder]; });
        }

        document.addEventListener('DOMContentLoaded', () => {
            let saved = null; try { saved = localStorage.getItem('dash_tab'); } catch (e) {}
            S.pct = $('ch_main').dataset.pct ? ltr($('ch_main').dataset.pct + '%') : ''; if (S.pct) put('ch_ph', S.pct);
            const q = new URLSearchParams(location.search);
            const h = location.hash.slice(1);
            go(TABS.includes(h) ? h : h === 'query_search' || q.get('domain') || q.get('client') ? 'ph' : saved || 'home', true);
            document.querySelectorAll('.ch-tab').forEach((b, i, all) => {
                b.onclick = () => go(b.dataset.go);
                b.onkeydown = e => {
                    const d = {ArrowLeft: 1, ArrowRight: -1}[e.key]; if (!d) return;
                    e.preventDefault(); const t = all[(i + d + all.length) % all.length]; go(t.dataset.go); t.focus();
                };
            });
            window.addEventListener('hashchange', () => { const x = location.hash.slice(1); if (TABS.includes(x)) go(x, true); });
            setInterval(speed, 4000);
            walk(document.body);
            new MutationObserver(ms => ms.forEach(m => m.type === 'characterData' ? walk(m.target) : m.addedNodes.forEach(walk)))
                .observe(document.body, {childList: true, characterData: true, subtree: true});

            const msg = (t, bad) => { put('hm_msg', t); $('hm_msg').style.color = bad ? '#ff9a9a' : '#8fddb4'; };
            $('hm_save').onclick = async () => {
                const r = target(), v = $('hm_end').value.trim(), end = gbNum(v);
                if (!v || isNaN(end)) { msg('اكتب الرصيد أرقام بس.', true); $('hm_end').focus(); return; }
                if (r && end > r.start + 0.0005) { msg('أعلى من الرصيد قبل الفترة. إذا شحنت، سجّله من تاب الكهرباء.', true); return; }
                $('hm_save').disabled = true;
                const j = await gbCall('/enter', {key: r.key, end: v, added: r.added || '', note: r.note || ''}).catch(() => ({ok: false, error: 'السيرفر ما جاوب.'}));
                $('hm_save').disabled = false;
                if (j.ok) $('hm_end').value = '';
                msg(j.ok ? 'انحفظ الرصيد.' : j.error, !j.ok);
            };
            $('hm_end').onkeydown = e => { if (e.key === 'Enter') $('hm_save').click(); };
            $('hm_shot').onclick = () => $('hm_file').click();
            $('hm_file').onchange = async () => {
                const f = $('hm_file').files[0]; if (!f) return;
                msg('دا أقرا الصورة…');
                try {
                    const j = await (await fetch('/api/v1/genbal/ocr', {method: 'POST', headers: {'Content-Type': f.type || 'image/png'}, body: f})).json();
                    if (j.ok && j.balance != null) { $('hm_end').value = j.balance; msg('لكيت الرصيد. تأكد منه واضغط سجّل.'); }
                    else msg('ما كدرت أقرا الرصيد من الصورة. اكتبه بإيدك.', true);
                } catch (e) { msg('ما كدرت أقرا الصورة.', true); }
                $('hm_file').value = '';
            };
            const act = (id, f) => { $(id).onclick = async () => { $(id).disabled = true; try { await f(); } finally { setTimeout(() => { $(id).disabled = false; refreshData(); }, 2500); } }; };
            act('hm_q_yt', () => { const on = S.yt === 'Blocked'; return runAction('/action/youtube_' + (on ? 'off' : 'on'), on ? 'فتح يوتيوب' : 'حجب يوتيوب'); });
            act('hm_q_ph', () => S.ph === 'Enabled'
                ? (confirm('توقف الحجب 5 دقايق؟') ? fetch('/pihole/pause', {method: 'POST', body: new URLSearchParams({minutes: 5})}).then(() => showToast('الحجب واكف 5 دقايق')) : null)
                : runAction('/action/pihole_on', 'تشغيل الحجب'));
            act('hm_q_sp', () => runInlineSpeedTest());
            $('hm_q_dev').onclick = () => { location.href = '/usage'; };
        });
    })();
    </script>
</head>
<body>
    <div id="refreshbar"></div>
    <div class="container">
        <!-- Header -->
        <header>
            <div class="header-left">
                <div class="logo-icon">
                    <svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
                        <path d="M10 20v-6h4v6h5v-8h3L12 3 2 12h3v8z"/>
                    </svg>
                </div>
                <div class="header-info">
                    <h1>Home Server</h1>
                    <div class="header-meta">
                        <span class="clock" id="clock">--:--:--</span>
                        <span class="version-badge">{{version}}</span>
                        <span class="uptime-text" id="hdr_uptime">up {{uptime}}</span>
                        <div class="status-indicator" id="hdr_status">
                            <div class="status-dot {{'online' if net else 'offline'}}"></div>
                            <span>{{'Online' if net else 'Offline'}}</span>
                        </div>
                    </div>
                </div>
            </div>

        </header>

        <!-- The six channels: every tab shows its live number -->
        <nav class="ch-band" aria-label="أقسام اللوحة">
            <div class="ch-tabs" role="tablist">
                <button type="button" role="tab" class="ch-tab" data-go="home"><span><svg viewBox="0 0 24 24"><path d="M4 11l8-7 8 7v9h-5v-6H9v6H4z"/></svg>الرئيسية</span><b id="ch_home">…</b></button>
                <button type="button" role="tab" class="ch-tab" data-go="net"><span><svg viewBox="0 0 24 24"><path d="M3 9a14 14 0 0118 0M6 12.5a9 9 0 0112 0M9 16a4.5 4.5 0 016 0M12 19.5v.01"/></svg>الإنترنت</span><b id="ch_net">…</b></button>
                <button type="button" role="tab" class="ch-tab" data-go="pow"><span><svg viewBox="0 0 24 24"><path d="M13 3L5 14h6l-1 7 8-11h-6z"/></svg>الكهرباء</span><b id="ch_pow">…</b></button>
                <button type="button" role="tab" class="ch-tab" data-go="snd"><span><svg viewBox="0 0 24 24"><path d="M4 10v4M8 7v10M12 4v16M16 8v8M20 10v4"/></svg>الصوت والأحداث</span><b id="ch_snd">…</b></button>
                <button type="button" role="tab" class="ch-tab" data-go="ph"><span><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.500-1-8-4-8-9V6z"/></svg>الحجب</span><b id="ch_ph">…</b></button>
                <button type="button" role="tab" class="ch-tab" data-go="srv"><span><svg viewBox="0 0 24 24"><path d="M4 4h16v6H4zM4 14h16v6H4zM8 7v.01M8 17v.01"/></svg>السيرفر</span><b id="ch_srv">…</b></button>
            </div>
        </nav>

        <main class="ch-main" id="ch_main" data-pct="{{ (phstats or {}).pct if (phstats or {}).pct is not none else '' }}">
        <section class="section" data-tab="home" aria-label="الرئيسية">
            <div class="hm-warn" id="hm_warn" role="status" hidden></div>
            <div class="hm-card hm-build" id="hm_build" hidden>
                <div><span id="hm_b_t"></span><span id="hm_b_p" dir="ltr"></span></div>
                <div class="hm-bar" id="hm_b_bar" role="progressbar" aria-labelledby="hm_b_t" aria-valuemin="0" aria-valuemax="100"><i></i></div>
                <div class="hm-k" id="hm_b_d" role="status"></div>
                <button type="button" class="ch-btn" id="hm_b_go" style="margin-top:12px;" hidden>انشر</button>
            </div>
            <div class="hm">
                <div>
                    <div class="hm-card">
                        <div class="hm-k">الكهرباء هسه</div>
                        <div class="hm-big" id="hm_pow">…</div>
                        <div id="hm_since" style="font-size:15px;margin-bottom:10px;"></div>
                        <div class="hm-tr"><span>الكهرباء</span><div class="hm-strip" id="hm_s_pow"></div></div>
                        <div class="hm-tr"><span>الإنترنت</span><div class="hm-strip" id="hm_s_net"></div></div>
                        <div class="hm-tr"><span>الصوت</span><div class="hm-strip" id="hm_s_snd"></div></div>
                        <div class="hm-ax"><span>12 ص</span><span>6 ص</span><span>12 ظ</span><span>6 م</span><span>12 ص</span></div>
                        <div class="hm-leg"><span><i style="background:var(--nat)"></i>وطنية <span id="hm_h_nat"></span></span><span><i style="background:var(--gen)"></i>مولدة <span id="hm_h_gen"></span></span><span><i style="background:#ff9a9a"></i>انقطاع أو صوت عالي</span></div>
                    </div>
                    <div class="hm-card">
                        <h2>الإنترنت، مباشر</h2>
                        <div id="hm_live" style="height:110px;"></div>
                        <div class="hm-stats"><div>تنزيل<b id="hm_down">—</b></div><div>رفع<b id="hm_up">—</b></div><div>تنزيل اليوم<b id="hm_today">—</b></div><div>إشارة الفايبر<b id="hm_rx">—</b></div></div>
                    </div>
                    <div class="hm-card"><h2>إجراءات سريعة</h2>
                        <div class="hm-q">
                            <button type="button" id="hm_q_yt"><span><svg viewBox="0 0 24 24"><path d="M3 6h18v12H3zM10 9.5v5l4.500-2.5z"/></svg></span>يوتيوب<small id="hm_yt">—</small></button>
                            <button type="button" id="hm_q_ph"><span><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.500-1-8-4-8-9V6z"/></svg></span>Pi-hole<small id="hm_ph">—</small></button>
                            <button type="button" id="hm_q_sp"><span><svg viewBox="0 0 24 24"><path d="M4 18a9 9 0 1116 0M12 15l4-5"/></svg></span>فحص السرعة<small id="hm_sp">—</small></button>
                            <button type="button" id="hm_q_dev"><span><svg viewBox="0 0 24 24"><path d="M5 20v-7M12 20V5M19 20v-10"/></svg></span>استهلاك الأجهزة<small>24 ساعة</small></button>
                        </div>
                    </div>
                </div>
                <div>
                    <div class="hm-card" id="hm_gb" hidden>
                        <h2>رصيد المولدة</h2>
                        <div class="hm-num" id="hm_bal">…</div>
                        <div class="hm-k" id="hm_left" style="font-size:14px;margin:2px 0 12px;"></div>
                        <label for="hm_end" class="hm-k" style="font-size:13px;" id="hm_lbl">الرصيد هسه على العداد</label>
                        <input type="text" id="hm_end" inputmode="decimal" autocomplete="off">
                        <div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:10px;">
                            <button type="button" class="ch-btn" id="hm_save"><svg viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>سجّل الرصيد</button>
                            <button type="button" class="ch-btn soft" id="hm_shot"><svg viewBox="0 0 24 24"><path d="M4 8V4h4M16 4h4v4M20 16v4h-4M8 20H4v-4M8 12h8"/></svg>من سكرين شوت</button>
                            <input type="file" id="hm_file" accept="image/*" style="display:none" aria-label="صورة شاشة الرصيد">
                        </div>
                        <div class="hm-msg" id="hm_msg" role="status" aria-live="polite"></div>
                    </div>
                    <div class="hm-card"><h2>آخر الأحداث</h2><div id="hm_ev"><div class="hm-k">جاي التحميل…</div></div></div>
                </div>
            </div>
        </section>

        <section class="section half" data-tab="net">
            <div class="speed-panel">
                <div class="speed-grid">
                    <div class="speed-item">
                        <div class="speed-label">Download</div>
                        <div class="speed-value download" id="sp_down">{{ spd.down if spd is defined else 'N/A' }} <small style="font-size:12px;font-weight:500;">Mbps</small></div>
                    </div>
                    <div class="speed-item">
                        <div class="speed-label">Upload</div>
                        <div class="speed-value upload" id="sp_up">{{ spd.up if spd is defined else 'N/A' }} <small style="font-size:12px;font-weight:500;">Mbps</small></div>
                    </div>
                </div>
                <div class="speed-meta" id="sp_meta">
                    <span>Ping {{ spd.ping if spd is defined else 'N/A' }} ms</span>
                    <span>{{ (spd.time if spd is defined else 'Unavailable')|t12 }}</span>
                </div>
                <button class="btn-speedtest" id="btn_speedtest" onclick="runInlineSpeedTest()">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
                        <path d="M12 4V1L8 5l4 4V6c3.31 0 6 2.69 6 6 0 1.01-.25 1.97-.7 2.8l1.46 1.46C19.54 15.03 20 13.56 20 12c0-4.42-3.58-8-8-8zm0 14c-3.31 0-6-2.69-6-6 0-1.01.25-1.97.7-2.8L5.24 7.74C4.46 8.97 4 10.44 4 12c0 4.42 3.58 8 8 8v3l4-4-4-4v3z"/>
                    </svg>
                    <span id="speedtest_btn_text">Run Speed Test</span>
                </button>
            </div>
        </section>

        <!-- Server IP addresses -->
        <section class="section" data-tab="net">
            <div class="section-header">
                <div class="section-icon cyan">
                    <svg viewBox="0 0 24 24" fill="#0a7ea4">
                        <path d="M12 2a10 10 0 100 20 10 10 0 000-20zm6.9 6h-2.9a15.6 15.6 0 00-1.4-3.6A8 8 0 0118.9 8zM12 4c.8 1.2 1.5 2.5 1.9 4h-3.8c.4-1.5 1.1-2.8 1.9-4zM4.3 14a8 8 0 010-4h3.4a16.5 16.5 0 000 4H4.3zm.8 2h2.9c.3 1.3.8 2.5 1.4 3.6A8 8 0 015.1 16zM8 8H5.1a8 8 0 014.3-3.6C8.8 5.5 8.3 6.7 8 8zm4 12c-.8-1.2-1.5-2.5-1.9-4h3.8c-.4 1.5-1.1 2.8-1.9 4zm2.3-6H9.7a14.7 14.7 0 010-4h4.6a14.7 14.7 0 010 4zm.3 5.6c.6-1.1 1.1-2.3 1.4-3.6h2.9a8 8 0 01-4.3 3.6zM16.3 14a16.5 16.5 0 000-4h3.4a8 8 0 010 4h-3.4z"/>
                    </svg>
                </div>
                <h2 class="section-title">Server IP Addresses (عناوين السيرفر)</h2>
            </div>
            <div class="ip-grid">
                <div class="ip-col">
                    <div class="ip-head">IPv4</div>
                    {% if ips.public_ipv4 %}
                    <div class="ip-row"><span class="ip-tag pub">Public</span><code class="ip-addr">{{ ips.public_ipv4 }}</code><button type="button" class="ip-copy" data-ip="{{ ips.public_ipv4 }}" onclick="copyIp(this)">Copy</button></div>
                    {% endif %}
                    {% for a in ips.ipv4 %}
                    <div class="ip-row"><span class="ip-tag">{{ a.label }}</span><code class="ip-addr">{{ a.address }}<span class="ip-pfx">/{{ a.prefix }}</span></code><button type="button" class="ip-copy" data-ip="{{ a.address }}" onclick="copyIp(this)">Copy</button><span class="ip-if">{{ a.iface }}</span></div>
                    {% endfor %}
                    {% if ips.gateway %}<div class="ip-note">Gateway {{ ips.gateway }}</div>{% endif %}
                </div>
                <div class="ip-col">
                    <div class="ip-head">IPv6</div>
                    {% for a in ips.ipv6 %}
                    <div class="ip-row"><span class="ip-tag{% if a.kind == 'LAN' and not a.temporary %} pub{% endif %}">{{ a.label }}</span><code class="ip-addr">{{ a.address }}<span class="ip-pfx">/{{ a.prefix }}</span></code><button type="button" class="ip-copy" data-ip="{{ a.address }}" onclick="copyIp(this)">Copy</button><span class="ip-if">{{ a.iface }}</span></div>
                    {% else %}
                    <div class="ip-note">No global IPv6 address.</div>
                    {% endfor %}
                    {% if ips.public_ipv6 %}<div class="ip-note">Outgoing IPv6: {{ ips.public_ipv6 }}</div>{% endif %}
                </div>
            </div>
        </section>

        <!-- Router / ONU -->
        <section class="section" data-tab="net" id="router-section">
            <div class="section-header">
                <div class="section-icon cyan">
                    <svg viewBox="0 0 24 24" fill="#0a7ea4">
                        <path d="M20 13H4a2 2 0 00-2 2v3a2 2 0 002 2h16a2 2 0 002-2v-3a2 2 0 00-2-2zM6 18a1.5 1.5 0 110-3 1.5 1.5 0 010 3zm4 0a1.5 1.5 0 110-3 1.5 1.5 0 010 3zM7.8 9.8l1.4 1.4a4 4 0 015.6 0l1.4-1.4a6 6 0 00-8.4 0zM5 7l1.4 1.4a8 8 0 0111.2 0L19 7A10 10 0 005 7z"/>
                    </svg>
                </div>
                <h2 class="section-title">Router &amp; Fiber (الراوتر والفايبر) <span id="rt_model" style="font-size:12px;color:var(--text-muted);font-weight:600;"></span></h2>
                <button type="button" class="ip-copy" style="margin-inline-start:auto" onclick="loadRouterStatus(true)">Refresh</button>
            </div>
            <div id="rt_error" class="ip-note" style="display:none"></div>
            <div class="rt-tiles">
                <div class="rt-tile" id="rt_rx_tile"><div class="rt-k">Fiber Rx</div><div class="rt-v" id="rt_rx">…</div><div class="rt-s" id="rt_rx_s"></div></div>
                <div class="rt-tile" id="rt_tx_tile"><div class="rt-k">Fiber Tx</div><div class="rt-v" id="rt_tx">…</div><div class="rt-s" id="rt_tx_s"></div></div>
                <div class="rt-tile"><div class="rt-k">ONU temp</div><div class="rt-v" id="rt_temp">…</div><div class="rt-s" id="rt_volt"></div></div>
                <div class="rt-tile" id="rt_link_tile"><div class="rt-k">Fiber link</div><div class="rt-v" id="rt_link">…</div><div class="rt-s" id="rt_link_s"></div></div>
            </div>
            <div class="ip-grid" style="margin-top:14px">
                <div class="ip-col">
                    <div class="ip-head">Live speed, whole router <span id="rt_live_note" style="font-weight:500"></span></div>
                    <div class="rt-live">
                        <div><div class="rt-k">Download</div><div class="rt-v" id="rt_live_down" style="color:#0e8a5c">…</div></div>
                        <div><div class="rt-k">Upload</div><div class="rt-v" id="rt_live_up" style="color:#0a7ea4">…</div></div>
                    </div>
                    <div id="rt_live_chart" class="rt-chart"></div>
                </div>
                <div class="ip-col">
                    <div class="ip-head">Data usage, whole router
                        <span class="rt-seg"><button type="button" id="rt_u_days" class="on" onclick="rtUsageMode('days')">30 days</button><button type="button" id="rt_u_hours" onclick="rtUsageMode('hours')">48 h</button></span>
                    </div>
                    <div class="rt-usage-tot" id="rt_usage_tot"></div>
                    <div id="rt_usage_chart" class="rt-chart"></div>
                </div>
            </div>
            <div class="ip-col" style="margin-top:14px">
                <div class="ip-head">Rx signal, last 24 h <span id="rt_hist_note" style="font-weight:500"></span></div>
                <div id="rt_chart" class="rt-chart"></div>
            </div>
            <div class="ip-grid" style="margin-top:14px">
                <div class="ip-col">
                    <div class="ip-head">Internet (WAN)</div>
                    <div id="rt_wan"></div>
                </div>
                <div class="ip-col">
                    <div class="ip-head">Router</div>
                    <div id="rt_dev"></div>
                </div>
            </div>
        </section>

        <!-- Event log -->
        <section class="section" data-tab="snd" id="events-section">
            <div class="section-header">
                <div class="section-icon purple">
                    <svg viewBox="0 0 24 24" fill="#7c5cff"><path d="M13 3a9 9 0 00-9 9H1l3.9 3.9.1.1L9 12H6a7 7 0 117 7 6.9 6.9 0 01-4.9-2.1l-1.4 1.4A9 9 0 1013 3zm-1 5v5l4.3 2.5.7-1.2-3.5-2.1V8z"/></svg>
                </div>
                <h2 class="section-title">Event Log (سجل الأحداث)</h2>
                <button type="button" class="ip-copy" style="margin-inline-start:auto" onclick="loadEvents()">Refresh</button>
            </div>
            <div id="ev_list" class="ev-list"><div class="ip-note">Loading…</div></div>
            <details class="ev-notify" id="ev_notify" ontoggle="if(this.open) loadNotifyRules()">
                <summary>Phone notifications (إشعارات الموبايل)</summary>
                <div class="ip-note">The app sends a notification only for what is ticked here. It checks about every 15 minutes.</div>
                <div id="ev_notify_list"></div>
            </details>
            <details class="ev-notify" id="tg_notify" ontoggle="if(this.open) loadTelegram()">
                <summary>Telegram (تلكرام)</summary>
                <div class="ip-note">Notifications only, to the people listed here: each gets just the kinds ticked for them and cannot control anything. They first open the bot in Telegram and press Start.</div>
                <div id="tg_status" class="ip-note"></div>
                <div id="tg_list"></div>
                <form class="tg-form" onsubmit="tgAdd(this); return false;">
                    <input type="text" name="name" maxlength="40" placeholder="Name, like Mom's iPhone" aria-label="Name" required>
                    <input type="text" name="chat_id" inputmode="numeric" maxlength="17" placeholder="Chat ID, like 123456789" aria-label="Telegram chat ID" required>
                    <button type="submit" class="ip-copy">Add person</button>
                </form>
                <div class="ip-note">To find a chat ID, that person sends any message to @userinfobot in Telegram; it answers with the number.</div>
            </details>
        </section>

        <!-- Live Bandwidth -->
        <section class="section half" data-tab="net">
            <div class="section-header">
                <div class="section-icon green">
                    <svg viewBox="0 0 24 24" fill="#8fddb4">
                        <path d="M3 17h2v-6H3v6zm4 0h2V7H7v10zm4 0h2v-8h-2v8zm4 0h2V5h-2v12zm4 0h2v-4h-2v4z"/>
                    </svg>
                </div>
                <h2 class="section-title">Live Bandwidth <span id="bw_iface" style="font-size:12px;color:var(--text-muted);font-weight:600;"></span></h2>
            </div>

            <div class="health-grid" style="grid-template-columns:1fr 1fr;">
                <div class="health-card" style="--bar-color: var(--primary);">
                    <div class="health-label">&#8595; Download</div>
                    <div class="health-value" id="bw_down" style="color:var(--primary-light);">&#8226;&#8226;&#8226;</div>
                    <canvas id="bw_down_spark" width="320" height="46" style="width:100%;height:46px;display:block;margin-top:8px;"></canvas>
                </div>
                <div class="health-card" style="--bar-color: var(--success);">
                    <div class="health-label">&#8593; Upload</div>
                    <div class="health-value" id="bw_up" style="color:var(--success);">&#8226;&#8226;&#8226;</div>
                    <canvas id="bw_up_spark" width="320" height="46" style="width:100%;height:46px;display:block;margin-top:8px;"></canvas>
                </div>
            </div>
        </section>

        <!-- Power source: national grid or generator -->
        <section class="section" data-tab="pow" id="power_section">
            <div class="health-grid" style="grid-template-columns:1fr;">
                <div class="health-card" style="--bar-color:#ffb07a;display:flex;align-items:center;gap:14px;flex-wrap:wrap;">
                    <div style="font-size:30px;" id="pw_icon">&#9889;</div>
                    <div style="flex:1;min-width:180px;">
                        <div class="health-label">Power source</div>
                        <div class="health-value" id="pw_src">&#8226;&#8226;&#8226;</div>
                        <div id="pw_since" style="font-size:12px;color:var(--text-muted);"></div>
                    </div>
                    <div style="display:flex;gap:8px;">
                        <button type="button" class="btn" onclick="setPower('national')" id="pw_b_national" style="padding:8px 14px;border-radius:10px;border:1px solid var(--border);background:transparent;cursor:pointer;font-weight:700;">National grid</button>
                        <button type="button" class="btn" onclick="setPower('generator')" id="pw_b_generator" style="padding:8px 14px;border-radius:10px;border:1px solid var(--border);background:transparent;cursor:pointer;font-weight:700;">Generator</button>
                    </div>
                    <div style="flex-basis:100%;border-top:1px solid var(--border);padding-top:12px;">
                        <div id="pw_totals" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;"></div>
                        <div class="health-label" style="margin:14px 0 6px;">Last 7 days, hour by hour</div>
                        <div id="pw_days"></div>
                        <div style="display:flex;gap:16px;font-size:12px;color:var(--text-muted);margin-top:8px;">
                            <span><span style="display:inline-block;width:12px;height:12px;border-radius:3px;background:#a8c7ff;vertical-align:-2px;"></span> National grid</span>
                            <span><span style="display:inline-block;width:12px;height:12px;border-radius:3px;background:#ffb07a;vertical-align:-2px;"></span> Generator</span>
                        </div>
                    </div>
                </div>
            </div>
        </section>

        <!-- Generator balance: the prepaid meter, read after each cut period -->
        <section class="section" data-tab="pow" id="genbal_section">
            <div class="health-grid" style="grid-template-columns:1fr;">
                <div class="health-card gb-card" style="--bar-color:#ffb07a;">
                    <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap;">
                        <div style="font-size:30px;" aria-hidden="true">&#9981;</div>
                        <div style="flex:1;min-width:180px;">
                            <div class="health-label">Generator balance</div>
                            <div class="health-value" id="gb_bal">&#8226;&#8226;&#8226;</div>
                            <div id="gb_sub" style="font-size:12px;color:var(--text-muted);"></div>
                        </div>
                    </div>
                    <div id="gb_setup" style="display:none;border-top:1px solid var(--border);margin-top:12px;padding-top:12px;">
                        <p style="font-size:13px;margin:0 0 8px;">Enter the balance on the generator meter now to start tracking.</p>
                        <div class="gb-row"><label>Opening balance <input id="gb_open0" inputmode="decimal" autocomplete="off"></label>
                        <button type="button" class="gb-btn gb-primary" onclick="gbStart()">Start tracking</button></div>
                    </div>
                    <div id="gb_main" style="display:none;">
                        <div id="gb_pending" class="gb-note" role="status"></div>
                        <div style="border-top:1px solid var(--border);margin-top:12px;padding-top:12px;">
                            <div class="health-label" style="margin-bottom:6px;">Enter the balance after a cut period</div>
                            <div class="gb-row">
                                <label>Period <select id="gb_key" onchange="_gbDirty=false;gbPick()"></select></label>
                                <label>Current balance <input id="gb_end" inputmode="decimal" autocomplete="off" oninput="_gbDirty=true;gbLive()"></label>
                                <label>Added balance <input id="gb_added" inputmode="decimal" autocomplete="off" placeholder="0" oninput="_gbDirty=true;gbLive()"></label>
                                <label>Note <input id="gb_note" maxlength="120" autocomplete="off" oninput="_gbDirty=true"></label>
                            </div>
                            <div id="gb_start" style="font-size:12px;color:var(--text-muted);margin-top:6px;"></div>
                            <div id="gb_live" style="font-size:13px;margin-top:2px;font-variant-numeric:tabular-nums;"></div>
                            <div class="gb-row" style="margin-top:8px;">
                                <button type="button" class="gb-btn gb-primary" onclick="gbSave(false)">Save balance</button>
                                <button type="button" class="gb-btn" onclick="gbSave(true)">No generator in this period</button>
                            </div>
                            <div class="gb-row" style="margin-top:12px;">
                                <label>Top up the meter <input id="gb_topup" inputmode="decimal" autocomplete="off" placeholder="Amount"></label>
                                <button type="button" class="gb-btn" onclick="gbTopup()">Add balance</button>
                            </div>
                            <div id="gb_msg" role="status" aria-live="polite" style="font-size:13px;margin-top:6px;"></div>
                        </div>
                        <div style="border-top:1px solid var(--border);margin-top:12px;padding-top:12px;">
                            <div id="gb_tiles" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;"></div>
                            <div class="health-label" style="margin:14px 0 6px;">Spent per day, last 31 days</div>
                            <div id="gb_days"></div>
                            <div class="health-label" style="margin:14px 0 6px;">Spent per month</div>
                            <div style="overflow-x:auto;"><table class="gb-table" id="gb_months"></table></div>
                            <details style="margin-top:12px;">
                                <summary style="cursor:pointer;font-weight:700;">Periods (last 60)</summary>
                                <div style="overflow-x:auto;margin-top:8px;"><table class="gb-table" id="gb_rows"></table></div>
                            </details>
                            <details style="margin-top:8px;">
                                <summary style="cursor:pointer;font-weight:700;">Tracking settings</summary>
                                <div class="gb-row" style="margin-top:8px;">
                                    <label>Opening balance <input id="gb_open" inputmode="decimal" autocomplete="off"></label>
                                    <label>From day <input id="gb_day" type="date"></label>
                                    <label>Balance per kWh <input id="gb_price" inputmode="decimal" autocomplete="off"></label>
                                    <label>Cut periods <input id="gb_slots" autocomplete="off" placeholder="04:00-06:00, 11:00-14:00, 18:00-21:00"></label>
                                    <label>Warn when it lasts fewer than (days) <input id="gb_low" inputmode="decimal" autocomplete="off" placeholder="2"></label>
                                    <button type="button" class="gb-btn" onclick="gbSettings()">Save settings</button>
                                </div>
                                <p style="font-size:12px;color:var(--text-muted);margin:6px 0 0;">The balance is asked for 15 minutes after the national grid comes back. A period with no generator at all is set to 0 by itself. A low-balance warning is sent once when the reading will last the set number of days or fewer (0 turns it off).</p>
                            </details>
                        </div>
                    </div>
                </div>
            </div>
        </section>
        <style>
            .gb-row { display:flex; flex-wrap:wrap; gap:10px; align-items:flex-end; }
            .gb-row label { display:flex; flex-direction:column; gap:4px; font-size:12px; color:var(--text-muted); }
            .gb-row input, .gb-row select { padding:8px 10px; border-radius:10px; border:1px solid var(--border); background:transparent; color:inherit; font:inherit; font-size:14px; min-width:130px; }
            .gb-row select { min-width:240px; }
            .gb-row select option { color:#111; }
            .gb-btn { padding:8px 14px; border-radius:10px; border:1px solid var(--border); background:transparent; color:inherit; cursor:pointer; font-weight:700; }
            .gb-primary { background:#ffb07a; border-color:#ffb07a; color:#fff; }
            .gb-note:not(:empty) { margin-top:12px; padding:10px 12px; border-radius:10px; background:rgba(245,158,11,0.12); font-size:13px; }
            .gb-table { width:100%; border-collapse:collapse; font-size:13px; font-variant-numeric:tabular-nums; }
            .gb-table th, .gb-table td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--border); white-space:nowrap; }
            .gb-table th { font-size:12px; color:var(--text-muted); font-weight:600; }
            .gb-table td.n, .gb-table th.n { text-align:right; }
        </style>

        <!-- Internet doctor: where the fault is; restarts the router only on a click -->
        <section class="section" data-tab="net" id="doctor_section">
            <div class="health-grid" style="grid-template-columns:1fr;">
                <div class="health-card" id="doc_card" style="--bar-color:#8fddb4;">
                    <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap;">
                        <div style="flex:1;min-width:220px;">
                            <div class="health-label">Internet doctor</div>
                            <div class="health-value" id="doc_title" style="font-size:20px;">&#8226;&#8226;&#8226;</div>
                            <div id="doc_advice" style="font-size:13px;color:var(--text-muted);"></div>
                        </div>
                        <div style="display:flex;gap:8px;flex-wrap:wrap;">
                            <button type="button" id="doc_restart" onclick="docRestart()" style="display:none;padding:8px 14px;border-radius:10px;border:0;background:#ff9a9a;color:#fff;cursor:pointer;font-weight:700;">Restart router</button>
                            <button type="button" id="doc_check" onclick="docCheck()" style="padding:8px 14px;border-radius:10px;border:1px solid var(--border);background:transparent;cursor:pointer;font-weight:700;">Check now</button>
                            <a href="/internet-report.pdf" target="_blank" rel="noopener" style="padding:8px 14px;border-radius:10px;border:1px solid var(--border);font-weight:700;text-decoration:none;color:inherit;">PDF report</a>
                        </div>
                    </div>
                    <div id="doc_checks" style="display:flex;gap:16px;flex-wrap:wrap;font-size:13px;margin-top:10px;font-variant-numeric:tabular-nums;"></div>
                    <div id="doc_outages" style="font-size:13px;margin-top:10px;color:var(--text-muted);"></div>
                </div>
            </div>
        </section>

        <!-- Sound level: the server microphone, level only, no audio -->
        <section class="section" data-tab="snd" id="sound_section">
            <div class="section-header">
                <div class="section-icon green">
                    <svg viewBox="0 0 24 24" fill="#a8c7ff"><path d="M7 18h2V6H7v12zm4 4h2V2h-2v20zm-8-8h2v-4H3v4zm12 4h2V6h-2v12zm4-8v4h2v-4h-2z"/></svg>
                </div>
                <h2 class="section-title">Sound Level <span id="snd_state" style="font-size:12px;color:var(--text-muted);font-weight:600;"></span></h2>
            </div>
            <div class="health-grid" style="grid-template-columns:1fr;">
                <div class="health-card" style="--bar-color:#a8c7ff;">
                    <div style="display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;">
                        <div class="health-value" id="snd_now" style="font-variant-numeric:tabular-nums;">&#8226;&#8226;&#8226;</div>
                        <div id="snd_vs" style="font-weight:700;font-size:13px;"></div>
                        <div style="margin-left:auto;font-size:12px;color:var(--text-muted);">Threshold <b id="snd_thr">&#8212;</b> &#183; level only; short clips of non-human sounds are kept so you can play them back, voices never are</div>
                    </div>
                    <div class="health-label" style="margin-top:10px;">Last 2 minutes (live, every second)</div>
                    <canvas id="snd_live" style="width:100%;height:110px;display:block;margin-top:6px;"></canvas>
                    <div class="health-label" style="margin-top:14px;">Last 24 hours (per minute: loudest second and average)</div>
                    <canvas id="snd_day" style="width:100%;height:200px;display:block;margin-top:6px;"></canvas>
                    <div style="display:flex;gap:16px;font-size:12px;color:var(--text-muted);margin-top:6px;flex-wrap:wrap;">
                        <span><span style="display:inline-block;width:14px;height:3px;background:#ffb07a;vertical-align:middle;"></span> Loudest second</span>
                        <span><span style="display:inline-block;width:14px;height:3px;background:#a8c7ff;vertical-align:middle;"></span> Average</span>
                        <span><span style="display:inline-block;width:14px;height:3px;background:#ff9a9a;vertical-align:middle;"></span> Alert threshold</span>
                        <span id="snd_day_hover" style="margin-left:auto;font-variant-numeric:tabular-nums;"></span>
                    </div>
                    <div class="health-label" style="margin-top:18px;">Who was loud today <span style="text-transform:none;font-weight:500;">(voice pitch and a local AI sound model, a rough guide)</span></div>
                    <div id="vc_tiles" style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-top:8px;"></div>
                    <div id="vc_sounds" style="margin-top:10px;font-size:13px;color:var(--text-muted);"></div>
                    <div id="vc_week" style="margin-top:12px;font-size:12px;overflow-x:auto;"></div>
                    <div id="vc_list" style="margin-top:10px;font-size:13px;max-height:220px;overflow-y:auto;"></div>
                </div>
            </div>
        </section>

        <!-- Network Quota & Total Traffic Tracker -->
        <section class="section" data-tab="net" style="padding:16px 20px;">
            <div class="section-header" style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
                <div style="display:flex; align-items:center; gap:10px;">
                    <div class="section-icon cyan" style="background:rgba(6,182,212,0.15);color:#0a7ea4;width:32px;height:32px;font-size:16px;">
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16" style="width:16px;height:16px;">
                            <circle cx="12" cy="12" r="9"></circle>
                            <path d="M9 12l2 2 4-4"></path>
                        </svg>
                    </div>
                    <h2 class="section-title" style="font-size:15px; margin:0;">Network Quota & Traffic Tracker</h2>
                </div>
                <a href="/usage" style="display:inline-flex; align-items:center; gap:6px; padding:7px 14px; border-radius:10px; border:1px solid var(--border); font-weight:700; font-size:12px; text-decoration:none; color:inherit;">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 3v18h18"/><rect x="7" y="10" width="3" height="7"/><rect x="12" y="6" width="3" height="11"/><rect x="17" y="13" width="3" height="4"/></svg>
                    Device usage (24h)
                </a>
            </div>
            <div class="health-grid" style="grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom:14px;">
                <div class="health-card" style="--bar-color: #8fd3e8; padding:12px 14px;">
                    <div class="health-label" style="font-size:11px;">&#8595; Total RX</div>
                    <div class="health-value" id="quota_rx" style="color:#0a7ea4; font-size:16px; font-weight:700;">{{ net_quota.total_rx }}</div>
                </div>
                <div class="health-card" style="--bar-color: #a8c7ff; padding:12px 14px;">
                    <div class="health-label" style="font-size:11px;">&#8593; Total TX</div>
                    <div class="health-value" id="quota_tx" style="color:#2b44d4; font-size:16px; font-weight:700;">{{ net_quota.total_tx }}</div>
                </div>
                <div class="health-card" style="--bar-color: #8fddb4; padding:12px 14px;">
                    <div class="health-label" style="font-size:11px;">📊 Combined</div>
                    <div class="health-value" id="quota_total" style="color:#0b8550; font-size:16px; font-weight:700;">{{ net_quota.total_combined }}</div>
                </div>
            </div>

            <!-- Tailscale Live Traffic Widget (Moved to Top with Matching Design) -->
            <div style="margin-top:16px; padding-top:16px; border-top:1px solid var(--border);">
                <div style="display:flex; align-items:center; gap:8px; margin-bottom:10px;">
                    <span style="font-size:13px; font-weight:700; color:var(--text); display:flex; align-items:center; gap:6px;">
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2"><path d="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm0 18a8 8 0 1 1 8-8 8 8 0 0 1-8 8z"/><path d="M12 6v6l4 2"/></svg>
                        Tailscale Mesh Interface Live Traffic (استهلاك شبكة تيلسكيل)
                    </span>
                </div>
                <div class="health-grid" style="grid-template-columns: repeat(3, 1fr); gap: 10px;">
                    <div class="health-card" style="--bar-color: #38bdf8; padding:12px 14px;">
                        <div class="health-label" style="font-size:11px;">&#8595; Tailscale RX</div>
                        <div class="health-value" id="ts_rx" style="color:#0a7ea4; font-size:16px; font-weight:700;">{{ tailscale_traffic.rx }}</div>
                    </div>
                    <div class="health-card" style="--bar-color: #6366f1; padding:12px 14px;">
                        <div class="health-label" style="font-size:11px;">&#8593; Tailscale TX</div>
                        <div class="health-value" id="ts_tx" style="color:#4b3fd6; font-size:16px; font-weight:700;">{{ tailscale_traffic.tx }}</div>
                    </div>
                    <div class="health-card" style="--bar-color: #a855f7; padding:12px 14px;">
                        <div class="health-label" style="font-size:11px;">📊 Combined TS</div>
                        <div class="health-value" id="ts_combined" style="color:#7a2fd0; font-size:16px; font-weight:700;">{{ tailscale_traffic.combined }}</div>
                    </div>
                </div>
            </div>

            <!-- Legacy traffic report removed from the dashboard. -->
            <div style="display:none" aria-hidden="true">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:12px;">
                    <h3 style="margin:0; font-size:13px; color:var(--text);">📅 Date Traffic Consumption Report (تقرير الاستهلاك حسب التاريخ)</h3>
                    <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap; font-size:11px;">
                        <label style="color:var(--text-muted);">From:</label>
                        <input type="date" id="traffic_date_from" onchange="filterTrafficReport()" style="background:var(--bg); border:1px solid var(--border); border-radius:6px; color:var(--text); padding:4px 8px; font-size:11px; outline:none;">
                        <label style="color:var(--text-muted);">To:</label>
                        <input type="date" id="traffic_date_to" onchange="filterTrafficReport()" style="background:var(--bg); border:1px solid var(--border); border-radius:6px; color:var(--text); padding:4px 8px; font-size:11px; outline:none;">
                        <button type="button" onclick="loadTrafficReport()" style="background:var(--primary); color:white; border:none; border-radius:6px; padding:5px 10px; font-size:11px; cursor:pointer; font-weight:600;">Refresh</button>
                    </div>
                </div>
                <div style="max-height: 220px; overflow-y: auto; margin-bottom: 12px;">
                    <table class="sthist" style="width:100%; border-collapse:collapse; font-size:12px;">
                        <thead>
                            <tr style="border-bottom:1px solid var(--border); text-align:left; color:var(--text-muted);">
                                <th style="padding:6px 8px;">Date (التاريخ)</th>
                                <th style="padding:6px 8px;">Download (RX)</th>
                                <th style="padding:6px 8px;">Upload (TX)</th>
                                <th style="padding:6px 8px;">Combined (الإجمالي)</th>
                            </tr>
                        </thead>
                        <tbody id="traffic_report_tbody">
                            <tr><td colspan="4" style="text-align:center; padding:16px; color:var(--text-muted);">Loading traffic history...</td></tr>
                        </tbody>
                    </table>
                </div>
                <!-- Traffic Distribution Circular Gauge Meter -->
                <div style="background:var(--bg); border:1px solid var(--border); border-radius:12px; padding:16px; text-align:center;">
                    <div style="font-size:13px; color:var(--text); font-weight:600; margin-bottom:12px;">🏎️ Data Consumption Speedometer (عداد استهلاك البيانات الدائري)</div>
                    <div style="display:flex; justify-content:center; align-items:center; gap:20px; flex-wrap:wrap;">
                        <canvas id="traffic_chart_canvas" width="220" height="130" style="width:220px; height:130px; display:block;"></canvas>
                        <div style="text-align:left; font-size:12px; display:flex; flex-direction:column; gap:6px;">
                            <div style="display:flex; align-items:center; gap:8px;">
                                <span style="width:12px; height:12px; background:#8fd3e8; border-radius:3px; box-shadow:0 0 8px #8fd3e8;"></span>
                                <span style="color:var(--text-secondary);">Download (RX):</span>
                                <strong id="gauge_rx_text" style="color:#0a7ea4;">0 B (0%)</strong>
                            </div>
                            <div style="display:flex; align-items:center; gap:8px;">
                                <span style="width:12px; height:12px; background:#a8c7ff; border-radius:3px; box-shadow:0 0 8px #a8c7ff;"></span>
                                <span style="color:var(--text-secondary);">Upload (TX):</span>
                                <strong id="gauge_tx_text" style="color:#2b44d4;">0 B (0%)</strong>
                            </div>
                            <div style="display:flex; align-items:center; gap:8px; margin-top:4px; border-top:1px solid var(--border); pt:6px;">
                                <span style="width:12px; height:12px; background:#8fddb4; border-radius:3px; box-shadow:0 0 8px #8fddb4;"></span>
                                <span style="color:var(--text-secondary);">Combined Total:</span>
                                <strong id="gauge_total_text" style="color:#0b8550;">0 B</strong>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </section>

        <!-- Service Controls -->
        <section class="section" data-tab="ph srv">
            <div class="section-header">
                <div class="section-icon blue">
                    <svg viewBox="0 0 24 24" fill="var(--primary)">
                        <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z"/>
                    </svg>
                </div>
                <h2 class="section-title">Service Controls</h2>
            </div>

            <div class="services-grid">
                <!-- YouTube Block -->
                <div class="service-card" data-tab="ph">
                    <div class="service-icon youtube">
                        <svg viewBox="0 0 24 24" fill="#ff9a9a">
                            <path d="M19.615 3.184c-3.604-.246-11.631-.245-15.23 0-3.897.266-4.356 2.62-4.385 8.816.029 6.185.484 8.549 4.385 8.816 3.6.245 11.626.246 15.23 0 3.897-.266 4.356-2.62 4.385-8.816-.029-6.185-.484-8.549-4.385-8.816zm-10.615 12.816v-8l8 3.993-8 4.007z"/>
                        </svg>
                    </div>
                    <div class="service-name">YouTube Block</div>
                    <div class="service-status">
                        <span class="status-badge {{'on' if yt=='Enabled' else 'off'}}" id="st_yt">{{yt}}</span>
                    </div>
                    <div class="service-actions">
                        <a href="/action/youtube_on" class="btn-service on" onclick="runAction('/action/youtube_on', 'Enabling YouTube Block', this); return false;">Enable</a>
                        <a href="/action/youtube_off" class="btn-service off" onclick="runAction('/action/youtube_off', 'Disabling YouTube Block', this); return false;">Disable</a>
                    </div>
                </div>

                <!-- Pi-hole -->
                <div class="service-card pihole-card" data-tab="ph">
                    <div class="service-icon pihole">
                        <svg viewBox="0 0 24 24" fill="#a8c7ff">
                            <path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/>
                        </svg>
                    </div>
                    <div class="service-name">Pi-hole Adblock</div>
                    <div class="service-status">
                        <span class="status-badge {{'on' if ph=='Enabled' else 'off'}}" id="st_ph">{{ph}}</span>
                    </div>
                    <div class="service-actions">
                        <a href="/action/pihole_on" class="btn-service on" onclick="runAction('/action/pihole_on', 'Enabling Pi-hole', this); return false;">Enable</a>
                        <a href="/action/pihole_off" class="btn-service off" onclick="runAction('/action/pihole_off', 'Disabling Pi-hole', this); return false;">Disable</a>
                    </div>
                    <form class="pihole-timer" action="/pihole/pause" method="post">
                        <input type="number" name="minutes" min="1" max="1440" value="5" required aria-label="Minutes to pause Pi-hole">
                        <button type="submit">Disable for time</button>
                    </form>
                    {% if pause %}
                    <div class="timer-hint" id="pihole_timer_status" data-pause-until="{{pause.ends_at}}">
                        Blocking re-enables in <strong>--:--</strong>
                    </div>
                    {% else %}
                    <div class="timer-hint" id="pihole_timer_status">Disables blocking, then enables it automatically after the chosen minutes.</div>
                    {% endif %}
                </div>

                <!-- VPN -->
                <div class="service-card" data-tab="srv">
                    <div class="service-icon vpn">
                        <svg viewBox="0 0 24 24" fill="#a8c7ff">
                            <path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 10.99h7c-.53 4.12-3.28 7.79-7 8.94V12H5V6.3l7-3.11v8.8z"/>
                        </svg>
                    </div>
                    <div class="service-name">Proton VPN</div>
                    <div class="service-status">
                        <span class="status-badge {{'on' if vpn=='active' else 'off'}}" id="st_vpn">{{vpn}}</span>
                    </div>
                    <div class="service-actions">
                        <a href="/action/vpn_on" class="btn-service on" onclick="runAction('/action/vpn_on', 'Starting VPN', this); return false;">Start</a>
                        <a href="/action/vpn_off" class="btn-service off" onclick="runAction('/action/vpn_off', 'Stopping VPN', this); return false;">Stop</a>
                    </div>
                </div>

                <!-- Telegram Bot -->
                <div class="service-card" data-tab="srv">
                    <div class="service-icon bot">
                        <svg viewBox="0 0 24 24" fill="#8fddb4">
                            <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm4.64 6.8c-.15 1.58-.8 5.42-1.13 7.19-.14.75-.42 1-.68 1.03-.58.05-1.02-.38-1.58-.75-.88-.58-1.38-.94-2.23-1.5-.99-.65-.35-1.01.22-1.59.15-.15 2.71-2.48 2.76-2.69.01-.03.01-.14-.07-.2-.08-.06-.19-.04-.27-.02-.12.03-1.99 1.27-5.61 3.73-.53.36-1.01.53-1.45.52-.48-.01-1.4-.27-2.08-.49-.83-.27-1.49-.42-1.43-.88.03-.24.37-.49 1.02-.74 3.78-1.45 6.29-2.42 7.48-3.01 3.65-1.79 4.41-2.11 4.93-2.15.13-.01.42.04.56.27.12.2.13.46.08.58-.04.12-.06.19-.07.28z"/>
                        </svg>
                    </div>
                    <div class="service-name">Telegram Bot</div>
                    <div class="service-status">
                        <span class="status-badge {{'on' if bot=='active' else 'off'}}" id="st_bot">{{bot}}</span>
                    </div>
                    <div class="service-actions" style="display:grid; grid-template-columns: repeat(3, 1fr); gap:4px;">
                        <a href="/action/tg_on" class="btn-service on" onclick="runAction('/action/tg_on', 'Starting Telegram Bot', this); return false;" style="padding:6px 2px; font-size:11px;">Start</a>
                        <a href="/action/tg_off" class="btn-service off" onclick="runAction('/action/tg_off', 'Stopping Telegram Bot', this); return false;" style="padding:6px 2px; font-size:11px;">Stop</a>
                        <a href="/action/tg_restart" class="btn-service" onclick="runAction('/action/tg_restart', 'Restarting Telegram Bot', this); return false;" style="padding:6px 2px; font-size:11px; background:rgba(59,130,246,0.15); color:#2b44d4; border:1px solid rgba(59,130,246,0.3);">Restart</a>
                    </div>
                </div>

                <!-- Jellyfin & FTP Media Bot Style -->
                <div class="service-card" data-tab="srv">
                    <div class="service-icon media">
                        <svg viewBox="0 0 24 24" fill="#ffb07a">
                            <path d="M18 4l2 4h-3l-2-4h-2l2 4h-3l-2-4H8l2 4H7L5 4H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V4h-4z"/>
                        </svg>
                    </div>
                    <div class="service-name">Jellyfin & FTP</div>
                    <div class="service-status" style="display:flex;gap:6px;justify-content:center;">
                        <span class="status-badge {{'on' if jelly=='active' else 'off'}}" id="st_jelly" title="Jellyfin">Jelly: {{jelly}}</span>
                        <span class="status-badge {{'on' if fb=='active' else 'off'}}" id="st_fb" title="FTP/Filebrowser">FTP: {{fb}}</span>
                    </div>
                    <div class="service-actions" style="display:grid;grid-template-columns:1fr 1fr;gap:4px;">
                        <a href="/action/jellyfin_on" class="btn-service on" onclick="runAction('/action/jellyfin_on', 'Starting Jellyfin'); return false;" style="font-size:11px;padding:6px 2px;">Jelly ⏻ ON</a>
                        <a href="/action/jellyfin_off" class="btn-service off" onclick="runAction('/action/jellyfin_off', 'Stopping Jellyfin'); return false;" style="font-size:11px;padding:6px 2px;">Jelly ⏻ OFF</a>
                        <a href="/action/ftp_on" class="btn-service on" onclick="runAction('/action/ftp_on', 'Starting FTP'); return false;" style="font-size:11px;padding:6px 2px;">FTP ⏻ ON</a>
                        <a href="/action/ftp_off" class="btn-service off" onclick="runAction('/action/ftp_off', 'Stopping FTP'); return false;" style="font-size:11px;padding:6px 2px;">FTP ⏻ OFF</a>
                    </div>
                </div>

                <!-- Tailscale -->
                <div class="service-card" data-tab="srv">
                    <div class="service-icon mesh">
                        <svg viewBox="0 0 24 24" fill="#ec4899">
                            <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93zm6.9-2.54c-.26-.81-1-1.39-1.9-1.39h-1v-3c0-.55-.45-1-1-1H8v-2h2c.55 0 1-.45 1-1V7h2c1.1 0 2-.9 2-2v-.41c2.93 1.19 5 4.06 5 7.41 0 2.08-.8 3.97-2.1 5.39z"/>
                        </svg>
                    </div>
                    <div class="service-name">Tailscale Mesh</div>
                    <div class="service-status">
                        <span class="status-badge {{'on' if tailscale=='active' else 'off'}}" id="st_ts">{{tailscale}}</span>
                    </div>
                    <div class="service-actions" style="display:grid; grid-template-columns: repeat(3, 1fr); gap:4px;">
                        <a href="/action/tailscale_on" class="btn-service on" onclick="runAction('/action/tailscale_on', 'Starting Tailscale', this); return false;" style="padding:6px 2px; font-size:11px;">Start</a>
                        <a href="/action/tailscale_off" class="btn-service off" onclick="runAction('/action/tailscale_off', 'Stopping Tailscale', this); return false;" style="padding:6px 2px; font-size:11px;">Stop</a>
                        <a href="/action/tailscale_fix" class="btn-service" onclick="runAction('/action/tailscale_fix', 'Restarting Tailscale', this); return false;" style="padding:6px 2px; font-size:11px; background:rgba(59,130,246,0.15); color:#2b44d4; border:1px solid rgba(59,130,246,0.3);">Restart</a>
                    </div>
                </div>
            </div>
        </section>

        <!-- Pi-hole Statistics -->
        <section class="section" data-tab="ph">
            <div class="section-header">
                <div class="section-icon purple">
                    <svg viewBox="0 0 24 24" fill="#a8c7ff">
                        <path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/>
                    </svg>
                </div>
                <h2 class="section-title">Pi-hole Statistics</h2>
            </div>

            <div class="health-grid" id="ph_grid">
                <div class="health-card" style="--bar-color: var(--primary);">
                    <div class="health-label">Total Queries (Today)</div>
                    <div class="health-value" style="font-size:28px;">{{ phstats.total if phstats is defined else 'N/A' }}</div>
                </div>
                <div class="health-card" style="--bar-color: var(--danger);">
                    <div class="health-label">Queries Blocked</div>
                    <div class="health-value" style="font-size:28px;">{{ phstats.blocked if phstats is defined else 'N/A' }}</div>
                </div>
                <div class="health-card" style="--bar-color: var(--success);">
                    <div class="health-label">Percent Blocked</div>
                    <div class="health-value">{{ phstats.pct if phstats is defined else 0 }}%</div>
                    <div class="health-bar">
                        <div class="health-fill temp" style="width: {{ phstats.pct if phstats is defined else 0 }}%;"></div>
                    </div>
                </div>
                <div class="health-card" style="--bar-color: var(--warning);">
                    <div class="health-label">Domains on Blocklist</div>
                    <div class="health-value" style="font-size:28px;">{{ phstats.domains if phstats is defined else 'N/A' }}</div>
                </div>
            </div>
        </section>

        <!-- Pi-hole Top Lists -->
        <section class="section" data-tab="ph">
            <div class="section-header">
                <div class="section-icon purple">
                    <svg viewBox="0 0 24 24" fill="#a8c7ff">
                        <path d="M3 9h2V7H3v2zm0 4h2v-2H3v2zm0 4h2v-2H3v2zm4 0h14v-2H7v2zm0-4h14v-2H7v2zm0-6v2h14V7H7z"/>
                    </svg>
                </div>
                <h2 class="section-title">Pi-hole Top Lists (Today)</h2>
            </div>

            <div class="toplists-grid">
                <div class="games-card">
                    <div class="toplist-title">Top Blocked Domains</div>
                    <div class="games-list" id="topdom_list">
                        {% for d in topdom %}
                        <div class="game-item">
                            <span class="game-domain">{{d.domain}}</span>
                            <span class="game-count">{{d.count}}</span>
                        </div>
                        {% endfor %}
                        {% if not topdom %}
                        <div class="game-item"><span class="game-domain">No data</span></div>
                        {% endif %}
                    </div>
                </div>
                <div class="games-card">
                    <div class="toplist-title">Top Clients</div>
                    <div class="games-list" id="topcli_list">
                        {% for c in topcli %}
                        <div class="game-item">
                            <span class="game-domain">{{c.name}}</span>
                            <span class="game-count" style="color:var(--primary-light);background:rgba(79,140,255,0.12);">{{c.count}}</span>
                        </div>
                        {% endfor %}
                        {% if not topcli %}
                        <div class="game-item"><span class="game-domain">No data</span></div>
                        {% endif %}
                    </div>
                </div>
            </div>
        </section>

        <!-- Recent DNS Query Search -->
        <section class="section" data-tab="ph">
            <div class="section-header">
                <div class="section-icon blue">
                    <svg viewBox="0 0 24 24" fill="var(--primary)">
                        <path d="M9.5 3a6.5 6.5 0 104.1 11.54l4.43 4.43 1.41-1.41-4.43-4.43A6.5 6.5 0 009.5 3zm0 2a4.5 4.5 0 110 9 4.5 4.5 0 010-9z"/>
                    </svg>
                </div>
                <h2 class="section-title">Recent DNS Query Search</h2>
            </div>
            <div class="games-card query-card" id="query_search">
                <form class="query-form" id="query_form" action="/dashboard" method="get">
                    <input name="domain" value="{{query_domain}}" placeholder="Search domain, e.g. youtube">
                    <input name="client" value="{{query_client}}" placeholder="Search device / IP">
                    <button type="submit">Search</button>
                </form>
                <div class="query-summary">
                    <span class="blocked" id="query_blocked">Blocked{% if query_domain or query_client %}, matching search{% endif %} (24h): {{query_summary.blocked}}</span>
                    <span class="allowed" id="query_allowed">Not blocked{% if query_domain or query_client %}, matching search{% endif %} (24h): {{query_summary.allowed}}</span>
                </div>
                <div class="query-results">
                    <table class="query-table">
                        <thead><tr><th>Time</th><th>Domain</th><th>Device</th><th>Status</th><th>List action</th></tr></thead>
                        <tbody id="query_rows">
                            {% for q in queries %}
                            <tr>
                                <td>{{q.time|t12}}</td>
                                <td class="query-domain" title="{{q.domain}}">{{q.domain}}</td>
                                <td>{{q.client}}</td>
                                <td class="query-status {{'blocked' if q.status=='Blocked' else ''}}">{{q.status}}</td>
                                <td>
                                    <div class="query-actions">
                                        <form data-query-action action="/queries/domain/allow" method="post"><input type="hidden" name="domain" value="{{q.domain}}"><button class="query-action" type="submit">Allow</button></form>
                                        <form data-query-action action="/queries/domain/block" method="post"><input type="hidden" name="domain" value="{{q.domain}}"><button class="query-action block" type="submit">Block</button></form>
                                    </div>
                                </td>
                            </tr>
                            {% endfor %}
                            {% if not queries %}
                            <tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:22px;">{% if query_domain or query_client %}No recent queries found.{% else %}Search a domain or device to see its five most recent queries.{% endif %}</td></tr>
                            {% endif %}
                        </tbody>
                    </table>
                </div>
            </div>
        </section>

        {% if docker is not none %}
        <!-- Docker Containers Manager -->
        <section class="section" data-tab="srv">
            <div class="section-header">
                <div class="section-icon" style="background:rgba(59,130,246,0.15);">
                    <svg viewBox="0 0 24 24" fill="#a8c7ff" width="20" height="20"><path d="M4 19h16v2H4zm16-6h-2.14l-.45-1.35c-.24-.71-.92-1.2-1.71-1.2h-7.4c-.79 0-1.47.49-1.71 1.2L6.14 13H4c-1.1 0-2 .9-2 2v3c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2v-3c0-1.1-.9-2-2-2zm-2.5 1.5c.28 0 .5.22.5.5s-.22.5-.5.5-.5-.22-.5-.5.22-.5.5-.5zM6.5 15c.28 0 .5.22.5.5s-.22.5-.5.5-.5-.22-.5-.5.22-.5.5-.5zM12 2L9.5 4.5h5L12 2zm2 7H10V7h4v2z"/></svg>
                </div>
                <h2 class="section-title">Docker Containers Manager</h2>
            </div>
            <div class="card">
                <div class="services-grid">
                    {% for c in docker %}
                    <div class="service-card">
                        <div class="service-info">
                            <div class="service-name">{{c.name}}</div>
                            <div class="service-status">
                                <span class="status-badge {{'on' if c.state == 'running' else 'off'}}">
                                    {{c.status}}
                                </span>
                            </div>
                        </div>
                        <div class="service-actions">
                            <a href="/action/docker/start/{{c.id}}" onclick="saveScroll()" class="btn-service on">Start</a>
                            <a href="/action/docker/stop/{{c.id}}" onclick="saveScroll()" class="btn-service off">Stop</a>
                            <a href="/action/docker/restart/{{c.id}}" onclick="saveScroll()" class="btn-service" style="background:rgba(59,130,246,0.15); color:#2b44d4;">Restart</a>
                        </div>
                    </div>
                    {% endfor %}
                </div>
            </div>
        </section>
        {% endif %}

        <!-- Sub Control -->
        <section class="section" data-tab="ph">
            <div class="section-header">
                <div class="section-icon purple">
                    <svg viewBox="0 0 24 24" fill="#a8c7ff">
                        <path d="M4 8h4V4H4v4zm6 12h4v-4h-4v4zm-6 0h4v-4H4v4zm0-6h4v-4H4v4zm6 0h4v-4h-4v4zm6-10v4h4V4h-4zm-6 4h4V4h-4v4zm6 6h4v-4h-4v4zm0 6h4v-4h-4v4z"/>
                    </svg>
                </div>
                <h2 class="section-title">Sub Control Groups</h2>
            </div>

            <div class="card">
                <div class="groups-grid" id="groups_grid">
                    {% for g in groups %}
                    <div class="service-card" style="padding: 16px;">
                        <div class="service-name">{{g.name}}</div>
                        <div class="service-status">
                            <span class="status-badge {{'off' if g.enabled=='1' else 'on'}}">
                                {{'Blocked' if g.enabled=='1' else 'Allowed'}}
                            </span>
                        </div>
                        <div class="service-actions">
                            <a href="/action/group_on/{{g.id}}" class="btn-service on" onclick="runAction('/action/group_on/{{g.id}}', 'Enabling group {{g.name}}', this); return false;">ON</a>
                            <a href="/action/group_off/{{g.id}}" class="btn-service off" onclick="runAction('/action/group_off/{{g.id}}', 'Disabling group {{g.name}}', this); return false;">OFF</a>
                        </div>
                    </div>
                    {% endfor %}
                </div>
            </div>
        </section>

        <!-- Recent Speed Tests -->
        <section class="section" data-tab="net">
            <div class="section-header">
                <div class="section-icon blue">
                    <svg viewBox="0 0 24 24" fill="var(--primary)">
                        <path d="M12 4V1L8 5l4 4V6c3.31 0 6 2.69 6 6 0 1.01-.25 1.97-.7 2.8l1.46 1.46C19.54 15.03 20 13.56 20 12c0-4.42-3.58-8-8-8zm0 14c-3.31 0-6-2.69-6-6 0-1.01.25-1.97.7-2.8L5.24 7.74C4.46 8.97 4 10.44 4 12c0 4.42 3.58 8 8 8v3l4-4-4-4v3z"/>
                    </svg>
                </div>
                <h2 class="section-title">Recent Speed Tests</h2>
            </div>

            <div class="games-card" id="speedhist">
                <table class="sthist">
                    <thead>
                        <tr><th>Time</th><th>Download</th><th>Upload</th><th>Ping</th></tr>
                    </thead>
                    <tbody>
                        {% for h in spdhist %}
                        <tr>
                            <td class="t">{{h.time|t12}}</td>
                            <td class="dl">{{h.down}} <small>Mbps</small></td>
                            <td class="ul">{{h.up}} <small>Mbps</small></td>
                            <td class="pg">{{h.ping}} <small>ms</small></td>
                        </tr>
                        {% endfor %}
                        {% if not spdhist %}
                        <tr><td colspan="4" style="text-align:center;color:var(--text-muted);">No history yet — run a speed test</td></tr>
                        {% endif %}
                    </tbody>
                </table>
            </div>
        </section>

        <!-- Resources Health (live, refreshed with /api/quick-status) -->
        <section class="section" data-tab="srv">
            <div class="section-header" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
                <div style="display:flex; align-items:center; gap:12px;">
                    <div class="section-icon green">
                        <svg viewBox="0 0 24 24" fill="#8fddb4">
                            <path d="M19 3H5c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2zM9 17H7v-7h2v7zm4 0h-2V7h2v10zm4 0h-2v-4h2v4z"/>
                        </svg>
                    </div>
                    <h2 class="section-title" style="margin:0;">Resources Health (صحة الموارد)</h2>
                </div>
                <span style="font-size:11px; color:var(--success); background:rgba(52,211,153,0.1); padding:4px 10px; border-radius:99px; border:1px solid rgba(52,211,153,0.2);">● Live · every 10 s</span>
            </div>

            <div class="health-grid" id="res_grid" style="margin-top:16px;">
                <div class="health-card" style="--bar-color: var(--primary);">
                    <div class="health-label">CPU Usage (المعالج)</div>
                    <div class="health-value" id="perf_cpu">{{ cpu }}%</div>
                    <div class="health-sub" id="sub_cpu">load {{ sysd.load }} · {{ sysd.cores }} cores</div>
                    <div class="health-bar">
                        <div class="health-fill cpu" id="bar_cpu" style="width: {{ cpu }}%;"></div>
                    </div>
                </div>
                <div class="health-card" style="--bar-color: var(--warning);">
                    <div class="health-label">RAM Usage (الذاكرة)</div>
                    <div class="health-value" id="perf_ram">{{ ram }}%</div>
                    <div class="health-sub" id="sub_ram">{{ sysd.ram_used_gb }} / {{ sysd.ram_total_gb }} GB used</div>
                    <div class="health-bar">
                        <div class="health-fill ram" id="bar_ram" style="width: {{ ram }}%;"></div>
                    </div>
                </div>
                <div class="health-card" style="--bar-color: var(--danger);">
                    <div class="health-label">Disk Space (التخزين)</div>
                    <div class="health-value" id="perf_disk">{{ disk }}%</div>
                    <div class="health-sub" id="sub_disk">{{ sysd.disk_used_gb }} / {{ sysd.disk_total_gb }} GB · {{ sysd.disk_free_gb }} GB free</div>
                    <div class="health-bar">
                        <div class="health-fill disk" id="bar_disk" style="width: {{ disk }}%;"></div>
                    </div>
                </div>
                <div class="health-card" style="--bar-color: var(--success);">
                    <div class="health-label">Core Temperature (الحرارة)</div>
                    <div class="health-value" id="perf_temp">{{ temp }}°C</div>
                    <div class="health-sub" id="sub_temp">{{ 'Normal' if temp < 70 else 'Hot' }} · limit 80°C</div>
                    <div class="health-bar">
                        <div class="health-fill temp" id="bar_temp" style="width: {{ (temp/80)*100 }}%;"></div>
                    </div>
                </div>
                <div class="health-card" style="--bar-color: {{ 'var(--success)' if bat.charging else ('var(--warning)' if bat.percent > 20 else 'var(--danger)') }};">
                    <div class="health-label">Power & Battery (الطاقة)</div>
                    <div class="health-value" id="perf_bat" style="font-size: 24px;">{{ bat.status }}</div>
                    <div class="health-sub" id="sub_bat">{% if bat.has_battery %}{{ bat.percent }}% · {{ 'charging' if bat.charging else 'on battery' }}{% else %}No battery · mains power{% endif %}</div>
                    <div class="health-bar">
                        <div class="health-fill" id="bar_bat" style="width: {{ bat.percent }}%; background: {{ 'var(--success)' if bat.charging else ('var(--warning)' if bat.percent > 20 else 'var(--danger)') }};"></div>
                    </div>
                </div>
            </div>
        </section>

        <!-- v7.4 Tailscale Structured Table & Active Controls -->
        <section class="section" data-tab="srv" style="border:1px solid rgba(236,72,153,0.3); background:linear-gradient(135deg, rgba(15,23,42,0.8), rgba(3,7,18,0.95)); box-shadow:0 0 40px rgba(236,72,153,0.07);">
            <div class="section-header" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
                <div style="display:flex; align-items:center; gap:12px;">
                    <div class="section-icon mesh" style="background:rgba(236,72,153,0.15); color:#c2185b; box-shadow:0 0 15px rgba(236,72,153,0.3);">
                        <svg viewBox="0 0 24 24" fill="#ec4899" width="20" height="20">
                            <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93zm6.9-2.54c-.26-.81-1-1.39-1.9-1.39h-1v-3c0-.55-.45-1-1-1H8v-2h2c.55 0 1-.45 1-1V7h2c1.1 0 2-.9 2-2v-.41c2.93 1.19 5 4.06 5 7.41 0 2.08-.8 3.97-2.1 5.39z"/>
                        </svg>
                    </div>
                    <h2 class="section-title" style="margin:0; color:#c2185b;">Tailscale Mesh Network Control & Nodes (إدارة وتحكم شبكة التيلسكيل)</h2>
                </div>
                <div style="display:flex; gap:8px; align-items:center;">
                    <a href="javascript:void(0)" onclick="runWithProgress('Starting Tailscale', 'Activating Tailscale daemon & up...', '/action/tailscale_on')" style="background:rgba(52,211,153,0.15); color:#0b8550; border:1px solid rgba(52,211,153,0.3); padding:6px 12px; border-radius:8px; font-size:12px; font-weight:600; text-decoration:none;">▶ Connect (Up)</a>
                    <a href="javascript:void(0)" onclick="runWithProgress('Restarting Tailscale', 'Reconnecting Tailscale mesh network...', '/action/tailscale_fix')" style="background:rgba(56,189,248,0.15); color:#0a7ea4; border:1px solid rgba(56,189,248,0.3); padding:6px 12px; border-radius:8px; font-size:12px; font-weight:600; text-decoration:none;">🔄 Reconnect</a>
                    <a href="javascript:void(0)" onclick="runWithProgress('Stopping Tailscale', 'Stopping Tailscale service...', '/action/tailscale_off')" style="background:rgba(239,68,68,0.15); color:#d3203a; border:1px solid rgba(239,68,68,0.3); padding:6px 12px; border-radius:8px; font-size:12px; font-weight:600; text-decoration:none;">⏹ Disconnect</a>
                </div>
            </div>

            <div style="margin-top:16px;">
                <div style="overflow-x:auto;">
                    <table class="query-table" style="width:100%; border-collapse:collapse; font-size:12px;">
                        <thead>
                            <tr style="border-bottom:1px solid var(--border); text-align:left; color:var(--text-muted);">
                                <th style="padding:10px;">IP Address</th>
                                <th style="padding:10px;">Hostname / Device</th>
                                <th style="padding:10px;">User</th>
                                <th style="padding:10px;">OS</th>
                                <th style="padding:10px;">Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for n in tailscale_nodes %}
                            <tr style="border-bottom:1px solid rgba(255,255,255,0.03);">
                                <td style="padding:10px; font-family:monospace; color:#c2185b;">{{n.ip}}</td>
                                <td style="padding:10px; font-weight:600; color:var(--text);">{{n.host}}</td>
                                <td style="padding:10px; color:var(--text-secondary);">{{n.user}}</td>
                                <td style="padding:10px; color:var(--text-muted);">{{n.os}}</td>
                                <td style="padding:10px;">
                                    <span style="background:rgba(52,211,153,0.15); color:#0b8550; padding:3px 8px; border-radius:6px; font-size:11px; border:1px solid rgba(52,211,153,0.3);">{{n.status}}</span>
                                </td>
                            </tr>
                            {% endfor %}
                            {% if not tailscale_nodes %}
                            <tr><td colspan="5" style="text-align:center; color:var(--text-muted); padding:20px;">Tailscale nodes data unavailable or service offline.</td></tr>
                            {% endif %}
                        </tbody>
                    </table>
                </div>
            </div>
        </section>

        <!-- v7.0 Cyberpunk Nexus: Interactive Web Terminal / Command Runner -->
        <section class="section" data-tab="srv" style="border:1px solid rgba(56,189,248,0.3); background:linear-gradient(135deg, rgba(15,23,42,0.8), rgba(3,7,18,0.95)); box-shadow:0 0 40px rgba(56,189,248,0.07);">
            <div class="section-header" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
                <div style="display:flex; align-items:center; gap:12px;">
                    <div class="section-icon cyan" style="background:rgba(56,189,248,0.15); color:#0a7ea4; box-shadow:0 0 15px rgba(56,189,248,0.3);">
                        <svg viewBox="0 0 24 24" fill="#38bdf8" width="20" height="20">
                            <path d="M20 4H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V6c0-1.1-.9-2-2-2zm-5 14H7v-2h8v2zm3-4H6v-2h12v2zm0-4H6V8h12v2z"/>
                        </svg>
                    </div>
                    <h2 class="section-title" style="margin:0; color:#0a7ea4;">Cyberpunk Web Terminal (محطة أوامر السيرفر التفاعلية)</h2>
                </div>
                <span style="font-size:11px; color:#0b8550; background:rgba(52,211,153,0.1); padding:4px 10px; border-radius:99px; border:1px solid rgba(52,211,153,0.2);">● Secure Root Shell</span>
            </div>

            <div style="margin-top:16px;">
                <form method="POST" action="/action/terminal" onsubmit="runWithProgress('Executing Command', 'Running diagnostics in server shell...', '/action/terminal')" style="display:flex; gap:10px; flex-wrap:wrap;">
                    <input type="text" name="command" placeholder="Enter shell command e.g. df -h, free -m, uptime, systemctl status..." required style="flex:1; min-width:260px; padding:12px 16px; border-radius:10px; background:#030712; border:1px solid rgba(56,189,248,0.3); color:#f3f4f6; font-family:monospace; font-size:13px; outline:none; box-shadow:inset 0 2px 4px rgba(0,0,0,0.5);">
                    <button type="submit" style="background:linear-gradient(135deg, #0284c7, #0369a1); color:white; border:none; padding:12px 24px; border-radius:10px; font-weight:700; cursor:pointer; font-size:13px; box-shadow:0 0 20px rgba(2,132,199,0.4); transition:all 0.2s;">⚡ Execute</button>
                </form>
                <div style="display:flex; gap:8px; margin-top:10px; flex-wrap:wrap;">
                    <span style="font-size:11px; color:var(--text-muted); align-self:center;">Quick Diagnostic Presets:</span>
                    <button type="button" onclick="document.querySelector('input[name=command]').value='df -h'" style="background:rgba(255,255,255,0.05); border:1px solid var(--border); color:var(--text-secondary); padding:3px 8px; border-radius:6px; font-size:11px; cursor:pointer;">Disk Usage (df -h)</button>
                    <button type="button" onclick="document.querySelector('input[name=command]').value='free -m'" style="background:rgba(255,255,255,0.05); border:1px solid var(--border); color:var(--text-secondary); padding:3px 8px; border-radius:6px; font-size:11px; cursor:pointer;">Memory (free -m)</button>
                    <button type="button" onclick="document.querySelector('input[name=command]').value='uptime'" style="background:rgba(255,255,255,0.05); border:1px solid var(--border); color:var(--text-secondary); padding:3px 8px; border-radius:6px; font-size:11px; cursor:pointer;">Uptime</button>
                    <button type="button" onclick="document.querySelector('input[name=command]').value='ss -tulpn'" style="background:rgba(255,255,255,0.05); border:1px solid var(--border); color:var(--text-secondary); padding:3px 8px; border-radius:6px; font-size:11px; cursor:pointer;">Listening Ports</button>
                </div>
            </div>
        </section>



        <!-- Cron Jobs Section -->
        <section class="section" data-tab="srv">
            <div class="section-header" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
                <div style="display:flex; align-items:center; gap:12px;">
                    <div class="section-icon purple">
                        <svg viewBox="0 0 24 24" fill="#a8c7ff">
                            <path d="M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zM12 20c-4.42 0-8-3.58-8-8s3.58-8 8-8 8 3.58 8 8-3.58 8-8 8zm.5-13H11v6l5.25 3.15.75-1.23-4.5-2.67z"/>
                        </svg>
                    </div>
                    <h2 class="section-title" style="margin:0;">Scheduled Cron Jobs & Management</h2>
                </div>
                <!-- Status Filter Buttons -->
                <div style="display:flex; gap:6px;">
                    <button onclick="filterCron('all')" id="btn_cron_all" class="query-action" style="padding:6px 12px; font-size:11px; background:var(--primary); color:white; border-color:var(--primary);">All</button>
                    <button onclick="filterCron('active')" id="btn_cron_active" class="query-action" style="padding:6px 12px; font-size:11px;">Active</button>
                    <button onclick="filterCron('inactive')" id="btn_cron_inactive" class="query-action" style="padding:6px 12px; font-size:11px;">Inactive</button>
                </div>
            </div>

            <!-- Cron Schedule Guide Box -->
            <div style="background:var(--bg-secondary); border:1px solid var(--border); border-radius:12px; padding:16px; margin-top:16px; margin-bottom:16px; font-size:12px; color:var(--text-secondary);">
                <strong style="color:var(--text); display:block; margin-bottom:6px;">📖 Cron Syntax Meaning (معنى رموز التوقيت):</strong>
                <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap:8px;">
                    <div><code>*/5 * * * *</code>: Every 5 minutes (كل 5 دقائق)</div>
                    <div><code>*/10 * * * *</code>: Every 10 minutes (كل 10 دقائق)</div>
                    <div><code>0 * * * *</code>: Every hour (كل ساعة تماماً)</div>
                    <div><code>0 0 * * *</code>: Every day at midnight (يومياً 12 منتصف الليل)</div>
                </div>
            </div>

            <div class="games-card">
                <!-- Scrollable container showing up to latest 5 jobs -->
                <div style="max-height: 380px; overflow-y: auto;">
                    <table class="sthist">
                        <thead>
                            <tr>
                                <th>User</th>
                                <th>Schedule & Meaning</th>
                                <th>Task Description</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody id="cron_table_body">
                            {% for j in cronjobs %}
                            <tr class="cron-row" data-active="{{ 'true' if j.active else 'false' }}">
                                <td class="t" style="font-weight:700;color:var(--primary-light);">{{j.user}}</td>
                                <td>
                                    <code style="background:rgba(255,255,255,0.06);padding:3px 6px;border-radius:6px;font-size:12px;display:inline-block;margin-bottom:4px;">{{j.schedule}}</code>
                                    <div style="font-size:11px;color:var(--text-muted);">{{j.schedule_desc}}</div>
                                </td>
                                <td>
                                    <div style="color:var(--text);font-weight:600;margin-bottom:2px;">{{j.description}}</div>
                                    <div style="font-size:11px;color:var(--text-secondary);margin-bottom:4px;line-height:1.4;">{{j.long_description}}</div>
                                    <div class="t" style="font-size:11px;color:var(--text-muted);max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="{{j.command}}">Command: {{j.command}}</div>
                                </td>
                                <td>
                                    <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap;">
                                        <a href="/action/cron_toggle/{{j.user}}/{{j.line_idx}}" onclick="saveScroll()" class="btn-service {{'on' if j.active else 'off'}}" style="padding:6px 12px; font-size:11px;">
                                            {{ 'Disable' if j.active else 'Enable' }}
                                        </a>
                                        <button type="button" onclick="openCronEdit('{{j.user}}', '{{j.line_idx}}', '{{j.schedule}}')" class="btn-service" style="background:rgba(59,130,246,0.1); color:#2b44d4; border:1px solid rgba(59,130,246,0.2); padding:6px 12px; font-size:11px; cursor:pointer;">
                                            Edit Time
                                        </button>
                                        <button type="button" onclick="fetchCronLogs()" class="btn-service" style="background:rgba(16,185,129,0.1); color:#0b8550; border:1px solid rgba(16,185,129,0.2); padding:6px 12px; font-size:11px; cursor:pointer;">
                                            📋 View Logs
                                        </button>
                                    </div>
                                </td>
                            </tr>
                            {% endfor %}
                            {% if not cronjobs %}
                            <tr><td colspan="4" style="text-align:center;color:var(--text-muted);padding:20px;">No scheduled cron jobs found.</td></tr>
                            {% endif %}
                        </tbody>
                    </table>
                </div>
            </div>
        </section>

        <!-- Edit Cron Modal with Preset Selector -->
        <div id="cronModal" style="display:none; position:fixed; inset:0; background:rgba(0,0,0,0.7); z-index:9999; align-items:center; justify-content:center;">
            <div style="background:var(--bg); border:1px solid var(--border); border-radius:16px; padding:24px; width:90%; max-width:480px; box-shadow:0 20px 25px -5px rgba(0,0,0,0.5);">
                <h3 style="margin-top:0; margin-bottom:12px; color:var(--text);">Edit Cron Schedule (تعديل توقيت المهمة)</h3>
                <p style="font-size:12px; color:var(--text-secondary); margin-bottom:16px;">اختر توقيت جاهز أو اكتب صيغة Cron مخصصة (مثال: <code>*/5 * * * *</code> تعني التنفيذ كل 5 دقائق).</p>
                <form method="POST" action="/action/cron_edit" onsubmit="saveScroll()">
                    <input type="hidden" name="user" id="edit_user">
                    <input type="hidden" name="line_idx" id="edit_line_idx">
                    
                    <div style="margin-bottom:14px;">
                        <label style="display:block; font-size:12px; color:var(--text-muted); margin-bottom:6px;">Quick Presets (توقيتات جاهزة):</label>
                        <select id="cron_preset" onchange="applyCronPreset(this.value)" style="width:100%; padding:10px 12px; border:1px solid var(--border); border-radius:8px; background:var(--bg-secondary); color:var(--text); font:inherit; margin-bottom:10px;">
                            <option value="">-- Custom Schedule --</option>
                            <option value="*/5 * * * *">Every 5 minutes (كل 5 دقائق)</option>
                            <option value="*/10 * * * *">Every 10 minutes (كل 10 دقائق)</option>
                            <option value="0 * * * *">Every hour (كل ساعة)</option>
                            <option value="0 0 * * *">Every day at midnight (يومياً منتصف الليل)</option>
                        </select>
                    </div>

                    <div style="margin-bottom:20px;">
                        <label style="display:block; font-size:12px; color:var(--text-muted); margin-bottom:6px;">Cron Schedule Expression:</label>
                        <input type="text" name="schedule" id="edit_schedule" required style="width:100%; padding:10px 12px; border:1px solid var(--border); border-radius:8px; background:var(--bg-secondary); color:var(--text); font:inherit; font-family:monospace;">
                    </div>
                    <div style="display:flex; justify-content:flex-end; gap:10px;">
                        <button type="button" onclick="closeCronEdit()" style="padding:8px 16px; border-radius:8px; border:1px solid var(--border); background:transparent; color:var(--text); cursor:pointer; font:inherit;">Cancel</button>
                        <button type="submit" style="padding:8px 16px; border-radius:8px; border:none; background:var(--primary); color:white; cursor:pointer; font:inherit; font-weight:700;">Save Schedule</button>
                    </div>
                </form>
            </div>
        </div>

        <script>
            function saveScroll() {
                sessionStorage.setItem('scrollpos', window.scrollY);
            }
            document.addEventListener("DOMContentLoaded", function() {
                const scrollpos = sessionStorage.getItem('scrollpos');
                if (scrollpos) {
                    window.scrollTo(0, parseInt(scrollpos));
                    sessionStorage.removeItem('scrollpos');
                }
            });

            function openCronEdit(user, lineIdx, sched) {
                document.getElementById('edit_user').value = user;
                document.getElementById('edit_line_idx').value = lineIdx;
                document.getElementById('edit_schedule').value = sched;
                document.getElementById('cron_preset').value = "";
                document.getElementById('cronModal').style.display = 'flex';
            }
            function closeCronEdit() {
                document.getElementById('cronModal').style.display = 'none';
            }
            function applyCronPreset(val) {
                if(val) {
                    document.getElementById('edit_schedule').value = val;
                }
            }
            function filterCron(status) {
                const rows = document.querySelectorAll('.cron-row');
                ['all', 'active', 'inactive'].forEach(s => {
                    const btn = document.getElementById('btn_cron_' + s);
                    if(btn) {
                        btn.style.background = s === status ? 'var(--primary)' : 'transparent';
                        btn.style.color = s === status ? 'white' : 'var(--text-secondary)';
                        btn.style.borderColor = s === status ? 'var(--primary)' : 'var(--border)';
                    }
                });
                rows.forEach(r => {
                    const active = r.dataset.active === 'true';
                    if(status === 'all') r.style.display = '';
                    else if(status === 'active') r.style.display = active ? '' : 'none';
                    else if(status === 'inactive') r.style.display = !active ? '' : 'none';
                });
            }
        </script>

        <!-- Cron Logs Modal -->
        <div id="cronLogsModal" style="display:none; position:fixed; inset:0; background:rgba(0,0,0,0.7); z-index:9999; align-items:center; justify-content:center;">
            <div style="background:var(--bg); border:1px solid var(--border); border-radius:16px; padding:24px; width:90%; max-width:650px; box-shadow:0 20px 25px -5px rgba(0,0,0,0.5);">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
                    <h3 style="margin:0; color:var(--text); font-size:16px;">📋 Cron Job Execution Logs (سجل تنفيذ المهام المجدولة)</h3>
                    <button type="button" onclick="document.getElementById('cronLogsModal').style.display='none'" style="background:transparent; border:none; color:var(--text-secondary); font-size:18px; cursor:pointer;">✕</button>
                </div>
                <pre id="cron_logs_content" style="background:var(--bg-secondary); border:1px solid var(--border); border-radius:8px; padding:12px; font-size:11px; color:#0a7ea4; overflow-x:auto; max-height:350px; margin-bottom:16px; font-family:monospace; white-space:pre-wrap;">Loading logs...</pre>
                <div style="display:flex; justify-content:flex-end;">
                    <button type="button" onclick="document.getElementById('cronLogsModal').style.display='none'" style="background:var(--primary); color:white; border:none; padding:8px 16px; border-radius:8px; font-weight:600; cursor:pointer;">Close</button>
                </div>
            </div>
        </div>

        <!-- Inline traffic script loaded on DOM -->

        <!-- Edit Cron Modal / Form Container -->
        <div id="cronModal" style="display:none; position:fixed; inset:0; background:rgba(0,0,0,0.7); z-index:9999; align-items:center; justify-content:center;">
            <div style="background:var(--bg); border:1px solid var(--border); border-radius:16px; padding:24px; width:90%; max-width:450px; box-shadow:0 20px 25px -5px rgba(0,0,0,0.5);">
                <h3 style="margin-top:0; margin-bottom:16px; color:var(--text);">Edit Cron Schedule</h3>
                <form method="POST" action="/action/cron_edit">
                    <input type="hidden" name="user" id="edit_user">
                    <input type="hidden" name="line_idx" id="edit_line_idx">
                    <div style="margin-bottom:16px;">
                        <label style="display:block; font-size:12px; color:var(--text-muted); margin-bottom:6px;">Cron Schedule Expression (e.g. */5 * * * *)</label>
                        <input type="text" name="schedule" id="edit_schedule" required style="width:100%; padding:10px 12px; border:1px solid var(--border); border-radius:8px; background:var(--bg-secondary); color:var(--text); font:inherit;">
                    </div>
                    <div style="display:flex; justify-content:flex-end; gap:10px;">
                        <button type="button" onclick="closeCronEdit()" style="padding:8px 16px; border-radius:8px; border:1px solid var(--border); background:transparent; color:var(--text); cursor:pointer; font:inherit;">Cancel</button>
                        <button type="submit" style="padding:8px 16px; border-radius:8px; border:none; background:var(--primary); color:white; cursor:pointer; font:inherit; font-weight:700;">Save Schedule</button>
                    </div>
                </form>
            </div>
        </div>

        <script>
            function openCronEdit(user, lineIdx, sched) {
                document.getElementById('edit_user').value = user;
                document.getElementById('edit_line_idx').value = lineIdx;
                document.getElementById('edit_schedule').value = sched;
                document.getElementById('cronModal').style.display = 'flex';
            }
            async function fetchCronLogs(){
                const modal = document.getElementById('cronLogsModal');
                const pre = document.getElementById('cron_logs_content');
                modal.style.display = 'flex';
                pre.textContent = 'Loading execution logs from server system journal...';
                try {
                    const res = await fetch('/action/cron_logs', {headers:{'X-Requested-With':'XMLHttpRequest'}});
                    const data = await res.json();
                    pre.textContent = data.logs || 'No execution logs found.';
                } catch(e) {
                    pre.textContent = 'Failed to load cron execution logs.';
                }
            }

            let _allTrafficReports = [];

            async function loadTrafficReport(){
                const tbody = document.getElementById('traffic_report_tbody');
                tbody.innerHTML = `<tr><td colspan="4" style="text-align:center; padding:16px; color:var(--text-muted);">Loading traffic history...</td></tr>`;
                try {
                    const res = await fetch('/action/traffic_report', {headers:{'X-Requested-With':'XMLHttpRequest'}});
                    const data = await res.json();
                    _allTrafficReports = data.reports || [];
                    renderTrafficReports(_allTrafficReports);
                } catch(e) {
                    tbody.innerHTML = `<tr><td colspan="4" style="text-align:center; padding:16px; color:#d3203a;">Failed to load traffic report.</td></tr>`;
                }
            }

            function fmtB(b){
                if(b < 1024) return b + ' B';
                if(b < 1024*1024) return (b/1024).toFixed(2) + ' KB';
                if(b < 1024*1024*1024) return (b/(1024*1024)).toFixed(2) + ' MB';
                return (b/(1024*1024*1024)).toFixed(2) + ' GB';
            }

            function renderTrafficReports(reports){
                const tbody = document.getElementById('traffic_report_tbody');
                const fromDate = document.getElementById('traffic_date_from').value;
                const toDate = document.getElementById('traffic_date_to').value;

                let filtered = reports.filter(r => {
                    let rDate = r.date.split('T')[0];
                    if(fromDate && rDate < fromDate) return false;
                    if(toDate && rDate > toDate) return false;
                    return true;
                });

                if(filtered.length > 0){
                    let sumRx = 0, sumTx = 0;
                    filtered.forEach(r => {
                        sumRx += (r.raw_rx !== undefined ? r.raw_rx : 0);
                        sumTx += (r.raw_tx !== undefined ? r.raw_tx : 0);
                    });
                    let sumCombined = sumRx + sumTx;
                    let periodLabel = (fromDate || toDate) ? ((fromDate || 'Start') + ' → (To ' + (toDate || 'Now') + ')') : 'Total Recorded Usage (الاستهلاك المسجل)';

                    tbody.innerHTML = `<tr style="border-bottom:1px solid rgba(255,255,255,0.05);">
                        <td style="padding:10px 8px; font-weight:600; color:var(--primary-light);">📊 Period Sum (${filtered.length} days): ${periodLabel}</td>
                        <td style="padding:10px 8px; color:#0a7ea4; font-weight:700;">${fmtB(sumRx)}</td>
                        <td style="padding:10px 8px; color:#2b44d4; font-weight:700;">${fmtB(sumTx)}</td>
                        <td style="padding:10px 8px; color:#0b8550; font-weight:700;">${fmtB(sumCombined)}</td>
                    </tr>`;
                    drawTrafficChart(sumRx, sumTx);
                } else {
                    tbody.innerHTML = `<tr><td colspan="4" style="text-align:center; padding:16px; color:var(--text-muted);">No traffic consumption records found for the selected date range.</td></tr>`;
                    drawTrafficChart(0, 0);
                }
            }

            function drawTrafficChart(rx, tx){
                const c = document.getElementById('traffic_chart_canvas');
                if(!c) return;
                const ctx = c.getContext('2d'), w = c.width, h = c.height;
                ctx.clearRect(0,0,w,h);

                const total = rx + tx;
                const rxPct = total > 0 ? (rx / total) * 100 : 50;
                const txPct = total > 0 ? (tx / total) * 100 : 50;

                document.getElementById('gauge_rx_text').textContent = `${fmtB(rx)} (${rxPct.toFixed(1)}%)`;
                document.getElementById('gauge_tx_text').textContent = `${fmtB(tx)} (${txPct.toFixed(1)}%)`;
                document.getElementById('gauge_total_text').textContent = fmtB(total);

                // Draw semi-circular car speedometer gauge
                const cx = w / 2, cy = h - 15, radius = 90, lineWidth = 16;

                // Background track (semi-circle from PI to 2*PI)
                ctx.lineWidth = lineWidth;
                ctx.lineCap = 'round';

                // Background arc
                ctx.strokeStyle = 'rgba(255,255,255,0.06)';
                ctx.beginPath();
                ctx.arc(cx, cy, radius, Math.PI, 2 * Math.PI);
                ctx.stroke();

                if (total > 0) {
                    // RX arc (Cyan)
                    const rxAngle = Math.PI + (rx / total) * Math.PI;
                    ctx.strokeStyle = '#8fd3e8';
                    ctx.shadowColor = '#8fd3e8';
                    ctx.shadowBlur = 10;
                    ctx.beginPath();
                    ctx.arc(cx, cy, radius, Math.PI, rxAngle);
                    ctx.stroke();

                    // TX arc (Blue)
                    if (tx > 0) {
                        ctx.strokeStyle = '#a8c7ff';
                        ctx.shadowColor = '#a8c7ff';
                        ctx.shadowBlur = 10;
                        ctx.beginPath();
                        ctx.arc(cx, cy, radius, rxAngle, 2 * Math.PI);
                        ctx.stroke();
                    }
                    ctx.shadowBlur = 0;
                }

                // Center Needle / Value
                ctx.fillStyle = 'var(--text)';
                ctx.font = 'bold 15px sans-serif';
                ctx.textAlign = 'center';
                ctx.fillText(fmtB(total), cx, cy - 25);

                ctx.fillStyle = 'var(--text-muted)';
                ctx.font = '10px sans-serif';
                ctx.fillText('Combined Traffic', cx, cy - 10);
            }

            function filterTrafficReport(){
                renderTrafficReports(_allTrafficReports);
            }

            // Auto load on page start
            document.addEventListener("DOMContentLoaded", () => {
                loadTrafficReport();
            });
            if(document.readyState === 'complete' || document.readyState === 'interactive') {
                loadTrafficReport();
            }
            function closeCronEdit() {
                document.getElementById('cronModal').style.display = 'none';
            }
        </script>

        <!-- Web Deployer Section -->
        <section class="section" data-tab="srv">
            <div class="section-header">
                <div class="section-icon green">
                    <svg viewBox="0 0 24 24" fill="#8fddb4">
                        <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93s3.05-7.44 7-7.93v15.86zm2-15.86c1.03.52 2 1.34 2.76 2.39H17V5.08l-2.35 1.55c-1.55-1.01-3.4-1.56-5.32-1.56C7.79 5.07 5 7.86 5 11.4s2.79 6.33 6.33 6.33c1.92 0 3.77-.55 5.32-1.56l2.35 1.55v-2.05c-.76 1.05-1.73 1.87-2.76 2.39v.01z"/>
                    </svg>
                </div>
                <h2 class="section-title">Web Deployer & GitHub Repository</h2>
            </div>

            <div class="games-card" style="padding:16px;">
                <form action="/action/web_deploy" method="POST" onsubmit="runWithProgress('Deploying Dashboard', 'Pulling code from GitHub repository & restarting service...', this.action); return true;" style="display:flex;flex-direction:column;gap:12px;">
                    <div>
                        <label style="display:block;font-size:12px;color:var(--text-muted);margin-bottom:6px;font-weight:600;">GitHub Repository URL:</label>
                        <input type="text" name="repo_url" value="{{ repo_url }}" style="width:100%;padding:10px 14px;background:rgba(255,255,255,0.05);border:1px solid rgba(255,255,255,0.1);border-radius:8px;color:#fff;font-size:13px;outline:none;" required>
                    </div>
                    <button type="submit" class="action-btn restart" style="width:100%;justify-content:center;background:linear-gradient(135deg,#8fddb4,#059669);border:none;padding:12px;font-weight:700;color:#fff;cursor:pointer;border-radius:8px;display:flex;align-items:center;gap:8px;">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor">
                            <path d="M19.35 10.04C18.67 6.59 15.64 4 12 4 9.11 4 6.6 5.64 5.35 8.04 2.34 8.36 0 10.91 0 14c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5 0-2.64-2.05-4.78-4.65-4.96zM19 18H6c-2.21 0-4-1.79-4-4 0-2.05 1.53-3.76 3.56-3.97l1.07-.11.5-.95C8.08 7.14 9.94 6 12 6c2.62 0 4.88 1.86 5.39 4.43l.3 1.5 1.53.11c1.56.1 2.78 1.39 2.78 2.96 0 1.65-1.35 3-3 3zM8 13h2.55v3h2.9v-3H16l-4-4-4 4z"/>
                        </svg>
                        🚀 Deploy Now from GitHub
                    </button>
                </form>
            </div>
        </section>

        <!-- System Actions -->
        <section class="section" data-tab="srv">
            <div class="section-header">
                <div class="section-icon blue">
                    <svg viewBox="0 0 24 24" fill="#a8c7ff">
                        <path d="M19.14 12.94c.04-.31.06-.63.06-.94 0-.31-.02-.63-.06-.94l2.03-1.58c.18-.14.23-.41.12-.61l-1.92-3.32c-.12-.22-.37-.29-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54c-.04-.24-.24-.41-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96c-.22-.08-.47 0-.59.22L2.74 8.87c-.12.21-.08.47.12.61l2.03 1.58c-.04.31-.06.63-.06.94s.02.63.06.94l-2.03 1.58c-.18.14-.23.41-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32c.12-.22.07-.47-.12-.61l-2.01-1.58zM12 15.6c-1.98 0-3.6-1.62-3.6-3.6s1.62-3.6 3.6-3.6 3.6 1.62 3.6 3.6-1.62 3.6-3.6 3.6z"/>
                    </svg>
                </div>
                <h2 class="section-title">System Actions</h2>
            </div>

            <div class="actions-grid">
                <a href="/action/restart_all" class="action-btn restart">
                    <svg viewBox="0 0 24 24" fill="currentColor">
                        <path d="M17.65 6.35C16.2 4.9 14.21 4 12 4c-4.42 0-7.99 3.58-7.99 8s3.57 8 7.99 8c3.73 0 6.84-2.55 7.73-6h-2.08c-.82 2.33-3.04 4-5.65 4-3.31 0-6-2.69-6-6s2.69-6 6-6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z"/>
                    </svg>
                    Restart All
                </a>
                <a href="/action/reboot" class="action-btn reboot" onclick="return confirm('Reboot server?')">
                    <svg viewBox="0 0 24 24" fill="currentColor">
                        <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93s3.05-7.44 7-7.93v15.86zm2-15.86c1.03.52 2 1.34 2.76 2.39H17V5.08l-2.35 1.55c-1.55-1.01-3.4-1.56-5.32-1.56C7.79 5.07 5 7.86 5 11.4s2.79 6.33 6.33 6.33c1.92 0 3.77-.55 5.32-1.56l2.35 1.55v-2.05c-.76 1.05-1.73 1.87-2.76 2.39v.01z"/>
                    </svg>
                    Reboot OS
                </a>
                <a href="javascript:void(0)" class="action-btn reboot" onclick="rebootAction('router_reboot', 'Restart the router? Internet and Wi-Fi go down for about 2-3 minutes.'); return false;">
                    <svg viewBox="0 0 24 24" fill="currentColor">
                        <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93s3.05-7.44 7-7.93v15.86zm2-15.86c1.03.52 2 1.34 2.76 2.39H17V5.08l-2.35 1.55c-1.55-1.01-3.4-1.56-5.32-1.56C7.79 5.07 5 7.86 5 11.4s2.79 6.33 6.33 6.33c1.92 0 3.77-.55 5.32-1.56l2.35 1.55v-2.05c-.76 1.05-1.73 1.87-2.76 2.39v.01z"/>
                    </svg>
                    Reboot Router
                </a>
                <a href="javascript:void(0)" class="action-btn reboot" onclick="rebootAction('reboot_all', 'Restart the router, then the server 5 seconds later? Everything is down for a few minutes.'); return false;">
                    <svg viewBox="0 0 24 24" fill="currentColor">
                        <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93s3.05-7.44 7-7.93v15.86zm2-15.86c1.03.52 2 1.34 2.76 2.39H17V5.08l-2.35 1.55c-1.55-1.01-3.4-1.56-5.32-1.56C7.79 5.07 5 7.86 5 11.4s2.79 6.33 6.33 6.33c1.92 0 3.77-.55 5.32-1.56l2.35 1.55v-2.05c-.76 1.05-1.73 1.87-2.76 2.39v.01z"/>
                    </svg>
                    Reboot Router + Server
                </a>
                <a href="javascript:void(0)" id="upd_btn" data-state="{{upd.state}}" class="action-btn update{{ ' needs-reboot' if upd.state == 'reboot' else '' }}{{ ' is-running' if upd.state == 'running' else '' }}" onclick="updateClick('os'); return false;">
                    <svg viewBox="0 0 24 24" fill="currentColor">
                        <path d="M12 4V1L8 5l4 4V6c3.31 0 6 2.69 6 6 0 1.01-.25 1.97-.7 2.8l1.46 1.46C19.54 15.03 20 13.56 20 12c0-4.42-3.58-8-8-8zm0 14c-3.31 0-6-2.69-6-6 0-1.01.25-1.97.7-2.8L5.24 7.74C4.46 8.97 4 10.44 4 12c0 4.42 3.58 8 8 8v3l4-4-4-4v3z"/>
                    </svg>
                    <span id="upd_label">{{upd.label}}</span>
                </a>
                <a href="javascript:void(0)" id="phupd_btn" data-state="{{phupd.state}}" title="{{phupd.detail}}" class="action-btn pihole{{ ' is-current' if phupd.state == 'current' else '' }}{{ ' is-running' if phupd.state == 'running' else '' }}" onclick="updateClick('pihole'); return false;">
                    <svg viewBox="0 0 24 24" fill="currentColor">
                        <path d="M12 4V1L8 5l4 4V6c3.31 0 6 2.69 6 6 0 1.01-.25 1.97-.7 2.8l1.46 1.46C19.54 15.03 20 13.56 20 12c0-4.42-3.58-8-8-8zm0 14c-3.31 0-6-2.69-6-6 0-1.01.25-1.97.7-2.8L5.24 7.74C4.46 8.97 4 10.44 4 12c0 4.42 3.58 8 8 8v3l4-4-4-4v3z"/>
                    </svg>
                    <span id="phupd_label">{{phupd.label}}</span>
                </a>
                <a href="/action/rollback" class="action-btn rollback" title="Restore {{rollback_ver}}" onclick="return confirm('Roll the dashboard back to {{rollback_ver}}? The current version will be replaced.')">
                    <svg viewBox="0 0 24 24" fill="currentColor">
                        <path d="M12.5 8c-2.65 0-5.05.99-6.9 2.6L2 7v9h9l-3.62-3.62c1.39-1.16 3.16-1.88 5.12-1.88 3.54 0 6.55 2.31 7.6 5.5l2.37-.78C21.08 11.03 17.15 8 12.5 8z"/>
                    </svg>
                    Rollback
                </a>
                <a href="/logout" class="action-btn logout">
                    <svg viewBox="0 0 24 24" fill="currentColor">
                        <path d="M10.09 15.59L11.5 17l5-5-5-5-1.41 1.41L12.67 11H3v2h9.67l-2.58 2.59zM19 3H5c-1.11 0-2 .9-2 2v4h2V5h14v14H5v-4H3v4c0 1.1.89 2 2 2h14c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2z"/>
                    </svg>
                    Logout Admin
                </a>
            </div>
        </section>

        <!-- Internet outage history -->
        <section class="section" data-tab="net" id="internet_outages_section" style="margin-top:24px;">
            <div class="section-header">
                <div>
                    <div class="section-kicker">NETWORK RELIABILITY</div>
                    <h2 class="section-title">سجل انقطاعات الإنترنت</h2>
                    <p class="section-subtitle">يُسجّل تلقائياً حتى عند إغلاق الداشبورد</p>
                </div>
                <span class="status-badge {{'on' if net else 'off'}}" id="outage_live_status">{{'متصل' if net else 'غير متصل'}}</span>
            </div>
            <div class="games-card" style="overflow:hidden;">
                <div style="overflow-x:auto;">
                    <table class="sthist" style="min-width:680px;">
                        <thead><tr><th>الحالة</th><th>وقت الانقطاع</th><th>وقت الرجوع</th><th>مدة الانقطاع</th></tr></thead>
                        <tbody id="internet_outage_rows">
                        {% for outage in outages %}
                            <tr>
                                <td><span class="status-badge {{'off' if outage.ongoing else 'on'}}">{{'مستمر' if outage.ongoing else 'مكتمل'}}</span></td>
                                <td class="t">{{outage.started_at|t12}}</td>
                                <td class="t">{{outage.ended_at|t12}}</td>
                                <td class="t">{{outage.duration}}</td>
                            </tr>
                        {% else %}
                            <tr><td colspan="4" style="text-align:center;color:var(--text-muted);padding:22px;">لا توجد انقطاعات مسجلة بعد</td></tr>
                        {% endfor %}
                        </tbody>
                    </table>
                </div>
                <div style="margin-top:12px;color:var(--text-muted);font-size:12px;">الفحص يعمل في الخلفية كل 15 ثانية، والسجل محفوظ على القرص ويستمر بعد إعادة تشغيل السيرفر.</div>
            </div>
        </section>

        </main>

        <!-- Footer -->
        <footer class="footer" id="dash_footer">
            Internet: <span class="{{'' if net else 'offline'}}" id="footer_net_status">{{'Online' if net else 'Offline'}}</span> • Last Boot: {{reboot}} • {{version}}
        </footer>
    </div>

    <div id="toast" class="toast">
        <svg viewBox="0 0 24 24">
            <path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/>
        </svg>
        <span>Done</span>
    </div>

    <script>
        function showToast(msg){
            const t = document.getElementById('toast');
            t.querySelector('span').innerText = msg;
            t.classList.add('show');
            setTimeout(() => t.classList.remove('show'), 2200);
        }

        // Report the outcome of "Deploy Now from GitHub", then drop the query
        // so a manual refresh doesn't repeat the message.
        (function showDeployResult() {
            const params = new URLSearchParams(window.location.search);
            const result = params.get('deploy');
            if (!result) return;
            const steps = {git: 'pulling from GitHub', check: 'the new file has a syntax error', install: 'installing the file'};
            const messages = {
                ok: 'Deployed ' + (params.get('version') || 'latest version') + ' from GitHub. Restarting...',
                failed: 'Deploy failed while ' + (steps[params.get('step')] || 'deploying') + '. Nothing was changed.',
                rejected: 'Deploy refused: only the sars87/dashboard-v3 repository is allowed.'
            };
            window.addEventListener('load', () => {
                showToast(messages[result] || 'Deploy finished.');
                if (result === 'ok') setTimeout(() => window.location.replace('/dashboard'), 6000);
            });
            history.replaceState(null, '', '/dashboard');
        })();

        async function runAction(url, msg, btnElement){
            const btn = btnElement || event.currentTarget;
            const originalHtml = btn ? btn.innerHTML : '';
            if(btn){
                btn.style.opacity = '0.7';
                btn.style.pointerEvents = 'none';
                btn.innerHTML = `<span style="display:inline-block;width:12px;height:12px;border:2px solid currentColor;border-top-color:transparent;border-radius:50%;animation:spin 0.6s linear infinite;margin-right:4px;vertical-align:middle;"></span>` + originalHtml;
            }
            showToast(msg + '...');
            try {
                await fetch(url, {method: 'POST', headers: {'X-Requested-With': 'XMLHttpRequest'}});
                showToast(msg + ' completed!');
                refreshData();
            } catch(e) {
                showToast(msg + ' executed');
                refreshData();
            } finally {
                if(btn){
                    btn.style.opacity = '1';
                    btn.style.pointerEvents = 'auto';
                    btn.innerHTML = originalHtml;
                }
            }
        }

        function tick(){
            const d = new Date();
            const p = n => String(n).padStart(2,'0');
            const el = document.getElementById('clock');
            if(el) el.textContent = ((d.getHours() % 12) || 12)+':'+p(d.getMinutes())+':'+p(d.getSeconds())+' '+(d.getHours() < 12 ? 'AM' : 'PM');
        }
        setInterval(tick, 1000); tick();

        function updatePiHoleTimer(){
            const el = document.getElementById('pihole_timer_status');
            if(!el || !el.dataset.pauseUntil) return;
            const left = Math.max(0, Number(el.dataset.pauseUntil) - Math.floor(Date.now() / 1000));
            if(!left){
                el.textContent = 'Pi-hole should now be re-enabled.';
                delete el.dataset.pauseUntil;
                return;
            }
            const hours = Math.floor(left / 3600);
            const minutes = Math.floor((left % 3600) / 60);
            const seconds = left % 60;
            el.innerHTML = 'Blocking re-enables in <strong>' +
                (hours ? hours + ':' : '') + String(minutes).padStart(2, '0') + ':' +
                String(seconds).padStart(2, '0') + '</strong>';
        }
        setInterval(updatePiHoleTimer, 1000); updatePiHoleTimer();

        const escapeHtml = value => String(value).replace(/[&<>'"]/g, c => ({
            '&':'&amp;', '<':'&lt;', '>':'&gt;', "'":'&#39;', '"':'&quot;'
        })[c]);

        function queryActionForm(action, domain){
            const safeDomain = escapeHtml(domain);
            const label = action === 'allow' ? 'Allow' : 'Block';
            const cls = action === 'allow' ? '' : ' block';
            return '<form data-query-action action="/queries/domain/' + action + '" method="post">' +
                '<input type="hidden" name="domain" value="' + safeDomain + '">' +
                '<button class="query-action' + cls + '" type="submit">' + label + '</button></form>';
        }

        async function searchQueries(event){
            if(event) event.preventDefault();
            const form = document.getElementById('query_form');
            const params = new URLSearchParams(new FormData(form));
            try {
                const response = await fetch('/queries/search?' + params.toString(), {cache:'no-store'});
                if(!response.ok) throw new Error('Search failed');
                const data = await response.json();
                const scope = data.domain || data.client ? ', matching search' : '';
                document.getElementById('query_blocked').textContent = 'Blocked' + scope + ' (24h): ' + data.summary.blocked;
                document.getElementById('query_allowed').textContent = 'Not blocked' + scope + ' (24h): ' + data.summary.allowed;
                const rows = document.getElementById('query_rows');
                if(data.queries.length){
                    rows.innerHTML = data.queries.map(q => '<tr><td>' + escapeHtml(t12(q.time)) + '</td>' +
                        '<td class="query-domain" title="' + escapeHtml(q.domain) + '">' + escapeHtml(q.domain) + '</td>' +
                        '<td>' + escapeHtml(q.client) + '</td><td class="query-status ' +
                        (q.status === 'Blocked' ? 'blocked' : '') + '">' + escapeHtml(q.status) + '</td>' +
                        '<td><div class="query-actions">' + queryActionForm('allow', q.domain) +
                        queryActionForm('block', q.domain) + '</div></td></tr>').join('');
                } else {
                    rows.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:22px;">' +
                        (data.domain || data.client ? 'No recent queries found.' : 'Search a domain or device to see its five most recent queries.') +
                        '</td></tr>';
                }
                history.replaceState({}, '', '/dashboard?' + params.toString() + '#query_search');
            } catch(e) { showToast('Query search failed'); }
        }

        document.getElementById('query_form').addEventListener('submit', searchQueries);
        document.addEventListener('submit', async event => {
            const form = event.target.closest('form[data-query-action]');
            if(!form) return;
            event.preventDefault();
            try {
                const response = await fetch(form.action, {method:'POST', body:new URLSearchParams(new FormData(form))});
                if(!response.ok) throw new Error('Action failed');
                showToast('Pi-hole list updated');
                searchQueries();
            } catch(e) { showToast('Pi-hole action failed'); }
        });

        async function runInlineSpeedTest(){
            const btn = document.getElementById('btn_speedtest');
            const btnText = document.getElementById('speedtest_btn_text');
            const spDown = document.getElementById('sp_down');
            const spUp = document.getElementById('sp_up');
            const spMeta = document.getElementById('sp_meta');
            
            btn.disabled = true;
            btn.style.opacity = '0.6';
            btnText.innerHTML = '<span style="display:inline-block;animation:spin 1s linear infinite;margin-right:6px;">↻</span> Testing... (~30s)';
            spDown.innerHTML = '<span style="color:var(--primary-light);font-size:16px;">Testing...</span>';
            spUp.innerHTML = '<span style="color:var(--success);font-size:16px;">Testing...</span>';
            spMeta.innerHTML = '<span>Running speedtest-cli... Please wait</span><span>Measuring bandwidth</span>';

            try {
                const res = await fetch('/action/manual_speedtest', {method:'POST', headers:{'X-Requested-With':'XMLHttpRequest'}});
                if(!res.ok) throw new Error('Speed test failed');
                
                // Poll or wait for result update
                let attempts = 0;
                const pollInterval = setInterval(async () => {
                    attempts++;
                    try {
                        const r = await fetch('/api/quick-status', {cache:'no-store'});
                        if(!r.ok) throw new Error('Status request failed');
                        const status = await r.json();
                        const result = status.speedtest || {};
                        const newDown = escapeHtml(result.down || 'N/A') + ' <small style="font-size:12px;font-weight:500;">Mbps</small>';
                        const newUp = escapeHtml(result.up || 'N/A') + ' <small style="font-size:12px;font-weight:500;">Mbps</small>';
                        const newMeta = '<span>Ping ' + escapeHtml(result.ping || 'N/A') + ' ms</span><span>' + escapeHtml(t12(result.time || 'Unavailable')) + '</span>';
                        
                        if(!String(result.down || '').includes('N/A') && !String(result.down || '').includes('Testing') && attempts > 3) {
                            clearInterval(pollInterval);
                            spDown.innerHTML = newDown;
                            spUp.innerHTML = newUp;
                            spMeta.innerHTML = newMeta;
                            btn.disabled = false;
                            btn.style.opacity = '1';
                            btnText.textContent = 'Run Speed Test';
                            showToast('Speed test completed successfully!');
                        } else if(attempts > 35) { // fallback timeout (~35s)
                            clearInterval(pollInterval);
                            refreshData();
                            btn.disabled = false;
                            btn.style.opacity = '1';
                            btnText.textContent = 'Run Speed Test';
                            showToast('Speed test finished');
                        }
                    } catch(e) {}
                }, 3000);
            } catch(e) {
                btn.disabled = false;
                btn.style.opacity = '1';
                btnText.textContent = 'Run Speed Test';
                spDown.innerHTML = 'N/A';
                spUp.innerHTML = 'N/A';
                showToast('Speed test failed');
            }
        }

        // Lightweight local refresh: never reload the full dashboard. This keeps
        // the UI responsive when the WAN is down or a service is slow.
        function statusBadge(value){
            const active = ['active','Enabled','online','Online','مكتمل'].includes(String(value));
            return '<span class="status-badge ' + (active ? 'on' : 'off') + '">' + escapeHtml(value || 'unknown') + '</span>';
        }
        function updateOutageRows(outages){
            const rows = document.getElementById('internet_outage_rows');
            if(!rows) return;
            if(!outages || !outages.length){
                rows.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--text-muted);padding:22px;">لا توجد انقطاعات مسجلة بعد</td></tr>';
                return;
            }
            rows.innerHTML = outages.map(o => '<tr><td>' +
                statusBadge(o.ongoing ? 'مستمر' : 'مكتمل') + '</td><td class="t">' +
                escapeHtml(t12(o.started_at)) + '</td><td class="t">' + escapeHtml(t12(o.ended_at)) +
                '</td><td class="t">' + escapeHtml(o.duration) + '</td></tr>').join('');
        }
        function setMetric(id, value, suffix){
            const el = document.getElementById(id); if(el) el.textContent = String(value) + (suffix || '');
        }
        // The next version of the phone app, while it is being built.
        function showBuild(b){
            const box = document.getElementById('hm_build');
            if(!box) return;
            box.hidden = !b;
            if(!b) return;
            const min = b.left === 1 ? 'دقيقة' : b.left === 2 ? 'دقيقتين' : b.left + (b.left <= 10 ? ' دقايق' : ' دقيقة');
            const text = {
                building: b.slow ? 'ياخذ وقت أكثر من العادة' : 'باقي حوالي ' + min,
                checking: 'دا ينفحص', built: 'خلص البناء، ينتظر موافقتك للنشر', publishing: 'دا ينّشر',
                done: 'جاهز، حدّثه من التطبيق', failed: 'فشل البناء'
            }[b.state] || '';
            document.getElementById('hm_b_t').textContent = 'تطبيق الموبايل ' + b.version;
            document.getElementById('hm_b_p').textContent = b.pct + '%';
            document.getElementById('hm_b_d').textContent = text;
            const bar = document.getElementById('hm_b_bar');
            bar.setAttribute('aria-valuenow', b.pct);
            bar.setAttribute('aria-valuetext', b.pct + '%، ' + text);
            bar.firstElementChild.style.width = b.pct + '%';
            box.classList.toggle('bad', b.state === 'failed');
            if(b.error) document.getElementById('hm_b_d').textContent = 'النشر فشل. ما تغيّر شي بالتلفونات.';
            const go = document.getElementById('hm_b_go');
            go.hidden = !b.can_publish; go.disabled = false;
            go.onclick = async () => {
                go.disabled = true;
                try {
                    const r = await fetch('/api/v1/app/publish', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body: JSON.stringify({version: b.version, id: b.id})});
                    const d = await r.json();
                    if(d.ok) showBuild(d.app_build); else refreshData();
                } catch(e) { document.getElementById('hm_b_d').textContent = 'ما كدر يوصل للسيرفر'; go.disabled = false; }
            };
        }
        async function refreshData(){
            try {
                const r = await fetch('/api/quick-status', {cache:'no-store'});
                if(r.status === 401){ location.href = '/'; return; }
                if(!r.ok) return;
                const d = await r.json();
                showBuild(d.app_build);
                setMetric('hdr_uptime', 'up ' + (d.uptime || '—'));
                const header = document.getElementById('hdr_status');
                if(header){
                    header.innerHTML = '<div class="status-dot ' + (d.internet ? 'online' : 'offline') + '"></div><span>' + (d.internet ? 'Online' : 'Offline') + '</span>';
                }
                const footer = document.getElementById('footer_net_status');
                if(footer){ footer.textContent = d.internet ? 'Online' : 'Offline'; footer.className = d.internet ? '' : 'offline'; }
                const live = document.getElementById('outage_live_status');
                if(live){ live.textContent = d.internet ? 'متصل' : 'غير متصل'; live.className = 'status-badge ' + (d.internet ? 'on' : 'off'); }
                setMetric('perf_cpu', d.cpu, '%'); setMetric('perf_ram', d.ram, '%'); setMetric('perf_disk', d.disk, '%'); setMetric('perf_temp', d.temp, '°C');
                for(const pair of [['bar_cpu',d.cpu],['bar_ram',d.ram],['bar_disk',d.disk],['bar_temp',(Number(d.temp)||0)/80*100]]){
                    const bar = document.getElementById(pair[0]); if(bar) bar.style.width = Math.max(0, Math.min(100, Number(pair[1]) || 0)) + '%';
                }
                const sd = d.details || {};
                if(sd.load !== undefined) setMetric('sub_cpu', 'load ' + sd.load + ' · ' + sd.cores + ' cores');
                if(sd.ram_used_gb !== undefined) setMetric('sub_ram', sd.ram_used_gb + ' / ' + sd.ram_total_gb + ' GB used');
                if(sd.disk_used_gb !== undefined) setMetric('sub_disk', sd.disk_used_gb + ' / ' + sd.disk_total_gb + ' GB · ' + sd.disk_free_gb + ' GB free');
                if(d.temp !== undefined) setMetric('sub_temp', (Number(d.temp) < 70 ? 'Normal' : 'Hot') + ' · limit 80°C');
                const bt = d.battery || {};
                if(bt.status){
                    setMetric('perf_bat', bt.status);
                    setMetric('sub_bat', bt.has_battery ? (bt.percent + '% · ' + (bt.charging ? 'charging' : 'on battery')) : 'No battery · mains power');
                    const bb = document.getElementById('bar_bat'); if(bb) bb.style.width = Math.max(0, Math.min(100, Number(bt.percent) || 0)) + '%';
                }
                const services = d.services || {};
                for(const key of ['yt','ph','vpn','bot','jelly','fb','ts']){
                    const el = document.getElementById('st_' + key);
                    if(el && services[key] !== undefined){
                        const val = String(services[key]);
                        el.textContent = key === 'jelly' ? 'Jelly: ' + val : key === 'fb' ? 'FTP: ' + val : val;
                        el.className = 'status-badge ' + (['active','Enabled'].includes(val) ? 'on' : 'off');
                    }
                }
                const sp = d.speedtest || {};
                setMetric('sp_down', sp.down || 'N/A'); setMetric('sp_up', sp.up || 'N/A');
                updateOutageRows(d.outages || []);
            } catch(e) { /* dashboard remains usable while the server is busy */ }
        }
        setInterval(refreshData, 10000);
        refreshData();

        // Live bandwidth meter: poll /net, compute byte deltas -> throughput
        let _lastNet = null;
        const _rxH = [], _txH = [], _NPTS = 60;
        function fmtRate(bps){
            const b = bps * 8;                       // bytes/s -> bits/s (Mbps style, matches speed test)
            if (b >= 1e9) return (b/1e9).toFixed(2) + ' Gb/s';
            if (b >= 1e6) return (b/1e6).toFixed(1) + ' Mb/s';
            if (b >= 1e3) return (b/1e3).toFixed(0) + ' Kb/s';
            return Math.round(b) + ' b/s';
        }
        function drawSpark(id, data, color){
            const c = document.getElementById(id); if(!c) return;
            const ctx = c.getContext('2d'), w = c.width, h = c.height;
            ctx.clearRect(0,0,w,h);
            if(data.length < 2) return;
            const max = Math.max.apply(null, data.concat([1]));
            const X = i => i/(_NPTS-1)*w;
            const Y = v => h - (v/max)*(h-4) - 2;
            ctx.beginPath();
            data.forEach((v,i)=>{ i ? ctx.lineTo(X(i),Y(v)) : ctx.moveTo(X(i),Y(v)); });
            ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.lineJoin = 'round'; ctx.stroke();
            ctx.lineTo(X(data.length-1), h); ctx.lineTo(X(0), h); ctx.closePath();
            ctx.fillStyle = color + '22'; ctx.fill();
        }
        async function pollNet(){
            try{
                const r = await fetch('/net', {cache:'no-store'}); if(!r.ok) return;
                const d = await r.json();
                if(_lastNet){
                    const dt = d.t - _lastNet.t;
                    if(dt > 0){
                        let rx = Math.max(0, (d.rx - _lastNet.rx)/dt);
                        let tx = Math.max(0, (d.tx - _lastNet.tx)/dt);
                        document.getElementById('bw_down').textContent = fmtRate(rx);
                        document.getElementById('bw_up').textContent = fmtRate(tx);
                        // Instant client-side quota accumulation update
                        if (!window._cumRx) window._cumRx = {{ net_quota.raw_rx if net_quota.raw_rx is defined else 0 }};
                        if (!window._cumTx) window._cumTx = {{ net_quota.raw_tx if net_quota.raw_tx is defined else 0 }};
                        window._cumRx += rx * dt;
                        window._cumTx += tx * dt;
                        const fmtB = b => {
                            if (b < 1024) return b.toFixed(0) + ' B';
                            if (b < 1024*1024) return (b/1024).toFixed(2) + ' KB';
                            if (b < 1024*1024*1024) return (b/(1024*1024)).toFixed(2) + ' MB';
                            return (b/(1024*1024*1024)).toFixed(2) + ' GB';
                        };
                        document.getElementById('quota_rx').textContent = fmtB(window._cumRx);
                        document.getElementById('quota_tx').textContent = fmtB(window._cumTx);
                        document.getElementById('quota_total').textContent = fmtB(window._cumRx + window._cumTx);
                        if(d.tailscale){
                            const tsRx = document.getElementById('ts_rx');
                            const tsTx = document.getElementById('ts_tx');
                            const tsComb = document.getElementById('ts_combined');
                            if(tsRx) tsRx.textContent = d.tailscale.rx;
                            if(tsTx) tsTx.textContent = d.tailscale.tx;
                            if(tsComb) tsComb.textContent = d.tailscale.combined;
                        }
                        const ifel = document.getElementById('bw_iface'); if(ifel) ifel.textContent = d.iface;
                        _rxH.push(rx); _txH.push(tx);
                        if(_rxH.length > _NPTS) _rxH.shift();
                        if(_txH.length > _NPTS) _txH.shift();
                        drawSpark('bw_down_spark', _rxH, '#7fb0ff');
                        drawSpark('bw_up_spark', _txH, '#8fddb4');
                    }
                }
                _lastNet = d;
            }catch(e){}
        }
        setInterval(pollNet, 1500); pollNet();

        // ---- Sound level charts ----
        const SND_MIN = -80, SND_MAX = 0;
        let _sndLive = [], _sndDay = [], _sndThr = -35, _sndDayHover = null;
        function sndCanvas(id){
            const c = document.getElementById(id); if(!c) return null;
            const r = window.devicePixelRatio || 1, w = c.clientWidth, h = c.clientHeight;
            if(c.width !== Math.round(w*r) || c.height !== Math.round(h*r)){ c.width = Math.round(w*r); c.height = Math.round(h*r); }
            const ctx = c.getContext('2d'); ctx.setTransform(r,0,0,r,0,0); ctx.clearRect(0,0,w,h);
            return {ctx, w, h};
        }
        function sndAxes(g, padL, padB, x0, x1, xLabel){
            const {ctx, w, h} = g, Y = v => (h-padB) - (Math.min(SND_MAX, Math.max(SND_MIN, v)) - SND_MIN)/(SND_MAX-SND_MIN)*(h-padB-6);
            ctx.font = '11px system-ui, sans-serif'; ctx.fillStyle = getComputedStyle(document.body).getPropertyValue('--text-muted') || '#888';
            ctx.strokeStyle = 'rgba(128,128,128,0.18)'; ctx.lineWidth = 1;
            [-60,-40,-20].forEach(v => { ctx.beginPath(); ctx.moveTo(padL, Y(v)); ctx.lineTo(w, Y(v)); ctx.stroke(); ctx.fillText(v + ' dB', 0, Y(v)+4); });
            ctx.strokeStyle = '#ff9a9a'; ctx.lineWidth = 1.5; ctx.setLineDash([5,4]);
            ctx.beginPath(); ctx.moveTo(padL, Y(_sndThr)); ctx.lineTo(w, Y(_sndThr)); ctx.stroke(); ctx.setLineDash([]);
            return Y;
        }
        function sndLine(ctx, pts, X, Y, color, width, fill){
            if(pts.length < 2) return;
            ctx.beginPath(); let started = false, prevT = null;
            pts.forEach(p => {
                const gap = prevT !== null && p[0] - prevT > p.gap;
                (!started || gap) ? ctx.moveTo(X(p[0]), Y(p[1])) : ctx.lineTo(X(p[0]), Y(p[1]));
                started = true; prevT = p[0];
            });
            ctx.strokeStyle = color; ctx.lineWidth = width; ctx.lineJoin = 'round'; ctx.stroke();
        }
        function drawSndLive(){
            const g = sndCanvas('snd_live'); if(!g) return;
            const padL = 44, padB = 4, now = Date.now()/1000, x0 = now - 120;
            const Y = sndAxes(g, padL, padB);
            const X = t => padL + (t - x0)/120*(g.w - padL);
            const pts = _sndLive.filter(p => p[0] >= x0).map(p => Object.assign([p[0], p[1]], {gap: 5}));
            sndLine(g.ctx, pts, X, Y, '#a8c7ff', 2);
        }
        function drawSndDay(){
            const g = sndCanvas('snd_day'); if(!g) return;
            const padL = 44, padB = 18, now = Date.now()/1000, x0 = now - 86400;
            const Y = sndAxes(g, padL, padB);
            const X = t => padL + (t - x0)/86400*(g.w - padL);
            const ctx = g.ctx;
            for(let k = Math.ceil(x0/10800)*10800; k <= now; k += 10800){
                const d = new Date(k*1000), lbl = ((d.getHours() % 12) || 12) + (d.getHours() < 12 ? ' AM' : ' PM');
                ctx.fillText(lbl, Math.min(g.w-30, X(k)-15), g.h-3);
            }
            const pts = _sndDay.filter(p => p[0] >= x0);
            sndLine(ctx, pts.map(p => Object.assign([p[0]+30, p[2]], {gap: 180})), X, Y, '#a8c7ff', 1.5);
            sndLine(ctx, pts.map(p => Object.assign([p[0]+30, p[1]], {gap: 180})), X, Y, '#ffb07a', 1.5);
            if(_sndDayHover){
                const hx = X(_sndDayHover[0]+30);
                ctx.strokeStyle = 'rgba(128,128,128,0.6)'; ctx.lineWidth = 1;
                ctx.beginPath(); ctx.moveTo(hx, 0); ctx.lineTo(hx, g.h-padB); ctx.stroke();
            }
        }
        function sndApply(d){
            if(d.settings) _sndThr = typeof d.threshold_now === 'number' ? d.threshold_now : d.settings.threshold;
            document.getElementById('snd_thr').textContent = _sndThr + ' dB' + (d.night_now ? ' (night)' : '');
            const st = document.getElementById('snd_state'), now = document.getElementById('snd_now'), vs = document.getElementById('snd_vs');
            if(d.settings && !d.settings.enabled){ st.textContent = '(alerts off)'; now.textContent = 'Off'; vs.textContent = ''; return; }
            if(!d.running){ st.textContent = d.error ? '(microphone error: ' + d.error + ')' : '(starting microphone…)'; return; }
            st.textContent = '(microphone on)';
            if(typeof d.level === 'number'){
                const over = d.level >= _sndThr;
                now.textContent = d.level.toFixed(0) + ' dB';
                now.style.color = over ? '#ff9a9a' : '#8fddb4';
                vs.textContent = over ? 'Above the threshold' : 'Below the threshold';
                vs.style.color = now.style.color;
            }
            if(Array.isArray(d.live)){
                const last = _sndLive.length ? _sndLive[_sndLive.length-1][0] : 0;
                d.live.forEach(p => { if(p[0] > last) _sndLive.push(p); });
                _sndLive = _sndLive.slice(-150);
            }
        }
        async function pollSound(full){
            if(document.hidden) return;
            try{
                const r = await fetch('/api/sound' + (full ? '' : '?live=1'), {cache:'no-store', credentials:'same-origin'});
                if(!r.ok) return;
                const d = await r.json();
                sndApply(d);
                if(full && Array.isArray(d.minutes)){ _sndDay = d.minutes; drawSndDay(); }
                drawSndLive();
            }catch(e){}
        }
        (function(){
            const c = document.getElementById('snd_day'); if(!c) return;
            c.addEventListener('mousemove', ev => {
                const rect = c.getBoundingClientRect(), padL = 44;
                const t = Date.now()/1000 - 86400 + (ev.clientX - rect.left - padL)/(rect.width - padL)*86400;
                let best = null; _sndDay.forEach(p => { if(!best || Math.abs(p[0]+30-t) < Math.abs(best[0]+30-t)) best = p; });
                if(!best || Math.abs(best[0]+30-t) > 600){ _sndDayHover = null; document.getElementById('snd_day_hover').textContent = ''; drawSndDay(); return; }
                _sndDayHover = best;
                const d = new Date(best[0]*1000);
                document.getElementById('snd_day_hover').textContent = t12d(d) + '  loudest ' + best[1] + ' dB · average ' + best[2] + ' dB';
                drawSndDay();
            });
            c.addEventListener('mouseleave', () => { _sndDayHover = null; document.getElementById('snd_day_hover').textContent = ''; drawSndDay(); });
            window.addEventListener('resize', () => { drawSndLive(); drawSndDay(); });
        })();
        const VC = {man:['Father','man voice','#a8c7ff'], woman:['Mother','woman voice','#ec4899'], child:['Children','son or daughter','#ffb07a'], other:['Other sounds','not a voice','#94a3b8']};
        async function pollVoices(){
            if(document.hidden) return;
            try{
                const r = await fetch('/api/voices', {cache:'no-store', credentials:'same-origin'}); if(!r.ok) return;
                const d = await r.json(); if(!d.ok) return;
                document.getElementById('vc_tiles').innerHTML = Object.keys(VC).map(g =>
                    '<div style="border:1px solid var(--border);border-radius:12px;padding:10px 12px;border-top:3px solid '+VC[g][2]+';">'
                    + '<div style="font-size:12px;color:var(--text-muted);">'+VC[g][0]+' <span style="opacity:.7">('+VC[g][1]+')</span></div>'
                    + '<div style="font-size:26px;font-weight:800;font-variant-numeric:tabular-nums;">'+(d.today[g]||0)+'</div>'
                    + '<div style="font-size:11px;color:var(--text-muted);">times today</div></div>').join('');
                const snd = Object.entries(d.sounds || {}).sort((a,b) => b[1]-a[1]);
                document.getElementById('vc_sounds').innerHTML = snd.length ? 'Other sounds today: ' + snd.map(x => '<b>'+x[0]+'</b> '+x[1]).join(' · ')
                    + (d.ai ? '' : ' <span style="opacity:.7">(sound naming model not installed)</span>') : '';
                const days = d.days.slice(-7);
                document.getElementById('vc_week').innerHTML = '<table style="border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums;"><tr><th style="text-align:left;padding:3px 6px;color:var(--text-muted);font-weight:600;">Last 7 days</th>'
                    + days.map(x => '<th style="padding:3px 6px;color:var(--text-muted);font-weight:600;">'+new Date(x.day+'T00:00').toLocaleDateString('ar-IQ-u-nu-latn',{weekday:'short',day:'numeric'})+'</th>').join('') + '</tr>'
                    + Object.keys(VC).map(g => '<tr><td style="padding:3px 6px;"><span style="display:inline-block;width:8px;height:8px;border-radius:4px;background:'+VC[g][2]+';margin-right:6px;"></span>'+VC[g][0]+'</td>'
                        + days.map(x => '<td style="text-align:center;padding:3px 6px;">'+(x.counts[g]||0)+'</td>').join('') + '</tr>').join('') + '</table>';
                const ev = d.events || [];
                document.getElementById('vc_list').innerHTML = ev.length ? ev.map(e => {
                    const t = new Date(e.t*1000), hh = t12d(t);
                    const v = VC[e.group] || VC.other;
                    const name = e.group === 'other' && e.label ? e.label : v[0];
                    return '<div style="display:flex;gap:10px;align-items:center;padding:5px 0;border-bottom:1px solid var(--border);font-variant-numeric:tabular-nums;">'
                        + '<span style="width:64px;color:var(--text-muted);">'+hh+'</span>'
                        + '<span style="width:150px;font-weight:700;color:'+v[2]+';">'+name+'</span>'
                        + '<span>'+e.db+' dB · '+e.secs+' s'+(e.pitch ? ' · '+e.pitch+' Hz' : '')+'</span>'
                        + (e.clip ? '<button title="Play the real sound" style="margin-left:auto;cursor:pointer;border:1px solid var(--border);background:transparent;color:var(--text);border-radius:8px;padding:1px 9px;" onclick="playClip('+e.clip+')">&#9654;</button>' : '')
                        + '</div>';
                }).join('') : '<div style="color:var(--text-muted);">Nothing above the threshold yet today.</div>';
            }catch(e){}
        }
        function playClip(id){ try{ new Audio('/api/v1/sound/clip/'+id).play().catch(function(){}); }catch(e){} }
        setInterval(pollVoices, 30000); pollVoices();
        function pwTime(ts){
            const t = new Date(ts*1000), now = new Date();
            const hm = t.toLocaleTimeString('en-US', {hour:'numeric', minute:'2-digit'});
            if (t.toDateString() === now.toDateString()) return hm;
            const y = new Date(now); y.setDate(now.getDate()-1);
            return (t.toDateString() === y.toDateString() ? 'yesterday ' : t.toLocaleDateString('ar-IQ-u-nu-latn',{day:'numeric',month:'short'}) + ' ') + hm;
        }
        function pwApply(d){
            if(!d || !d.ok) return;
            document.getElementById('pw_src').textContent = d.label;
            document.getElementById('pw_icon').innerHTML = d.source === 'national' ? '&#127970;' : '&#9981;';
            let since = 'Since ' + pwTime(d.changed_at);
            if (d.ac === false) since += ' · laptop on battery' + (d.battery != null ? ' (' + d.battery + '%)' : '');
            if (d.suspect) since += ' · running for more than 5 hours, is it still the generator?';
            document.getElementById('pw_since').textContent = since;
            ['national','generator'].forEach(k => {
                const b = document.getElementById('pw_b_'+k);
                b.style.background = d.source === k ? (k === 'national' ? '#a8c7ff' : '#ffb07a') : 'transparent';
                b.style.color = d.source === k ? '#10203f' : '';
            });
        }
        async function pollPower(){
            if(document.hidden) return;
            try{ const r = await fetch('/api/power', {cache:'no-store', credentials:'same-origin'}); if(r.ok) pwApply(await r.json()); }catch(e){}
        }
        function pwDur(s){ const m = Math.round(s/60), h = Math.floor(m/60); return (h ? h + ' h ' : '') + (m % 60 || !h ? (m % 60) + ' min' : ''); }
        async function pollPowerReport(){
            if(document.hidden) return;
            try{
                const r = await fetch('/api/power/report', {cache:'no-store', credentials:'same-origin'}); if(!r.ok) return;
                const d = await r.json(); if(!d.ok) return;
                document.getElementById('pw_totals').innerHTML = [['Today','today'],['Last 7 days','week'],['This month','month']].map(x => {
                    const t = d[x[1]];
                    return '<div style="border:1px solid var(--border);border-radius:12px;padding:10px 12px;font-variant-numeric:tabular-nums;"><div style="font-size:12px;color:var(--text-muted);">'+x[0]+'</div>'
                        + '<div style="font-size:13px;margin-top:4px;">National grid <b>'+pwDur(t.national)+'</b></div>'
                        + '<div style="font-size:13px;">Generator <b>'+pwDur(t.generator)+'</b></div></div>'; }).join('');
                document.getElementById('pw_days').innerHTML = d.days.slice(-7).reverse().map(x => {
                    const name = new Date(x.day+'T00:00').toLocaleDateString('ar-IQ-u-nu-latn',{weekday:'short',day:'numeric',month:'numeric'});
                    const bars = x.parts.map(p => '<span title="'+(p.source==='national'?'National grid':'Generator')+' '+pwDur(p.to-p.from)+'" style="position:absolute;top:0;bottom:0;left:'+(p.from/864)+'%;width:'+((p.to-p.from)/864)+'%;background:'+(p.source==='national'?'#a8c7ff':'#ffb07a')+';"></span>').join('');
                    return '<div style="display:flex;align-items:center;gap:10px;font-size:12px;padding:3px 0;font-variant-numeric:tabular-nums;"><span style="width:78px;color:var(--text-muted);">'+name+'</span>'
                        + '<span style="position:relative;flex:1;height:16px;border-radius:5px;overflow:hidden;background:rgba(128,128,128,0.15);">'+bars+'</span>'
                        + '<span style="width:150px;text-align:right;">Generator <b>'+pwDur(x.generator)+'</b></span></div>';
                }).join('') + '<div style="display:flex;gap:10px;font-size:11px;color:var(--text-muted);"><span style="width:78px;"></span><span style="flex:1;display:flex;justify-content:space-between;direction:ltr;"><span>12 AM</span><span>6 AM</span><span>12 PM</span><span>6 PM</span><span>12 AM</span></span><span style="width:150px;"></span></div>';
            }catch(e){}
        }
        setInterval(pollPowerReport, 60000); pollPowerReport();
        async function setPower(src){
            try{
                const r = await fetch('/api/power', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body: JSON.stringify({source: src})});
                if(r.ok){ pwApply(await r.json()); pollPowerReport(); }
            }catch(e){}
        }
        setInterval(pollPower, 5000); pollPower();
        // Generator balance
        let _gb = null, _gbDirty = false;
        const GB_STATUS = {done: 'Entered', off: 'No generator', pending: 'Waiting for the balance', now: 'Cut period now', upcoming: 'Next'};
        function gbFmt(x){ return x == null ? '—' : Number(x).toLocaleString('en-US', {maximumFractionDigits: 3}); }
        function gbNum(s){ return Number(String(s).replace(/[٠-٩]/g, c => c.charCodeAt(0) - 0x660).replace(/[٬,]/g, '').replace(/٫/g, '.').trim()); }
        function gbDay(day, opts){ return new Date(day + 'T00:00').toLocaleDateString('ar-IQ-u-nu-latn', opts || {weekday: 'short', day: 'numeric', month: 'numeric'}); }
        function gbPeriod(r){ return gbDay(r.day) + ' · ' + t12(r.from) + '–' + t12(r.to); }
        function gbMsg(t, err){ const m = document.getElementById('gb_msg'); m.textContent = t || ''; m.style.color = err ? '#ff9a9a' : 'var(--text-muted)'; }
        function gbCall(path, body){
            const opts = body ? {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)} : {cache: 'no-store', credentials: 'same-origin'};
            return fetch('/api/genbal' + path, opts).then(r => r.json()).then(j => { if (j.ok) { _gb = j; gbDraw(); } return j; });
        }
        function gbTile(label, value, sub){ return '<div style="border:1px solid var(--border);border-radius:12px;padding:10px 12px;font-variant-numeric:tabular-nums;"><div style="font-size:12px;color:var(--text-muted);">' + label + '</div><div style="font-size:18px;font-weight:800;margin-top:2px;">' + value + '</div><div style="font-size:12px;color:var(--text-muted);">' + (sub || '') + '</div></div>'; }
        function gbDraw(){
            const j = _gb; if (!j) return;
            document.getElementById('gb_setup').style.display = j.configured ? 'none' : '';
            document.getElementById('gb_main').style.display = j.configured ? '' : 'none';
            if (!j.configured) { document.getElementById('gb_bal').textContent = 'Not set up'; document.getElementById('gb_sub').textContent = ''; return; }
            const gbBal = document.getElementById('gb_bal');
            gbBal.textContent = gbFmt(j.balance);
            gbBal.style.color = j.low ? '#ff9a9a' : '';
            document.getElementById('gb_sub').textContent = [gbFmt(j.balance_kwh) + ' kWh', j.days_left != null ? (j.low ? '⚠ running low: about ' : 'enough for about ') + Math.floor(j.days_left) + ' days at ' + gbFmt(Math.round(j.avg_day)) + ' a day' : ''].filter(Boolean).join(' · ');
            const n = j.pending.length;
            document.getElementById('gb_pending').innerHTML = n ? '<b>' + (n === 1 ? '1 period is' : n + ' periods are') + ' waiting for the balance:</b> ' + j.pending.slice(0, 3).map(r => rtEsc(gbPeriod(r))).join(', ') + (n > 3 ? '…' : '') : '';
            const sel = document.getElementById('gb_key'), keep = sel.value;
            const opts = j.rows.filter(r => r.status !== 'upcoming').slice(0, 30);
            sel.innerHTML = opts.map(r => '<option value="' + rtEsc(r.key) + '">' + rtEsc(gbPeriod(r)) + ' — ' + GB_STATUS[r.status] + '</option>').join('');
            sel.value = keep && opts.some(r => r.key === keep) ? keep : ((j.pending[0] || j.current || opts[0] || {}).key || '');
            if (!_gbDirty) gbPick();
            const t = j.today, m = j.month;
            document.getElementById('gb_tiles').innerHTML = gbTile('Spent today', gbFmt(t.spent), gbFmt(t.kwh) + ' kWh')
                + gbTile('Spent this month', gbFmt(m.spent), gbFmt(m.kwh) + ' kWh · ' + gbFmt(Math.round(m.avg_day)) + ' a day')
                + gbTile('Added this month', gbFmt(m.added), '')
                + gbTile('Average a day', gbFmt(Math.round(j.avg_day)), 'last 14 full days');
            const max = Math.max(1, ...j.days.map(d => d.spent));
            document.getElementById('gb_days').innerHTML = j.days.slice().reverse().map(d => '<div style="display:flex;align-items:center;gap:10px;font-size:12px;padding:2px 0;font-variant-numeric:tabular-nums;">'
                + '<span style="width:86px;color:var(--text-muted);">' + gbDay(d.day) + '</span>'
                + '<span style="position:relative;flex:1;height:12px;border-radius:4px;overflow:hidden;background:rgba(128,128,128,0.15);"><span style="position:absolute;top:0;bottom:0;left:0;width:' + (d.spent / max * 100) + '%;background:#ffb07a;"></span></span>'
                + '<span style="width:150px;text-align:right;"><b>' + gbFmt(d.spent) + '</b> · ' + gbFmt(d.kwh) + ' kWh' + (d.pending ? ' · <span title="A period is waiting for the balance">&#9203;</span>' : '') + '</span></div>').join('');
            document.getElementById('gb_months').innerHTML = '<tr><th>Month</th><th class="n">Spent</th><th class="n">kWh</th><th class="n">Average a day</th><th class="n">Added</th><th class="n">Days</th></tr>'
                + j.months.slice().reverse().map(x => '<tr><td>' + gbDay(x.month + '-01', {month: 'long', year: 'numeric'}) + '</td><td class="n"><b>' + gbFmt(x.spent) + '</b></td><td class="n">' + gbFmt(x.kwh) + '</td><td class="n">' + gbFmt(Math.round(x.avg_day)) + '</td><td class="n">' + gbFmt(x.added) + '</td><td class="n">' + x.days + '</td></tr>').join('');
            document.getElementById('gb_rows').innerHTML = '<tr><th>Period</th><th class="n">Start</th><th class="n">End</th><th class="n">Spent</th><th class="n">kWh</th><th class="n">Added</th><th>Status</th><th>Note</th><th></th></tr>'
                + j.rows.map(r => '<tr><td>' + rtEsc(gbPeriod(r)) + '</td><td class="n">' + gbFmt(r.start) + '</td><td class="n">' + gbFmt(r.end) + '</td><td class="n"><b>' + gbFmt(r.spent) + '</b></td><td class="n">' + (r.spent == null ? '—' : gbFmt(Math.round(r.spent / j.price * 100) / 100)) + '</td><td class="n">' + (r.added ? gbFmt(r.added) : '') + '</td><td>' + GB_STATUS[r.status] + (r.how === 'auto' ? ' (by itself)' : '') + (r.covers ? ' · includes ' + r.covers + ' earlier' : '') + (r.use ? '<br><small' + (r.use.high ? ' style="color:var(--danger,#ff9a9a);font-weight:700"' : '') + '>' + r.use.per_hour + ' kWh an hour' + (r.use.high ? ' · more than usual (' + r.use.usual + ')' : '') + '</small>' : '') + '</td><td>' + rtEsc(r.note) + '</td><td>' + (r.status === 'upcoming' ? '' : '<button type="button" class="gb-btn" style="padding:4px 10px;" data-k="' + rtEsc(r.key) + '" onclick="gbEdit(this.dataset.k)">Edit</button>') + '</td></tr>').join('');
            const ae = document.activeElement;
            if (!ae || !ae.id || !['gb_open', 'gb_day', 'gb_price', 'gb_slots', 'gb_low'].includes(ae.id)) {
                document.getElementById('gb_open').value = j.opening;
                document.getElementById('gb_day').value = j.start_day;
                document.getElementById('gb_price').value = j.price;
                document.getElementById('gb_slots').value = j.slots.map(s => s.from + '-' + s.to).join(', ');
                document.getElementById('gb_low').value = j.low_days;
            }
        }
        function gbRow(){ return ((_gb && _gb.rows) || []).find(x => x.key === document.getElementById('gb_key').value); }
        function gbPick(){
            const r = gbRow();
            document.getElementById('gb_start').textContent = r ? 'Balance before this period: ' + gbFmt(r.start - r.added) + (r.covers ? ' · also covers ' + r.covers + ' earlier period(s) with no reading' : '') : '';
            document.getElementById('gb_end').value = r && r.status === 'done' ? r.end : '';
            document.getElementById('gb_added').value = r && r.added ? r.added : '';
            document.getElementById('gb_note').value = r ? (r.note || '') : '';
            gbLive();
        }
        function gbLive(){
            const r = gbRow(), out = document.getElementById('gb_live');
            const endS = document.getElementById('gb_end').value, addS = document.getElementById('gb_added').value;
            if (!r || !endS.trim()) { out.textContent = ''; return; }
            const end = gbNum(endS), add = addS.trim() ? gbNum(addS) : 0;
            if (isNaN(end) || isNaN(add)) { out.innerHTML = '<span style="color:#ff9a9a;">Numbers only.</span>'; return; }
            const spent = r.start - r.added + add - end;
            out.innerHTML = spent < -0.0005 ? '<span style="color:#ff9a9a;">Higher than the balance before this period. If you topped up, enter it in Added balance.</span>'
                : 'Spent in this period: <b>' + gbFmt(Math.round(spent * 1000) / 1000) + '</b> · ' + gbFmt(Math.round(spent / _gb.price * 100) / 100) + ' kWh';
        }
        function gbEdit(key){ document.getElementById('gb_key').value = key; _gbDirty = false; gbPick(); document.getElementById('gb_end').focus(); }
        async function gbSave(off){
            const key = document.getElementById('gb_key').value; if (!key) return;
            const body = {key: key, added: document.getElementById('gb_added').value, note: document.getElementById('gb_note').value};
            if (off) body.off = true;
            else {
                body.end = document.getElementById('gb_end').value;
                if (!body.end.trim()) { gbMsg('Enter the current balance.', true); document.getElementById('gb_end').focus(); return; }
            }
            const j = await gbCall('/enter', body).catch(() => ({ok: false, error: 'Could not reach the server.'}));
            if (j.ok) { _gbDirty = false; gbPick(); }
            gbMsg(j.ok ? (off ? 'Saved as no generator.' : 'Balance saved.') : j.error, !j.ok);
        }
        async function gbTopup(){
            const el = document.getElementById('gb_topup');
            if (!el.value.trim()) { gbMsg('Enter the amount you added.', true); el.focus(); return; }
            const j = await gbCall('/topup', {amount: el.value}).catch(() => ({ok: false, error: 'Could not reach the server.'}));
            if (j.ok) el.value = '';
            gbMsg(j.ok ? 'Balance added. New balance: ' + gbFmt(j.balance) : j.error, !j.ok);
        }
        async function gbSettings(){
            const slots = document.getElementById('gb_slots').value.split(',').map(s => s.trim()).filter(Boolean).map(s => { const p = s.split(/ *[-–] */); return {from: p[0] || '', to: p[1] || ''}; });
            const j = await gbCall('/settings', {opening: document.getElementById('gb_open').value, start_day: document.getElementById('gb_day').value,
                price: document.getElementById('gb_price').value, slots: slots, low_days: document.getElementById('gb_low').value}).catch(() => ({ok: false, error: 'Could not reach the server.'}));
            gbMsg(j.ok ? 'Settings saved.' : j.error, !j.ok);
        }
        async function gbStart(){
            const j = await gbCall('/settings', {opening: document.getElementById('gb_open0').value}).catch(() => ({ok: false, error: 'Could not reach the server.'}));
            if (!j.ok) alert(j.error);
        }
        gbCall('').catch(() => { document.getElementById('gb_bal').textContent = 'Could not load'; });
        setInterval(() => { if (!document.hidden) gbCall('').catch(() => {}); }, 60000);
        let docDiag = null;
        function docApply(d){
            if(!d.ok) return;
            const l = d.last, c = l ? l.checks : null;
            docDiag = l ? l.id : null;
            document.getElementById('doc_title').textContent = l ? l.title : 'Not checked yet';
            document.getElementById('doc_advice').textContent = l ? [l.advice, 'Checked ' + new Date(l.t*1000).toLocaleString('ar-IQ-u-nu-latn',{day:'numeric',month:'short',hour:'numeric',minute:'2-digit',hour12:true})].filter(Boolean).join(' · ') : '';
            document.getElementById('doc_card').style.setProperty('--bar-color', !l || l.code === 'ok' ? '#8fddb4' : (c.internet ? '#ffb07a' : '#ff9a9a'));
            document.getElementById('doc_restart').style.display = l && l.can_restart ? '' : 'none';
            document.getElementById('doc_checks').innerHTML = !c ? '' : [['Router', c.router], ['Fiber', c.fiber ? c.fiber.online : null], ['Sign-in to provider', c.wan ? c.wan.status === 'Connected' : null], ['Internet', c.internet], ['DNS', c.dns && c.dns_local]]
                .map(x => '<span>' + (x[1] == null ? '&#8212;' : x[1] ? '&#9989;' : '&#10060;') + ' ' + x[0] + '</span>').join('')
                + (c.line && c.line.ms != null ? '<span>Response <b>' + c.line.ms + ' ms</b>, lost <b>' + c.line.loss + '%</b></span>' : '');
            document.getElementById('doc_outages').textContent = 'Last 30 days: ' + d.month.count + ' outages, ' + pwDur(d.month.secs) + ' in total';
        }
        async function pollDoctor(){
            if(document.hidden) return;
            try{ const r = await fetch('/api/doctor', {cache:'no-store', credentials:'same-origin'}); if(r.ok) docApply(await r.json()); }catch(e){}
        }
        async function docCheck(){
            const b = document.getElementById('doc_check'); b.disabled = true; b.textContent = 'Checking…';
            try{ const r = await fetch('/api/doctor', {method:'POST', credentials:'same-origin'}); if(r.ok) docApply(await r.json()); }catch(e){}
            b.disabled = false; b.textContent = 'Check now';
        }
        async function docRestart(){
            if(!confirm('Restart the router? The internet stops for about 2-3 minutes.')) return;
            try{
                const r = await fetch('/api/doctor/restart-router', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body: JSON.stringify({diag: docDiag})});
                const d = await r.json(); alert(d.message || d.error); pollDoctor();
            }catch(e){ alert('The server did not answer.'); }
        }
        setInterval(pollDoctor, 30000); pollDoctor();
        setInterval(() => pollSound(false), 1000);
        setInterval(() => pollSound(true), 30000);
        pollSound(true);
    </script>

    <!-- Loading Progress Overlay -->
    <div id="loadingOverlay" style="display:none; position:fixed; inset:0; background:rgba(6,10,19,0.9); backdrop-filter:blur(16px); z-index:99999; align-items:center; justify-content:center; flex-direction:column; padding:24px;">
        <div style="background:var(--bg-secondary); border:1px solid var(--border); border-radius:24px; padding:36px; width:100%; max-width:440px; box-shadow:0 30px 70px rgba(0,0,0,0.8); text-align:center;">
            <div style="width:50px; height:50px; border-radius:50%; background:rgba(79,140,255,0.15); display:flex; align-items:center; justify-content:center; margin:0 auto 16px auto; color:var(--primary);">
                <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M12 2v4m0 12v4M4.93 4.93l2.83 2.83m8.48 8.48l2.83 2.83M2 12h4m12 0h4M4.93 19.07l2.83-2.83m8.48-8.48l2.83-2.83"/></svg>
            </div>
            <h3 id="loaderTitle" style="font-size:18px; font-weight:700; color:var(--text); margin-bottom:8px;">Processing Operation...</h3>
            <p id="loaderDesc" style="font-size:13px; color:var(--text-secondary); margin-bottom:20px;">Please wait while the server executes the requested action.</p>
            <div style="width:100%; height:8px; background:rgba(255,255,255,0.06); border-radius:99px; overflow:hidden; margin-bottom:12px;">
                <div id="loaderFill" style="width:0%; height:100%; background:linear-gradient(90deg, var(--primary), var(--cyan)); border-radius:99px; transition:width 0.4s ease; box-shadow:0 0 15px var(--primary-glow);"></div>
            </div>
            <div id="loaderStatus" style="font-size:12px; color:var(--cyan); font-family:monospace;">Initializing (0%)...</div>
        </div>
    </div>

    <script>
        const UPDATE_BUTTONS = {
            os: {btn: 'upd_btn', label: 'upd_label', action: '/action/update_system',
                 running: 'Updating...', current: 'System looks up to date. Check for updates anyway?'},
            pihole: {btn: 'phupd_btn', label: 'phupd_label', action: '/action/pihole_update',
                     running: 'Updating Pi-hole...', current: 'Pi-hole is up to date. Run the updater anyway?',
                     available: 'Update Pi-hole now? DNS will restart for a few seconds.'}
        };

        function applyUpdateState(kind, s) {
            const cfg = UPDATE_BUTTONS[kind];
            const btn = document.getElementById(cfg.btn);
            const label = document.getElementById(cfg.label);
            if (!btn || !label || !s) return;
            btn.dataset.state = s.state;
            btn.classList.toggle('needs-reboot', s.state === 'reboot');
            btn.classList.toggle('is-running', s.state === 'running');
            btn.classList.toggle('is-current', kind === 'pihole' && s.state === 'current');
            if (s.detail !== undefined) btn.title = s.detail;
            label.innerText = s.label;
        }

        let updatePoll = null;
        async function refreshUpdateState() {
            try {
                const r = await fetch('/api/update-status', {cache: 'no-store'});
                const j = await r.json();
                if (!j.ok) return;
                let anyRunning = false;
                for (const kind of Object.keys(UPDATE_BUTTONS)) {
                    applyUpdateState(kind, j[kind]);
                    if (j[kind] && j[kind].state === 'running') anyRunning = true;
                }
                if (!anyRunning && updatePoll) {
                    clearInterval(updatePoll);
                    updatePoll = null;
                }
            } catch (e) {}
        }

        function watchUpdate() {
            if (!updatePoll) updatePoll = setInterval(refreshUpdateState, 5000);
        }

        async function updateClick(kind) {
            const cfg = UPDATE_BUTTONS[kind];
            const btn = document.getElementById(cfg.btn);
            const state = btn ? btn.dataset.state : '';
            if (state === 'running') return;
            if (state === 'reboot') {
                if (confirm('Updates are installed. Reboot the server now?')) window.location.href = '/action/reboot';
                return;
            }
            if (state === 'current' && !confirm(cfg.current)) return;
            if (state === 'available' && cfg.available && !confirm(cfg.available)) return;
            applyUpdateState(kind, {state: 'running', label: cfg.running});
            try {
                const r = await fetch(cfg.action, {method: 'POST', headers: {'X-Requested-With': 'XMLHttpRequest'}});
                const j = await r.json();
                if (j.status !== 'success') {
                    applyUpdateState(kind, {state: 'unknown', label: 'Update Failed'});
                    return;
                }
            } catch (e) {}
            watchUpdate();
        }

        for (const cfg of Object.values(UPDATE_BUTTONS)) {
            if (document.getElementById(cfg.btn)?.dataset.state === 'running') watchUpdate();
        }

        function runWithProgress(title, desc, url) {
            const overlay = document.getElementById('loadingOverlay');
            const lTitle = document.getElementById('loaderTitle');
            const lDesc = document.getElementById('loaderDesc');
            const lFill = document.getElementById('loaderFill');
            const lStatus = document.getElementById('loaderStatus');

            lTitle.innerText = title;
            lDesc.innerText = desc;
            overlay.style.display = 'flex';
            lFill.style.width = '15%';
            lStatus.innerText = 'Initializing... (15%)';

            let progress = 15;
            const interval = setInterval(() => {
                if (progress < 88) {
                    progress += Math.floor(Math.random() * 12) + 5;
                    lFill.style.width = progress + '%';
                    lStatus.innerText = 'Executing server task... (' + progress + '%)';
                }
            }, 220);

            setTimeout(() => {
                clearInterval(interval);
                lFill.style.width = '100%';
                lStatus.innerText = 'Complete! Loading result... (100%)';
                setTimeout(() => {
                    window.location.href = url;
                }, 400);
            }, 1300);
        }
    </script>
</body>
</html>
'''

GROUPS_HTML = '''
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="refresh" content="10">
    <title>مجموعات الحجب</title>
    <style>
        @import url("https://fonts.googleapis.com/css2?family=Alexandria:wght@400;500;600;700&display=swap");
        :root { --ink: #1b1f2a; --mute: #6b7280; --violet: #6d5dfc; --line: rgba(27,31,42,0.08); --mint: #d9f7e6; --rose: #fde2e2; }
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: "Manrope", system-ui, sans-serif; }
        body {
            background-color: #f6f4ff;
            background-image:
                radial-gradient(70% 60% at 10% 0%, #ffd6e8 0%, transparent 60%),
                radial-gradient(60% 50% at 95% 10%, #cfe9ff 0%, transparent 60%),
                radial-gradient(70% 60% at 50% 110%, #d9f7e6 0%, transparent 60%);
            background-attachment: fixed;
            color: var(--ink); min-height: 100vh; padding: 24px;
        }
        .container { max-width: 1000px; margin: auto; }
        header { margin-bottom: 28px; }
        .back-btn {
            display: inline-flex; align-items: center; gap: 8px; padding: 12px 20px;
            background: var(--ink); color: #fff; border-radius: 999px; text-decoration: none; font-weight: 800;
            box-shadow: 0 14px 28px -12px rgba(27,31,42,0.7);
            transition: transform 0.2s ease;
        }
        .back-btn:hover { transform: translateY(-2px); }
        .grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 16px; }
        @media (min-width: 768px) { .grid { grid-template-columns: repeat(3, 1fr); } }
        .card {
            background: rgba(255,255,255,0.85); backdrop-filter: blur(18px);
            border: 1px solid rgba(255,255,255,0.95); border-radius: 22px; padding: 22px;
            box-shadow: 0 18px 40px -22px rgba(60,40,120,0.35);
        }
        .name { font-size: 15px; font-weight: 800; margin-bottom: 10px; overflow-wrap: anywhere; }
        .status { display: inline-block; font-size: 11px; font-weight: 800; margin-bottom: 16px; text-transform: uppercase; padding: 4px 10px; border-radius: 999px; }
        .status.on { background: var(--rose); color: #b91c1c; }
        .status.off { background: var(--mint); color: #15803d; }
        .actions { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
        .btn { padding: 11px; text-align: center; border-radius: 12px; font-weight: 800; text-decoration: none; transition: transform 0.15s ease, background 0.15s ease, color 0.15s ease; }
        .btn.on { background: var(--mint); color: #15803d; }
        .btn.off { background: var(--rose); color: #b91c1c; }
        .btn.on:hover { background: #16a34a; color: #fff; }
        .btn.off:hover { background: #dc2626; color: #fff; }
        .btn:hover { transform: translateY(-1px); }
        .back-btn:focus-visible, .btn:focus-visible { outline: 3px solid var(--violet); outline-offset: 3px; }
        /* Live channels colours */
        :root { color-scheme: dark; --ink: #f1f2f5; --mute: #a9aebb; --violet: #a8c7ff; --violet-2: #8db4ff; --line: #363a45; --mint: #1f3b30; --rose: #452a2e; }
        * { font-family: "Alexandria", system-ui, sans-serif; }
        body { background: #17191f; }
        .card, .stat, .note, .login-box { background: #22252d; border-color: transparent; border-radius: 18px; box-shadow: none; backdrop-filter: none; }
        .back-btn, .export-btn, button { background: #a8c7ff; color: #10203f; box-shadow: none; } .back-btn { background: #2d3340; color: #f1f2f5; }
        .back-btn svg { transform: scaleX(-1); }
        th, td { text-align: right; text-transform: none; letter-spacing: 0; } .num { text-align: right; } .ip, .v6, .name { unicode-bidi: plaintext; text-align: right; }
        .dot { margin-right: 0; margin-left: 6px; } .status { text-transform: none; }
        .status.on, .btn.off, .blk { color: #ffadad; } .status.off, .btn.on { color: #9fe7c0; }
        .logo svg { fill: #10203f; } input { background: #17191f; border-color: #757b8a; text-align: right; } .error { background: #452a2e; color: #ffadad; }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <a class="back-btn" href="/dashboard">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor">
                    <path d="M20 11H7.83l5.59-5.59L12 4l-8 8 8 8 1.41-1.41L7.83 13H20v-2z"/>
                </svg>
                رجوع للداشبورد
            </a>
        </header>
        <div class="grid">
            {% for g in groups %}
            <div class="card">
                <div class="name">{{g.name}}</div>
                <div class="status {{'on' if g.enabled=='1' else 'off'}}">
                    {{'محظور' if g.enabled=='1' else 'مسموح'}}
                </div>
                <div class="actions">
                    <a class="btn on" href="/action/group_on/{{g.id}}">حظر</a>
                    <a class="btn off" href="/action/group_off/{{g.id}}">فتح</a>
                </div>
            </div>
            {% endfor %}
        </div>
    </div>
</body>
</html>
'''

LOGIN = '''
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>دخول - داشبورد البيت</title>
    <style>
        @import url("https://fonts.googleapis.com/css2?family=Alexandria:wght@400;500;600;700&display=swap");
        :root { --ink: #1b1f2a; --mute: #6b7280; --violet: #6d5dfc; --violet-2: #9b7bff; --line: rgba(27,31,42,0.08); }
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: "Manrope", system-ui, sans-serif; }
        body {
            min-height: 100vh;
            background-color: #f6f4ff;
            background-image:
                radial-gradient(70% 60% at 10% 0%, #ffd6e8 0%, transparent 60%),
                radial-gradient(60% 50% at 95% 10%, #cfe9ff 0%, transparent 60%),
                radial-gradient(70% 60% at 50% 110%, #d9f7e6 0%, transparent 60%);
            background-attachment: fixed;
            color: var(--ink);
            display: flex; align-items: center; justify-content: center; padding: 24px;
        }
        .login-box {
            background: rgba(255,255,255,0.85);
            backdrop-filter: blur(18px);
            border: 1px solid rgba(255,255,255,0.95);
            border-radius: 28px;
            padding: 44px 40px;
            width: 100%; max-width: 420px; text-align: center;
            box-shadow: 0 30px 60px -28px rgba(60,40,120,0.45);
        }
        .logo {
            width: 72px; height: 72px;
            background: linear-gradient(135deg, var(--violet), var(--violet-2));
            border-radius: 22px;
            display: flex; align-items: center; justify-content: center;
            margin: 0 auto 24px;
            box-shadow: 0 16px 30px -12px rgba(109,93,252,0.7);
        }
        .logo svg { width: 36px; height: 36px; fill: #fff; }
        h2 { font-weight: 800; font-size: 28px; letter-spacing: -0.02em; margin-bottom: 6px; }
        .subtitle { color: var(--mute); font-size: 15px; font-weight: 600; margin-bottom: 28px; }
        input {
            width: 100%; padding: 16px 18px; margin-bottom: 14px;
            border: 1px solid var(--line); border-radius: 14px;
            background: #fff; color: var(--ink); font-size: 16px; font-weight: 600; outline: none;
            transition: box-shadow 0.2s ease, border-color 0.2s ease;
        }
        input:focus { border-color: var(--violet); box-shadow: 0 0 0 4px rgba(109,93,252,0.22); }
        input::placeholder { color: var(--mute); }
        button {
            width: 100%; padding: 16px; border: none; border-radius: 14px;
            background: var(--ink); color: #fff; font-weight: 800; font-size: 16px; cursor: pointer;
            box-shadow: 0 14px 28px -12px rgba(27,31,42,0.7);
            transition: transform 0.2s ease, box-shadow 0.2s ease;
        }
        button:hover { transform: translateY(-2px); box-shadow: 0 18px 32px -12px rgba(27,31,42,0.7); }
        button:active { transform: scale(0.98); }
        button:focus-visible { outline: 3px solid var(--violet); outline-offset: 3px; }
        .error {
            display: inline-block; margin-top: 20px; padding: 6px 14px;
            background: #fde2e2; color: #b91c1c; border-radius: 999px; font-size: 14px; font-weight: 800;
        }
        /* Live channels colours */
        :root { color-scheme: dark; --ink: #f1f2f5; --mute: #a9aebb; --violet: #a8c7ff; --violet-2: #8db4ff; --line: #363a45; --mint: #1f3b30; --rose: #452a2e; }
        * { font-family: "Alexandria", system-ui, sans-serif; }
        body { background: #17191f; }
        .card, .stat, .note, .login-box { background: #22252d; border-color: transparent; border-radius: 18px; box-shadow: none; backdrop-filter: none; }
        .back-btn, .export-btn, button { background: #a8c7ff; color: #10203f; box-shadow: none; } .back-btn { background: #2d3340; color: #f1f2f5; }
        .back-btn svg { transform: scaleX(-1); }
        th, td { text-align: right; text-transform: none; letter-spacing: 0; } .num { text-align: right; } .ip, .v6, .name { unicode-bidi: plaintext; text-align: right; }
        .dot { margin-right: 0; margin-left: 6px; } .status { text-transform: none; }
        .status.on, .btn.off, .blk { color: #ffadad; } .status.off, .btn.on { color: #9fe7c0; }
        .logo svg { fill: #10203f; } input { background: #17191f; border-color: #757b8a; text-align: right; } .error { background: #452a2e; color: #ffadad; }
    </style>
</head>
<body>
    <div class="login-box">
        <div class="logo">
            <svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
                <path d="M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1 1.71 0 3.1 1.39 3.1 3.1v2z"/>
            </svg>
        </div>
        <h2>داشبورد البيت</h2>
        <p class="subtitle">اكتب كلمة السر</p>
        <form method="post">
            <input type="password" name="password" placeholder="كلمة السر" aria-label="كلمة السر" autofocus required>
            <button type="submit">دخول</button>
            {% if msg %}<p class="error">{{msg}}</p>{% endif %}
        </form>
    </div>
</body>
</html>
'''

# ==================================================
# ROUTES
# ==================================================
@app.route("/", methods=["GET", "POST"])
def login():
    if logged():
        return redirect("/dashboard")
    msg = ""
    if request.method == "POST":
        if request.form.get("password") == PASSWORD:
            session["ok"] = 1
            return redirect("/dashboard")
        msg = "Wrong Password"
    return render_template_string(LOGIN, msg=msg)

@app.route("/dashboard")
def dashboard():
    if not logged():
        return redirect("/")

    domain = request.args.get("domain", "")
    client = request.args.get("client", "")
    values = _dashboard_values(domain, client)
    queries, query_domain, query_client = values["recent"]
    query_return = "/dashboard?" + urlencode({"domain": query_domain, "client": query_client})
    return render_template_string(
        HTML,
        version=VERSION,
        net=values["net"], vpn=values["vpn"], ph=values["ph"], pause=values["pause"],
        queries=queries, query_domain=query_domain, query_client=query_client,
        query_summary=values["summary"], query_return=query_return,
        phstats=values["phstats"], topdom=values["topdom"], topcli=values["topcli"],
        sysd=values["sysd"], yt=values["yt"], bot=values["bot"], jelly=values["jelly"],
        fb=values["fb"], tailscale=values["tailscale"], uptime=values["uptime"],
        cpu=values["cpu"], ram=values["ram"], disk=values["disk"], temp=values["temp"],
        reboot=values["reboot"], rollback_ver=values["rollback_ver"], upd=values["upd"], phupd=values["phupd"], groups=values["groups"], spd=values["spd"],
        spdhist=values["spdhist"], bat=values["bat"], docker=values["docker"],
        cronjobs=values["cronjobs"], secure_notes=get_secure_notes(),
        fw_status=values["fw_status"], ssh_failures=values["ssh_failures"],
        arp_devices=values["arp_devices"], net_conns=values["net_conns"], top_procs=values["top_procs"],
        kernel_info=values["kernel_info"], open_ports=values["open_ports"],
        sys_services=values["sys_services"], tailscale_details=values["tailscale_details"],
        tailscale_nodes=values["tailscale_nodes"], tailscale_traffic=values["tailscale_traffic"],
        repo_url=values["repo_url"], net_quota=values["net_quota"], outages=values["outages"],
        ips=values["ips"]
    )


def _dashboard_values(domain="", client=""):
    """Every card of the dashboard, computed concurrently. Shared by the HTML
    page and the mobile app's /api/v1/overview."""
    # Build independent dashboard cards concurrently. This prevents several
    # short local/network timeouts from accumulating during the first load.
    jobs = {
        "recent": (recent_queries, (domain, client)),
        "net": (internet, ()),
        "vpn": (svc, ("openvpn-client@proton.service",)),
        "ph": (pihole, ()),
        "pause": (pihole_pause_state, ()),
        "summary": (query_counts_24h, (domain, client)),
        "phstats": (pihole_stats, ()),
        "topdom": (top_blocked, ()),
        "topcli": (top_clients, ()),
        "sysd": (system_details, ()),
        "ips": (lambda: cached("server_ips", 15, server_ips), ()),
        "yt": (youtube_status, ()),
        "bot": (svc, ("tg-control.timer",)),
        "jelly": (svc, ("jellyfin",)),
        "fb": (svc, ("filebrowser",)),
        "tailscale": (svc, ("tailscaled",)),
        "uptime": (uptime, ()),
        "cpu": (cpu, ()),
        "ram": (ram, ()),
        "disk": (disk, ()),
        "temp": (temp, ()),
        "reboot": (reboot_info, ()),
        "rollback_ver": (rollback_version, ()),
        "upd": (update_status, ()),
        "phupd": (pihole_update_status, ()),
        "groups": (pihole_groups, ()),
        "spd": (speedtest, ()),
        "spdhist": (speed_history, ()),
        "bat": (battery, ()),
        "docker": (docker_containers, ()),
        "cronjobs": (cron_jobs, ()),
        "fw_status": (firewall_status, ()),
        "ssh_failures": (ssh_failed_attempts, ()),
        "arp_devices": (lan_arp_scan, ()),
        "net_conns": (active_connections, ()),
        "top_procs": (top_heavy_processes, ()),
        "kernel_info": (system_kernel_info, ()),
        "open_ports": (open_ports_scan, ()),
        "sys_services": (systemd_services_list, ()),
        "tailscale_details": (tailscale_status_details, ()),
        "tailscale_nodes": (parse_tailscale_nodes, ()),
        "tailscale_traffic": (tailscale_traffic, ()),
        "repo_url": (get_repo_url, ()),
        "net_quota": (network_traffic_quota, ()),
        "outages": (internet_outage_rows, ())
    }
    with ThreadPoolExecutor(max_workers=16) as executor:
        futures = {key: executor.submit(fn, *args) for key, (fn, args) in jobs.items()}
        return {key: future.result() for key, future in futures.items()}


@app.route("/api/internet-outages")
def internet_outages_api():
    if not logged():
        return jsonify({"ok": False, "error": "Not logged in"}), 401
    return jsonify({"ok": True, "outages": internet_outage_rows()})


@app.route("/api/update-status")
def update_status_api():
    if not logged():
        return jsonify({"ok": False, "error": "Not logged in"}), 401
    return jsonify({"ok": True, "os": update_status(), "pihole": pihole_update_status()})


@app.route("/api/quick-status")
def quick_status_api():
    """Small local-only refresh payload; avoid rendering the full dashboard."""
    if not logged():
        return jsonify({"ok": False, "error": "Not logged in"}), 401
    return jsonify(_quick_status_payload())


def _quick_status_payload():
    service_units = {
        "yt": None,
        "ph": None,
        "vpn": "openvpn-client@proton.service",
        "bot": "tg-control.timer",
        "jelly": "jellyfin",
        "fb": "filebrowser",
        "ts": "tailscaled",
    }
    services = {}
    for key, unit in service_units.items():
        if key == "yt":
            services[key] = cached("quick_yt", 10, youtube_status)
        elif key == "ph":
            services[key] = cached("quick_ph", 10, pihole)
        else:
            services[key] = cached("quick_svc_" + key, 10, lambda unit=unit: svc(unit))
    return {
        "ok": True,
        "internet": internet(),
        "uptime": cached("quick_uptime", 3, uptime),
        "cpu": cached("quick_cpu", 3, cpu),
        "ram": cached("quick_ram", 3, ram),
        "disk": cached("quick_disk", 5, disk),
        "temp": cached("quick_temp", 3, temp),
        "battery": cached("quick_battery", 5, battery),
        "details": cached("quick_details", 5, system_details),
        "ips": cached("server_ips", 15, server_ips),
        "speedtest": cached("quick_speedtest", 2, speedtest),
        "services": services,
        "outages": internet_outage_rows(),
        "app_build": app_build(),
    }


@app.route("/api/youtube-state")
def youtube_state_api():
    if not logged(): return jsonify({"ok": False, "error": "Not logged in"}), 401
    state = youtube_policy_state()
    state["groups_selected"] = list(state.get("groups", []))
    state["devices"] = youtube_lan_devices()
    state["groups"] = youtube_target_groups()
    return jsonify({"ok": True, "state": state})


@app.route("/api/youtube-save", methods=["POST"])
def youtube_save_api():
    if not logged(): return jsonify({"ok": False, "error": "Not logged in"}), 401
    payload = request.get_json(silent=True) or {}
    mode = payload.get("mode", "all")
    if mode not in {"all", "groups", "ips"}: return jsonify({"ok": False, "error": "Invalid mode"}), 400
    def normalize_hhmm(value):
        try:
            parts = str(value).strip().split(":")
            if len(parts) != 2: return None
            hour, minute = int(parts[0]), int(parts[1])
            if not (0 <= hour <= 23 and 0 <= minute <= 59): return None
            return f"{hour:02d}:{minute:02d}"
        except (TypeError, ValueError):
            return None
    start, end = normalize_hhmm(payload.get("start", "00:00")), normalize_hhmm(payload.get("end", "00:00"))
    if start is None or end is None: return jsonify({"ok": False, "error": "Time must be HH:MM, for example 16:00"}), 400
    ips = []
    for value in payload.get("ips", []):
        try:
            import ipaddress
            ipaddress.ip_address(str(value)); ips.append(str(value))
        except ValueError: pass
    cfg = {"mode": mode, "groups": [int(x) for x in payload.get("groups", []) if str(x).isdigit()], "ips": ips,
           "schedule_enabled": bool(payload.get("schedule_enabled")), "start": start, "end": end,
           "days": [int(x) for x in payload.get("days", []) if str(x).isdigit() and 0 <= int(x) <= 6],
           "manual_enabled": bool(payload.get("manual_enabled"))}
    try:
        with tempfile.NamedTemporaryFile(mode="w", prefix="youtube-policy-", suffix=".json", delete=False) as temp:
            json.dump(cfg, temp)
            temp_path = temp.name
        try:
            install_result = subprocess.run(["sudo", "install", "-o", "root", "-g", "root", "-m", "0640", temp_path, YOUTUBE_POLICY_FILE], capture_output=True, text=True, timeout=10, check=False)
        finally:
            try: os.unlink(temp_path)
            except OSError: pass
        if install_result.returncode != 0:
            return jsonify({"ok": False, "error": install_result.stderr[-500:] or "Cannot install policy file"}), 500
        note_manual("groups")
        result = subprocess.run(["sudo", "python3", YOUTUBE_POLICY_BIN, "apply"], capture_output=True, text=True, timeout=40, check=False)
        drop_status_cache()
        state = json.loads(result.stdout.strip() or "{}")
        return jsonify({"ok": result.returncode == 0, "state": state, "error": result.stderr[-500:] if result.returncode else ""})
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/api/youtube-toggle", methods=["POST"])
def youtube_toggle_api():
    if not logged(): return jsonify({"ok": False, "error": "Not logged in"}), 401
    payload = request.get_json(silent=True) or {}
    note_manual("groups")
    try:
        result = subprocess.run(["sudo", "python3", YOUTUBE_POLICY_BIN, "apply", "--force", "on" if payload.get("enabled") else "off"], capture_output=True, text=True, timeout=40, check=False)
        drop_status_cache()
        return jsonify({"ok": result.returncode == 0, "state": json.loads(result.stdout.strip() or "{}"), "error": result.stderr[-500:]})
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


TERMINAL_RESULT_HTML = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Terminal Execution Result - {{version}}</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
    <style>
        body { background: #030712; color: #f3f4f6; font-family: 'JetBrains Mono', monospace; padding: 24px; }
        .terminal-box { background: #0f172a; border: 1px solid rgba(56, 189, 248, 0.3); border-radius: 12px; padding: 20px; box-shadow: 0 0 30px rgba(56,189,248,0.1); }
        .btn { background: #0284c7; color: white; padding: 10px 20px; border-radius: 8px; text-decoration: none; font-weight: 600; display: inline-block; transition: all 0.2s; }
        .btn:hover { background: #0369a1; box-shadow: 0 0 15px rgba(2,132,199,0.5); }
    </style>
</head>
<body>
    <div class="max-w-4xl mx-auto">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:20px;">
            <h1 style="font-size:20px; color:#38bdf8; font-weight:700;">⚡ Terminal Execution Output</h1>
            <a href="/dashboard" class="btn">← Back to Dashboard</a>
        </div>
        <div class="terminal-box">
            <div style="color:#94a3b8; margin-bottom:8px; font-size:13px;">$ {{command}}</div>
            <pre style="color:#34d399; font-size:12px; white-space:pre-wrap; word-break:break-all; line-height:1.5; margin:0;">{{result}}</pre>
        </div>
    </div>
</body>
</html>
'''

USAGE_HTML = '''
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>استهلاك الأجهزة (24 ساعة)</title>
    <style>
        @import url("https://fonts.googleapis.com/css2?family=Alexandria:wght@400;500;600;700&display=swap");
        :root { --ink: #1b1f2a; --mute: #6b7280; --violet: #6d5dfc; --line: rgba(27,31,42,0.08); --mint: #d9f7e6; --rose: #fde2e2; }
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: "Manrope", system-ui, sans-serif; }
        body {
            background-color: #f6f4ff;
            background-image:
                radial-gradient(70% 60% at 10% 0%, #ffd6e8 0%, transparent 60%),
                radial-gradient(60% 50% at 95% 10%, #cfe9ff 0%, transparent 60%),
                radial-gradient(70% 60% at 50% 110%, #d9f7e6 0%, transparent 60%);
            background-attachment: fixed;
            color: var(--ink); min-height: 100vh; padding: 24px;
        }
        .container { max-width: 1000px; margin: auto; }
        header { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; margin-bottom: 20px; }
        .back-btn, .export-btn {
            display: inline-flex; align-items: center; gap: 8px; padding: 12px 20px;
            border-radius: 999px; text-decoration: none; font-weight: 800; border: 0; cursor: pointer; font-size: 14px;
            transition: transform 0.2s ease;
        }
        .back-btn { background: var(--ink); color: #fff; box-shadow: 0 14px 28px -12px rgba(27,31,42,0.7); }
        .export-btn { background: var(--violet); color: #fff; box-shadow: 0 14px 28px -12px rgba(109,93,252,0.7); }
        .back-btn:hover, .export-btn:hover { transform: translateY(-2px); }
        h1 { font-size: 22px; font-weight: 800; margin-bottom: 6px; }
        .sub { color: var(--mute); font-size: 13px; font-weight: 600; margin-bottom: 4px; }
        .note { background: rgba(255,255,255,0.7); border: 1px solid var(--line); border-radius: 14px; padding: 12px 16px; font-size: 13px; color: var(--mute); margin: 14px 0 18px; overflow-wrap: anywhere; }
        .stats { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 16px; }
        .stat { background: rgba(255,255,255,0.85); border: 1px solid rgba(255,255,255,0.95); border-radius: 16px; padding: 12px 18px; }
        .stat b { font-size: 20px; font-weight: 800; display: block; }
        .stat span { font-size: 12px; color: var(--mute); font-weight: 700; }
        .card { background: rgba(255,255,255,0.9); border: 1px solid rgba(255,255,255,0.95); border-radius: 22px; padding: 10px; box-shadow: 0 18px 40px -22px rgba(60,40,120,0.35); overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; min-width: 640px; }
        th, td { text-align: left; padding: 12px 14px; font-size: 14px; }
        th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--mute); border-bottom: 2px solid var(--line); }
        td { border-bottom: 1px solid var(--line); }
        tr:last-child td { border-bottom: 0; }
        .num { text-align: right; font-variant-numeric: tabular-nums; font-weight: 800; }
        .rank { color: var(--mute); font-weight: 800; width: 34px; }
        .dev { font-weight: 800; overflow-wrap: anywhere; }
        .ip { font-size: 12px; color: var(--mute); font-variant-numeric: tabular-nums; }
        .v6 { font-size: 11px; color: var(--mute); overflow-wrap: anywhere; display: block; margin-top: 2px; }
        .blk { color: #b91c1c; }
        .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; vertical-align: middle; }
        .dot.on { background: #16a34a; } .dot.off { background: #cbd5e1; }
        .empty { padding: 30px; text-align: center; color: var(--mute); font-weight: 700; }
        @media (max-width: 560px) { body { padding: 14px; } .v6 { display: none; } }
        /* Live channels colours */
        :root { color-scheme: dark; --ink: #f1f2f5; --mute: #a9aebb; --violet: #a8c7ff; --violet-2: #8db4ff; --line: #363a45; --mint: #1f3b30; --rose: #452a2e; }
        * { font-family: "Alexandria", system-ui, sans-serif; }
        body { background: #17191f; }
        .card, .stat, .note, .login-box { background: #22252d; border-color: transparent; border-radius: 18px; box-shadow: none; backdrop-filter: none; }
        .back-btn, .export-btn, button { background: #a8c7ff; color: #10203f; box-shadow: none; } .back-btn { background: #2d3340; color: #f1f2f5; }
        .back-btn svg { transform: scaleX(-1); }
        th, td { text-align: right; text-transform: none; letter-spacing: 0; } .num { text-align: right; } .ip, .v6, .name { unicode-bidi: plaintext; text-align: right; }
        .dot { margin-right: 0; margin-left: 6px; } .status { text-transform: none; }
        .status.on, .btn.off, .blk { color: #ffadad; } .status.off, .btn.on { color: #9fe7c0; }
        .logo svg { fill: #10203f; } input { background: #17191f; border-color: #757b8a; text-align: right; } .error { background: #452a2e; color: #ffadad; }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <a class="back-btn" href="/dashboard">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M20 11H7.83l5.59-5.59L12 4l-8 8 8 8 1.41-1.41L7.83 13H20v-2z"/></svg>
                رجوع
            </a>
            <a class="export-btn" href="/api/v1/usage/report.csv">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M19 9h-4V3H9v6H5l7 7 7-7zM5 18v2h14v-2H5z"/></svg>
                تصدير CSV
            </a>
        </header>
        <h1>استهلاك الأجهزة، آخر 24 ساعة</h1>
        <div class="sub">آخر تحديث {{ report.updated }}{% if report.router %} &middot; {{ report.router }}{% endif %}</div>
        <div class="note">الراوتر ما يحسب الميكابايت لكل جهاز، فالترتيب حسب <b>طلبات DNS</b>: مؤشر على نشاط الجهاز، مو حجم التنزيل والرفع.</div>
        <div class="stats">
            <div class="stat"><b>{{ '{:,}'.format(report.total_queries) }}</b><span>طلبات DNS (24 ساعة)</span></div>
            <div class="stat"><b>{{ '{:,}'.format(report.total_blocked) }}</b><span>محجوبة</span></div>
            <div class="stat"><b>{{ report.devices|length }}</b><span>الأجهزة</span></div>
        </div>
        <div class="card">
        {% if report.devices %}
            <table>
                <thead><tr>
                    <th class="rank">#</th><th>الجهاز</th>
                    <th class="num">الطلبات</th><th class="num">المحجوب</th><th>الحالة</th>
                </tr></thead>
                <tbody>
                {% for r in report.devices %}
                    <tr>
                        <td class="rank">{{ loop.index }}</td>
                        <td>
                            <div class="dev">{{ r.name }}{% if r.is_server %} <span class="ip">(السيرفر)</span>{% endif %}</div>
                            <div class="ip">{{ r.ipv4 or '—' }}</div>
                            {% if r.ipv6 %}<span class="v6">{{ r.ipv6|join(' ') }}</span>{% endif %}
                        </td>
                        <td class="num">{{ '{:,}'.format(r.queries) }}</td>
                        <td class="num blk">{{ '{:,}'.format(r.blocked) if r.blocked else '0' }}</td>
                        <td><span class="dot {{ 'on' if r.online else 'off' }}"></span>{{ 'متصل' if r.online else 'مو متصل' }}</td>
                    </tr>
                {% endfor %}
                </tbody>
            </table>
        {% else %}
            <div class="empty">ماكو نشاط أجهزة{% if report.error %} &middot; {{ report.error }}{% endif %}.</div>
        {% endif %}
        </div>
    </div>
</body>
</html>
'''

@app.route("/groups")
def groups():
    if not logged():
        return redirect("/")
    return render_template_string(GROUPS_HTML, groups=pihole_groups())

@app.route("/usage")
def usage_page():
    if not logged():
        return redirect("/")
    return render_template_string(USAGE_HTML, report=device_usage_report())

@app.route("/action/notes/add", methods=["POST"])
def add_note():
    if not logged():
        return redirect("/")
    _add_note(request.form.get("title", ""), request.form.get("content", ""))
    return redirect("/dashboard")

def _add_note(title, content):
    title = (title or "").strip()[:200]
    content = (content or "").strip()[:4000]
    if not (title and content):
        return False
    notes = get_secure_notes()
    new_id = str(int(time.time()))
    notes.append({"id": new_id, "title": title, "content": content})
    save_secure_notes(notes)
    return True

@app.route("/action/notes/delete/<nid>")
def delete_note(nid):
    if not logged():
        return redirect("/")
    _delete_note(nid)
    return redirect("/dashboard")

def _delete_note(nid):
    notes = get_secure_notes()
    kept = [n for n in notes if n["id"] != nid]
    save_secure_notes(kept)
    return len(kept) != len(notes)

@app.route("/action/cleanup_cache")
def cleanup_cache():
    if not logged():
        return redirect("/")
    _cleanup_cache()
    return redirect("/dashboard")

def _cleanup_cache():
    sh("sudo apt-get clean && sudo rm -rf /tmp/*")
    return True

SERVICE_ALLOWLIST = {
    "openvpn-client@proton.service", "tg-control.timer", "jellyfin",
    "filebrowser", "tailscaled", "cron", "ufw", "dashboard.service"
}

@app.route("/action/service/<sname>/<action>")
def control_service(sname, action):
    if not logged():
        return redirect("/")
    _control_service(sname, action)
    return redirect("/dashboard")

def _control_service(sname, action):
    if sname in SERVICE_ALLOWLIST and action in {"start", "stop", "restart"}:
        note_manual(f"svc:{sname}")
        note_service_stop(sname, action)
        try:
            result = subprocess.run(["sudo", "systemctl", action, sname],
                                    check=False, capture_output=True, text=True, timeout=20)
            drop_status_cache()
            return result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            pass
    return False

@app.route("/action/terminal", methods=["POST"])
def web_terminal():
    if not logged():
        return redirect("/")
    cmd = request.form.get("command", "").strip()
    result = run_custom_command(cmd)
    return render_template_string(TERMINAL_RESULT_HTML, version=VERSION, command=cmd, result=result)

@app.route("/action/cron_logs")
def cron_logs():
    if not logged():
        return json.dumps({"logs": "Unauthorized"}), 401, {"Content-Type": "application/json"}
    res = subprocess.run("journalctl -u cron -n 60 --no-pager 2>/dev/null || grep CRON /var/log/syslog -n 50 2>/dev/null || echo 'Cron system journal logs unavailable.'", shell=True, capture_output=True, text=True)
    logs = res.stdout.strip() or "No recent cron log entries found."
    return json.dumps({"logs": logs}), 200, {"Content-Type": "application/json"}

@app.route("/action/traffic_report")
def traffic_report():
    if not logged():
        return json.dumps({"error": "Unauthorized"}), 401, {"Content-Type": "application/json"}
    try:
        history = load_traffic_history()["days"]
        rows = []
        for date_str in sorted(history.keys(), reverse=True):
            d = history[date_str]
            rx = d.get("rx", 0)
            tx = d.get("tx", 0)
            rows.append({
                "date": date_str,
                "raw_rx": rx,
                "raw_tx": tx,
                "rx": fmt_bytes(rx),
                "tx": fmt_bytes(tx),
                "combined": fmt_bytes(rx + tx)
            })
        return json.dumps({"reports": rows}), 200, {"Content-Type": "application/json"}
    except Exception as e:
        return json.dumps({"reports": [], "error": str(e)}), 200, {"Content-Type": "application/json"}

@app.route("/action/web_deploy", methods=["POST"])
def web_deploy():
    if not logged():
        return redirect("/")

    # Deployment source is fixed to the trusted repository; never interpolate a
    # browser-supplied URL into a shell command. The SSH spelling of the same
    # repository is accepted too, but pulls always use public HTTPS.
    result = _web_deploy(request.form.get("repo_url", ""))
    return redirect("/dashboard?" + urlencode(result))


def _web_deploy(repo_url=""):
    """Pull main, verify, install and schedule a restart. Returns the status
    dict shown by the web page banner and the mobile app."""
    repo_url = (repo_url or "").strip() or get_repo_url()
    if repo_url not in DEPLOY_REPO_ALIASES:
        return {"deploy": "rejected"}
    set_repo_url(DEFAULT_REPO_URL)

    target_dir = os.path.expanduser("~/deployments/dashboard-v3")
    step = "git"
    try:
        os.makedirs(os.path.dirname(target_dir), exist_ok=True)
        if os.path.isdir(os.path.join(target_dir, ".git")):
            subprocess.run(["git", "-C", target_dir, "remote", "set-url", "origin", DEFAULT_REPO_URL],
                           check=True, capture_output=True, text=True, timeout=20)
            subprocess.run(["git", "-C", target_dir, "reset", "--hard", "HEAD"],
                           check=True, capture_output=True, text=True, timeout=20)
            subprocess.run(["git", "-C", target_dir, "pull", "--ff-only", "origin", "main"],
                           check=True, capture_output=True, text=True, timeout=60)
        else:
            subprocess.run(["git", "clone", "--", DEFAULT_REPO_URL, target_dir],
                           check=True, capture_output=True, text=True, timeout=120)

        step = "check"
        source_path = os.path.join(target_dir, "dashboard.py")
        destination_path = os.path.expanduser("~/dashboard.py")
        with open(source_path, "r", encoding="utf-8") as handle:
            compile(handle.read(), source_path, "exec")

        step = "install"
        if not _same_file(source_path, destination_path):
            save_rollback_point(destination_path)
            shutil.copy2(source_path, destination_path)
        schedule_dashboard_restart()
    except (OSError, SyntaxError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return {"deploy": "failed", "step": step}
    return {"deploy": "ok", "version": _file_version(source_path)}


def _same_file(a, b):
    try:
        with open(a, "rb") as fa, open(b, "rb") as fb:
            return fa.read() == fb.read()
    except OSError:
        return False


def _file_version(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            match = re.search(r'^VERSION = "([^"]+)"', handle.read(), re.M)
        return match.group(1) if match else ""
    except OSError:
        return ""


def save_rollback_point(live_path):
    """Keep the version being replaced so Rollback returns exactly one step."""
    os.makedirs(ROLLBACK_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    shutil.copy2(live_path, os.path.join(ROLLBACK_DIR, f"dashboard_before_deploy_{stamp}.py"))
    shutil.copy2(live_path, ROLLBACK_FILE)


def rollback_version():
    return _file_version(ROLLBACK_FILE) or "unknown"


def schedule_dashboard_restart():
    # A transient timer outside this service's cgroup restarts it after the
    # response is sent; restarting inline would kill the request mid-flight.
    subprocess.run(["sudo", "systemd-run", "--on-active=2", "--collect",
                    "--description=Dashboard restart after deploy",
                    "/usr/bin/systemctl", "restart", "dashboard.service"],
                   check=False, capture_output=True, text=True, timeout=15)

@app.route("/net")
def net():
    if not logged():
        return ("", 401)
    data = net_counters()
    data["tailscale"] = tailscale_traffic()
    data["quota"] = network_traffic_quota()
    return (json.dumps(data), 200, {"Content-Type": "application/json"})

@app.route("/queries/search")
def queries_search():
    if not logged():
        return (json.dumps({"error": "Not logged in"}), 401, {"Content-Type": "application/json"})
    queries, domain, client = recent_queries(request.args.get("domain", ""), request.args.get("client", ""))
    return (json.dumps({"queries": queries, "domain": domain, "client": client,
                        "summary": query_counts_24h(domain, client)}),
            200, {"Content-Type": "application/json"})

@app.route("/pihole/pause", methods=["POST"])
def pihole_pause():
    if not logged():
        return redirect("/")
    _pihole_pause(request.form.get("minutes", ""))
    return redirect("/dashboard")

def _pihole_pause(minutes):
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        return False
    # Pi-hole accepts duration strings such as "30m" and schedules its own
    # automatic re-enable, so the timer survives a dashboard restart.
    if 1 <= minutes <= 1440:
        note_manual("pihole")
        result = subprocess.run(["sudo", "pihole", "disable", f"{minutes}m"], check=False)
        if result.returncode == 0:
            with open(PIHOLE_PAUSE_STATE, "w") as f:
                json.dump({"ends_at": int(time.time()) + minutes * 60}, f)
            drop_status_cache()
            return True
    return False

def update_domain_list(action, domain):
    domain = (domain or "").strip().lower()
    # DNS names from FTL are plain ASCII/punycode. Restrict input before it is
    # supplied to the Pi-hole CLI, even though this command does not use a shell.
    if action in {"allow", "block"} and re.fullmatch(r"[a-z0-9.-]{1,253}", domain):
        command = "allow" if action == "allow" else "deny"
        opposite = "deny" if action == "allow" else "allow"
        try:
            # Drop it from the other list first; on both lists the result is
            # ambiguous. Removing a domain that is not listed is harmless.
            subprocess.run(["sudo", "pihole", opposite, "-d", domain], check=False,
                           capture_output=True, timeout=20)
            return subprocess.run(["sudo", "pihole", command, domain], check=False,
                                  capture_output=True, timeout=20).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            pass
    return False

@app.route("/queries/domain/<action>", methods=["POST"])
def query_domain_action(action):
    if not logged():
        return (json.dumps({"ok": False}), 401, {"Content-Type": "application/json"})
    ok = update_domain_list(action, request.form.get("domain"))
    return (json.dumps({"ok": ok}), 200 if ok else 400, {"Content-Type": "application/json"})

@app.route("/domain/<action>", methods=["POST"])
def domain_action(action):
    if not logged():
        return redirect("/")
    update_domain_list(action, request.form.get("domain"))
    return_to = request.form.get("return_to", "")
    return redirect(return_to if return_to.startswith("/dashboard?") else "/dashboard")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

@app.route("/action/cron_toggle/<user>/<int:line_idx>")
def cron_toggle(user, line_idx):
    if not logged():
        return redirect("/")
    _cron_toggle(user, line_idx)
    return redirect("/dashboard")

def _cron_toggle(user, line_idx):
    if user in ["saif", "root"]:
        try:
            raw = read_crontab(user)
            lines = raw.splitlines()
            if 0 <= line_idx < len(lines):
                line = lines[line_idx].strip()
                if line.startswith("#"):
                    lines[line_idx] = line.lstrip("#").strip()
                else:
                    lines[line_idx] = "# " + line
                new_crontab = "\n".join(lines) + "\n"
                return write_crontab(user, new_crontab)
        except:
            pass
    return False

@app.route("/action/cron_edit", methods=["POST"])
def cron_edit():
    if not logged():
        return redirect("/")
    _cron_edit(request.form.get("user"), request.form.get("line_idx", -1), request.form.get("schedule", ""))
    return redirect("/dashboard")

def _cron_edit(user, line_idx, new_sched):
    try:
        line_idx = int(line_idx)
    except (TypeError, ValueError):
        line_idx = -1
    new_sched = (new_sched or "").strip()
    if (user in ["saif", "root"] and line_idx >= 0 and
            re.fullmatch(r"[0-9*/,-]+(?:\s+[0-9*/,-]+){4}", new_sched)):
        try:
            raw = read_crontab(user)
            lines = raw.splitlines()
            if 0 <= line_idx < len(lines):
                line = lines[line_idx].strip()
                is_disabled = line.startswith("#")
                clean_line = line.lstrip("#").strip()

                parts = clean_line.split(None, 5)
                if len(parts) >= 6:
                    cmd = parts[5]
                else:
                    cmd = clean_line

                updated_line = f"{new_sched} {cmd}"
                if is_disabled:
                    updated_line = "# " + updated_line

                lines[line_idx] = updated_line
                new_crontab = "\n".join(lines) + "\n"
                return write_crontab(user, new_crontab)
        except:
            pass
    return False

@app.route("/action/docker/<action>/<container_id>")
def docker_action(action, container_id):
    if not logged():
        return redirect("/")
    _docker_action(action, container_id)
    return redirect("/dashboard")

def _docker_action(action, container_id):
    if action in {"start", "stop", "restart"} and re.fullmatch(r"[a-f0-9]{12,64}", container_id or ""):
        try:
            result = subprocess.run(["sudo", "docker", action, container_id], check=False, timeout=30)
            return result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            pass
    return False

_ACTION_HINTS = {"youtube": ("groups",), "group": ("groups",), "pihole": ("pihole",),
                 "vpn": ("svc:openvpn-client@proton",), "jellyfin": ("svc:jellyfin",), "ftp": ("svc:filebrowser",),
                 "tailscale": ("svc:tailscaled",),
                 "restart": ("svc:openvpn-client@proton", "svc:jellyfin", "svc:filebrowser")}

def _note_action(name):
    hints = _ACTION_HINTS.get(re.split(r"[_/]", name, 1)[0], ())
    note_manual(*hints)
    for h in hints:
        if h.startswith("svc:") and name.endswith(("_on", "_off")):
            note_service_stop(h[4:], "stop" if name.endswith("_off") else "start")

@app.route("/action/<path:name>", methods=["GET", "POST"])
def action(name):
    if not logged():
        return redirect("/")
    wants_json = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.method == "POST"
    _note_action(name)
    if name == "pihole_on":
        clear_pihole_pause_state()
    if name == "rollback":
        if os.path.isfile(ROLLBACK_FILE):
            try:
                with open(ROLLBACK_FILE, "r", encoding="utf-8") as handle:
                    compile(handle.read(), ROLLBACK_FILE, "exec")
                shutil.copy2(ROLLBACK_FILE, os.path.expanduser("~/dashboard.py"))
                schedule_dashboard_restart()
            except (OSError, SyntaxError):
                pass
        if wants_json:
            return jsonify({"status": "success", "action": name})
        return redirect("/dashboard")
    if name in ("update_system", "pihole_update"):
        ok = start_os_update() if name == "update_system" else start_pihole_update()
        if request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.method == "POST":
            return jsonify({"status": "success" if ok else "error", "action": name})
        return redirect("/dashboard")
    if name in ("router_reboot", "reboot_all"):
        try:
            start_reboot(name == "reboot_all")
            if name == "router_reboot":
                msg = "Router is restarting. Internet is back in about 2-3 minutes."
            else:
                msg = f"Router is restarting; the server restarts in {SERVER_REBOOT_DELAY} seconds."
            ok, code = True, 200
        except (RouterError, OSError) as exc:
            ok, code, msg = False, 502, f"Router reboot failed: {exc}. Nothing was restarted."
            log_event("router", "Router reboot failed", f"{exc}. Nothing was restarted.", level="critical", auto=False)
        if wants_json:
            return jsonify({"status": "success" if ok else "error", "ok": ok, "action": name, "message": msg, "error": None if ok else msg}), code
        return redirect("/dashboard")
    if name.startswith(("group_on/", "group_off/")):
        group_action, gid_text = name.split("/", 1)
        if not re.fullmatch(r"[1-9][0-9]*", gid_text):
            if wants_json:
                return jsonify({"status": "error", "action": name}), 400
            return redirect("/dashboard")
        gid = int(gid_text)
        enabled = 1 if group_action == "group_on" else 0
        sql = f"UPDATE 'group' SET enabled={enabled} WHERE id={gid};"
        try:
            subprocess.run(["sudo", "sqlite3", "/etc/pihole/gravity.db", sql],
                           check=False, capture_output=True, text=True, timeout=20)
            subprocess.run(["sudo", "pihole", "reloadlists"],
                           check=False, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            pass
        if wants_json:
            return jsonify({"status": "success", "action": name})
        return redirect("/dashboard")

    action_sequences = {
        "youtube_on": [["sudo", "python3", YOUTUBE_POLICY_BIN, "apply", "--force", "on"]],
        "youtube_off": [["sudo", "python3", YOUTUBE_POLICY_BIN, "apply", "--force", "off"]],
        "pihole_on": [["sudo", "pihole", "enable"]],
        "pihole_off": [["sudo", "pihole", "disable"]],
        "vpn_on": [["sudo", "systemctl", "start", "openvpn-client@proton"]],
        "vpn_off": [["sudo", "systemctl", "stop", "openvpn-client@proton"]],
        "tg_on": [["sudo", "systemctl", "start", "tg-control.timer"]],
        "tg_off": [["sudo", "systemctl", "stop", "tg-control.timer"]],
        "tg_restart": [["sudo", "systemctl", "restart", "tg-control.timer"]],
        "jellyfin_on": [["sudo", "systemctl", "start", "jellyfin"]],
        "jellyfin_off": [["sudo", "systemctl", "stop", "jellyfin"]],
        "ftp_on": [["sudo", "systemctl", "start", "filebrowser"]],
        "ftp_off": [["sudo", "systemctl", "stop", "filebrowser"]],
        "tailscale_on": [["sudo", "systemctl", "start", "tailscaled"], ["sudo", "tailscale", "up"]],
        "tailscale_off": [["sudo", "systemctl", "stop", "tailscaled"]],
        "tailscale_fix": [["sudo", "systemctl", "restart", "tailscaled"], ["sudo", "tailscale", "up"]],
        # try-restart only bounces units that are already running, so services
        # kept off on purpose stay off. Tailscale has its own Restart button;
        # bouncing it here would drop a remote session.
        "restart_all": [["sudo", "systemctl", "try-restart", "openvpn-client@proton", "tg-control.timer", "jellyfin", "filebrowser"]],
        "manual_speedtest": [["sudo", "/usr/local/bin/run_speedtest.sh"]],
        "reboot": [["sudo", "reboot"]]
    }
    bg = {"manual_speedtest"}
    if name in action_sequences:
        sequences = action_sequences[name]
        try:
            if name in bg:
                log_path = "/tmp/speedtest.log"
                threading.Thread(target=run_action_sequence,
                                   args=(sequences, log_path), daemon=True).start()
            else:
                for argv in sequences:
                    subprocess.run(argv, check=False, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            pass
        drop_status_cache()
    if name not in action_sequences and wants_json:
        return jsonify({"status": "error", "action": name, "error": "unknown action"}), 404
    if wants_json:
        return json.dumps({"status": "success", "action": name}), 200, {"Content-Type": "application/json"}
    return redirect("/dashboard")


# ==================================================
# JSON API v1 for the native mobile app
# Every endpoint reuses the same functions as the web pages. Auth is the
# session cookie or a Bearer token from /api/v1/login.
# ==================================================
@app.before_request
def _api_v1_guard():
    if request.path.startswith("/api/v1/") and request.path != "/api/v1/login" and not logged():
        return jsonify({"ok": False, "error": "unauthorized"}), 401

def _api_json():
    return request.get_json(silent=True) or {}

def _api_result(ok, **extra):
    payload = {"ok": bool(ok)}
    payload.update(extra)
    return jsonify(payload), (200 if ok else 400)

@app.route("/api/v1/login", methods=["POST"])
def api_login():
    password = str(_api_json().get("password", ""))
    if password != PASSWORD:
        time.sleep(0.8)
        return jsonify({"ok": False, "error": "Wrong Password"}), 401
    return jsonify({"ok": True, "token": issue_api_token(), "version": VERSION,
                    "hostname": socket.gethostname()})

@app.route("/api/v1/ping")
def api_ping():
    return jsonify({"ok": True, "version": VERSION, "hostname": socket.gethostname(),
                    "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})

@app.route("/api/v1/overview")
def api_overview():
    values = _dashboard_values(request.args.get("domain", ""), request.args.get("client", ""))
    queries, domain, client = values.pop("recent")
    values["recent"] = {"queries": queries, "domain": domain, "client": client}
    values["notes"] = get_secure_notes()
    values["version"] = VERSION
    values["app_build"] = app_build()
    values["ok"] = True
    return jsonify(values)

@app.route("/api/v1/router/devices")
def api_router_devices():
    return jsonify(router_devices(fresh=request.args.get("fresh") == "1"))

@app.route("/api/v1/router/block", methods=["POST"])
def api_router_block():
    data = _api_json()
    try:
        router_set_blocked(data.get("mac"), True, str(data.get("name", "")))
    except RouterError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    log_event("device_block", f"{data.get('name') or data.get('mac')} blocked", "Blocked from the app", mac=_norm_mac(data.get("mac")), auto=False)
    return jsonify(router_devices(fresh=True))

@app.route("/api/v1/router/unblock", methods=["POST"])
def api_router_unblock():
    try:
        router_set_blocked(_api_json().get("mac"), False)
    except RouterError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    mac = _norm_mac(_api_json().get("mac"))
    schedule_forget(mac)
    log_event("device_block", f"{_api_json().get('name') or (device_meta().get(mac, {}).get('name')) or mac} unblocked", "Unblocked from the app", mac=mac, auto=False)
    return jsonify(router_devices(fresh=True))

@app.route("/api/v1/router/status")
def api_router_status():
    data = router_status(fresh=request.args.get("fresh") == "1")
    try:
        hours = int(request.args.get("hours", "24"))
    except ValueError:
        hours = 24
    data["history"] = router_history(hours)
    return jsonify(data)

@app.route("/api/v1/router/live")
def api_router_live():
    return jsonify(router_live())

@app.route("/api/v1/router/usage")
def api_router_usage():
    try:
        return jsonify(router_usage(int(request.args.get("days", "30"))))
    except ValueError:
        return jsonify(router_usage())

@app.route("/api/router-live")
def router_live_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    return jsonify(router_live())

@app.route("/api/router-usage")
def router_usage_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    return jsonify(router_usage(30))

@app.route("/api/router-status")
def router_status_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    data = router_status(fresh=request.args.get("fresh") == "1")
    data["history"] = router_history(24)
    return jsonify(data)

@app.route("/api/v1/ips")
def api_ips():
    _CACHE.pop("server_ips", None)
    data = server_ips()
    data["ok"] = True
    return jsonify(data)

@app.route("/api/v1/quick")
def api_quick():
    return jsonify(_quick_status_payload())

@app.route("/api/v1/net")
def api_net():
    data = net_counters()
    data["tailscale"] = tailscale_traffic()
    data["quota"] = network_traffic_quota()
    data["ok"] = True
    return jsonify(data)

@app.route("/api/v1/queries")
def api_queries():
    try:
        limit = int(request.args.get("limit", 25))
    except ValueError:
        limit = 25
    queries, domain, client = recent_queries(request.args.get("domain", ""), request.args.get("client", ""), limit)
    return jsonify({"ok": True, "queries": queries, "domain": domain, "client": client,
                    "summary": query_counts_24h(domain, client)})

@app.route("/api/v1/update-status")
def api_update_status():
    return jsonify({"ok": True, "os": update_status(), "pihole": pihole_update_status()})

@app.route("/api/v1/outages")
def api_outages():
    return jsonify({"ok": True, "outages": internet_outage_rows()})

@app.route("/api/v1/cron/logs")
def api_cron_logs():
    res = subprocess.run("journalctl -u cron -n 60 --no-pager 2>/dev/null || grep CRON /var/log/syslog -n 50 2>/dev/null || echo 'Cron system journal logs unavailable.'", shell=True, capture_output=True, text=True)
    return jsonify({"ok": True, "logs": res.stdout.strip() or "No recent cron log entries found."})

def device_usage_report():
    """Per-device activity over the last 24 h. The router has no per-device byte
    counters, so the signal is Pi-hole DNS query counts. Sorted most-active first."""
    data = router_devices()
    rows = []
    for d in data.get("devices", []):
        dns = d.get("dns") or {}
        q = int(dns.get("queries") or 0)
        b = int(dns.get("blocked") or 0)
        rows.append({
            "name": d.get("name") or d.get("ipv4") or d.get("mac") or "",
            "ipv4": d.get("ipv4") or "",
            "ipv6": d.get("ipv6") or [],
            "mac": d.get("mac") or "",
            "online": bool(d.get("online")),
            "is_server": bool(d.get("is_server")),
            "queries": q,
            "blocked": b,
            "allowed": max(0, q - b),
        })
    rows.sort(key=lambda r: (r["queries"], r["allowed"]), reverse=True)
    return {
        "ok": data.get("ok", True),
        "error": data.get("error"),
        "devices": rows,
        "window": "24h",
        "metric": "dns_queries",
        "total_queries": sum(r["queries"] for r in rows),
        "total_blocked": sum(r["blocked"] for r in rows),
        "router": data.get("router"),
        "updated": data.get("updated") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }

def _usage_report_csv(rep):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Device", "IPv4", "IPv6", "DNS queries (24h)", "Blocked", "Allowed", "Online"])
    for r in rep["devices"]:
        w.writerow([r["name"], r["ipv4"], " ".join(r["ipv6"]), r["queries"],
                    r["blocked"], r["allowed"], "yes" if r["online"] else "no"])
    return out.getvalue()

@app.route("/api/v1/usage/report")
def api_usage_report():
    return jsonify(device_usage_report())

@app.route("/api/v1/usage/report.csv")
def api_usage_report_csv():
    rep = device_usage_report()
    fname = f"device-usage-{datetime.now():%Y%m%d-%H%M}.csv"
    return app.response_class(
        _usage_report_csv(rep), mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'})

@app.route("/api/v1/traffic/report")
def api_traffic_report():
    try:
        history = load_traffic_history()["days"]
        rows = []
        for date_str in sorted(history.keys(), reverse=True):
            d = history[date_str]
            rx, tx = d.get("rx", 0), d.get("tx", 0)
            rows.append({"date": date_str, "raw_rx": rx, "raw_tx": tx, "rx": fmt_bytes(rx),
                         "tx": fmt_bytes(tx), "combined": fmt_bytes(rx + tx)})
        return jsonify({"ok": True, "reports": rows})
    except Exception as exc:
        return jsonify({"ok": False, "reports": [], "error": str(exc)})

@app.route("/api/v1/youtube")
def api_youtube_state():
    return youtube_state_api()

@app.route("/api/v1/youtube/save", methods=["POST"])
def api_youtube_save():
    return youtube_save_api()

@app.route("/api/v1/youtube/toggle", methods=["POST"])
def api_youtube_toggle():
    return youtube_toggle_api()

@app.route("/api/v1/action/<path:name>", methods=["POST"])
def api_action(name):
    return action(name)

@app.route("/api/v1/service/<sname>/<act>", methods=["POST"])
def api_service(sname, act):
    return _api_result(_control_service(sname, act), service=sname, action=act, state=svc(sname))

@app.route("/api/v1/docker/<act>/<container_id>", methods=["POST"])
def api_docker(act, container_id):
    return _api_result(_docker_action(act, container_id), containers=docker_containers())

@app.route("/api/v1/pihole/pause", methods=["POST"])
def api_pihole_pause():
    ok = _pihole_pause(_api_json().get("minutes"))
    return _api_result(ok, pause=pihole_pause_state(), status=pihole())

@app.route("/api/v1/domain/<act>", methods=["POST"])
def api_domain(act):
    return _api_result(update_domain_list(act, str(_api_json().get("domain", ""))))

@app.route("/api/v1/notes", methods=["GET"])
def api_notes():
    return jsonify({"ok": True, "notes": get_secure_notes()})

@app.route("/api/v1/notes", methods=["POST"])
def api_notes_add():
    data = _api_json()
    return _api_result(_add_note(data.get("title"), data.get("content")), notes=get_secure_notes())

@app.route("/api/v1/notes/<nid>", methods=["DELETE"])
def api_notes_delete(nid):
    return _api_result(_delete_note(nid), notes=get_secure_notes())

@app.route("/api/v1/cron", methods=["GET"])
def api_cron_list():
    return jsonify({"ok": True, "jobs": cron_jobs()})

@app.route("/api/v1/cron/toggle/<user>/<int:line_idx>", methods=["POST"])
def api_cron_toggle(user, line_idx):
    return _api_result(_cron_toggle(user, line_idx), jobs=cron_jobs())

@app.route("/api/v1/cron/edit", methods=["POST"])
def api_cron_edit():
    data = _api_json()
    return _api_result(_cron_edit(data.get("user"), data.get("line_idx", -1), data.get("schedule", "")), jobs=cron_jobs())

@app.route("/api/v1/cleanup-cache", methods=["POST"])
def api_cleanup_cache():
    return _api_result(_cleanup_cache())

@app.route("/api/v1/deploy", methods=["POST"])
def api_deploy():
    result = _web_deploy(str(_api_json().get("repo_url", "")))
    return _api_result(result.get("deploy") == "ok", **result)

@app.route("/api/v1/events")
def api_events():
    try:
        since = int(request.args.get("since", "0") or 0)
        limit = int(request.args.get("limit", "100") or 100)
    except ValueError:
        since, limit = 0, 100
    kinds = [k for k in request.args.get("kinds", "").split(",") if k]
    return jsonify(list_events(since, limit, kinds or None))

@app.route("/api/events")
def events_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    data = list_events(0, 60)
    # The same Arabic wording the Telegram messages use.
    data["events"] = [{**e, "title_ar": tg_event_title(str(e.get("title") or "")), "detail_ar": tg_event_detail(e)} for e in data["events"]]
    return jsonify(data)

@app.route("/api/v1/notify-rules")
def api_notify_rules():
    return jsonify(notify_rules_payload())

@app.route("/api/notify-rules", methods=["GET", "POST"])
def notify_rules_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    if request.method == "POST":
        save_notify_rules(request.get_json(silent=True) or {})
    return jsonify(notify_rules_payload())

# --- Push notifications to the app through Firebase Cloud Messaging.
#     The server only makes outgoing HTTPS calls to Google, like Telegram.
#     The service-account key stays in /etc/dashboard (never in this repo);
#     its path can be changed with FCM_SERVICE_ACCOUNT in dashboard.env. ---
FCM_KEY_FILE = os.environ.get("FCM_SERVICE_ACCOUNT", "/etc/dashboard/fcm-service-account.json")
PUSH_TOKENS_FILE = "/home/saif/.dashboard_push_tokens.json"
_PUSH_LOCK = threading.Lock()
_FCM_AUTH = {"token": None, "exp": 0}

def _fcm_key():
    try:
        with open(FCM_KEY_FILE) as fh:
            key = json.load(fh)
        return key if key.get("private_key") and key.get("client_email") else None
    except (OSError, ValueError):
        return None

def push_configured():
    return _fcm_key() is not None

def google_token(key, scope):
    """An access token for the service account, limited to one scope."""
    import jwt  # PyJWT with cryptography, both from the system packages
    now = int(time.time())
    uri = key.get("token_uri", "https://oauth2.googleapis.com/token")
    assertion = jwt.encode({"iss": key["client_email"], "scope": scope, "aud": uri, "iat": now, "exp": now + 3600},
                           key["private_key"], algorithm="RS256")
    body = urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion}).encode()
    with urllib.request.urlopen(uri, data=body, timeout=15) as r:
        res = json.loads(r.read())
    return res["access_token"], now + int(res.get("expires_in", 3600))

def _fcm_access_token(key):
    if not _FCM_AUTH["token"] or time.time() >= _FCM_AUTH["exp"] - 120:
        token, exp = google_token(key, "https://www.googleapis.com/auth/firebase.messaging")
        _FCM_AUTH.update(token=token, exp=exp)
    return _FCM_AUTH["token"]

def push_tokens():
    rows = _load_json(PUSH_TOKENS_FILE, {})
    return rows if isinstance(rows, dict) else {}

def push_register(token, name=""):
    token = str(token or "").strip()
    if not (20 <= len(token) <= 4096) or not re.fullmatch(r"[A-Za-z0-9_:\-\.]+", token):
        raise ValueError("Invalid push token.")
    with _PUSH_LOCK:
        rows = push_tokens()
        old = rows.get(token, {})
        rows[token] = {"name": str(name or old.get("name", ""))[:60], "added": old.get("added", int(time.time())), "seen": int(time.time())}
        _save_json(PUSH_TOKENS_FILE, rows)
    return len(rows)

def push_unregister(token):
    with _PUSH_LOCK:
        rows = push_tokens()
        rows.pop(str(token or ""), None)
        _save_json(PUSH_TOKENS_FILE, rows)

def push_send(data, tokens=None, android=None):
    """Send a data message to every registered phone. Returns (sent, errors)."""
    key = _fcm_key()
    if not key:
        return 0, ["Firebase is not set up on the server."]
    tokens = list(push_tokens()) if tokens is None else tokens
    if not tokens:
        return 0, ["No phone has registered for notifications yet."]
    try:
        access = _fcm_access_token(key)
    except Exception as exc:
        return 0, [f"Firebase login failed: {exc}"]
    url = f"https://fcm.googleapis.com/v1/projects/{key['project_id']}/messages:send"
    payload = {k: str(v) for k, v in data.items() if v is not None}
    sent, errors, dead = 0, [], []
    for tok in tokens:
        msg = {"message": {"token": tok, "data": payload, "android": android or {"priority": "high", "ttl": "86400s"}}}
        req = urllib.request.Request(url, data=json.dumps(msg).encode(), method="POST",
                                     headers={"Authorization": f"Bearer {access}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15):
                sent += 1
        except urllib.error.HTTPError as exc:
            text = exc.read().decode("utf-8", "replace")
            if exc.code == 404 or "UNREGISTERED" in text:
                dead.append(tok)          # app uninstalled or token replaced
            else:
                errors.append(f"HTTP {exc.code}")
                if exc.code == 401:
                    _FCM_AUTH["token"] = None
        except OSError as exc:
            errors.append(str(exc))
    for tok in dead:
        push_unregister(tok)
    return sent, errors

# The phone's home-screen widgets read the server about every ten minutes. A
# change they show is announced with an empty message, so they read it right
# away. It carries no values and shows no notification.
WIDGET_KINDS = {"power", "genbal", "internet", "fiber", "service", "youtube", "pihole", "server", "temperature", "disk"}
WIDGET_PING_GAP = 60
_WIDGET_PING = {"last": 0.0, "timer": None}
_WIDGET_PING_LOCK = threading.Lock()

def widget_ping():
    """At most one message a minute; the last change in between still gets one."""
    if not push_configured() or not push_tokens():
        return
    with _WIDGET_PING_LOCK:
        if _WIDGET_PING["timer"]:
            return
        wait = max(2.0, _WIDGET_PING["last"] + WIDGET_PING_GAP - time.time())
        _WIDGET_PING["timer"] = t = threading.Timer(wait, _widget_ping_send)
        t.daemon = True
        t.start()

def _widget_ping_send():
    with _WIDGET_PING_LOCK:
        _WIDGET_PING.update(last=time.time(), timer=None)
    try:
        push_send({"type": "widget"}, android={"priority": "normal", "ttl": "900s", "collapse_key": "widget"})
    except Exception as exc:
        print(f"widget ping: {exc}", flush=True)

def push_event_async(event):
    if not push_configured() or not push_tokens() or not event_should_notify(event):
        return
    data = {"type": "event", "id": event.get("id"), "kind": event.get("kind"), "level": event.get("level"),
            "title": event.get("title"), "detail": event.get("detail", ""), "t": event.get("t"),
            "mac": event.get("mac"), "ask": "1" if event.get("ask") else None, "since": event.get("since"), "diag": event.get("diag"), "slot": event.get("slot"),
            "url": event.get("url")}
    threading.Thread(target=_push_or_note, args=(data,), name="push", daemon=True).start()

def _push_or_note(data):
    """With the internet down Google is out of reach: the event is marked, and
    the app's own background check (home Wi-Fi) shows it instead."""
    sent, errors = push_send(data)
    if sent or not errors:
        return
    with _EVENTS_LOCK:
        rows = _load_json(EVENTS_FILE, [])
        for e in rows:
            if str(e.get("id")) == str(data["id"]):
                e["undelivered"] = True
        _save_json(EVENTS_FILE, rows)

@app.route("/api/v1/push/register", methods=["POST"])
def api_push_register():
    data = _api_json()
    try:
        count = push_register(data.get("token"), data.get("name", ""))
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    return jsonify({"ok": True, "phones": count, "configured": push_configured()})

@app.route("/api/v1/push/unregister", methods=["POST"])
def api_push_unregister():
    push_unregister(_api_json().get("token"))
    return jsonify({"ok": True})

@app.route("/api/v1/push/test", methods=["POST"])
def api_push_test():
    token = _api_json().get("token")
    sent, errors = push_send({"type": "test", "title": "Test notification", "detail": "Notifications reach this phone.", "t": int(time.time())},
                             tokens=[token] if token else None)
    return jsonify({"ok": sent > 0, "sent": sent, "error": "; ".join(errors) if errors and not sent else None})

# --- Telegram: plain notifications to people chosen on the dashboard or in
#     the app (name + chat ID + which kinds of events). Send only: the bot's
#     command scripts answer only their own allowed chats, so a chat added
#     here gets messages and nothing else. The bot token stays in
#     dashboard.env (TELEGRAM_BOT_TOKEN), never in this file or the API. ---
TELEGRAM_FILE = "/home/saif/.dashboard_telegram.json"
TELEGRAM_AR_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "telegram_ar.json")
TELEGRAM_MAX = 10
TELEGRAM_RETRY_HOURS = 6     # messages that failed while the internet was down
TELEGRAM_QUEUE_MAX = 60
_TG_LOCK = threading.Lock()
_TG_QUEUE = []               # [chat_id, text, time, recipient id]
_TG_BOT = {"name": "", "t": 0}
CHAT_ID_RE = re.compile(r"-?\d{5,16}")

def telegram_token():
    tok = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    return tok if re.fullmatch(r"\d{5,12}:[A-Za-z0-9_-]{30,64}", tok) else ""

def _tg_load():
    rows = _load_json(TELEGRAM_FILE, [])
    cats = {k for k, _, _, _ in NOTIFY_CATEGORIES}
    out = []
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and CHAT_ID_RE.fullmatch(str(r.get("chat_id", ""))):
            r["cats"] = [c for c in r.get("cats", []) if c in cats]
            out.append(r)
    return out

def telegram_recipients():
    return _tg_load()

def _tg_clean_name(name):
    name = re.sub(r"[\x00-\x1f\x7f]", "", str(name or "")).strip()[:40]
    if not name:
        raise ValueError("Write a name.")
    return name

def telegram_save(data):
    """Add (no id) or change a recipient. Returns the saved row."""
    data = data if isinstance(data, dict) else {}
    cats = {k for k, _, _, _ in NOTIFY_CATEGORIES}
    with _TG_LOCK:
        rows = _tg_load()
        rid = str(data.get("id") or "")
        row = next((r for r in rows if r.get("id") == rid), None) if rid else None
        if rid and row is None:
            raise LookupError("This recipient no longer exists.")
        if row is None:
            if len(rows) >= TELEGRAM_MAX:
                raise ValueError(f"At most {TELEGRAM_MAX} Telegram recipients.")
            row = {"id": secrets.token_hex(4), "added": int(time.time()), "on": True, "cats": []}
            rows.append(row)
            if "chat_id" not in data or "name" not in data:
                rows.pop()
                raise ValueError("Write a name and a chat ID.")
        if "name" in data:
            row["name"] = _tg_clean_name(data["name"])
        if "chat_id" in data:
            cid = str(data["chat_id"]).strip().replace(" ", "")
            if not CHAT_ID_RE.fullmatch(cid):
                raise ValueError("The chat ID is a number, like 123456789 (groups start with -).")
            if any(r is not row and r.get("chat_id") == cid for r in rows):
                raise ValueError("This chat ID is already in the list.")
            if row.get("chat_id") != cid:
                row.pop("error", None)
            row["chat_id"] = cid
        if "cats" in data and isinstance(data["cats"], list):
            row["cats"] = [k for k, _, _, _ in NOTIFY_CATEGORIES if k in set(map(str, data["cats"])) & cats]
        if "on" in data:
            row["on"] = bool(data["on"])
        _save_json(TELEGRAM_FILE, rows)
    return dict(row)

def telegram_delete(rid):
    with _TG_LOCK:
        rows = _tg_load()
        left = [r for r in rows if r.get("id") != str(rid or "")]
        if len(left) == len(rows):
            raise LookupError("This recipient no longer exists.")
        _save_json(TELEGRAM_FILE, left)
        _TG_QUEUE[:] = [q for q in _TG_QUEUE if q[3] != str(rid)]

def _tg_mark(rid, error):
    with _TG_LOCK:
        rows = _tg_load()
        for r in rows:
            if r.get("id") == rid:
                if error:
                    r["error"] = error
                else:
                    r.pop("error", None)
                    r["last_ok"] = int(time.time())
        _save_json(TELEGRAM_FILE, rows)

def _tg_error_text(code, desc):
    d = (desc or "").lower()
    if "chat not found" in d or "user not found" in d:
        return "Chat not found: open the bot from that Telegram account and press Start."
    if "blocked by the user" in d or "deactivated" in d:
        return "This person blocked the bot. They must open it and press Start again."
    if code == 401:
        return "The bot token on the server is wrong."
    return f"Telegram refused the message ({code}): {desc}"[:200]

def telegram_send(chat_id, text):
    """(True, "") or (False, reason). reason "offline" means retry later."""
    tok = telegram_token()
    if not tok:
        return False, "Telegram is not set up on the server (TELEGRAM_BOT_TOKEN)."
    body = urlencode({"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": "true"}).encode()
    try:
        with urllib.request.urlopen(f"https://api.telegram.org/bot{tok}/sendMessage", data=body, timeout=15) as r:
            ok = json.loads(r.read()).get("ok")
        return (True, "") if ok else (False, "Telegram did not accept the message.")
    except urllib.error.HTTPError as exc:
        try:
            desc = json.loads(exc.read()).get("description", "")
        except ValueError:
            desc = ""
        if exc.code == 429 or exc.code >= 500:
            return False, "offline"
        return False, _tg_error_text(exc.code, desc)
    except (OSError, ValueError):
        return False, "offline"   # no internet: kept and sent when it is back

def telegram_bot_name():
    """@name of the bot, so the dashboard can say which bot to open."""
    tok = telegram_token()
    if not tok:
        return ""
    if _TG_BOT["name"] or time.time() - _TG_BOT["t"] < 600:
        return _TG_BOT["name"]
    _TG_BOT["t"] = time.time()
    try:
        with urllib.request.urlopen(f"https://api.telegram.org/bot{tok}/getMe", timeout=8) as r:
            _TG_BOT["name"] = json.loads(r.read()).get("result", {}).get("username", "") or ""
    except (OSError, ValueError):
        pass
    return _TG_BOT["name"]

# Arabic wording, the same as the app's (lib/events.dart). Captured text in
# {tN} is looked up in telegram_ar.json (sound names, family roles…).
_TG_RULES = [(re.compile(a), b) for a, b in [
    (r'^Still on the generator\?$', '⚡ بعدها الكهرباء مولدة؟'),
    (r'^Internet is slow$', 'الإنترنت ضعيف'),
    (r'^Repaired: (.+)$', '🔧 انصلحت: {t1}'),
    (r'^Could not repair (.+)$', 'ما كدر السيرفر يصلح: {t1}'),
    (r'^Freed disk space$', '🧹 السيرفر فرّغ مساحة'),
    (r'^Server battery (\d+)%$', '🔋 بطارية السيرفر {1}%'),
    (r'^Battery (\d+)%: shutting down in 1 minute$', '🔋 البطارية {1}%: السيرفر راح يطفي بعد دقيقة'),
    (r'^Server shut down safely$', 'السيرفر طفى بأمان'),
    (r'^Today at home$', '🏠 ملخص اليوم'),
    (r'^Power source: National grid$', '⚡ الكهرباء هسه: وطنية'),
    (r'^Power source: Generator$', '⚡ الكهرباء هسه: مولدة'),
    (r'^Enter the generator balance$', '⛽ اكتب رصيد المولدة'),
    (r'^Generator used more than usual$', '⚠️ المولدة صرفت أكثر من المعتاد'),
    (r'^Fire alarm sound · (.+) dB$', '🔥 صوت إنذار حريق بالبيت ({1} dB)'),
    (r'^Alarm or siren sound · (.+) dB$', '🚨 صوت صافرة إنذار بالبيت ({1} dB)'),
    (r'^Sounds from (\d+:\d+) to (\d+:\d+)$', '🔊 أصوات البيت من {h1} إلى {h2}'),
    (r'^Loud voice: (.+) · (.+) dB for (\d+) s$', 'صوت عالي: {t1} ({2} dB لمدة {3} ثانية)'),
    (r'^Loud sound: (.+) · (.+) dB for (\d+) s$', 'صوت عالي بالبيت: {t1} ({2} dB لمدة {3} ثانية)'),
    (r'^Loud sound: (.+) dB for (\d+) s$', 'صوت عالي بالبيت: {1} dB لمدة {2} ثانية'),
    (r'^Sound alert settings changed$', 'تغيّرت إعدادات تنبيه الصوت'),
    (r'^Router restarting$', 'الراوتر دا يسوي ريستارت'),
    (r'^Reboot requested$', 'انطلب ريستارت'),
    (r'^Router reboot failed$', 'ريستارت الراوتر فشل'),
    (r'^Router did not restart$', 'الراوتر ما سوى ريستارت'),
    (r'^Server rebooting$', 'السيرفر دا يسوي ريستارت'),
    (r'^YouTube blocked$', 'اليوتيوب انحظر'),
    (r'^YouTube unblocked$', 'اليوتيوب انفتح'),
    (r'^Pi-hole blocking on$', 'حجب Pi-hole اشتغل'),
    (r'^Pi-hole blocking off$', 'حجب Pi-hole انطفى'),
    (r'^(.+) turned on$', '{1} اشتغل'),
    (r'^(.+) turned off$', '{1} انطفى'),
    (r'^New device joined: (.+)$', 'جهاز جديد دخل على الشبكة: {1}'),
    (r'^(.+) blocked by schedule$', '{1} انحظر حسب الجدول'),
    (r'^(.+) unblocked, schedule ended$', '{1} انفك حظره، انتهى وقت الجدول'),
    (r'^Schedule could not block (.+)$', 'الجدول ما كدر يحظر {1}'),
    (r'^Schedule could not unblock (.+)$', 'الجدول ما كدر يفك حظر {1}'),
    (r'^Schedule "(.+)" created$', 'انضاف جدول "{1}"'),
    (r'^Fiber signal weak: Rx (.+)$', 'إشارة الفايبر ضعيفة: Rx {1}'),
    (r'^Fiber link down$', 'انقطع خط الفايبر'),
    (r'^Fiber back to normal: Rx (.+)$', 'الفايبر رجع طبيعي: Rx {1}'),
    (r'^Internet is down$', 'الإنترنت مقطوع'),
    (r'^Internet is back$', 'الإنترنت رجع'),
    (r'^Disk (\d+)% full$', 'الهارد ممتلئ {1}%'),
    (r'^Disk back to (\d+)%$', 'الهارد رجع إلى {1}%'),
    (r'^Server hot: (.+)$', 'السيرفر حار: {1}'),
    (r'^Server temperature normal: (.+)$', 'حرارة السيرفر طبيعية: {1}'),
    (r'^Server started$', 'السيرفر اشتغل (إعادة تشغيل)'),
    (r'^App (\S+) is ready$', 'نسخة {1} من التطبيق جاهزة'),
    (r'^App (\S+) is built$', 'خلص بناء نسخة {1}، تنتظر موافقتك'),
    (r'^App (\S+) build failed$', 'فشل بناء نسخة {1}'),
    (r'^Dashboard (\S+) started$', 'الداشبورد {1} اشتغل'),
    (r'^Wake-on-LAN sent to (.+)$', 'انرسل أمر التشغيل (Wake-on-LAN) إلى {1}'),
    (r'^(.+) is running$', '{1} شغّال'),
    (r'^(.+) stopped$', '{1} وكف'),
    (r'^(.+) unblocked$', '{1} انفك حظره'),
    (r'^(.+) blocked$', '{1} انحظر'),
]]
_TG_AR = {"d": None}

def _tg_ar(s):
    if _TG_AR["d"] is None:
        _TG_AR["d"] = _load_json(TELEGRAM_AR_FILE, {})
    return _TG_AR["d"].get(s, s)

def _tg_bidi(s):
    return f"⁨{s}⁩" if s else s

def _tg_duration(h, m):
    def unit(n, one, two, few):
        return one if n == 1 else two if n == 2 else f"{n} {few if n <= 10 else one}"
    return " و".join(([unit(h, "ساعة", "ساعتين", "ساعات")] if h > 0 else []) +
                     ([unit(m, "دقيقة", "دقيقتين", "دقايق")] if m > 0 else []))

def _tg_times(n):
    return "مرة" if n == 1 else "مرتين" if n == 2 else f"{n} {'مرات' if n <= 10 else 'مرة'}"

def tg_event_title(title):
    for rx, ar in _TG_RULES:
        m = rx.match(title)
        if m:
            out = ar
            for i, g in enumerate(m.groups(), 1):
                out = out.replace(f"{{h{i}}}", _tg_bidi(clock12_text(g, True))).replace(f"{{t{i}}}", _tg_bidi(_tg_ar(g or ""))).replace(f"{{{i}}}", _tg_bidi(g or ""))
            return out
    return _tg_ar(title)

def _tg_hm(m, a=1):
    return int(m.group(a) or 0), int(m.group(a + 1) or 0)

def _tg_summary_part(p):
    m = re.match(r'^(National grid|Generator) (?:(\d+) h)? ?(?:(\d+) min)?$', p)
    if m:
        return f"{'مولدة' if m.group(1) == 'Generator' else 'وطنية'}: {_tg_duration(*_tg_hm(m, 2))}"
    m = re.match(r'^(Download|Upload) ([\d.]+ GB)$', p)
    if m:
        return f"{'داونلود' if m.group(1) == 'Download' else 'ابلود'}: {_tg_bidi(m.group(2))}"
    m = re.match(r'^Busiest device: (.+)$', p)
    if m:
        return f"أكثر جهاز نشاطاً: {_tg_bidi(m.group(1))}"
    m = re.match(r'^Loudest: (.+), (\d+) times$', p)
    if m:
        return f"أعلى صوت: {_tg_ar(m.group(1))} ({_tg_times(int(m.group(2)))})"
    return p

def _tg_sound_part(p):
    m = re.match(r'^(.+): (\d+) times$', p)
    if m:
        return f"{_tg_ar(m.group(1))}: {_tg_times(int(m.group(2)))}"
    m = re.match(r'^Loudest: (.+), (\S+) dB at (\d+:\d+)$', p)
    if m:
        return f"أعلى صوت: {_tg_ar(m.group(1))} ({_tg_bidi(m.group(2) + ' dB')}) الساعة {_tg_bidi(clock12_text(m.group(3), True))}"
    return _tg_ar(p)

def _tg_repair_part(p):
    m = re.match(r'^Down for (?:(\d+) h)? ?(?:(\d+) min)?$', p)
    if m:
        return f"بقى مقطوع {_tg_duration(*_tg_hm(m))}"
    m = re.match(r'^Tried (\d+) times in one hour$', p)
    if m:
        return f"حاول {_tg_times(int(m.group(1)))} خلال ساعة"
    m = re.match(r'^([\d.]+ GB) freed, the disk is now (\d+)% full$', p)
    if m:
        return f"تفرّغت {_tg_bidi(m.group(1))}، والهارد هسه ممتلئ {m.group(2)}%"
    m = re.match(r'^Battery at (\d+)%$', p)
    if m:
        return f"البطارية وصلت {m.group(1)}%"
    m = re.match(r'^No power\. It shuts down safely at (\d+)%$', p)
    if m:
        return f"الكهرباء مقطوعة. يطفي بأمان إذا وصلت {m.group(1)}%"
    return _tg_ar(p)

def tg_event_detail(e):
    d = str(e.get("detail") or "")
    kind = e.get("kind")
    if kind == "summary":
        return "\n".join(_tg_summary_part(p) for p in d.split(" · ") if p)
    if kind == "sound_hour":
        return "\n".join(_tg_sound_part(p) for p in d.split(" · ") if p)
    if kind in ("internet", "heal"):
        return "\n".join(_tg_repair_part(p) for p in d.split(" · ") if p)
    m = re.match(r'^Pi-hole group (.+)$', d)
    m2 = re.match(r'^(National grid|Generator) ran for (?:(\d+) h)? ?(?:(\d+) min)?$', d)
    m3 = re.match(r'^Paused for (\d+) min$', d)
    if m:
        return f"مجموعة Pi-hole: {_tg_bidi(m.group(1))}"
    if m2:
        return f"{'المولدة اشتغلت' if m2.group(1) == 'Generator' else 'الوطنية بقت'} {_tg_duration(*_tg_hm(m2, 2))}"
    if m3:
        return f"متوقف {m3.group(1)} دقيقة"
    m4 = re.match(r'^(\d{1,2}:\d{2})[–-](\d{1,2}:\d{2}) · Balance before: (\S+)$', d)
    if kind == "genbal" and m4:
        span = f"{clock12_text(m4.group(1), True)}–{clock12_text(m4.group(2), True)}"
        return f"الفترة {_tg_bidi(span)} · الرصيد قبلها: {_tg_bidi(m4.group(3))}\nافتح التطبيق واكتب الرصيد."
    m5 = re.match(r'^(\d{1,2}:\d{2})[–-](\d{1,2}:\d{2}) · (\S+) kWh an hour, usually (\S+)$', d)
    if kind == "genbal" and m5:
        span = f"{clock12_text(m5.group(1), True)}–{clock12_text(m5.group(2), True)}"
        return f"الفترة {_tg_bidi(span)}: {_tg_bidi(m5.group(3))} كيلوواط بالساعة، والمعتاد {_tg_bidi(m5.group(4))}\nيمكن جهاز ثقيل بقى شغّال، مثل السبلت."
    return _tg_ar(clock12_text(d, True))

def telegram_event_text(e):
    t = datetime.fromtimestamp(e.get("t") or time.time())
    when = f"{t.strftime('%I:%M').lstrip('0')} {'ص' if t.hour < 12 else 'م'} · {t.strftime('%d/%m')}"
    lines = [tg_event_title(str(e.get("title") or ""))]
    detail = tg_event_detail(e)
    if detail:
        lines.append(detail)
    lines.append(f"🕒 {_tg_bidi(when)} — داشبورد البيت")
    return "\n".join(lines)

def telegram_wants(row, e, rules=None):
    """Same rules as the phone, but the kinds come from this recipient."""
    if not row.get("on", True):
        return False
    kind = e.get("kind")
    if e.get("quiet") or kind == "server" and str(e.get("title", "")).startswith("Dashboard"):
        return False
    cat = next((k for k, kinds, _, _ in NOTIFY_CATEGORIES if kind in kinds), None)
    if not cat or cat not in row.get("cats", []):
        return False
    if e.get("auto") is False and not (rules or notify_rules())["manual"]:
        return False
    return True

def telegram_event_async(event):
    if event.get("kind") == "app_update" or not telegram_token():
        return
    rows = [r for r in telegram_recipients() if telegram_wants(r, event)]
    if rows:
        threading.Thread(target=_tg_deliver, args=(rows, telegram_event_text(event)),
                         name="telegram", daemon=True).start()

def _tg_deliver(rows, text, at=None):
    for r in rows:
        ok, err = telegram_send(r["chat_id"], text)
        if ok:
            _tg_mark(r["id"], "")
        elif err == "offline":
            with _TG_LOCK:
                _TG_QUEUE.append([r["chat_id"], text, at or time.time(), r["id"]])
                del _TG_QUEUE[:-TELEGRAM_QUEUE_MAX]
        else:
            _tg_mark(r["id"], err)

def telegram_retry_tick():
    """Send what waited for the internet, oldest first, with a note."""
    with _TG_LOCK:
        now = time.time()
        _TG_QUEUE[:] = [q for q in _TG_QUEUE if now - q[2] < TELEGRAM_RETRY_HOURS * 3600]
        waiting = list(_TG_QUEUE)
    for q in waiting:
        ok, err = telegram_send(q[0], q[1] + "\n(وصلت متأخرة: النت كان مقطوع)")
        if err == "offline":
            return
        with _TG_LOCK:
            if q in _TG_QUEUE:
                _TG_QUEUE.remove(q)
        _tg_mark(q[3], "" if ok else err)

def telegram_payload():
    rows = telegram_recipients()
    waiting = {}
    with _TG_LOCK:
        for q in _TG_QUEUE:
            waiting[q[3]] = waiting.get(q[3], 0) + 1
    return {"ok": True, "configured": bool(telegram_token()), "bot": telegram_bot_name(), "max": TELEGRAM_MAX,
            "categories": [{"key": k, "label": label} for k, _, label, _ in NOTIFY_CATEGORIES if k != "app"],
            "recipients": [{"id": r["id"], "name": r.get("name", ""), "chat_id": r["chat_id"], "on": r.get("on", True),
                            "cats": r.get("cats", []), "error": r.get("error", ""), "last_ok": r.get("last_ok"),
                            "waiting": waiting.get(r["id"], 0)} for r in rows]}

def telegram_test(rid):
    row = next((r for r in telegram_recipients() if r.get("id") == str(rid or "")), None)
    if row is None:
        raise LookupError("This recipient no longer exists.")
    ok, err = telegram_send(row["chat_id"], f"✅ رسالة تجربة من داشبورد البيت\nأهلاً {row.get('name', '')}، الإشعارات راح توصلك هنا.")
    if ok or err != "offline":
        _tg_mark(row["id"], "" if ok else err)
    return ok, ("The server has no internet right now. Try again later." if err == "offline" else err)

def _telegram_api(action):
    data = request.get_json(silent=True) or {}
    try:
        if action == "save":
            telegram_save(data)
        elif action == "delete":
            telegram_delete(data.get("id"))
        elif action == "test":
            ok, err = telegram_test(data.get("id"))
            return jsonify(dict(telegram_payload(), sent=ok, error=err or None)), (200 if ok else 502)
    except LookupError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    return jsonify(telegram_payload())

@app.route("/api/v1/telegram", methods=["GET", "POST"])
def api_v1_telegram():
    return _telegram_api("save") if request.method == "POST" else jsonify(telegram_payload())

@app.route("/api/v1/telegram/<action>", methods=["POST"])
def api_v1_telegram_action(action):
    if action not in ("delete", "test"):
        return jsonify({"ok": False, "error": "Unknown action."}), 404
    return _telegram_api(action)

@app.route("/api/telegram", methods=["GET", "POST"])
def web_telegram():
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    return _telegram_api("save") if request.method == "POST" else jsonify(telegram_payload())

@app.route("/api/telegram/<action>", methods=["POST"])
def web_telegram_action(action):
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    if action not in ("delete", "test"):
        return jsonify({"ok": False, "error": "Unknown action."}), 404
    return _telegram_api(action)

# --- Sound alerts: the server's own microphone. Only the LEVEL is computed,
#     once per second, in memory; no audio is ever stored or sent. A level
#     above the threshold for `duration` seconds becomes a "sound" event
#     (push notification), then waits `cooldown_min` before the next one. ---
SOUND_FILE = "/home/saif/.dashboard_sound.json"
SOUND_HISTORY_FILE = "/home/saif/.dashboard_sound_history.json"
SOUND_DEVICE = os.environ.get("SOUND_DEVICE", "plughw:0,0")
SOUND_RATE = 16000
SOUND_DEFAULTS = {"enabled": True, "threshold": -35, "duration": 3, "cooldown_min": 10, "boost": 1,
                  "voices": True, "man_max": 200, "woman_max": 330,
                  "night": True, "night_threshold": -45, "night_from": 23, "night_to": 6}
_SOUND = {"level": None, "peak": None, "live": [], "minutes": [], "error": "", "running": False,
          "over": 0, "last_alert": 0, "minute": None, "restart": False}
_SOUND_LOCK = threading.Lock()

def sound_settings():
    saved = _load_json(SOUND_FILE, {})
    saved = saved if isinstance(saved, dict) else {}
    out = dict(SOUND_DEFAULTS)
    for k, d in SOUND_DEFAULTS.items():
        v = saved.get(k, d)
        out[k] = bool(v) if isinstance(d, bool) else (v if isinstance(v, (int, float)) and not isinstance(v, bool) else d)
    out["threshold"] = max(-80, min(0, int(out["threshold"])))
    out["duration"] = max(1, min(30, int(out["duration"])))
    out["cooldown_min"] = max(1, min(240, int(out["cooldown_min"])))
    out["boost"] = max(0, min(3, int(out["boost"])))
    out["man_max"] = max(100, min(400, int(out["man_max"])))
    out["woman_max"] = max(out["man_max"] + 10, min(600, int(out["woman_max"])))
    out["night_threshold"] = max(-80, min(0, int(out["night_threshold"])))
    out["night_from"] = int(out["night_from"]) % 24
    out["night_to"] = int(out["night_to"]) % 24
    return out

def sound_is_night(st, now=None):
    h, a, b = datetime.fromtimestamp(now or time.time()).hour, st["night_from"], st["night_to"]
    return bool(st["night"]) and (a <= h < b if a < b else a != b and (h >= a or h < b))

def sound_threshold(st, now=None):
    return st["night_threshold"] if sound_is_night(st, now) else st["threshold"]

def save_sound_settings(data):
    cur = sound_settings()
    for k in SOUND_DEFAULTS:
        if k in data:
            cur[k] = data[k]
    _save_json(SOUND_FILE, cur)
    cur = sound_settings()
    _sound_apply_boost(cur["boost"])
    return cur

def _sound_apply_boost(steps):
    # Internal Mic Boost: 0..3 steps of 12 dB. Too high and the laptop's own
    # fan fills the meter; 1 kept a quiet room near -54 dB in testing.
    try:
        subprocess.run(["amixer", "-q", "-c", "0", "sset", "Internal Mic Boost", str(int(steps))],
                       timeout=5, capture_output=True)
    except (OSError, subprocess.SubprocessError):
        pass

# --- Who was loud: each loud stretch is sorted by voice pitch into man
#     (father), woman (mother) or child. No enrolment and no stored audio:
#     the samples of a loud stretch live in memory until its pitch is
#     worked out, then only [time, seconds, loudest dB, pitch Hz, group]
#     is kept. Pitch overlaps when people shout, so the limits are editable. ---
VOICE_FILE = "/home/saif/.dashboard_voices.json"
# Short clips of non-human loud sounds (never voices), so the app can play
# back what a mystery sound actually was. Kept local, pruned by age and count.
SOUND_CLIP_DIR = "/home/saif/.dashboard_sound_clips"
SOUND_CLIP_DAYS = 30
SOUND_CLIP_MAX = 500
VOICE_GROUPS = ("man", "woman", "child", "other")
_VOICE = {"buf": bytearray(), "loudest": -99.0, "start": 0, "quiet": 0, "secs": 0}
_VOICE_LOCK = threading.Lock()
_VOICE_RATE = 4000  # samples are averaged 4:1 before the pitch search

def voice_pitch(samples, rate=_VOICE_RATE):
    """Median pitch (Hz) of the voiced frames and the voiced share, from
    normalised autocorrelation over 40 ms frames; (None, 0) if unvoiced."""
    import math
    n = int(rate * 0.04)
    lo, hi = int(rate / 600), int(rate / 70)
    energies = []
    frames = []
    for i in range(0, len(samples) - n - hi, n):
        f = samples[i:i + n + hi]
        e = sum(x * x for x in f[:n])
        frames.append(f); energies.append(e)
    if not frames:
        return None, 0.0
    top = max(energies) or 1
    pitches, considered = [], 0
    for f, e in zip(frames, energies):
        if e < top * 0.1:  # only the loud part of the stretch
            continue
        considered += 1
        mean = sum(f) / len(f)
        f = [x - mean for x in f]
        e0 = sum(x * x for x in f[:n]) or 1
        best = []
        for lag in range(1, hi + 1):  # best[i] is lag i + 1
            num = 0.0; e1 = 0.0
            for j in range(n):
                y = f[j + lag]
                num += f[j] * y; e1 += y * y
            best.append(num / math.sqrt(e0 * (e1 or 1)))
        # A voice repeats: its autocorrelation dips, then rises to a peak at
        # the pitch period. Smooth sounds (thuds, rumble, fan) only fall
        # from lag 0, so their "best" sits at the shortest lag (667 Hz);
        # those have no real peak and are not voiced.
        dip = next((i for i in range(1, len(best) - 1) if best[i] <= best[i - 1] and best[i] <= best[i + 1]), None)
        if dip is None:
            continue
        peaks = [i for i in range(max(dip + 1, lo - 1), len(best) - 1) if best[i] >= best[i - 1] and best[i] >= best[i + 1]]
        if not peaks:
            continue
        peak = max(best[i] for i in peaks)
        if peak < 0.55:
            continue
        # The first peak close to the best one avoids picking an octave too low.
        k = next(i for i in peaks if best[i] >= peak * 0.9)
        shift = 0.0
        if 0 < k < len(best) - 1:
            a, b, c = best[k - 1], best[k], best[k + 1]
            d = a - 2 * b + c
            shift = 0.5 * (a - c) / d if d else 0.0
        pitches.append(rate / (k + 1 + shift))
    if not considered:
        return None, 0.0
    share = len(pitches) / considered
    if not pitches:
        return None, share
    pitches.sort()
    return pitches[len(pitches) // 2], share

def voice_group(pitch, share, st):
    if pitch is None or share < 0.25:
        return "other"
    if pitch <= st["man_max"]:
        return "man"
    if pitch <= st["woman_max"]:
        return "woman"
    return "child"

# --- Naming the sound: a local AI model (YAMNet, 521 sound classes) runs in
#     its own virtualenv in SOUND_AI_DIR; without it, voices are still sorted
#     by pitch and the rest stays "other". Nothing leaves this machine. ---
SOUND_AI_DIR = os.environ.get("SOUND_AI_DIR", "/home/saif/sound-ai")
SOUND_AI_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sound_ai.py")
# key, English label (the app translates it), AudioSet classes
SOUND_KINDS = [
    ("fire_alarm", "Fire alarm", {"Smoke detector, smoke alarm", "Fire alarm"}),
    ("alarm", "Alarm or siren", {"Alarm", "Siren", "Civil defense siren", "Buzzer", "Alarm clock", "Car alarm",
                                 "Police car (siren)", "Ambulance (siren)", "Fire engine, fire truck (siren)",
                                 "Emergency vehicle"}),
    ("phone", "Phone ringing", {"Telephone", "Telephone bell ringing", "Ringtone", "Telephone dialing, DTMF",
                                "Dial tone", "Busy signal"}),
    ("doorbell", "Doorbell", {"Doorbell", "Ding-dong"}),
    ("door", "Door", {"Door", "Slam", "Sliding door", "Knock", "Cupboard open or close", "Drawer open or close"}),
    ("glass", "Glass breaking", {"Glass", "Shatter", "Chink, clink"}),
    ("crying", "Crying", {"Baby cry, infant cry", "Crying, sobbing", "Whimper", "Wail, moan"}),
    ("dog", "Dog", {"Dog", "Bark", "Yip", "Howl", "Bow-wow", "Growling"}),
    ("cat", "Cat", {"Cat", "Meow", "Purr", "Hiss", "Caterwaul"}),
    ("tv", "TV or radio", {"Television", "Radio"}),
    ("music", "Music", {"Music", "Musical instrument", "Pop music", "Song", "Background music", "Theme music"}),
    ("kitchen", "Kitchen", {"Dishes, pots, and pans", "Cutlery, silverware", "Microwave oven", "Blender",
                            "Frying (food)", "Water tap, faucet", "Sink (filling or washing)", "Boiling"}),
    ("vehicle", "Car or horn", {"Vehicle horn, car horn, honking", "Car", "Motorcycle", "Truck", "Vehicle"}),
    ("thud", "Bang or thud", {"Thump, thud", "Bang", "Smash, crash", "Slap, smack", "Clatter", "Breaking",
                              "Bouncing", "Basketball bounce"}),
]
VOICE_CLASSES = {"Speech", "Child speech, kid speaking", "Conversation", "Narration, monologue", "Babbling",
                 "Shout", "Bellow", "Whoop", "Yell", "Children shouting", "Screaming", "Whispering",
                 "Laughter", "Baby laughter", "Giggle", "Snicker", "Belly laugh", "Chuckle, chortle",
                 "Male speech, man speaking", "Female speech, woman speaking", "Singing", "Child singing",
                 "Male singing", "Female singing", "Chant", "Groan", "Grunt"}
# Answers of the model that name no sound: kept in the file, never shown.
NOISE_LABELS = {"Silence", "Inside, small room", "Inside, large room or hall", "Inside, public space",
                "Outside, urban or manmade", "Outside, rural or natural", "White noise", "Pink noise", "Static",
                "Noise", "Environmental noise", "Hum", "Mains hum", "Reverberation", "Echo", "Sound effect",
                "Field recording"}
GROUP_LABELS = {"man": "Father", "woman": "Mother", "child": "Children"}

def sound_ai(raw):
    """YAMNet scores for raw 16 kHz int16 bytes, or None if unavailable."""
    py = os.path.join(SOUND_AI_DIR, "venv", "bin", "python")
    model = os.path.join(SOUND_AI_DIR, "yamnet.tflite")
    names = os.path.join(SOUND_AI_DIR, "yamnet_class_map.csv")
    if not (os.path.exists(py) and os.path.exists(model) and os.path.exists(SOUND_AI_SCRIPT)):
        return None
    try:
        r = subprocess.run(["nice", "-n", "10", py, "-I", SOUND_AI_SCRIPT, model, names], input=raw,
                           capture_output=True, timeout=60)
        if r.returncode != 0:
            print("sound AI failed:", r.stderr.decode("utf-8", "replace")[-300:], flush=True)
            return None
        return json.loads(r.stdout.decode("utf-8").strip().splitlines()[-1])
    except (OSError, subprocess.SubprocessError, ValueError, IndexError) as exc:
        print("sound AI failed:", exc, flush=True)
        return None

def siren_kind(ai):
    """("fire_alarm" or "alarm", score) when the model hears one, else None."""
    mean = {n: s for n, s in ai.get("top", [])}
    peak = ai.get("max", {})
    score = lambda classes, src: max([src.get(c, 0.0) for c in classes] or [0.0])
    fire = score(SOUND_KINDS[0][2], peak)
    if fire >= 0.15:  # safety first: any clear smoke-alarm window wins
        return "fire_alarm", round(fire, 2)
    best = max((score(classes, mean), key) for key, _, classes in SOUND_KINDS)
    if best[1] in SIREN_TITLES and best[0] >= 0.1 and best[0] > score(VOICE_CLASSES, mean):
        return best[1], round(best[0], 2)
    return None

# A siren is the only sound that notifies by itself. It never waits for the
# hour or for the gap between loud sounds; one that keeps going is repeated
# after this many seconds.
SIREN_TITLES = {"fire_alarm": "Fire alarm sound", "alarm": "Alarm or siren sound"}
SIREN_REPEAT = {"fire_alarm": 120, "alarm": 600}
_SIREN = {"last": {}, "checking": False}
_SIREN_LOCK = threading.Lock()

def siren_alert(kind, loudest):
    with _SIREN_LOCK:
        if time.time() - _SIREN["last"].get(kind, 0) < SIREN_REPEAT[kind]:
            return False
        _SIREN["last"][kind] = time.time()
    log_event("sound", f"{SIREN_TITLES[kind]} · {loudest:.0f} dB", "Heard by the server microphone",
              level="critical", db=round(loudest, 1), who="other", sound=kind)
    return True

def _siren_check(raw, loudest):
    """A look at a loud stretch that is still going on."""
    try:
        found = siren_kind(sound_ai(raw) or {})
        if found:
            siren_alert(found[0], loudest)
    except Exception as exc:
        print("siren check failed:", exc, flush=True)
    finally:
        _SIREN["checking"] = False

def classify_sound(raw, st):
    """Who or what made a loud stretch: dict with group (man/woman/child/
    other), pitch, share, sound (kind key or ''), label (English) and score."""
    import array
    a = array.array("h", raw)
    samples = [sum(a[i:i + 4]) / 4 for i in range(0, len(a) - 3, 4)]
    pitch, share = voice_pitch(samples)
    group = voice_group(pitch, share, st)
    out = {"group": group, "pitch": round(pitch) if pitch else None, "share": round(share, 2),
           "sound": "", "label": "", "score": None}
    ai = sound_ai(raw)
    if not ai:
        return out
    mean = {n: s for n, s in ai.get("top", [])}
    peak = ai.get("max", {})
    score = lambda classes, src: max([src.get(c, 0.0) for c in classes] or [0.0])
    fire = score(SOUND_KINDS[0][2], peak)
    if fire >= 0.15:  # safety first: any clear smoke-alarm window wins
        out.update(group="other", sound="fire_alarm", label="Fire alarm", score=round(fire, 2))
        return out
    kinds = [(score(classes, mean), key, label) for key, label, classes in SOUND_KINDS]
    best = max(kinds)
    voice = score(VOICE_CLASSES, mean)
    if voice >= best[0] and voice >= 0.1:
        if group == "other":  # no clear pitch: use the model's own guess
            male = score({"Male speech, man speaking", "Male singing"}, mean)
            female = score({"Female speech, woman speaking", "Female singing"}, mean)
            child = score({"Child speech, kid speaking", "Children shouting", "Child singing", "Baby laughter"}, mean)
            g = max((male, "man"), (female, "woman"), (child, "child"))
            if g[0] >= 0.05:
                group = g[1]
        out.update(group=group, sound="voice" if group == "other" else "",
                   label=GROUP_LABELS.get(group, "Voice"), score=round(voice, 2))
        return out
    if best[0] >= 0.1:
        g = "child" if best[1] == "crying" and mean.get("Baby cry, infant cry", 0) >= best[0] * 0.8 else "other"
        out.update(group=g, sound=best[1], label=best[2], score=round(best[0], 2))
        return out
    top = ai.get("top", [["", 0]])[0]
    out.update(group="other", sound="unknown", label=top[0] or "Unknown sound", score=round(top[1], 2))
    return out

def _prune_sound_clips():
    """Keep the clip folder bounded: drop clips older than SOUND_CLIP_DAYS,
    then keep only the newest SOUND_CLIP_MAX."""
    try:
        files = [f for f in os.listdir(SOUND_CLIP_DIR) if f.endswith(".wav")]
    except OSError:
        return
    cutoff = time.time() - SOUND_CLIP_DAYS * 86400
    stamped = []
    for f in files:
        try:
            ts = int(f[:-4])
        except ValueError:
            continue
        if ts < cutoff:
            try:
                os.remove(os.path.join(SOUND_CLIP_DIR, f))
            except OSError:
                pass
        else:
            stamped.append((ts, f))
    stamped.sort()
    for _, f in stamped[:-SOUND_CLIP_MAX]:
        try:
            os.remove(os.path.join(SOUND_CLIP_DIR, f))
        except OSError:
            pass

def _save_sound_clip(raw, start):
    """Save a non-human loud stretch as a small WAV and return its id (the
    filename stem), or None. Voices are never passed here."""
    import wave
    try:
        os.makedirs(SOUND_CLIP_DIR, exist_ok=True)
        cid = str(int(start))
        with wave.open(os.path.join(SOUND_CLIP_DIR, cid + ".wav"), "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(SOUND_RATE)
            w.writeframes(raw)
        _prune_sound_clips()
        return cid
    except (OSError, wave.Error) as exc:
        print("sound clip save failed:", exc, flush=True)
        return None

def _voice_finish(raw, start, secs, loudest):
    try:
        c = classify_sound(raw, sound_settings())
        # Record the real clip only for non-human sounds the user can't place;
        # family voices (and room tone / silence) are never saved.
        human = c["group"] in ("man", "woman", "child") or c["sound"] in ("voice", "crying")
        clip = None if human or c["label"] in NOISE_LABELS else _save_sound_clip(raw, start)
        rec = [int(start), int(secs), round(loudest, 1), c["pitch"], c["group"], c["share"],
               c["sound"], c["label"], c["score"], clip]
        if c["sound"] in SIREN_TITLES:
            siren_alert(c["sound"], loudest)
        with _VOICE_LOCK:
            data = _load_json(VOICE_FILE, [])
            data = [x for x in data if isinstance(x, list) and x and x[0] >= time.time() - 30 * 86400]
            data.append(rec)
            _save_json(VOICE_FILE, data)
    except Exception as exc:  # never let analysis stop the microphone
        print("voice analysis failed:", exc, flush=True)

def _voice_feed(rms_db, samples, st):
    v = _VOICE
    if st["voices"] and rms_db >= st["threshold"]:
        if not v["buf"]:
            v.update(start=time.time(), loudest=-99.0, secs=0, tail=[])
        if len(v["buf"]) < SOUND_RATE * 2 * 10:  # 10 s is plenty
            v["buf"].extend(samples.tobytes())
        v["loudest"] = max(v["loudest"], rms_db)
        v["secs"] += 1
        v["tail"] = (v.get("tail") or [])[-5:] + [samples.tobytes()]
        # Still loud after 3 s, then every 10 s: a siren must not wait for silence.
        if v["secs"] % 10 == 3 and not _SIREN["checking"]:
            _SIREN["checking"] = True
            threading.Thread(target=_siren_check, args=(b"".join(v["tail"]), v["loudest"]),
                             name="siren", daemon=True).start()
        v["quiet"] = 0
    elif v["buf"]:
        v["quiet"] += 1
        if v["quiet"] >= 2:  # a 2-second pause ends the stretch
            buf, v["buf"] = bytes(v["buf"]), bytearray()
            threading.Thread(target=_voice_finish, args=(buf, v["start"], v["secs"], v["loudest"]),
                             name="voice", daemon=True).start()

def _sound_alert(raw, loudest, secs, threshold):
    """Log a loud sound with who or what it was. Only a siren notifies."""
    c = {"group": "other", "label": "", "sound": "", "pitch": None}
    try:
        if raw:
            c = classify_sound(raw, sound_settings())
    except Exception as exc:
        print("alert analysis failed:", exc, flush=True)
    detail = f"Threshold {threshold} dB" + (f" · {c['pitch']} Hz" if c.get("pitch") else "")
    extra = {"db": round(loudest, 1), "who": c["group"], "sound": c.get("sound", ""), "quiet": True}
    if c.get("sound") in SIREN_TITLES:
        siren_alert(c["sound"], loudest)
    elif c["group"] in GROUP_LABELS:
        log_event("sound", f"Loud voice: {GROUP_LABELS[c['group']]} · {loudest:.0f} dB for {secs} s", detail,
                  level="warn", **extra)
    elif c.get("label") and c["label"] not in NOISE_LABELS:
        log_event("sound", f"Loud sound: {c['label']} · {loudest:.0f} dB for {secs} s", detail, level="warn", **extra)
    else:
        log_event("sound", f"Loud sound: {loudest:.0f} dB for {secs} s", detail, level="warn", **extra)

# --- The hourly sound summary: what was heard in the hour that just ended, as
#     one notification. An hour without sounds sends nothing. ---
SOUND_HOUR_FILE = "/home/saif/.dashboard_sound_hour.json"

def sound_hour_parts(a, b):
    """["Children: 12 times", …, "Loudest: Dog, -26 dB at 13:25"], most frequent
    first. The phone app translates each part (lib/events.dart): keep the wording."""
    heard = []   # (label, dB, time)
    for x in _load_json(VOICE_FILE, []):
        if not (isinstance(x, list) and len(x) >= 5 and a <= x[0] < b):
            continue
        kind, label = (x[6] if len(x) > 6 else ""), (x[7] if len(x) > 7 else "")
        if x[4] in GROUP_LABELS and kind != "crying":
            label = GROUP_LABELS[x[4]]
        elif label in NOISE_LABELS:
            continue
        elif label in VOICE_CLASSES:
            label = "Voice"
        elif kind in ("", "unknown"):   # the model's guess is too weak to name
            label = "Other sounds"
        heard.append((label, x[2], x[0]))
    if not sound_settings()["voices"]:  # no names: count the loud moments
        heard = [("Other sounds", e.get("db", -99), e["t"]) for e in _load_json(EVENTS_FILE, [])
                 if e.get("kind") == "sound" and e.get("quiet") and a <= e.get("t", 0) < b]
    if not heard:
        return []
    counts = {}
    for label, _, _ in heard:
        counts[label] = counts.get(label, 0) + 1
    rows = sorted(counts.items(), key=lambda r: (r[0] == "Other sounds", -r[1]))
    top = max(heard, key=lambda r: r[1])
    return [f"{label}: {n} times" for label, n in rows] + [
        f"Loudest: {top[0]}, {top[1]:.0f} dB at {datetime.fromtimestamp(top[2]).strftime('%H:%M')}"]

def sound_hour_tick(now=None):
    now = time.time() if now is None else now
    end = int(datetime.fromtimestamp(now).replace(minute=0, second=0, microsecond=0).timestamp())
    # One minute of grace: a sound across the hour is still being named.
    if now - end < 60 or _load_json(SOUND_HOUR_FILE, {}).get("end") == end:
        return False
    _save_json(SOUND_HOUR_FILE, {"end": end})
    parts = sound_hour_parts(end - 3600, end)
    if parts:
        hm = lambda t: datetime.fromtimestamp(t).strftime("%H:%M")
        log_event("sound_hour", f"Sounds from {hm(end - 3600)} to {hm(end)}", " · ".join(parts))
    return bool(parts)

def sound_hour_loop():
    while True:
        time.sleep(30)
        try:
            sound_hour_tick()
        except Exception as exc:  # never let the loop die
            print(f"sound hour: {exc}", flush=True)

def voices_payload(days=7):
    import datetime as _dt
    data = _load_json(VOICE_FILE, [])
    data = [x for x in data if isinstance(x, list) and len(x) >= 5]
    noise = [x for x in data if x[4] == "other" and len(x) > 7 and x[7] in NOISE_LABELS]
    data = [x for x in data if not (x[4] == "other" and len(x) > 7 and x[7] in NOISE_LABELS)]
    today0 = _dt.datetime.combine(_dt.date.today(), _dt.time()).timestamp()
    per_day = []
    for d in range(days - 1, -1, -1):
        a = today0 - d * 86400
        b = a + 86400
        counts = {g: 0 for g in VOICE_GROUPS}
        for x in data:
            if a <= x[0] < b and x[4] in counts:
                counts[x[4]] += 1
        per_day.append({"day": _dt.date.fromtimestamp(a).isoformat(), "counts": counts})
    today = [x for x in data if x[0] >= today0]
    sounds = {}
    for x in today:
        if x[4] == "other":
            label = (x[7] if len(x) > 7 and x[7] else "Unknown sound")
            sounds[label] = sounds.get(label, 0) + 1
    return {"ok": True, "today": per_day[-1]["counts"], "days": per_day, "sounds": sounds,
            "hidden": sum(1 for x in noise if x[0] >= today0),
            "ai": os.path.exists(os.path.join(SOUND_AI_DIR, "yamnet.tflite")),
            "events": [{"t": x[0], "secs": x[1], "db": x[2], "pitch": x[3], "group": x[4],
                        "sound": x[6] if len(x) > 6 else "", "label": x[7] if len(x) > 7 else "",
                        "score": x[8] if len(x) > 8 else None,
                        "clip": x[9] if len(x) > 9 else None} for x in reversed(today)][:200]}

@app.route("/api/v1/sound/clip/<cid>")
def api_sound_clip(cid):
    if not re.fullmatch(r"\d{1,12}", cid or ""):
        return abort(404)
    path = os.path.join(SOUND_CLIP_DIR, cid + ".wav")
    if not os.path.exists(path):
        return abort(404)
    return send_file(path, mimetype="audio/wav", conditional=True)

@app.route("/api/v1/voices")
def api_voices():
    return jsonify(voices_payload())

@app.route("/api/voices")
def voices_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    return jsonify(voices_payload())

def _sound_second(rms_db, peak_db, samples=None):
    now = time.time()
    st = sound_settings()
    st["threshold"] = sound_threshold(st, now)  # lower at night
    alert = None
    if samples is not None:
        _voice_feed(rms_db, samples, st)
    with _SOUND_LOCK:
        _SOUND["level"], _SOUND["peak"] = rms_db, peak_db
        _SOUND["live"].append([int(now), rms_db])
        del _SOUND["live"][:-120]
        minute = int(now // 60) * 60
        m = _SOUND["minute"]
        if not m or m[0] != minute:
            if m:
                _SOUND["minutes"].append([m[0], round(m[1], 1), round(m[2] / m[3], 1)])
                del _SOUND["minutes"][:-1440]
            _SOUND["minute"] = [minute, rms_db, rms_db, 1]
        else:
            m[1] = max(m[1], rms_db)
            m[2] += rms_db
            m[3] += 1
        if st["enabled"] and rms_db >= st["threshold"]:
            _SOUND["over"] += 1
        else:
            _SOUND["over"] = 0
        if (_SOUND["over"] >= st["duration"] and now - _SOUND["last_alert"] >= st["cooldown_min"] * 60):
            _SOUND["last_alert"] = now
            loudest = max(v for _, v in _SOUND["live"][-_SOUND["over"]:])
            alert = (loudest, _SOUND["over"], st["threshold"])
            _SOUND["over"] = 0
    if alert:
        raw = bytes(_VOICE["buf"][-SOUND_RATE * 2 * 6:])  # the stretch so far, up to 6 s
        threading.Thread(target=_sound_alert, args=(raw, *alert), name="sound-alert", daemon=True).start()

def sound_loop():
    import array, math
    hist = _load_json(SOUND_HISTORY_FILE, [])
    if isinstance(hist, list):
        cutoff = time.time() - 86400
        _SOUND["minutes"] = [h for h in hist if isinstance(h, list) and len(h) == 3 and h[0] >= cutoff]
    saved_at = time.time()
    while True:
        st = sound_settings()
        if not st["enabled"]:
            _SOUND.update(running=False, level=None, error="")
            time.sleep(5)
            continue
        _sound_apply_boost(st["boost"])
        try:
            proc = subprocess.Popen(["arecord", "-q", "-D", SOUND_DEVICE, "-f", "S16_LE", "-r", str(SOUND_RATE), "-c", "1", "-t", "raw"],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as exc:
            _SOUND.update(running=False, error=f"Could not start the microphone: {exc}")
            time.sleep(60)
            continue
        _SOUND.update(running=True, error="", restart=False)
        need = SOUND_RATE * 2
        skip = 2  # the first second after the mic opens always reads loud
        try:
            while sound_settings()["enabled"] and not _SOUND["restart"]:
                chunk = proc.stdout.read(need)
                if len(chunk) < need:
                    break
                if skip:
                    skip -= 1
                    continue
                a = array.array("h", chunk)
                rms = math.sqrt(sum(x * x for x in a) / len(a)) or 1e-9
                peak = max(abs(min(a)), abs(max(a))) or 1
                _sound_second(round(20 * math.log10(rms / 32768), 1), round(20 * math.log10(peak / 32768), 1), a)
                del a, chunk
                if time.time() - saved_at > 600:
                    _save_json(SOUND_HISTORY_FILE, _SOUND["minutes"])
                    saved_at = time.time()
        finally:
            proc.kill()
            err = proc.stderr.read().decode("utf-8", "replace").strip() if proc.stderr else ""
            proc.wait()
        if err:
            _SOUND["error"] = err.splitlines()[-1][:200]
        _SOUND["running"] = False
        time.sleep(5)

def sound_payload():
    with _SOUND_LOCK:
        live = list(_SOUND["live"][-60:])
        minutes = list(_SOUND["minutes"])
        m = _SOUND["minute"]
        if m:  # the minute in progress, so a day chart reaches "now"
            minutes.append([m[0], round(m[1], 1), round(m[2] / m[3], 1)])
        level, peak, error, running = _SOUND["level"], _SOUND["peak"], _SOUND["error"], _SOUND["running"]
        last_alert = _SOUND["last_alert"]
    st = sound_settings()
    return {"ok": True, "running": running, "error": error, "level": level, "peak": peak,
            "live": live, "minutes": minutes, "last_alert": int(last_alert) or None,
            "threshold_now": sound_threshold(st), "night_now": sound_is_night(st),
            "settings": st}

@app.route("/api/v1/sound")
def api_sound():
    p = sound_payload()
    if request.args.get("live"):   # the app's home screen: no need for the whole day each time
        p.pop("minutes", None)
    return jsonify(p)

@app.route("/api/sound")
def sound_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    p = sound_payload()
    with _SOUND_LOCK:
        p["live"] = list(_SOUND["live"][-120:])  # the web chart shows 2 minutes
    if request.args.get("live"):
        p.pop("minutes", None)
    return jsonify(p)

@app.route("/api/v1/sound/settings", methods=["POST"])
def api_sound_settings():
    data = _api_json()
    before = sound_settings()
    after = save_sound_settings(data)
    changes = ", ".join(f"{k} {before[k]} → {after[k]}" for k in after if before[k] != after[k])
    if changes:
        log_event("sound_settings", "Sound alert settings changed", changes, auto=False)
    return jsonify(sound_payload())

# --- Power source (national grid or generator). Switching between them
#     cuts the mains for a moment, so the laptop charger drops: each drop
#     flips the source. Flickers within POWER_DEBOUNCE seconds count once,
#     and the source can be corrected by hand if a flip was missed. ---
POWER_FILE = "/home/saif/.dashboard_power.json"
POWER_SOURCES = {"national": "National grid", "generator": "Generator"}
POWER_DEBOUNCE = 20
POWER_LONG = 5 * 3600  # the generator here runs about 3 h; longer is suspicious
_POWER = {"ac": None, "since": 0, "checked": 0}
_POWER_LOCK = threading.Lock()

def _ac_online():
    import glob
    for path in glob.glob("/sys/class/power_supply/*/online"):
        try:
            if open(os.path.join(os.path.dirname(path), "type")).read().strip() == "Mains":
                return open(path).read().strip() == "1"
        except OSError:
            continue
    return None

def _battery():
    import glob
    for d in glob.glob("/sys/class/power_supply/BAT*"):
        try:
            return int(open(os.path.join(d, "capacity")).read().strip())
        except (OSError, ValueError):
            continue
    return None

def power_state():
    st = _load_json(POWER_FILE, {})
    st = st if isinstance(st, dict) else {}
    if st.get("source") not in POWER_SOURCES or "changed_at" not in st:
        # First run: start from the generator (as it was when this was set
        # up) and save it, so "since" stays put until a real change.
        st = {"source": st.get("source") if st.get("source") in POWER_SOURCES else "generator",
              "changed_at": int(time.time()), "history": st.get("history") or []}
        _save_json(POWER_FILE, st)
    st.setdefault("history", [])
    return st

def set_power_source(source, how):
    with _POWER_LOCK:
        st = power_state()
        st["source"] = source
        st["changed_at"] = int(time.time())
        st["history"] = (st["history"] + [[st["changed_at"], source, how]])[-1000:]
        _save_json(POWER_FILE, st)
    return st

def power_stretches(st=None):
    """[[start, source], ...] with corrections by hand applied. Every real
    switch-over is a power drop, so only automatic entries start a stretch;
    a correction renames the current one. One false extra drop turns every
    later name around, which shows as a generator "running" for many hours:
    then the stretches back to that false drop (a very short one) are renamed
    as well."""
    st = st or power_state()
    segs, fixed = [], 0
    for h in st["history"]:
        if len(h) < 3:
            continue
        t, src, how = h[:3]
        if how != "manual" or not segs:
            segs.append([t, src])
            continue
        cur = segs[-1]
        if cur[1] == src:
            continue
        i = len(segs) - 1
        prev_long = i > 0 and segs[i - 1][1] == "generator" and cur[0] - segs[i - 1][0] > POWER_LONG
        if prev_long or (cur[1] == "generator" and t - cur[0] > POWER_LONG):
            j = i - 1
            while j >= fixed and cur[0] - segs[j][0] <= 2 * 86400:
                if segs[j + 1][0] - segs[j][0] < 1200:
                    for k in range(j + 1, i):
                        segs[k][1] = "national" if segs[k][1] == "generator" else "generator"
                    break
                j -= 1
        cur[1] = src
        fixed = i
    out = []
    for t, src in segs:
        if not out or out[-1][1] != src:
            out.append([t, src])
    return out or [[st["changed_at"], st["source"]]]

def power_stretch(st, now):
    """Seconds the current source has been on."""
    return max(0, int(now - power_stretches(st)[-1][0]))

def power_report(days=30, now=None):
    """Hours on each source per day, and the stretches for a day strip."""
    now = now or time.time()
    segs = power_stretches()
    ends = [x[0] for x in segs[1:]] + [int(now)]
    today = datetime.fromtimestamp(now).replace(hour=0, minute=0, second=0, microsecond=0)
    first = segs[0][0]
    rows = []
    for i in range(max(1, min(int(days), 90)) - 1, -1, -1):
        d = today - timedelta(days=i)
        a, b = d.timestamp(), (d + timedelta(days=1)).timestamp()
        if b <= first:
            continue
        row = {"day": d.strftime("%Y-%m-%d"), "national": 0, "generator": 0, "runs": 0, "parts": []}
        for (t, src), end in zip(segs, ends):
            lo, hi = max(a, t), min(b, end)
            if hi > lo:
                row[src] += int(hi - lo)
                row["parts"].append({"from": int(lo - a), "to": int(hi - a), "source": src})
                if src == "generator" and t >= a:
                    row["runs"] += 1
        rows.append(row)
    def total(sel):
        return {k: sum(x[k] for x in sel) for k in ("national", "generator", "runs")} | {"days": len(sel)}
    month = today.strftime("%Y-%m")
    return {"ok": True, "since": int(first), "days": rows, "today": total(rows[-1:]), "week": total(rows[-7:]),
            "month": total([x for x in rows if x["day"].startswith(month)])}

def stretch_text(secs):
    mins = max(1, round(secs / 60))
    h, m = divmod(mins, 60)
    return " ".join(([f"{h} h"] if h else []) + ([f"{m} min"] if m or not h else []))

def power_suspect(st, now):
    return st["source"] == "generator" and power_stretch(st, now) >= POWER_LONG

def power_check():
    """Ask once per stretch when the generator seems to run for too long:
    most likely one switch-over was counted wrongly and the names swapped."""
    with _POWER_LOCK:
        st = power_state()
        start = power_stretches(st)[-1][0]
        if not power_suspect(st, time.time()) or st.get("asked") == start:
            return
        st["asked"] = start
        _save_json(POWER_FILE, st)
    log_event("power", "Still on the generator?", f"Generator ran for {stretch_text(time.time() - start)}",
              level="warn", source="generator", since=int(start), ask=True)

def power_loop():
    last_flip = 0.0
    _POWER["ac"] = _ac_online()
    _POWER["since"] = time.time()
    while True:
        time.sleep(1)
        if time.time() - _POWER["checked"] >= 60:
            _POWER["checked"] = time.time()
            try:
                power_check()
            except Exception as exc:  # never let the loop die
                print(f"power check: {exc}", flush=True)
        ac = _ac_online()
        if ac is None or ac == _POWER["ac"]:
            continue
        _POWER["ac"], _POWER["since"] = ac, time.time()
        if ac:
            continue
        if time.time() - last_flip < POWER_DEBOUNCE:  # one switch-over can blink more than once
            continue
        last_flip = time.time()
        before = power_state()
        old, lasted = before["source"], power_stretch(before, last_flip)
        new = "national" if old == "generator" else "generator"
        set_power_source(new, "auto")
        # The phone app translates this exact wording (lib/events.dart).
        log_event("power", f"Power source: {POWER_SOURCES[new]}", f"{POWER_SOURCES[old]} ran for {stretch_text(lasted)}",
                  level="info", source=new, previous=old, previous_secs=lasted)

def power_payload():
    st = power_state()
    return {"ok": True, "source": st["source"], "label": POWER_SOURCES[st["source"]], "changed_at": int(power_stretches(st)[-1][0]),
            "suspect": power_suspect(st, time.time()),
            "ac": _POWER["ac"] if _POWER["ac"] is not None else _ac_online(),
            "on_battery_since": int(_POWER["since"]) if _POWER["ac"] is False else None,
            "battery": _battery(), "history": list(reversed(st["history"][-30:]))}

def _power_set_from_request():
    data = _api_json()
    source = str(data.get("source", ""))
    if source not in POWER_SOURCES:
        return jsonify({"ok": False, "error": "source must be national or generator"}), 400
    # An answer to an old notification must not touch a newer stretch.
    if data.get("since") and str(data["since"]) != str(int(power_stretches()[-1][0])):
        return jsonify({"ok": False, "error": "The power source has changed since then."}), 409
    if power_state()["source"] != source:
        set_power_source(source, "manual")
        log_event("power", f"Power source: {POWER_SOURCES[source]}", "Set by hand", level="info", source=source, auto=False)
    return jsonify(power_payload())

@app.route("/api/v1/power", methods=["GET", "POST"])
def api_power():
    return _power_set_from_request() if request.method == "POST" else jsonify(power_payload())

@app.route("/api/v1/power/report")
def api_power_report():
    return jsonify(power_report())

@app.route("/api/power/report")
def power_report_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    return jsonify(power_report())

@app.route("/api/power", methods=["GET", "POST"])
def power_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    return _power_set_from_request() if request.method == "POST" else jsonify(power_payload())

# --- Generator balance (prepaid meter), kept like the user's Balance Tracker
#     sheet: the day has fixed national-grid cut periods; after each one the
#     balance left on the generator meter is entered. Spent = start - end, and
#     the start of a period is the end of the one before plus any top-up.
#     The server marks a period as "no generator" (spent 0) when the power
#     source stayed on the national grid through it, and asks for the
#     reading 15 minutes after the national grid comes back. ---
GENBAL_FILE = "/home/saif/.dashboard_genbal.json"
GENBAL_SLOTS = [["04:00", "06:00"], ["11:00", "14:00"], ["18:00", "21:00"]]
GENBAL_PRICE = 350.0          # balance per kWh, as in the sheet
GENBAL_ASK_AFTER = 15 * 60    # ask this long after the national grid returns
GENBAL_ASK_WITHIN = 3 * 3600  # and not later than this
GENBAL_MIN_RUN = 5 * 60       # shorter generator runs are switch-over blinks
GENBAL_ZERO_AFTER = 15 * 60   # a period that ended this long ago with no generator spent 0
GENBAL_LOW_DAYS = 2           # default: warn when the balance will last 2 days or less
GENBAL_MAX = 100_000_000
_GENBAL_LOCK = threading.Lock()
_GB_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹٫٬", "01234567890123456789.,")
_GB_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")

def genbal_state():
    st = _load_json(GENBAL_FILE, {})
    st = st if isinstance(st, dict) else {}
    st.setdefault("opening", None)
    st.setdefault("start_day", None)
    st.setdefault("price", GENBAL_PRICE)
    st.setdefault("low_days", GENBAL_LOW_DAYS)   # warn when the balance will not last this many days (0 = off)
    st.setdefault("low_warned", False)
    if not isinstance(st.get("slots"), list) or not st["slots"]:
        st["slots"] = [list(s) for s in GENBAL_SLOTS]
    if not isinstance(st.get("rows"), dict):
        st["rows"] = {}
    return st

def genbal_configured(st):
    return st.get("opening") is not None and bool(st.get("start_day"))

def _gb_num(value, label, empty=None):
    if value is None or str(value).strip() == "":
        if empty is not None:
            return empty
        raise ValueError(f"{label} is required.")
    text = str(value).translate(_GB_DIGITS).replace(",", "").strip()
    try:
        num = float(text)
    except ValueError:
        raise ValueError(f"{label} must be a number.")
    if num != num or num < 0 or num > GENBAL_MAX:
        raise ValueError(f"{label} must be between 0 and {GENBAL_MAX:,}.")
    return round(num, 3)

def _gb_fmt(x):
    return f"{x:,.3f}".rstrip("0").rstrip(".")

def _gb_at(day, hhmm):
    h, m = (int(p) for p in hhmm.split(":"))
    return day.replace(hour=h, minute=m, second=0, microsecond=0).timestamp()

def _gb_generator_ran(segs, t0, t1):
    """True when the generator ran at least GENBAL_MIN_RUN between t0 and t1."""
    ends = [x[0] for x in segs[1:]] + [time.time()]
    run = sum(max(0, min(t1, e) - max(t0, s)) for (s, src), e in zip(segs, ends) if src == "generator")
    return run >= GENBAL_MIN_RUN

def genbal_ledger(st=None, now=None):
    """Every period from the start day to now (and later ones that already
    hold a top-up), oldest first, with start, end and spent worked out."""
    st = st or genbal_state()
    now = now or time.time()
    if not genbal_configured(st):
        return []
    rows, slots, out = st["rows"], st["slots"], []
    bal, gap = float(st["opening"]), 0
    day = datetime.strptime(st["start_day"], "%Y-%m-%d")
    last = max([datetime.fromtimestamp(now).replace(hour=0, minute=0, second=0, microsecond=0)] +
               [datetime.strptime(k.split("#")[0], "%Y-%m-%d") for k in rows if "#" in k])
    while day <= last:
        for i, (a, b) in enumerate(slots):
            key = f"{day:%Y-%m-%d}#{i}"
            r = rows.get(key) or {}
            t0, t1 = _gb_at(day, a), _gb_at(day, b)
            if t0 > now and not r:
                continue
            added = float(r.get("added") or 0)
            start = round(bal + added, 3)
            row = {"key": key, "day": f"{day:%Y-%m-%d}", "slot": i, "from": a, "to": b, "start": start,
                   "end": None, "spent": None, "added": added, "note": r.get("note", ""), "how": r.get("how", ""),
                   "covers": 0, "t0": int(t0), "t1": int(t1)}
            if r.get("end") is not None:
                end = float(r["end"])
                row.update(status="done", end=end, spent=round(start - end, 3), covers=gap)
                bal, gap = end, 0
            elif r.get("off"):
                row.update(status="off", end=start, spent=0.0)
                bal = start
            else:
                row["status"] = "upcoming" if t0 > now else "now" if t1 > now else "pending"
                bal = start
                gap += row["status"] == "pending"
            out.append(row)
        day += timedelta(days=1)
    return out

def _gb_slot_for(st, g0, g1):
    """The period a generator run belongs to: the one it overlaps most,
    else the nearest one on the same days."""
    best, best_key = None, None
    for d in {datetime.fromtimestamp(g0).date(), datetime.fromtimestamp(g1).date()}:
        day = datetime.combine(d, datetime.min.time())
        for i, (a, b) in enumerate(st["slots"]):
            t0, t1 = _gb_at(day, a), _gb_at(day, b)
            overlap = min(g1, t1) - max(g0, t0)
            score = overlap if overlap > 0 else -min(abs(g0 - t1), abs(g1 - t0), abs(g0 - t0))
            if best is None or score > best:
                best, best_key = score, f"{day:%Y-%m-%d}#{i}"
    return best_key

def genbal_tick(now=None):
    """Once a minute: periods with no generator get spent 0, and after the
    national grid returns the reading is asked for once."""
    now = now or time.time()
    with _GENBAL_LOCK:
        st = genbal_state()
        if not genbal_configured(st):
            return None
        segs = power_stretches()
        changed = False
        for row in genbal_ledger(st, now):
            if (row["status"] == "pending" and row["key"] not in st["rows"] and now - row["t1"] >= GENBAL_ZERO_AFTER
                    and now - row["t1"] < 2 * 86400 and row["t0"] >= segs[0][0]
                    and not _gb_generator_ran(segs, row["t0"], row["t1"])):
                st["rows"][row["key"]] = {"off": True, "how": "auto", "t": int(now)}
                changed = True
        ask = None
        if len(segs) >= 2 and segs[-1][1] == "national" and segs[-2][1] == "generator":
            g0, g1 = segs[-2][0], segs[-1][0]
            if (g1 - g0 >= GENBAL_MIN_RUN and GENBAL_ASK_AFTER <= now - g1 <= GENBAL_ASK_WITHIN
                    and st.get("asked") != int(g1)):
                st["asked"] = int(g1)
                changed = True
                key = _gb_slot_for(st, g0, g1)
                saved = st["rows"].get(key) or {}
                if saved.get("end") is None and not (saved.get("off") and saved.get("how") == "manual"):
                    if saved.get("how") == "auto":
                        st["rows"].pop(key, None)    # the generator did run: undo the automatic 0
                    ask = next((r for r in genbal_ledger(st, now) if r["key"] == key), None)
        if changed:
            _save_json(GENBAL_FILE, st)
            _GB_SHEET_WAKE.set()
    if ask:
        # The phone app translates this exact wording (lib/events.dart).
        log_event("genbal", "Enter the generator balance",
                  f"{ask['from']}–{ask['to']} · Balance before: {_gb_fmt(ask['start'])}",
                  level="warn", ask=True, slot=ask["key"])
    # Low balance: warn once when the reading will not last the set number of
    # days, and re-arm after a top-up pushes it back above the line.
    low_event = None
    with _GENBAL_LOCK:
        st = genbal_state()
        if genbal_configured(st):
            pay = genbal_payload(now)
            if pay.get("low") and not st.get("low_warned"):
                st["low_warned"] = True
                _save_json(GENBAL_FILE, st)
                low_event = (pay.get("balance"), pay.get("days_left"))
            elif not pay.get("low") and st.get("low_warned"):
                st["low_warned"] = False
                _save_json(GENBAL_FILE, st)
    if low_event:
        bal, dl = low_event
        log_event("genbal", "Generator balance running low",
                  f"Balance {_gb_fmt(bal)} \u00b7 about {_gb_fmt(dl)} days left",
                  level="warn")
    return ask

def genbal_loop():
    while True:
        time.sleep(60)
        try:
            genbal_seen(time.time())
            genbal_tick()
        except Exception as exc:  # never let the loop die
            print(f"generator balance: {exc}", flush=True)

# --- Use per generator hour. The evening normally uses more than midday, so a
#     period is compared with the median of the earlier ones at the same hour. ---
GENBAL_USE_MIN_RUN = 20 * 60  # a shorter run says little about an hour
GENBAL_USE_SAMPLES = 5        # compare only once there are this many
GENBAL_USE_LAST = 20
GENBAL_HIGH = 1.5             # this many times the usual use ...
GENBAL_HIGH_KWH = 0.8         # ... and at least this much more in the period

GENBAL_SEEN_FILE = "/home/saif/.dashboard_genbal_seen.json"

def genbal_seen(now):
    """Once a minute. Remembers when the server itself was off: the power
    source was not followed then, so the generator hours are not known."""
    s = _load_json(GENBAL_SEEN_FILE, {})
    s = s if isinstance(s, dict) else {}
    last, gaps = s.get("last"), s.get("gaps") or []
    if last and now - last > 600:
        gaps = (gaps + [[int(last), int(now)]])[-100:]
    _save_json(GENBAL_SEEN_FILE, {"last": int(now), "gaps": gaps})

def genbal_use(st, led, now=None):
    """{period key: hours the generator ran, kWh per hour, the usual, high}"""
    now = now or time.time()
    segs, price = power_stretches(), float(st["price"]) or GENBAL_PRICE
    if not segs:
        return {}
    ends = [x[0] for x in segs[1:]] + [now]
    out, seen = {}, {}
    seen_file = _load_json(GENBAL_SEEN_FILE, {})
    gaps = (seen_file.get("gaps") if isinstance(seen_file, dict) else None) or []
    since = 0                         # end of the reading before this one
    for i, r in enumerate(led):
        if r["status"] == "done":
            before, since = since, r["t1"]
            if any(a < r["t1"] and b > before for a, b in gaps):
                continue              # the server was off in between
        if r["status"] != "done" or not r["spent"]:
            continue
        j = i - r["covers"]           # one reading can cover earlier periods too
        # A cut can start early or end late: each period owns the time up to
        # halfway to its neighbours, but not what ran after the reading.
        t0 = (led[j - 1]["t1"] + led[j]["t0"]) / 2 if j else led[j]["t0"]
        t1 = (r["t1"] + led[i + 1]["t0"]) / 2 if i + 1 < len(led) else r["t1"] + 3 * 3600
        read = (st["rows"].get(r["key"]) or {}).get("t") or t1
        t1 = min(t1, read if read > r["t0"] else t1, now)
        if t0 < segs[0][0]:
            continue                  # the power log does not go back that far
        ran = sum(max(0, min(t1, e) - max(t0, a)) for (a, src), e in zip(segs, ends) if src == "generator")
        if ran < GENBAL_USE_MIN_RUN:
            continue
        hours, kwh = ran / 3600, r["spent"] / price
        rate, past = kwh / hours, seen.setdefault(r["slot"], [])
        usual = statistics.median(past[-GENBAL_USE_LAST:]) if len(past) >= GENBAL_USE_SAMPLES else None
        high = usual is not None and rate >= usual * GENBAL_HIGH and kwh - usual * hours >= GENBAL_HIGH_KWH
        out[r["key"]] = {"hours": round(hours, 2), "per_hour": round(rate, 2),
                         "usual": None if usual is None else round(usual, 2), "high": high}
        if r["covers"] == 0:
            past.append(rate)
    return out

def _gb_public(r):
    return {k: v for k, v in r.items() if k not in ("t0", "t1")}

def genbal_payload(now=None):
    now = now or time.time()
    st = genbal_state()
    base = {"ok": True, "configured": genbal_configured(st), "opening": st["opening"], "start_day": st["start_day"],
            "price": st["price"], "slots": [{"from": a, "to": b} for a, b in st["slots"]],
            "low_days": st["low_days"], "ask_after_min": GENBAL_ASK_AFTER // 60,
            "sheet": genbal_sheet_status(st)}
    if not base["configured"]:
        return base | {"balance": None, "pending": [], "rows": [], "days": [], "months": []}
    led = genbal_ledger(st, now)
    started = [r for r in led if r["status"] != "upcoming"]
    balance = started[-1]["end"] if started and started[-1]["end"] is not None else (started[-1]["start"] if started else float(st["opening"]))
    # A top-up already put on a later period is on the meter now too.
    balance = round(balance + sum(r["added"] for r in led if r["status"] == "upcoming"), 3)
    try:
        use = genbal_use(st, led, now)
    except Exception as exc:          # an extra: the balance must work without it
        print(f"generator use: {exc}", flush=True)
        use = {}
    for r in led:
        r["use"] = use.get(r["key"])
    price = float(st["price"]) or GENBAL_PRICE
    days, months = {}, {}
    for r in led:
        if r["status"] == "upcoming":
            continue
        d = days.setdefault(r["day"], {"day": r["day"], "spent": 0.0, "added": 0.0, "runs": 0, "pending": 0})
        d["spent"] += r["spent"] or 0
        d["added"] += r["added"]
        d["runs"] += bool(r["spent"])
        d["pending"] += r["status"] in ("pending", "now")
    for d in days.values():
        d["spent"], d["added"] = round(d["spent"], 3), round(d["added"], 3)
        d["kwh"] = round(d["spent"] / price, 2)
        m = months.setdefault(d["day"][:7], {"month": d["day"][:7], "spent": 0.0, "added": 0.0, "days": 0, "runs": 0})
        m["spent"] += d["spent"]
        m["added"] += d["added"]
        m["days"] += 1
        m["runs"] += d["runs"]
    for m in months.values():
        m["spent"], m["added"] = round(m["spent"], 3), round(m["added"], 3)
        m["kwh"] = round(m["spent"] / price, 2)
        m["avg_day"] = round(m["spent"] / max(1, m["days"]), 3)
    day_list = sorted(days.values(), key=lambda x: x["day"])
    today = datetime.fromtimestamp(now).strftime("%Y-%m-%d")
    full = [d for d in day_list if d["day"] < today and not d["pending"]][-14:]
    avg = round(sum(d["spent"] for d in full) / len(full), 3) if full else 0.0
    days_left = round(balance / avg, 1) if avg > 0 else None
    return base | {
        "balance": balance, "balance_kwh": round(balance / price, 2),
        "avg_day": avg, "days_left": days_left,
        "low": bool(st["low_days"]) and days_left is not None and days_left <= st["low_days"],
        "current": next((_gb_public(r) for r in reversed(started) if r["status"] == "now"), None),
        "pending": [_gb_public(r) for r in reversed(started) if r["status"] == "pending"][:12],
        "rows": [_gb_public(r) for r in reversed(led)][:60],
        "today": days.get(today) or {"day": today, "spent": 0.0, "added": 0.0, "runs": 0, "pending": 0, "kwh": 0.0},
        "month": months.get(today[:7]) or {"month": today[:7], "spent": 0.0, "added": 0.0, "days": 0, "runs": 0, "kwh": 0.0, "avg_day": 0.0},
        "days": day_list[-31:], "months": sorted(months.values(), key=lambda x: x["month"])[-24:]}

def genbal_enter(data):
    """Save the reading of one period (or mark it as no generator)."""
    key = str(data.get("key") or "")
    before = genbal_payload().get("balance")
    # The phone keeps a reading it could not send, and says how many seconds
    # ago it was typed (not a time: the two clocks can differ).
    try:
        age = min(max(0, int(float(data.get("age") or 0))), 30 * 86400)
    except (TypeError, ValueError, OverflowError):
        age = 0
    typed = int(time.time()) - age
    with _GENBAL_LOCK:
        st = genbal_state()
        if not genbal_configured(st):
            raise ValueError("Set the opening balance first.")
        row = next((r for r in genbal_ledger(st) if r["key"] == key), None)
        if row is None:
            raise LookupError("No such period.")
        if row["status"] == "upcoming":
            raise ValueError("This period has not started yet.")
        old = st["rows"].get(key) or {}
        newer = age and old.get("how") == "manual" and ("end" in old or old.get("off")) and (old.get("t") or 0) > typed
        added = _gb_num(data.get("added"), "Added balance", empty=0.0) if "added" in data else float(old.get("added") or 0)
        rec = {"added": added, "note": str(data.get("note") or "").strip()[:120], "how": "manual", "t": typed}
        off = data.get("off") in (True, 1, "1", "true")
        if off:
            rec["off"] = True
        else:
            end = _gb_num(data.get("end"), "Current balance")
            if end > row["start"] - row["added"] + added + 0.0005:
                raise ValueError("The balance is higher than at the start of this period. If you topped up, enter the amount in Added balance.")
            rec["end"] = end
        if old.get("high"):
            rec["high"] = True        # already warned about this period
        if not newer:
            st["rows"][key] = rec
            _save_json(GENBAL_FILE, st)
            _GB_SHEET_WAKE.set()
    result = genbal_payload()
    if newer:                         # this period was entered again since: keep that
        return result | {"kept_newer": True}
    after = result.get("balance")
    # A record in the event log: what the balance was, and what it is now.
    # The phone app translates this exact wording (lib/events.dart).
    detail = (f"No generator \u00b7 balance {_gb_fmt(before)} \u2192 {_gb_fmt(after)}" if off
              else f"Balance {_gb_fmt(before)} \u2192 {_gb_fmt(after)}")
    log_event("genbal", "Generator balance entered", detail, level="info", auto=False)
    saved = next((r for r in result["rows"] if r["key"] == key), None)
    use = (saved or {}).get("use")
    if use and use["high"] and not rec.get("high") and time.time() - row["t1"] < 2 * 86400:
        with _GENBAL_LOCK:
            st = genbal_state()
            if key in st["rows"]:
                st["rows"][key]["high"] = True
                _save_json(GENBAL_FILE, st)
        # The phone app translates this exact wording (lib/events.dart).
        log_event("genbal", "Generator used more than usual",
                  f"{row['from']}–{row['to']} · {use['per_hour']} kWh an hour, usually {use['usual']}", level="warn")
    return result

def genbal_topup(data):
    """A top-up goes into the first period that has no reading yet (the one
    now, or the next one), so the next reading starts from the new balance."""
    amount = _gb_num(data.get("amount"), "Added balance")
    if amount <= 0:
        raise ValueError("Added balance must be more than 0.")
    # The phone sends a top-up again when the answer was lost: count it once.
    tid = str(data.get("id") or "")[:40]
    with _GENBAL_LOCK:
        st = genbal_state()
        if not genbal_configured(st):
            raise ValueError("Set the opening balance first.")
        if tid and tid in (st.get("topup_ids") or []):
            return genbal_payload()
        led = genbal_ledger(st)
        done = max([i for i, r in enumerate(led) if r["status"] == "done"], default=-1)
        target = next((r["key"] for r in led[done + 1:] if r["status"] in ("pending", "now", "upcoming")), None)
        if target is None:
            now = datetime.now()
            for k in range(0, 3):
                day = (now + timedelta(days=k)).replace(hour=0, minute=0, second=0, microsecond=0)
                nxt = next((f"{day:%Y-%m-%d}#{i}" for i, (a, _) in enumerate(st["slots"]) if _gb_at(day, a) > now.timestamp()), None)
                if nxt:
                    target = nxt
                    break
        # One typed while the server was away belongs to the period of that time.
        want = next((r for r in led if r["key"] == str(data.get("key") or "")), None)
        if want and want["status"] != "done":
            target = want["key"]
        if tid:
            st["topup_ids"] = ((st.get("topup_ids") or []) + [tid])[-200:]
        rec = st["rows"].setdefault(target, {})
        rec["added"] = round(float(rec.get("added") or 0) + amount, 3)
        note = str(data.get("note") or "").strip()[:120]
        if note:
            rec["note"] = (rec.get("note", "") + " · " + note).strip(" ·")
        rec.setdefault("how", "manual")
        rec["t"] = int(time.time())
        _save_json(GENBAL_FILE, st)
        _GB_SHEET_WAKE.set()
    widget_ping()
    return genbal_payload()

def genbal_settings(data):
    with _GENBAL_LOCK:
        st = genbal_state()
        if "opening" in data:
            st["opening"] = _gb_num(data.get("opening"), "Opening balance")
        if "start_day" in data:
            try:
                day = datetime.strptime(str(data["start_day"]), "%Y-%m-%d")
            except ValueError:
                raise ValueError("Start day must be a date (YYYY-MM-DD).")
            if day.date() > datetime.now().date():
                raise ValueError("Start day cannot be in the future.")
            st["start_day"] = f"{day:%Y-%m-%d}"
        elif st["start_day"] is None:
            st["start_day"] = datetime.now().strftime("%Y-%m-%d")
        if "price" in data:
            price = _gb_num(data.get("price"), "Balance per kWh")
            if price <= 0:
                raise ValueError("Balance per kWh must be more than 0.")
            st["price"] = price
        if "low_days" in data:
            low = _gb_num(data.get("low_days"), "Low-balance warning (days)", empty=0.0)
            if low > 30:
                raise ValueError("Low-balance warning must be between 0 and 30 days.")
            st["low_days"] = round(low, 1)
        if "slots" in data:
            slots = data["slots"]
            if not isinstance(slots, list) or not 1 <= len(slots) <= 6:
                raise ValueError("Add between 1 and 6 cut periods.")
            clean = []
            for s in slots:
                a, b = (str(s.get("from", "")), str(s.get("to", ""))) if isinstance(s, dict) else (str(s[0]), str(s[1]))
                if not _GB_TIME_RE.match(a) or not _GB_TIME_RE.match(b) or a >= b:
                    raise ValueError("Each period needs a start and an end time (HH:MM), end after start, on the same day.")
                clean.append([a, b])
            clean.sort()
            if any(clean[i][1] > clean[i + 1][0] for i in range(len(clean) - 1)):
                raise ValueError("Cut periods must not overlap.")
            st["slots"] = clean
        if st["opening"] is None:
            raise ValueError("Opening balance is required.")
        _save_json(GENBAL_FILE, st)
    return genbal_payload()

# --- The same periods, written into the user's own Google Sheet. The sheet
#     already has a row for every period with its formulas; only the input
#     cells are filled: E (end balance), F (off), I (added) and O (notes).
#     The phone is the source: a cell is written when its period changes here,
#     so an edit made by hand in the sheet stays until then.
#     GENBAL_SHEET_ID, GENBAL_SHEET_TAB and GENBAL_SHEET_FROM (first day to
#     write; older rows are never touched) are set in dashboard.env. The sheet
#     must be shared with the service account of FCM_KEY_FILE. ---
GENBAL_SHEET_ID = os.environ.get("GENBAL_SHEET_ID", "").strip()
GENBAL_SHEET_TAB = os.environ.get("GENBAL_SHEET_TAB", "Balance Tracker").strip()
GENBAL_SHEET_FROM = os.environ.get("GENBAL_SHEET_FROM", "").strip()
GENBAL_SHEET_FILE = "/home/saif/.dashboard_genbal_sheet.json"
GENBAL_SHEET_RETRY = 600
_GB_SHEET_WAKE = threading.Event()
_GB_SHEET_LOCK = threading.Lock()

def genbal_sheet_on():
    return bool(GENBAL_SHEET_ID and re.fullmatch(r"\d{4}-\d\d-\d\d", GENBAL_SHEET_FROM))

def _gb_sheet_wanted(st):
    """What each period's input cells should hold, by period key."""
    out = {}
    for key, r in st["rows"].items():
        day, _, i = key.partition("#")
        if day < GENBAL_SHEET_FROM or not i.isdigit() or int(i) >= len(st["slots"]):
            continue
        out[key] = {"end": r.get("end"), "off": bool(r.get("off")), "added": float(r.get("added") or 0),
                    "note": str(r.get("note") or ""), "from": st["slots"][int(i)][0]}
    return out

def _gb_sheet_changes(st, sent):
    want = _gb_sheet_wanted(st)
    changes = {k: v for k, v in want.items() if sent.get(k) != v}
    # A period cleared here (an automatic "no generator" undone) is emptied there too.
    for k, old in sent.items():
        if k not in want and not old.get("cleared"):
            changes[k] = {"end": None, "off": False, "added": 0.0, "note": "", "from": old["from"], "cleared": True}
    return changes

def _gb_sheet_call(token, path, body=None):
    req = urllib.request.Request(f"https://sheets.googleapis.com/v4/spreadsheets/{quote(GENBAL_SHEET_ID, safe='')}{path}",
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.loads(r.read())

def _gb_sheet_rows(values):
    """Sheet row (from 0) of every period, found by its date and start time."""
    rows = {}
    for n, v in enumerate(values):
        if len(v) >= 2 and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in v[:2]):
            day = datetime(1899, 12, 30) + timedelta(days=int(v[0]))
            mins = round((v[1] % 1) * 1440)
            rows.setdefault((f"{day:%Y-%m-%d}", f"{mins // 60:02d}:{mins % 60:02d}"), n)
    return rows

def _gb_sheet_requests(gid, changes, rows, sent):
    """One request per cell. A note is sent as plain text, never as a formula."""
    reqs, missing = [], []
    def cell(row, col, value):
        reqs.append({"updateCells": {"range": {"sheetId": gid, "startRowIndex": row, "endRowIndex": row + 1,
                                               "startColumnIndex": col, "endColumnIndex": col + 1},
                                     "rows": [{"values": [{"userEnteredValue": value} if value else {}]}],
                                     "fields": "userEnteredValue"}})
    for key, c in sorted(changes.items()):
        row = rows.get((key.split("#")[0], c["from"]))
        if row is None:
            missing.append(key)
            continue
        old = sent.get(key) or {}
        # Without a reading the sheet's own formula goes back: off = start balance.
        cell(row, 4, {"numberValue": c["end"]} if c["end"] is not None else {"formulaValue": f"=if(F{row + 1},D{row + 1},)"})
        cell(row, 5, {"boolValue": c["off"]})
        if c["added"] or old.get("added"):
            cell(row, 8, {"numberValue": c["added"]} if c["added"] else None)
        if c["note"] or old.get("note"):
            cell(row, 14, {"stringValue": c["note"]} if c["note"] else None)
    return reqs, missing

def _gb_sheet_error(exc):
    if isinstance(exc, urllib.error.HTTPError):
        try:
            msg = json.loads(exc.read())["error"]["message"]
        except Exception:
            msg = ""
        if "has not been used" in msg or "disabled" in msg:
            return "Google Sheets API is not enabled yet."
        if exc.code in (403, 404):
            return "The sheet is not shared with the server."
        return f"Google answered with error {exc.code}."
    if isinstance(exc, (urllib.error.URLError, TimeoutError, ConnectionError)):
        return "Google could not be reached."
    return str(exc) if isinstance(exc, ValueError) else "The sheet could not be updated."

def genbal_sheet_sync():
    """Write the periods that changed. Returns how many were written."""
    if not genbal_sheet_on():
        return 0
    with _GB_SHEET_LOCK:
        st = genbal_state()
        log = _load_json(GENBAL_SHEET_FILE, {})
        sent = log.setdefault("sent", {})
        changes = _gb_sheet_changes(st, sent)
        if not changes:
            if log.pop("error", None):
                _save_json(GENBAL_SHEET_FILE, log)
            return 0
        try:
            key = _fcm_key()
            if not key:
                raise ValueError("The Google key is missing on the server.")
            token, _ = google_token(key, "https://www.googleapis.com/auth/spreadsheets")
            meta = _gb_sheet_call(token, "?fields=sheets.properties(sheetId,title)")
            gid = next((x["properties"]["sheetId"] for x in meta["sheets"] if x["properties"]["title"] == GENBAL_SHEET_TAB), None)
            if gid is None:
                raise ValueError("The tab was not found in the sheet.")
            rng = quote("'" + GENBAL_SHEET_TAB.replace("'", "''") + "'!A:B", safe="")
            got = _gb_sheet_call(token, f"/values/{rng}?valueRenderOption=UNFORMATTED_VALUE&dateTimeRenderOption=SERIAL_NUMBER")
            reqs, missing = _gb_sheet_requests(gid, changes, _gb_sheet_rows(got.get("values", [])), sent)
            if reqs:
                _gb_sheet_call(token, ":batchUpdate", {"requests": reqs})
        except Exception as exc:
            log["error"] = _gb_sheet_error(exc)
            _save_json(GENBAL_SHEET_FILE, log)
            print(f"balance sheet: {log['error']} ({type(exc).__name__})", flush=True)
            return 0
        done = [k for k in changes if k not in missing]
        sent.update({k: changes[k] for k in done})
        log["error"] = "Some periods have no row in the sheet." if missing else None
        if done:
            log["at"] = int(time.time())
        _save_json(GENBAL_SHEET_FILE, log)
        return len(done)

def genbal_sheet_status(st):
    if not genbal_sheet_on():
        return None
    log = _load_json(GENBAL_SHEET_FILE, {})
    return {"at": log.get("at"), "error": log.get("error"), "waiting": len(_gb_sheet_changes(st, log.get("sent", {})))}

def _gb_sheet_pause(fails):
    """Wait for the next try: soon after a failure, then less and less often.
    A new reading, or the internet coming back, ends the wait. Returns True
    when the count of failures starts again."""
    until = time.monotonic() + (min(GENBAL_SHEET_RETRY, 15 * 2 ** min(fails - 1, 10)) if fails else GENBAL_SHEET_RETRY)
    online = internet() if fails else True
    while (left := until - time.monotonic()) > 0:
        if _GB_SHEET_WAKE.wait(min(left, 10) if fails else left):
            _GB_SHEET_WAKE.clear()
            return True
        if fails:
            was, online = online, internet()
            if online and not was:
                return True
    return False

def genbal_sheet_loop():
    fails = 0
    while True:
        try:
            genbal_sheet_sync()
            failed = bool(genbal_sheet_on() and _load_json(GENBAL_SHEET_FILE, {}).get("error"))
        except Exception as exc:  # never let the loop die
            print(f"balance sheet: {exc}", flush=True)
            failed = True
        fails = fails + 1 if failed else 0
        if _gb_sheet_pause(fails):
            fails = 0

GENBAL_OCR_MAX_BYTES = 12 * 1024 * 1024
_GB_MONEY_RE = re.compile(r'^\d[\d,]*\.\d{1,3}$|^\d{1,3}(?:,\d{3})+$')

def _genbal_ocr(image_bytes):
    """Read a screenshot of the residential-complex app and pull out the
    generator balance. The generator balance is a money-formatted amount in the
    upper part of the screen; the national balance, when present, sits above it,
    so the lowest such amount is the generator one. Returns {} if none found."""
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
        fh.write(image_bytes)
        path = fh.name
    try:
        out = subprocess.run(["tesseract", path, "stdout", "--psm", "6", "tsv"],
                             capture_output=True, text=True, timeout=30).stdout
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    toks = []
    for line in out.splitlines()[1:]:
        r = line.split("\t")
        if len(r) < 12:
            continue
        txt = r[11].strip()
        if not txt:
            continue
        try:
            top, h = int(r[7]), int(r[9])
        except ValueError:
            continue
        toks.append((txt, top, h))
    if not toks:
        return {}
    height = max((top + h for _, top, h in toks), default=0) or 1
    cands = sorted((top, t) for t, top, h in toks if _GB_MONEY_RE.match(t) and top < height * 0.55)
    if not cands:
        return {}
    return {"balance": float(cands[-1][1].replace(",", ""))}

@app.route("/api/v1/genbal/ocr", methods=["POST"])
def api_genbal_ocr():
    # Raise the body ceiling for this one endpoint (a screenshot is well over the
    # 64 KB global limit); every other route keeps the small, safe limit.
    request.max_content_length = GENBAL_OCR_MAX_BYTES
    data = request.get_data(cache=False)
    if not data or len(data) > GENBAL_OCR_MAX_BYTES:
        return _api_result(False, error="No image, or it is too large.")
    try:
        res = _genbal_ocr(data)
    except FileNotFoundError:
        return _api_result(False, error="OCR engine is not installed on the server.")
    except Exception as exc:
        print("genbal ocr failed:", exc, flush=True)
        return _api_result(False, error="Could not read the image.")
    if "balance" not in res:
        return _api_result(False, error="Could not find the generator balance in the image.")
    return _api_result(True, balance=res["balance"])

def _genbal_route(action=None):
    if request.method == "GET":
        return jsonify(genbal_payload())
    data = _api_json()
    fn = {"enter": genbal_enter, "topup": genbal_topup, "settings": genbal_settings}.get(action or "")
    if fn is None:
        return jsonify({"ok": False, "error": "Unknown action."}), 404
    try:
        return jsonify(fn(data))
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except LookupError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404

@app.route("/api/v1/genbal", methods=["GET"])
def api_genbal():
    return _genbal_route()

@app.route("/api/v1/genbal/<action>", methods=["POST"])
def api_genbal_action(action):
    return _genbal_route(action)

@app.route("/api/genbal", methods=["GET"])
def genbal_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    return _genbal_route()

@app.route("/api/genbal/<action>", methods=["POST"])
def genbal_web_action(action):
    if not logged():
        return jsonify({"ok": False, "error": "login required"}), 401
    return _genbal_route(action)

# --- One notification every night that sums up the day. ---
# --- Internet doctor: finds where the fault is (router, fiber, login to the
#     provider, provider, DNS, a busy line) when the internet stops or turns
#     slow. It never restarts the router by itself: it only offers it, and
#     the restart runs when the user taps the button. ---
DOCTOR_FILE = "/home/saif/.dashboard_doctor.json"
LINE_QUALITY_FILE = "/home/saif/.dashboard_line_quality.json"
DOCTOR_TICK = 15
DOCTOR_RECHECK = 180         # seconds between checks while the internet is down
QUALITY_SECONDS = 300
QUALITY_DAYS = 14
QUALITY_BAD_LOSS = 20        # percent
QUALITY_BAD_MS = 250
QUALITY_BAD_RUNS = 3         # bad samples in a row before it counts
QUALITY_QUIET = 3 * 3600     # one "slow" alert per 3 hours
RESTART_VALID = 1800         # an old notification must not restart the router later
RESTART_GAP = 600
DOCTOR_PROBES = (("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443))
# code: (title, what to do, whether a router restart may help, side).
# The phone app translates this exact wording (lib/ar.dart).
DOCTOR_CAUSES = {
    "ok": ("Everything works", "", False, ""),
    "router_restart": ("The router is restarting", "It is back in about 2-3 minutes.", False, "home"),
    "router_power": ("The router has no power", "The power source changed or is off. It comes back by itself after the router starts.", False, "home"),
    "router_down": ("The router does not answer", "Check its power, then unplug it for 10 seconds. The server cannot restart it like this.", False, "home"),
    "fiber_down": ("The fiber line is cut", "A restart does not help. Check the thin fiber cable at the router, then call the provider.", False, "provider"),
    "login_down": ("The router cannot sign in to the provider", "A router restart often fixes this. If it does not, call the provider.", True, "provider"),
    "provider": ("The provider has a fault", "The router and fiber are fine. Wait a few minutes, or restart the router once.", True, "provider"),
    "dns_pihole": ("Pi-hole stopped answering", "The server restarts Pi-hole by itself.", False, "home"),
    "dns_upstream": ("Website names do not resolve", "The line works but the DNS service behind Pi-hole does not answer.", False, "home"),
    "busy": ("The line is full", "A device at home is downloading or uploading a lot. It is fine again when that ends.", False, "home"),
    "fiber_weak": ("The fiber signal is weak", "Check that the fiber cable is not bent, then call the provider.", False, "provider"),
    "router_slow": ("The router answers slowly", "A router restart often fixes this.", True, "home"),
    "slow": ("The provider's line is slow", "The router and fiber are fine. A restart may help once; if not, it is on the provider's side.", True, "provider"),
}
_DOCTOR = {"rebooted_at": 0.0, "bad": 0, "dns_bad": 0, "quality_at": 0.0, "quiet_until": 0.0}
_DOCTOR_LOCK = threading.Lock()      # the state file
_DOCTOR_RUN = threading.Lock()       # one diagnosis at a time

def _doctor_state():
    st = _load_json(DOCTOR_FILE, {})
    st.setdefault("causes", {})
    return st

def _doctor_update(**kw):
    with _DOCTOR_LOCK:
        st = _doctor_state()
        st.update(kw)
        _save_json(DOCTOR_FILE, st)
    return st

def ping_stats(host, count=8):
    """{'loss': percent, 'ms': average or None}; None when ping could not run."""
    try:
        out = subprocess.run(["ping", "-n", "-q", "-c", str(count), "-i", "0.3", "-W", "2", host],
                             capture_output=True, text=True, timeout=count * 0.3 + 8, env={**os.environ, "LC_ALL": "C"}).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    loss = re.search(r"([\d.]+)% packet loss", out)
    ms = re.search(r"= [\d.]+/([\d.]+)/", out)
    if not loss:
        return None
    return {"loss": round(float(loss.group(1))), "ms": round(float(ms.group(1)), 1) if ms else None}

def _tcp_ok(host, port, timeout=2.5):
    try:
        socket.create_connection((host, port), timeout).close()
        return True
    except OSError:
        return False

def dns_answers(server, name, tries=2):
    """True when the DNS server gives a real answer ("no such name" counts)."""
    for _ in range(tries):
        qid = secrets.token_bytes(2)
        q = qid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00\x00\x01\x00\x01"
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                s.connect((server, 53))
                s.send(q)
                r = s.recv(1500)
            if len(r) >= 4 and r[:2] == qid and (r[3] & 15) in (0, 3):
                return True
        except OSError:
            pass
    return False

def _line_busy():
    """True when the home itself fills the line right now."""
    router_live()
    time.sleep(9)
    pts = router_live()["points"][-4:]
    if not pts:
        return False
    speeds = speed_history(12)
    def typical(key):
        vals = sorted(v for v in (_fnum(r.get(key)) for r in speeds) if v)
        return vals[len(vals) // 2] * 1e6 if vals else None
    down, up = typical("down"), typical("up")
    avg = lambda k: sum(p[k] for p in pts) / len(pts)
    return bool((down and avg("down_bps") > 0.6 * down) or (up and avg("up_bps") > 0.6 * up))

def doctor_verdict(c):
    """The cause code for a set of check results (pure, see doctor_checks)."""
    f, w = c.get("fiber") or {}, c.get("wan") or {}
    if not c["internet"]:
        if c.get("rebooted"):
            return "router_restart"
        if not c["router"]:
            return "router_power" if c.get("power_changed") else "router_down"
        if f.get("online") is False:
            return "fiber_down"
        if w.get("status") and w["status"].lower() != "connected":
            return "login_down"
        return "provider"
    if not c["dns_local"]:
        return "dns_pihole"
    if not c["dns"]:
        return "dns_upstream"
    q, rq = c.get("line") or {}, c.get("router_ping") or {}
    if (q.get("loss") or 0) >= QUALITY_BAD_LOSS or (q.get("ms") or 0) >= QUALITY_BAD_MS:
        if (rq.get("loss") or 0) >= QUALITY_BAD_LOSS or (rq.get("ms") or 0) >= 100:
            return "router_slow"
        if f.get("rx_level") in ("warn", "bad"):
            return "fiber_weak"
        return "busy" if c.get("busy") else "slow"
    if f.get("rx_level") in ("warn", "bad"):
        return "fiber_weak"
    return "ok"

def doctor_checks():
    url = urllib.parse.urlparse(ROUTER_URL) if ROUTER_URL else None
    host, port = (url.hostname, url.port or 80) if url else (None, 80)
    with ThreadPoolExecutor(8) as ex:
        router = ex.submit(lambda: _tcp_ok(host, port) or _tcp_ok(host, port) if host else True)
        net = [ex.submit(_tcp_ok, h, p) for h, p in DOCTOR_PROBES]
        line = ex.submit(ping_stats, "1.1.1.1")
        rping = ex.submit(ping_stats, host) if host else None
        dns_local = ex.submit(dns_answers, "127.0.0.1", "pi.hole")
        # A new name each time, so a cached answer cannot hide a fault.
        dns = ex.submit(dns_answers, "127.0.0.1", secrets.token_hex(5) + ".example.com")
        c = {"router": router.result(), "internet": any(x.result() for x in net), "line": line.result(),
             "router_ping": rping.result() if rping else None, "dns_local": dns_local.result(), "dns": dns.result()}
    st = router_status(fresh=True) if c["router"] and ROUTER_USER and ROUTER_PASSWORD else {}
    f, w = st.get("fiber") or {}, st.get("wan") or {}
    c["fiber"] = {k: f.get(k) for k in ("online", "rx_dbm", "rx_level")} if f else None
    c["wan"] = {k: w.get(k) for k in ("status", "uptime_seconds")} if w else None
    now = time.time()
    c["rebooted"] = now - _DOCTOR["rebooted_at"] < 360
    c["power_changed"] = _ac_online() is False or now - power_stretches()[-1][0] < 600
    if c["internet"] and doctor_verdict(c) == "slow":
        c["busy"] = _line_busy()
    return c

def doctor_run():
    """Checks everything now and saves the result as the last diagnosis."""
    with _DOCTOR_RUN:
        c = doctor_checks()
        code = doctor_verdict(c)
        diag = {"id": secrets.token_hex(4), "t": int(time.time()), "code": code, "checks": c}
        _doctor_update(last=diag)
    return diag

def doctor_restartable(diag, now=None):
    now = now or time.time()
    return bool(diag) and DOCTOR_CAUSES.get(diag.get("code"), DOCTOR_CAUSES["ok"])[2] \
        and now - diag.get("t", 0) < RESTART_VALID and now - _DOCTOR["rebooted_at"] > RESTART_GAP

def doctor_view(diag):
    if not diag:
        return None
    title, advice, _, side = DOCTOR_CAUSES.get(diag.get("code"), DOCTOR_CAUSES["ok"])
    return {**diag, "title": title, "advice": advice, "side": side, "can_restart": doctor_restartable(diag)}

def _doctor_event(title, diag, level):
    cause = DOCTOR_CAUSES[diag["code"]]
    ask = doctor_restartable(diag)
    log_event("internet", title, f"{cause[0]} · {cause[1]}", level=level, ask=ask or None, diag=diag["id"] if ask else None)

def _outage_started():
    cur = _load_json(INTERNET_STATE_FILE, {}).get("current")
    return int(cur["started_ts"]) if isinstance(cur, dict) and cur.get("started_ts") else None

def doctor_tick(now=None):
    """Follows the outage monitor: one event when the internet stops, with the
    cause, and one when it is back, with how long it took."""
    now = now or time.time()
    up, down = internet(), _doctor_state().get("down")
    if not up:
        if down and now - down["checked"] < DOCTOR_RECHECK:
            return
        diag = doctor_run()
        if diag["checks"]["internet"] and not down:
            return                # it came back during the check; the monitor catches up
        if not down:
            down = {"since": _outage_started() or int(now), "code": diag["code"]}
            _doctor_event("Internet is down", diag, "info" if diag["code"] == "router_restart" else "critical")
        elif not diag["checks"]["internet"]:
            down["code"] = diag["code"]
        _doctor_update(down={**down, "checked": time.time()})
    elif down:
        with _DOCTOR_LOCK:
            st = _doctor_state()
            st["causes"][str(down["since"])] = down["code"]
            st["causes"] = dict(sorted(st["causes"].items())[-300:])
            st["down"] = None
            _save_json(DOCTOR_FILE, st)
        log_event("internet", "Internet is back", f"Down for {stretch_text(now - down['since'])} · {DOCTOR_CAUSES[down['code']][0]}")

def line_quality(hours=24):
    cutoff = time.time() - hours * 3600
    return [r for r in _load_json(LINE_QUALITY_FILE, []) if r.get("t", 0) >= cutoff]

def quality_tick():
    """A ping sample every 5 minutes; three bad ones in a row start a diagnosis."""
    q = ping_stats("1.1.1.1", 10)
    if q is None or not internet():   # a real outage is doctor_tick's job
        _DOCTOR["bad"] = 0
        return
    now = int(time.time())
    rows = [r for r in _load_json(LINE_QUALITY_FILE, []) if r.get("t", 0) >= now - QUALITY_DAYS * 86400]
    _save_json(LINE_QUALITY_FILE, rows + [{"t": now, "ms": q["ms"], "loss": q["loss"]}])
    bad = (q["loss"] >= QUALITY_BAD_LOSS or (q["ms"] or 0) >= QUALITY_BAD_MS
           or not dns_answers("127.0.0.1", secrets.token_hex(5) + ".example.com"))
    _DOCTOR["bad"] = _DOCTOR["bad"] + 1 if bad else 0
    if _DOCTOR["bad"] < QUALITY_BAD_RUNS or now < _DOCTOR["quiet_until"]:
        return
    diag = doctor_run()
    if diag["code"] == "ok" or not diag["checks"]["internet"]:
        return
    _DOCTOR["quiet_until"] = now + QUALITY_QUIET
    if diag["code"] != "busy":        # the family downloading is not a fault
        _doctor_event("Internet is slow", diag, "warn")

def dns_tick():
    """Pi-hole can run and still not answer; a minute of silence restarts it."""
    if dns_answers("127.0.0.1", "pi.hole") or not heal_settings()["services"]:
        _DOCTOR["dns_bad"] = 0
        return
    _DOCTOR["dns_bad"] += 1
    if _DOCTOR["dns_bad"] != 4 or svc("pihole-FTL") != "active" or _updating():
        return                    # a stopped Pi-hole is heal_services' job
    subprocess.run(["sudo", "-n", "systemctl", "restart", "pihole-FTL"], capture_output=True, timeout=90)
    time.sleep(5)
    if dns_answers("127.0.0.1", "pi.hole"):
        log_event("heal", "Repaired: Pi-hole DNS", "It did not answer, the server restarted it", level="warn", unit="pihole-FTL")
    else:
        log_event("heal", "Could not repair Pi-hole DNS", "It still does not answer after a restart", level="critical", unit="pihole-FTL")

def doctor_loop():
    time.sleep(20)
    while True:
        try:
            doctor_tick()
            dns_tick()
            if time.time() - _DOCTOR["quality_at"] >= QUALITY_SECONDS:
                _DOCTOR["quality_at"] = time.time()
                quality_tick()
        except Exception as exc:  # never let the loop die
            print(f"doctor: {exc}", flush=True)
        time.sleep(DOCTOR_TICK)

def outage_list(days=30):
    """Newest first, each with its cause when the doctor saw it."""
    state, causes = _load_json(INTERNET_STATE_FILE, {}), _doctor_state()["causes"]
    cutoff, rows = time.time() - days * 86400, []
    for o in state.get("outages", []):
        try:
            start, end = float(o["started_ts"]), float(o["ended_ts"])
        except (KeyError, TypeError, ValueError):
            continue
        if end >= cutoff:
            code = causes.get(str(int(start)))
            rows.append({"start": int(start), "end": int(end), "secs": int(end - start), "code": code,
                         "title": DOCTOR_CAUSES[code][0] if code in DOCTOR_CAUSES else None,
                         "side": DOCTOR_CAUSES[code][3] if code in DOCTOR_CAUSES else None})
    return rows

def doctor_payload():
    st = _doctor_state()
    rows = outage_list(30)
    q = line_quality(24)
    ms = [r["ms"] for r in q if r["ms"] is not None]
    return {"ok": True, "online": internet(), "down_since": (st.get("down") or {}).get("since"),
            "last": doctor_view(st.get("last")), "outages": rows[:30],
            "month": {"count": len(rows), "secs": sum(r["secs"] for r in rows),
                      "provider": sum(1 for r in rows if r["side"] == "provider")},
            "quality": q, "avg_ms": round(sum(ms) / len(ms), 1) if ms else None,
            "avg_loss": round(sum(r["loss"] for r in q) / len(q), 1) if q else None}

def _doctor_restart_from_request():
    """The only way the doctor restarts the router: the user's tap."""
    diag = _doctor_state().get("last")
    if not diag or str(_api_json().get("diag", "")) != diag["id"] or not doctor_restartable(diag):
        return jsonify({"ok": False, "error": "This check is too old. Run the check again."}), 409
    try:
        start_reboot(False)
    except (RouterError, OSError) as exc:
        return jsonify({"ok": False, "error": f"Router reboot failed: {exc}"}), 502
    return jsonify({"ok": True, "message": "Router is restarting. Internet is back in about 2-3 minutes."})

# The report the user can hand to the provider. Arabic text needs shaping, so
# it is drawn with the system's Pango, not a plain PDF library.
REPORT_AR = {
    "ok": "طبيعي", "router_restart": "إعادة تشغيل الراوتر", "router_power": "انقطاع الكهرباء عن الراوتر",
    "router_down": "الراوتر لا يستجيب", "fiber_down": "انقطاع خط الفايبر", "login_down": "فشل اتصال الراوتر بالشركة (PPPoE)",
    "provider": "عطل من جهة الشركة", "dns_pihole": "خلل DNS داخل البيت", "dns_upstream": "خلل DNS",
    "busy": "استهلاك عالٍ داخل البيت", "fiber_weak": "ضعف إشارة الفايبر", "router_slow": "بطء الراوتر", "slow": "بطء من جهة الشركة",
}

def _ar_duration(secs):
    m = max(0, int(round(secs / 60)))
    if m == 0:
        return f"{int(secs)} ثانية"
    h, m = divmod(m, 60)
    return " و".join(x for x in ((f"{h} ساعة" if h else ""), (f"{m} دقيقة" if m else "")) if x)

def speed_tests(days=30):
    rows, cutoff = [], datetime.now() - timedelta(days=days)
    try:
        with open(SPEEDTEST_HISTORY_FILE) as fh:
            for line in fh:
                x = line.strip().split("|")
                if len(x) < 4:
                    continue
                try:
                    at = datetime.strptime(x[3][:16], "%Y-%m-%d %H:%M")
                    if at >= cutoff:
                        rows.append((at, float(x[0]), float(x[1])))
                except ValueError:
                    continue
    except OSError:
        pass
    return rows

class _PdfPage:
    """A4 pages with right-to-left text. Uses the system's Pango and cairo
    through ctypes: they shape Arabic, and nothing has to be installed."""
    W, H, M = 595, 842, 42
    _libs = None

    @classmethod
    def libs(cls):
        if cls._libs is None:
            import ctypes as C
            P, D, I, S = C.c_void_p, C.c_double, C.c_int, C.c_char_p
            cairo, pango, pc, gobj = (C.CDLL(n) for n in ("libcairo.so.2", "libpango-1.0.so.0", "libpangocairo-1.0.so.0", "libgobject-2.0.so.0"))
            for lib, name, res, args in (
                    (cairo, "cairo_pdf_surface_create", P, [S, D, D]), (cairo, "cairo_create", P, [P]),
                    (cairo, "cairo_set_source_rgb", None, [P, D, D, D]), (cairo, "cairo_rectangle", None, [P, D, D, D, D]),
                    (cairo, "cairo_fill", None, [P]), (cairo, "cairo_move_to", None, [P, D, D]), (cairo, "cairo_show_page", None, [P]),
                    (cairo, "cairo_status", I, [P]), (cairo, "cairo_destroy", None, [P]),
                    (cairo, "cairo_surface_finish", None, [P]), (cairo, "cairo_surface_destroy", None, [P]),
                    (pango, "pango_font_description_from_string", P, [S]), (pango, "pango_font_description_free", None, [P]),
                    (pango, "pango_layout_set_font_description", None, [P, P]), (pango, "pango_layout_set_width", None, [P, I]),
                    (pango, "pango_layout_set_auto_dir", None, [P, I]), (pango, "pango_layout_set_alignment", None, [P, I]),
                    (pango, "pango_layout_get_context", P, [P]), (pango, "pango_context_set_base_dir", None, [P, I]),
                    (pango, "pango_layout_context_changed", None, [P]), (pango, "pango_layout_set_text", None, [P, S, I]),
                    (pango, "pango_layout_get_pixel_size", None, [P, C.POINTER(I), C.POINTER(I)]),
                    (pc, "pango_cairo_create_layout", P, [P]), (pc, "pango_cairo_show_layout", None, [P, P]),
                    (gobj, "g_object_unref", None, [P])):
                f = getattr(lib, name)
                f.restype, f.argtypes = res, args
            cls._libs = (cairo, pango, pc, gobj, I)
        return cls._libs

    def __init__(self, path):
        self.cairo, self.pango, self.pc, self.gobj, self.int = self.libs()
        self.surface = self.cairo.cairo_pdf_surface_create(path.encode(), self.W, self.H)
        self.cr = self.cairo.cairo_create(self.surface)
        self.y = self.M

    def rect(self, x, y, w, h, color):
        self.cairo.cairo_set_source_rgb(self.cr, *color)
        self.cairo.cairo_rectangle(self.cr, x, y, w, h)
        self.cairo.cairo_fill(self.cr)

    def text(self, s, size=11, bold=False, color=(0.12, 0.12, 0.16), x=None, width=None, center=False, at=None):
        lay = self.pc.pango_cairo_create_layout(self.cr)
        font = self.pango.pango_font_description_from_string(f"Noto Kufi Arabic, DejaVu Sans {'Bold ' if bold else ''}{size}px".encode())
        self.pango.pango_layout_set_font_description(lay, font)
        self.pango.pango_layout_set_width(lay, int((width or self.W - 2 * self.M) * 1024))
        self.pango.pango_layout_set_auto_dir(lay, 0)
        self.pango.pango_context_set_base_dir(self.pango.pango_layout_get_context(lay), 1)   # right to left
        self.pango.pango_layout_context_changed(lay)
        self.pango.pango_layout_set_alignment(lay, 1 if center else 2)   # centre or right
        self.pango.pango_layout_set_text(lay, s.encode(), -1)
        self.cairo.cairo_set_source_rgb(self.cr, *color)
        self.cairo.cairo_move_to(self.cr, self.M if x is None else x, self.y if at is None else at)
        self.pc.pango_cairo_show_layout(self.cr, lay)
        w, h = self.int(), self.int()
        self.pango.pango_layout_get_pixel_size(lay, w, h)
        self.pango.pango_font_description_free(font)
        self.gobj.g_object_unref(lay)
        return h.value

    def room(self, h):
        if self.y + h > self.H - self.M:
            self.cairo.cairo_show_page(self.cr)
            self.y = self.M

    def table(self, title, heads, widths, data):
        full = self.W - 2 * self.M
        def line(cells, head=False):
            self.room(22)
            if head:
                self.rect(self.M, self.y, full, 21, (0.29, 0.2, 0.72))
            x = self.W - self.M
            for cell, part in zip(cells, widths):
                x -= part * full
                self.text(cell, 10, head, (1, 1, 1) if head else (0.12, 0.12, 0.16), x=x + 5, width=part * full - 10, at=self.y + 2)
            self.y += 21
            if not head:
                self.rect(self.M, self.y, full, 0.6, (0.87, 0.87, 0.9))
        self.room(70)
        self.y += self.text(title, 14, True) + 6
        line(heads, True)
        for cells in data:
            line(cells)
        self.y += 16

    def close(self):
        status = self.cairo.cairo_status(self.cr)
        self.cairo.cairo_destroy(self.cr)
        self.cairo.cairo_surface_finish(self.surface)
        self.cairo.cairo_surface_destroy(self.surface)
        if status:
            raise ValueError(f"drawing error {status}")

_REPORT_LOCK = threading.Lock()

def internet_report_pdf(days=30):
    stamp = lambda t: datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M")
    ltr = lambda s: f"⁦{s}⁩"
    now, grey = time.time(), (0.4, 0.4, 0.45)
    rows, speeds, q = outage_list(days), speed_tests(days), line_quality(days * 24)
    with _REPORT_LOCK, tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "report.pdf")
        p = _PdfPage(path)
        p.y += p.text("تقرير خط الإنترنت", 22, True) + 4
        p.y += p.text(f"الفترة: من {ltr(stamp(now - days * 86400)[:10])} إلى {ltr(stamp(now)[:10])} ({days} يوم)", 11, color=grey) + 16
        tiles = [("عدد الانقطاعات", str(len(rows))), ("مجموع وقت الانقطاع", _ar_duration(sum(r["secs"] for r in rows)) if rows else "لا يوجد"),
                 ("أطول انقطاع", _ar_duration(max(r["secs"] for r in rows)) if rows else "لا يوجد"),
                 ("انقطاعات سببها الشركة", str(sum(1 for r in rows if r["side"] == "provider")))]
        tw = (p.W - 2 * p.M - 3 * 8) / 4
        for i, (label, value) in enumerate(tiles):
            x = p.W - p.M - (i + 1) * tw - i * 8
            p.rect(x, p.y, tw, 62, (0.955, 0.95, 0.985))
            p.text(label, 9, color=grey, x=x + 4, width=tw - 8, center=True, at=p.y + 7)
            p.text(value, 11 if len(value) > 12 else 13, True, x=x + 4, width=tw - 8, center=True, at=p.y + 29)
        p.y += 80
        if rows:
            p.table("الانقطاعات", ["البداية", "النهاية", "المدة", "السبب"], [0.22, 0.22, 0.22, 0.34],
                    [[ltr(stamp(r["start"])), ltr(stamp(r["end"])), _ar_duration(r["secs"]), REPORT_AR.get(r["code"], "غير مسجل")] for r in rows])
        data = []
        for label, a, b in (("بعد منتصف الليل (12 - 6 ص)", 0, 6), ("الصباح (6 ص - 12 ظ)", 6, 12), ("العصر (12 - 6 م)", 12, 18), ("المساء (6 م - 12 ص)", 18, 24)):
            v = [s for s in speeds if a <= s[0].hour < b]
            if v:
                data.append([label, str(len(v))] + [ltr(f"{n:.1f} Mbps") for n in (
                    sum(s[1] for s in v) / len(v), min(s[1] for s in v), sum(s[2] for s in v) / len(v))])
        if data:
            p.table("قياسات السرعة حسب الوقت", ["الوقت", "عدد القياسات", "معدل التنزيل", "أقل تنزيل", "معدل الرفع"], [0.31, 0.18, 0.17, 0.17, 0.17], data)
        ms = [r["ms"] for r in q if r["ms"] is not None]
        if ms:
            bad = sum(1 for r in q if r["loss"] >= QUALITY_BAD_LOSS or (r["ms"] or 0) >= QUALITY_BAD_MS)
            p.table("جودة الاتصال (فحص كل 5 دقائق)", ["عدد الفحوصات", "معدل زمن الاستجابة", "معدل فقدان البيانات", "فحوصات سيئة"], [0.25] * 4,
                    [[str(len(q)), ltr(f"{sum(ms) / len(ms):.0f} ms"), ltr(f"{sum(r['loss'] for r in q) / len(q):.1f}%"), str(bad)]])
        p.room(60)
        p.text("قيست هذه الأرقام تلقائياً من داخل البيت. سبب كل انقطاع هو تشخيص آلي وقت حدوثه، و«غير مسجل» تعني أن الانقطاع حدث قبل تشغيل التشخيص. "
               "قياس السرعة يتأثر باستعمال الأجهزة الأخرى وقت القياس.", 9, color=grey)
        p.close()
        with open(path, "rb") as fh:
            return fh.read()

def _doctor_report_response():
    days = max(1, min(int(_fnum(request.args.get("days")) or 30), 90))
    try:
        pdf = internet_report_pdf(days)
    except (OSError, AttributeError, ValueError) as exc:
        return jsonify({"ok": False, "error": f"The report could not be made: {exc}"}), 500
    return pdf, 200, {"Content-Type": "application/pdf", "Cache-Control": "no-store",
                      "Content-Disposition": f'inline; filename="internet-report-{datetime.now():%Y-%m-%d}.pdf"'}

@app.route("/api/v1/doctor")
def api_doctor():
    return jsonify(doctor_payload())

@app.route("/api/v1/doctor/check", methods=["POST"])
def api_doctor_check():
    doctor_run()
    return jsonify(doctor_payload())

@app.route("/api/v1/doctor/restart-router", methods=["POST"])
def api_doctor_restart():
    return _doctor_restart_from_request()

@app.route("/api/v1/doctor/report.pdf")
def api_doctor_report():
    return _doctor_report_response()

@app.route("/api/doctor", methods=["GET", "POST"])
def doctor_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    if request.method == "POST":
        doctor_run()
    return jsonify(doctor_payload())

@app.route("/api/doctor/restart-router", methods=["POST"])
def doctor_restart_web_api():
    if not logged():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return _doctor_restart_from_request()

@app.route("/internet-report.pdf")
def doctor_report_web():
    if not logged():
        return redirect("/")
    return _doctor_report_response()

# --- Self-repair: starts a failed service again, frees disk space, and shuts
#     the laptop down cleanly before its battery is empty. Never touches
#     personal files, and leaves alone what the user stopped by hand. ---
HEAL_FILE = "/home/saif/.dashboard_heal.json"
HEAL_DEFAULTS = {"services": True, "disk": True, "battery": True, "battery_warn": 40, "battery_off": 15}
# unit -> (label, also start it when it merely stopped). Others are started
# only after a crash ("failed"), never after a normal stop.
HEAL_UNITS = {
    "pihole-FTL": ("Pi-hole DNS", True),
    "unbound": ("DNS resolver", True),
    "dashboard-internet-monitor": ("Internet monitor", True),
    "dashboard-watchdog": ("Watchdog", True),
    "tailscaled": ("Tailscale", False),
    "cron": ("Scheduled jobs", False),
    "ssh": ("SSH", False),
    "smbd": ("File sharing", False),
    "nginx": ("Web server", False),
    "mysql": ("Database", False),
    "risk-api": ("Risk API", False),
    "openvpn-server@server": ("VPN server", False),
    "jellyfin": ("Jellyfin", False),
    "filebrowser": ("File Browser", False),
}
HEAL_TICK = 60
HEAL_CONFIRM = 2             # ticks in a row, so a normal restart is not "broken"
HEAL_TRIES = 3               # per service and hour
HEAL_DISK_PCT = 85
HEAL_LOG_DAYS = 30
HEAL_WAKE_SECONDS = 2 * 3600
_HEAL = {"down": {}, "tries": {}, "gave_up": set(), "disk_at": 0.0, "bat_warned": False, "bat_low": 0}
_HEAL_LOCK = threading.Lock()

def heal_settings():
    saved = _load_json(HEAL_FILE, {})
    st = {k: saved.get(k, d) for k, d in HEAL_DEFAULTS.items()}
    return st

def save_heal_settings(data):
    with _HEAL_LOCK:
        saved = _load_json(HEAL_FILE, {})
        for k in ("services", "disk", "battery"):
            if k in data:
                saved[k] = bool(data[k])
        for k, lo, hi in (("battery_off", 5, 40), ("battery_warn", 10, 90)):
            if k in data and _inum(data[k]) is not None:
                saved[k] = max(lo, min(hi, _inum(data[k])))
        st = {**HEAL_DEFAULTS, **saved}
        saved["battery_warn"] = max(st["battery_warn"], st["battery_off"] + 5)
        _save_json(HEAL_FILE, saved)
    return heal_settings()

def unit_states(units):
    """unit -> (ActiveState, LoadState)."""
    try:
        out = subprocess.run(["systemctl", "show", "-p", "Id,ActiveState,LoadState", *units],
                             capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    rows = [dict(l.split("=", 1) for l in b.splitlines() if "=" in l) for b in out.strip().split("\n\n")]
    return {u: (r.get("ActiveState", ""), r.get("LoadState", "")) for u, r in zip(units, rows)} if len(rows) == len(units) else {}

def _updating():
    """Updates stop services on purpose; nothing is repaired meanwhile."""
    if _job_running(OS_UPDATE_UNIT) or _job_running(PIHOLE_UPDATE_UNIT):
        return True
    try:
        return subprocess.run(["pgrep", "-f", r"pihole.* -(up|r)( |$)|/usr/bin/(dpkg|unattended-upgrade)( |$)"],
                              capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False

def heal_services(now=None):
    now = now or time.time()
    states = unit_states(list(HEAL_UNITS))
    stopped = _load_json(HEAL_FILE, {}).get("stopped", [])
    for unit, (label, always) in HEAL_UNITS.items():
        active, load = states.get(unit, ("", ""))
        if active == "active":
            _HEAL["down"].pop(unit, None)
            _HEAL["gave_up"].discard(unit)
            if unit in stopped and not recent_manual(f"svc:{unit}"):
                note_service_stop(unit, "start")     # started again some other way
            continue
        broken = load == "loaded" and (active == "failed" or (always and active == "inactive"))
        by_hand = unit in stopped or recent_manual(f"svc:{unit}")
        if not broken or by_hand:
            _HEAL["down"].pop(unit, None)
            continue
        _HEAL["down"][unit] = _HEAL["down"].get(unit, 0) + 1
        if _HEAL["down"][unit] < HEAL_CONFIRM or unit in _HEAL["gave_up"] or _updating():
            continue
        tries = [t for t in _HEAL["tries"].get(unit, []) if now - t < 3600]
        if len(tries) >= HEAL_TRIES:
            _HEAL["gave_up"].add(unit)
            log_event("heal", f"Could not repair {label}", f"Tried {HEAL_TRIES} times in one hour", level="critical", unit=unit)
            continue
        _HEAL["tries"][unit] = tries + [now]
        try:
            subprocess.run(["sudo", "-n", "systemctl", "reset-failed", unit], capture_output=True, timeout=10)
            subprocess.run(["sudo", "-n", "systemctl", "start", unit], capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            continue
        time.sleep(4)
        if unit_states([unit]).get(unit, ("",))[0] == "active":
            _HEAL["down"].pop(unit, None)
            log_event("heal", f"Repaired: {label}", "It had stopped, the server started it again", level="warn", unit=unit)

def heal_disk(auto=True):
    """Frees downloaded package files, logs older than HEAL_LOG_DAYS and expired
    temporary files. Returns the bytes freed."""
    before = shutil.disk_usage("/").free
    for cmd in (["apt-get", "clean"], ["journalctl", f"--vacuum-time={HEAL_LOG_DAYS}d"], ["systemd-tmpfiles", "--clean"]):
        try:
            subprocess.run(["sudo", "-n", *cmd], capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired):
            pass
    freed = max(0, shutil.disk_usage("/").free - before)
    log_event("heal", "Freed disk space", f"{freed / 1e9:.1f} GB freed, the disk is now {disk()}% full", auto=auto)
    return freed

def _power_off():
    # The laptop does not switch on by itself when power returns, so its clock
    # is set to wake it; with the battery still low it just shuts down again.
    # Not below 8%: each start costs charge, and running flat is what hurts.
    if (_battery() or 0) >= 8:
        subprocess.run(["sudo", "-n", "rtcwake", "-m", "no", "-s", str(HEAL_WAKE_SECONDS)], capture_output=True, timeout=15)
    subprocess.run(["sudo", "-n", "systemctl", "poweroff"], capture_output=True, timeout=30)

def heal_battery(st):
    pct = _battery()
    if _ac_online() is not False or pct is None:
        _HEAL["bat_warned"], _HEAL["bat_low"] = False, 0
        return
    if pct <= st["battery_off"]:
        _HEAL["bat_low"] += 1
        if _HEAL["bat_low"] == 1:
            log_event("heal", f"Battery {pct}%: shutting down in 1 minute", "Plug in the charger to stop it", level="critical")
        else:
            log_event("heal", "Server shut down safely", f"Battery at {pct}%", level="critical")
            time.sleep(8)      # lets the notification leave
            _power_off()
    elif pct <= st["battery_warn"] and not _HEAL["bat_warned"]:
        _HEAL["bat_warned"] = True
        log_event("heal", f"Server battery {pct}%", f"No power. It shuts down safely at {st['battery_off']}%", level="warn")

def heal_tick():
    st = heal_settings()
    if st["battery"]:
        heal_battery(st)
    if st["services"]:
        heal_services()
    if st["disk"] and disk() >= HEAL_DISK_PCT and time.time() - _HEAL["disk_at"] > 86400:
        _HEAL["disk_at"] = time.time()
        heal_disk()

def heal_loop():
    time.sleep(90)
    while True:
        try:
            heal_tick()
        except Exception as exc:  # never let the loop die
            print(f"self-repair: {exc}", flush=True)
        time.sleep(HEAL_TICK)

def note_service_stop(unit, action):
    """Remembers what was stopped by hand, so self-repair leaves it stopped."""
    unit = unit.removesuffix(".service")
    with _HEAL_LOCK:
        saved = _load_json(HEAL_FILE, {})
        stopped = [u for u in saved.get("stopped", []) if u != unit] + ([unit] if action == "stop" else [])
        if stopped != saved.get("stopped", []):
            saved["stopped"] = stopped
            _save_json(HEAL_FILE, saved)

def _failed_units():
    try:
        out = subprocess.run(["systemctl", "list-units", "--failed", "--plain", "--no-legend", "--no-pager"],
                             capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [l.split()[0] for l in out.splitlines() if l.strip()]

def heal_payload():
    states = unit_states(list(HEAL_UNITS))
    stopped = _load_json(HEAL_FILE, {}).get("stopped", [])
    def state(u):
        active, _ = states.get(u, ("", ""))
        return "running" if active == "active" else "by_hand" if u in stopped else "failed" if active == "failed" else "stopped"
    units = [{"unit": u, "label": label, "state": state(u), "watched": always or state(u) == "running"}
             for u, (label, always) in HEAL_UNITS.items() if states.get(u, ("", ""))[1] == "loaded"]
    known = {f"{u}.service" for u in HEAL_UNITS}
    rows = [e for e in reversed(_load_json(EVENTS_FILE, [])) if e.get("kind") == "heal"]
    return {"ok": True, "settings": heal_settings(), "units": units, "other_failed": [u for u in _failed_units() if u not in known],
            "disk": disk(), "battery": _battery(), "ac": _ac_online(), "events": rows[:20]}

@app.route("/api/v1/heal", methods=["GET", "POST"])
def api_heal():
    if request.method == "POST":
        save_heal_settings(_api_json())
    return jsonify(heal_payload())

@app.route("/api/v1/heal/clean", methods=["POST"])
def api_heal_clean():
    return jsonify({"freed": heal_disk(auto=False), **heal_payload()})

SUMMARY_FILE = "/home/saif/.dashboard_summary.json"
SUMMARY_HOUR = 22

def _busiest_device():
    """The router has no per-device byte counters, so this goes by DNS requests."""
    c = _CACHE.get("router_devices")
    devices = c[1].get("devices", []) if isinstance(c, tuple) and len(c) == 2 and isinstance(c[1], dict) else []
    names = {d.get("ipv4"): d.get("name") or d["ipv4"] for d in devices if d.get("ipv4")}
    own = {a.get("address") for a in server_ips().get("ipv4", [])}
    rows = [(v["queries"], names[ip]) for ip, v in _pihole_client_activity().items() if ip in names and ip not in own]
    return max(rows)[1] if rows else None

def summary_parts():
    # The phone app translates each part (lib/events.dart): keep the wording.
    parts = []
    p = power_report(1)["today"]
    parts += [f"{POWER_SOURCES[k]} {stretch_text(p[k])}" for k in ("national", "generator") if p[k] >= 60]
    u = router_usage(1)["today"]
    if u["down"] or u["up"]:
        parts += [f"Download {u['down'] / 1e9:.1f} GB", f"Upload {u['up'] / 1e9:.1f} GB"]
    try:
        top = _busiest_device()
    except Exception:
        top = None
    if top:
        parts.append(f"Busiest device: {top.replace(' · ', ' ')}")
    counts = voices_payload(1)["today"]
    n, who = max((counts[g], g) for g in GROUP_LABELS)
    if n:
        parts.append(f"Loudest: {GROUP_LABELS[who]}, {n} times")
    return parts

def summary_tick(now=None):
    now = now or datetime.now()
    day = now.strftime("%Y-%m-%d")
    if now.hour < SUMMARY_HOUR or _load_json(SUMMARY_FILE, {}).get("day") == day:
        return False
    _save_json(SUMMARY_FILE, {"day": day})
    parts = summary_parts()
    if parts:
        log_event("summary", "Today at home", " · ".join(parts))
    return bool(parts)

def summary_loop():
    while True:
        time.sleep(60)
        try:
            summary_tick()
        except Exception as exc:  # never let the loop die
            print(f"summary loop: {exc}", flush=True)

@app.route("/api/v1/widget")
def api_widget():
    return jsonify(widget_payload())

@app.route("/api/v1/router/device-meta", methods=["POST"])
def api_device_meta():
    data = _api_json()
    try:
        entry = set_device_meta(data.get("mac"), data.get("name"), data.get("group"))
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    return jsonify({"ok": True, "meta": entry})

@app.route("/api/v1/router/wol", methods=["POST"])
def api_wol():
    data = _api_json()
    try:
        targets = wake_on_lan(data.get("mac"))
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except OSError as exc:
        return jsonify({"ok": False, "error": f"Could not send the packet: {exc}"}), 500
    log_event("wol", f"Wake-on-LAN sent to {data.get('name') or _norm_mac(data.get('mac'))}", ", ".join(targets), mac=_norm_mac(data.get("mac")), auto=False)
    return jsonify({"ok": True, "sent_to": targets})

@app.route("/api/v1/schedules", methods=["GET"])
def api_schedules():
    return jsonify(schedules_payload())

@app.route("/api/v1/schedules", methods=["POST"])
def api_schedule_add():
    try:
        saved = save_schedule(_api_json())
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    log_event("schedule", f"Schedule \"{saved['name']}\" created", f"{saved['start']}–{saved['end']}", auto=False)
    return jsonify({"ok": True, "schedule": saved, **schedules_payload()})

@app.route("/api/v1/schedules/<sid>", methods=["POST"])
def api_schedule_edit(sid):
    try:
        saved = save_schedule(_api_json(), sid)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except KeyError:
        return jsonify({"ok": False, "error": "No such schedule."}), 404
    return jsonify({"ok": True, "schedule": saved, **schedules_payload()})

@app.route("/api/v1/schedules/<sid>", methods=["DELETE"])
def api_schedule_delete(sid):
    try:
        delete_schedule(sid)
    except KeyError:
        return jsonify({"ok": False, "error": "No such schedule."}), 404
    return jsonify(schedules_payload())

# --- New versions of the phone app. tool/publish.py in the app's own
#     repository puts the APK and latest.json here (and a copy on Google
#     Drive); phones get a notification and install it from the app. ---
APP_RELEASE_DIR = os.environ.get("APP_RELEASE_DIR", "/home/saif/.dashboard_app")

def app_release():
    """The published version, or None."""
    rel = _load_json(os.path.join(APP_RELEASE_DIR, "latest.json"), {})
    name = str(rel.get("file") or "")
    if not isinstance(rel.get("code"), int) or not re.fullmatch(r"[A-Za-z0-9._-]+\.apk", name):
        return None
    path = os.path.join(APP_RELEASE_DIR, name)
    return dict(rel, path=path) if os.path.isfile(path) else None

# The app's own publish tool: checks the APK's version and signature, then
# copies it to Google Drive and to APP_RELEASE_DIR.
APP_PUBLISH_TOOL = os.environ.get("APP_PUBLISH_TOOL", "/home/saif/dashboard-app/tool/publish.py")
_APP_PUBLISH_LOCK = threading.Lock()

def app_publish(version, build_id):
    """Publish the finished build, for the Publish button. Only the very file
    the build tool finished; nothing in the request reaches the command."""
    with _APP_PUBLISH_LOCK:
        b, shown = _load_json(os.path.join(APP_RELEASE_DIR, "build.json"), {}), app_build()
        if not shown or not shown["can_publish"] or shown["version"] != str(version) or str(shown["id"]) != str(build_id):
            raise ValueError("This build is not waiting to be published.")
        _save_json(os.path.join(APP_RELEASE_DIR, "build.json"), dict(b, state="publishing", at=time.time(), error=None))
    threading.Thread(target=_app_publish_run, args=(str(b["sha256"]),), name="app-publish", daemon=True).start()

def _app_publish_run(sha):
    try:
        r = subprocess.run([sys.executable, APP_PUBLISH_TOOL, "--built", sha], capture_output=True, text=True, timeout=1200)
        ok, said = r.returncode == 0, (r.stdout + r.stderr).strip()[-600:]
    except (OSError, subprocess.SubprocessError) as exc:
        ok, said = False, type(exc).__name__
    print(f"app publish: {'done' if ok else 'FAILED'}: {said}", flush=True)
    if not ok:
        path = os.path.join(APP_RELEASE_DIR, "build.json")
        _save_json(path, dict(_load_json(path, {}), state="built", at=time.time(), error="Publishing failed. Nothing changed on the phones."))

@app.route("/api/v1/app/publish", methods=["POST"])
def api_app_publish():
    data = _api_json()
    try:
        app_publish(data.get("version"), data.get("id"))
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 409
    return jsonify({"ok": True, "app_build": app_build()})

def app_build(now=None):
    """How far the next app version is, or None when there is nothing to show.
    tool/build.py and tool/publish.py write build.json. The build tools report
    no percentage, so it is worked out from how long earlier builds took; only
    a published version is 100."""
    b = _load_json(os.path.join(APP_RELEASE_DIR, "build.json"), {})
    now = time.time() if now is None else now
    try:
        state, started, at = str(b["state"]), float(b["started"]), float(b["at"])
        usual = max(60.0, float(b.get("usual") or 840))
    except (KeyError, TypeError, ValueError):
        return None
    # The build reports every few seconds; silence means it was cut off.
    if state in ("building", "checking", "publishing") and now - at > 120:
        state = "failed"
    keep = {"building": 0, "checking": 0, "publishing": 0, "built": 86400, "failed": 43200, "done": 1800}
    if state not in keep or (keep[state] and now - at > keep[state]):
        return None
    ran = max(0.0, (at if state == "failed" else now) - started)
    out = {"version": str(b.get("version") or "")[:20], "state": state, "left": None, "slow": False, "id": int(started),
           "error": str(b.get("error") or "")[:200], "notes": str(b.get("notes") or "")[:300],
           "can_publish": state == "built" and bool(b.get("sha256")) and os.path.isfile(APP_PUBLISH_TOOL)}
    if state in ("building", "failed"):
        out["pct"] = int(min(95, ran / usual * 95))
    else:
        out["pct"] = {"checking": 96, "built": 97, "publishing": 98, "done": 100}[state]
    if state == "building":
        out["slow"] = ran > usual
        out["left"] = None if out["slow"] else max(1, round((usual - ran) / 60))
    return out

@app.route("/api/v1/app/latest")
def api_app_latest():
    rel = app_release()
    if not rel:
        return jsonify({"ok": True, "available": False})
    return jsonify({"ok": True, "available": True, **{k: rel.get(k) for k in ("version", "code", "size", "sha256", "notes", "at", "drive_url")}})

@app.route("/api/v1/app/download")
def api_app_download():
    rel = app_release()
    if not rel:
        return jsonify({"ok": False, "error": "No app version is published."}), 404
    return send_file(rel["path"], mimetype="application/vnd.android.package-archive", as_attachment=True, download_name=rel["file"])

def app_release_tick():
    """Tell the phones once about each published version."""
    rel = app_release()
    seen = os.path.join(APP_RELEASE_DIR, "notified.json")
    if not rel or rel["code"] <= _load_json(seen, {}).get("code", 0):
        return False
    _save_json(seen, {"code": rel["code"]})
    # The phone app translates this exact wording (lib/events.dart).
    log_event("app_update", f"App {rel.get('version')} is ready", str(rel.get("notes") or "")[:300], url=rel.get("drive_url"))
    return True

def app_build_tick():
    """Tell the phones once that a build finished and waits, or failed."""
    b, seen = app_build(), os.path.join(APP_RELEASE_DIR, "build_notified.json")
    if not b or b["state"] not in ("built", "failed") or b["error"] or _load_json(seen, {}).get("id") == b["id"]:
        return False
    _save_json(seen, {"id": b["id"]})
    # The phone app translates this exact wording (lib/events.dart).
    if b["state"] == "built":
        log_event("app_update", f"App {b['version']} is built", b["notes"])
    else:
        log_event("app_update", f"App {b['version']} build failed", "", level="warn")
    return True

def app_release_loop():
    while True:
        try:
            app_build_tick()
        except Exception as exc:
            print(f"app build: {exc}", flush=True)
        try:
            app_release_tick()
        except Exception as exc:  # never let the loop die
            print(f"app release: {exc}", flush=True)
        time.sleep(30)

@app.route("/api/v1/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"ok": True})

if __name__ == "__main__":
    threading.Thread(target=traffic_sampler, name="traffic-sampler", daemon=True).start()
    threading.Thread(target=cpu_sampler, name="cpu-sampler", daemon=True).start()
    threading.Thread(target=router_sampler, name="router-sampler", daemon=True).start()
    threading.Thread(target=router_live_loop, name="router-live", daemon=True).start()
    threading.Thread(target=schedule_loop, name="schedules", daemon=True).start()
    threading.Thread(target=event_watcher, name="event-watcher", daemon=True).start()
    threading.Thread(target=sound_loop, name="sound", daemon=True).start()
    threading.Thread(target=sound_hour_loop, name="sound-hour", daemon=True).start()
    threading.Thread(target=power_loop, name="power", daemon=True).start()
    threading.Thread(target=genbal_loop, name="genbal", daemon=True).start()
    threading.Thread(target=genbal_sheet_loop, name="genbal-sheet", daemon=True).start()
    threading.Thread(target=app_release_loop, name="app-release", daemon=True).start()
    threading.Thread(target=summary_loop, name="summary", daemon=True).start()
    threading.Thread(target=doctor_loop, name="doctor", daemon=True).start()
    threading.Thread(target=heal_loop, name="heal", daemon=True).start()
    app.run(host="0.0.0.0", port=8088, threaded=True)
