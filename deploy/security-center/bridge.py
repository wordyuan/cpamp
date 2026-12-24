"""只接受三个专属 Jail 的固定命令。配置、令牌和 Fail2ban socket 留在宿主机。"""
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import socket
import socketserver
import struct
import subprocess
import threading
import time
import urllib.parse
import urllib.request

JAILS = {key: os.getenv("JAIL_" + key.upper(), default) for key, default in (
    ("auto", "cpamp-security"), ("manual", "cpamp-manual"), ("permanent", "cpamp-permanent"))}
SOCKET = os.getenv("BRIDGE_SOCKET", "/var/lib/cpamp-security/control.sock")
ALLOW = os.getenv("PROTECTED_NETWORKS", "").split()
CF_NETWORKS = """
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32
2a06:98c0::/29 2c0f:f248::/32
""".split()
PROTECTED = [ipaddress.ip_network(item, strict=False) for item in ALLOW + CF_NETWORKS]
CF_STATUS = "off"
LOCK = threading.Lock()
CHANGED = threading.Event()
LIST_CACHE = None


def run(*args):
    """仅执行本地固定程序，禁止 shell 解释参数和透传环境里的令牌。"""
    return subprocess.run(args, capture_output=True, text=True, timeout=3, check=True,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}).stdout


def client(command, jail, op, *args):
    """Jail 名称只能由宿主机配置映射。"""
    return run("/usr/bin/fail2ban-client", command, JAILS[jail], op, *args)


def target(raw):
    """规范化映射地址，禁止 CIDR、带作用域的地址及命令片段。"""
    if not isinstance(raw, str) or "%" in raw:
        raise ValueError
    addr = ipaddress.ip_address(raw)
    return getattr(addr, "ipv4_mapped", None) or addr


def local_addresses():
    """每批读取一次本机地址，读取失败时跳过封禁。"""
    devices = json.loads(run("/usr/sbin/ip", "-j", "addr", "show"))
    if not devices:
        raise ValueError
    return {target(item["local"]) for device in devices for item in device.get("addr_info", [])}


def protect(addr, local=None):
    """独立于面板校验代理、管理员白名单及宿主机接口地址。"""
    if not addr.is_global or addr.is_multicast or addr.is_reserved or any(addr in p for p in PROTECTED):
        raise ValueError
    if addr in (local if local is not None else local_addresses()):
        raise ValueError


def listing():
    """从 Fail2ban 读取实际列表，仅返回地址、所属规则和宿主机过期时间。"""
    result = []
    for jail in JAILS:
        for line in client("get", jail, "banip", "--with-time").splitlines():
            if not line.strip():
                continue
            addr = target(line.split()[0])
            result.append({"IP": str(addr), "Jail": jail,
                           "Until": line.partition("=")[2].strip() if jail != "permanent" else ""})
    return result


def status():
    """只检查客户端、服务连通性和三个 Jail 的读取权限，不修改规则或读取完整名单。"""
    try:
        run("/usr/bin/fail2ban-client", "ping")
    except FileNotFoundError:
        return "client_missing"
    except (OSError, subprocess.SubprocessError):
        return "service_unavailable"
    try:
        for jail in JAILS:
            client("get", jail, "bantime")
    except (OSError, subprocess.SubprocessError):
        return "jail_unavailable"
    return "ready"


def dispatch(req):
    """只管理本模块的封禁。解禁逐个检查，不调用跨 Jail 的全局 unban。"""
    global CF_STATUS, LIST_CACHE
    action = req.get("Action")
    if action == "status":
        return {"OK": True, "State": status()}
    if action in ("list", "lookup"):
        # 在宿主机共享三秒快照，写入时失效。跨页查重和去重计数使用同一份名单。
        if action == "list":
            page, size = req.get("Page", 1), req.get("PageSize", 10)
            if type(page) is not int or page < 1 or type(size) is not int or size not in (10, 20, 50):
                raise ValueError
        else:
            ips, jail = req.get("IPs", []), req.get("Jail", "")
            if not isinstance(ips, list) or len(ips) > 50 or jail not in ("", "manual", "permanent"):
                raise ValueError
            ips = [str(target(ip)) for ip in ips]
        if LIST_CACHE is None or time.monotonic() >= LIST_CACHE[0]:
            rows = sorted(listing(), key=lambda row: (row["IP"], row["Jail"]))
            members = {}
            for row in rows:
                members.setdefault(row["IP"], set()).add(row["Jail"])
            LIST_CACHE = (time.monotonic() + 3, rows, members)
        _, rows, members = LIST_CACHE
        if action == "lookup":
            matches = [ip for ip in ips if ip in members and (not jail or jail in members[ip])]
            return {"OK": True, "Unique": len(members), "Matches": matches}
        page = min(page, max(1, (len(rows) + size - 1) // size))
        return {"OK": True, "Bans": rows[(page - 1) * size:page * size], "Page": page,
                "Total": len(rows), "Cloudflare": CF_STATUS}
    LIST_CACHE = None
    addr = target(req["IP"])
    ip = str(addr)
    if action == "ban" and req.get("Jail") in JAILS:
        protect(addr)
        jail = req["Jail"]
        if ip not in client("get", jail, "banip").split():
            client("set", jail, "banip", ip)
        if ip not in client("get", jail, "banip").split():
            raise RuntimeError
    elif action == "unban":
        for jail in JAILS:
            if ip in client("get", jail, "banip").split():
                client("set", jail, "unbanip", ip)
                if ip in client("get", jail, "banip").split():
                    raise RuntimeError
    else:
        raise ValueError
    if CF_STATUS != "off":
        CF_STATUS = "pending"
        CHANGED.set()
    return {"OK": True}


def audited_control(req, conn):
    """从 Linux 内核读取调用进程身份，仅记录受限操作字段，不记录请求原文或异常详情。"""
    pid, uid, gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    action = req["Action"]
    jail = JAILS.get(req.get("Jail"), "invalid") if action == "ban" else "all-dedicated"
    ip = "invalid"
    result = "unconfirmed"
    try:
        ip = str(target(req.get("IP")))
        reply = dispatch(req)
        if reply["OK"]:
            result = "confirmed"
        return reply
    finally:
        logging.info("control pid=%d uid=%d gid=%d action=%s jail=%s ip=%s result=%s",
                     pid, uid, gid, action, jail, ip, result)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        """每个连接只解析一个有长度限制的 JSON 文档。"""
        self.connection.settimeout(2)
        try:
            raw = self.rfile.readline(4097)
            if len(raw) > 4096 or not raw.endswith(b"\n"):
                raise ValueError
            req = json.loads(raw)
            with LOCK:
                if req.get("Action") in ("ban", "unban"):
                    reply = audited_control(req, self.connection)
                else:
                    reply = dispatch(req)
        except Exception:
            reply = {"OK": False}
        self.wfile.write(json.dumps(reply).encode() + b"\n")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def cf(path, data=None, *, page=False):
    """Cloudflare 凭证只驻留在宿主机，拒绝重定向。"""
    url = "https://api.cloudflare.com/client/v4/accounts/" + os.environ["CF_ACCOUNT_ID"] + "/rules/lists" + path
    req = urllib.request.Request(url, method="GET" if data is None else "PUT",
        data=None if data is None else json.dumps(data).encode(),
        headers={"Authorization": "Bearer " + os.environ["CF_TOKEN"], "Content-Type": "application/json"})
    with urllib.request.build_opener(NoRedirect).open(req, timeout=8) as res:
        body = json.load(res)
        if not body.get("success"):
            raise RuntimeError
        if page:
            rows = body["result"]
            if isinstance(rows, dict):
                rows = list(rows.values())
            if not isinstance(rows, list):
                raise ValueError
            return rows, body.get("result_info", {}).get("cursors", {}).get("after")
        return body["result"]


def remote_matches(route, desired):
    """分页核对专属名单，游标异常时停止同步，不能将残缺响应当作完整名单。"""
    remaining = set(desired)
    params = {"per_page": 500}
    seen = set()
    while True:
        rows, cursor = cf(route + "/items?" + urllib.parse.urlencode(params), page=True)
        for item in rows:
            ip = item["ip"]
            if "/" in ip or str(target(ip)) not in remaining:
                return False
            remaining.remove(str(target(ip)))
        if not cursor:
            return not remaining
        if cursor in seen or not rows:
            raise RuntimeError
        seen.add(cursor)
        params["cursor"] = cursor


def reconcile(previous, verify=False):
    """仅同步专用 WAF 列表。失败或列表身份不符时禁止报告已同步。"""
    with LOCK:
        desired = tuple(sorted({row["IP"] for row in listing()}))
    if desired == previous and not verify:
        return previous
    route = "/" + os.environ["CF_LIST_ID"]
    info = cf(route)
    if info.get("name") != "cpamp_fail2ban" or info.get("kind") != "ip":
        raise ValueError
    local = local_addresses()
    for ip in desired:
        protect(target(ip), local)
    if verify and remote_matches(route, desired):
        return desired
    result = cf(route + "/items", [{"ip": ip} for ip in desired])
    for _ in range(10):
        time.sleep(2)
        state = cf("/bulk_operations/" + result["operation_id"])["status"]
        if state == "completed":
            return desired
        if state == "failed":
            break
    raise RuntimeError


def sync_cf():
    """异步从三个 Jail 的并集同步增删，包括终端解禁和到期。"""
    global CF_STATUS
    previous = None
    next_check = 0
    while True:
        CHANGED.clear()
        try:
            # 即使本地未变也定期回读，避免远端误删后长期显示已同步。
            verify = previous is None or time.monotonic() >= next_check
            previous = reconcile(previous, verify)
            if verify:
                next_check = time.monotonic() + 600
            with LOCK:
                CF_STATUS = "pending" if CHANGED.is_set() else "synced"
        except Exception:
            previous = None
            CF_STATUS = "error"
        CHANGED.wait(60)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if not ALLOW:
        raise SystemExit("Set PROTECTED_NETWORKS to your administrator and proxy addresses")
    if len(set(JAILS.values())) != 3 or not all(re.fullmatch(r"cpamp-[a-z0-9-]+", v) for v in JAILS.values()):
        raise SystemExit("Invalid jail names")
    if os.getenv("CF_ENABLED") == "1":
        if not os.getenv("CF_TOKEN") or not all(re.fullmatch("[a-fA-F0-9]{32}", os.getenv(k, "")) for k in ("CF_LIST_ID", "CF_ACCOUNT_ID")):
            raise SystemExit("Invalid Cloudflare IDs")
        CF_STATUS = "pending"
        threading.Thread(target=sync_cf, daemon=True).start()
    os.umask(0o117)
    if Path(SOCKET).is_socket():
        os.unlink(SOCKET)
    with socketserver.UnixStreamServer(SOCKET, Handler) as server:
        os.chmod(SOCKET, 0o660)
        server.serve_forever()
