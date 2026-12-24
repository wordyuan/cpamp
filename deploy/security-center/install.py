"""在已有 Fail2ban 的 Linux 宿主机上接入 CPAMP，使用同目录的部署模板。"""
import argparse
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time


SOURCE = Path(__file__).resolve().parent
ROOT = Path("/")
CLIENT = "/usr/bin/fail2ban-client"
GROUP = "cpamp-security"
UNIT = GROUP + ".service"
JAILS = (GROUP, "cpamp-manual", "cpamp-permanent")
SERVICE = "cpa-manager-plus"
STATE = "/var/lib/cpamp-security"
SOCKET = STATE + "/control.sock"
SOCKET_KEY = "CPAMP_SECURITY_SOCKET"


def run(*args, cwd=None):
    """限制命令耗时，不把可能含密钥的 Compose 配置、子进程输出写入终端。"""
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=120,
                            stdin=subprocess.DEVNULL)
    if result.returncode:
        raise RuntimeError(f"命令失败（{result.returncode}），请在宿主机检查 {' '.join(args)}")
    return result.stdout.strip()


def networks(raw):
    """仅接受地址和明确的网段，拒绝作用域、全网放行和包含主机位的 CIDR。"""
    items = []
    for part in raw.replace(",", " ").split():
        try:
            net = ipaddress.ip_network(part)
        except ValueError:
            raise ValueError("保护名单请填写 IP 或规范 CIDR，用空格或逗号分隔") from None
        if "%" in part or not net.prefixlen or net.is_multicast or net.network_address.is_unspecified:
            raise ValueError("保护名单含无效地址或过宽的网段")
        if net.version == 6 and net.network_address.ipv4_mapped:
            raise ValueError("请将映射地址改为 IPv4 格式")
        items.append(str(net))
    if not items:
        raise ValueError("至少填写一个管理员出口 IP 或网段")
    return " ".join(dict.fromkeys(items))


def active_jails():
    """只在确认能解析现有名单时才允许增删专属 Jail。"""
    match = re.search(r"Jail list:\s*([^\n]*)", run(CLIENT, "status"))
    if not match:
        raise RuntimeError("无法识别现有 Jail 列表，请检查 fail2ban-client status")
    return {name.strip() for name in match[1].split(",") if name.strip()}


def group_id(create=False):
    """新组只在首次安装时创建，禁止把特权组授予容器。"""
    import grp
    import pwd
    try:
        group = grp.getgrnam(GROUP)
    except KeyError:
        if not create:
            raise RuntimeError("缺少 cpamp-security 专属组") from None
        run("groupadd", "--system", GROUP)
        group = grp.getgrnam(GROUP)
    if group.gr_gid == 0 or group.gr_mem or any(user.pw_gid == group.gr_gid for user in pwd.getpwall()):
        raise RuntimeError("cpamp-security 必须是无额外成员的专用非 root 组")
    return str(group.gr_gid)


def probe():
    """等待 systemd 启动后用面板的只读协议检查真实桥接，不执行试封。"""
    for _ in range(30):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(5)
                conn.connect(SOCKET)
                conn.sendall(b'{"Action":"status"}\n')
                with conn.makefile("rb") as stream:
                    result = json.loads(stream.readline(4096))
            if result.get("OK") and result.get("State") == "ready":
                return
            break
        except (ConnectionRefusedError, FileNotFoundError):
            time.sleep(0.2)
    raise RuntimeError("桥接未就绪，请检查 journalctl -u cpamp-security.service")


def template(name):
    """从脚本所在目录读取部署文件，兼容 Windows 检出的换行。"""
    return (SOURCE / name).read_text(encoding="utf-8")


def replace_file(path, data, mode):
    """同目录原子替换，敏感文件从创建时起仅 root 可读。"""
    if data is None:
        path.unlink(missing_ok=True)
        return
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            temp = Path(tmp.name)
            tmp.write(data)
        temp.chmod(mode)
        temp.replace(path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


class Installer:
    def __init__(self, directory):
        """固定宿主机写入位置，只允许调用者指定 Compose 项目目录。"""
        self.directory = directory.resolve(strict=True)
        self.home = ROOT / "opt/cpamp-security"
        self.manifest = self.home / "installed.json"
        self.bridge = self.home / "bridge.py"
        self.unit = ROOT / "etc/systemd/system" / UNIT
        self.env = ROOT / "etc/cpamp-security.env"
        self.f2b = ROOT / "etc/fail2ban"
        self.jail = self.f2b / "jail.d/cpamp-security.local"
        self.filter = self.f2b / "filter.d/cpamp-control.conf"
        self.log = ROOT / "var/log/cpamp-control.log"
        self.state = ROOT / STATE.lstrip("/")
        names = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
        bases = [self.directory / name for name in names if (self.directory / name).is_file()]
        if len(bases) != 1:
            raise RuntimeError("请用 --compose-dir 指定含单个标准 Compose 主文件的目录")
        self.override = bases[0].with_suffix(".override" + bases[0].suffix)
        for name in names:
            path = (self.directory / name).with_suffix(".override" + Path(name).suffix)
            if path != self.override and (path.exists() or path.is_symlink()):
                raise RuntimeError(f"存在其他 Compose 补充文件，请手动合并 {path}")
        self.files = (self.bridge, self.unit, self.filter, self.jail, self.env, self.override)

    def preflight(self, action, apply):
        """校验安装归属、同名配置与现有运行实例，避免接管手工维护的规则。"""
        run(CLIENT, "ping")
        current = active_jails()
        for path in (*self.files, self.log, self.home, self.state, self.manifest):
            if path.is_symlink():
                raise RuntimeError(f"拒绝使用符号链接 {path}")
        for path in (self.home, self.state, self.manifest, self.env):
            if path.exists() and os.name == "posix":
                attrs = path.stat()
                if attrs.st_uid != os.geteuid() or attrs.st_mode & (0o077 if path == self.env else 0o022):
                    raise RuntimeError(f"请核对 root 属主及访问权限 {path}")
        existing = self.manifest.is_file()
        if existing:
            saved = json.loads(self.manifest.read_text(encoding="utf-8"))
            if saved["override"] != str(self.override):
                raise RuntimeError("此宿主机已接入其他 Compose 项目，请核对 --compose-dir")
            for path in self.files:
                if not path.is_file():
                    raise RuntimeError(f"已安装文件缺失 {path}")
                if path == self.env or (action != "uninstall" and path in (self.filter, self.jail)):
                    continue
                if hashlib.sha256(path.read_bytes()).hexdigest() != saved["files"][path.name]:
                    raise RuntimeError(f"文件已手工修改，请先核对 {path}")
            if action == "uninstall" and re.search(
                    r"(?m)^\s*CF_ENABLED\s*=\s*['\"]?1", self.env.read_text(encoding="utf-8")):
                raise RuntimeError("请先确认 Cloudflare 名单已清空并关闭同步")
        elif action != "install":
            raise RuntimeError("未找到此脚本的安装记录，无法管理手工安装的实例")
        else:
            for path in (*self.files, self.log):
                if path.exists():
                    raise RuntimeError(f"已有同名文件，不覆盖 {path}")
            if self.state.exists() and any(self.state.iterdir()):
                raise RuntimeError(f"桥接目录非空 {self.state}")
            units = run("systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager")
            if current.intersection(JAILS) or any(line.split()[:1] == [UNIT] for line in units.splitlines()):
                raise RuntimeError("已有同名 Jail 或桥接服务，拒绝接管")
        configs = [self.f2b / "jail.conf", self.f2b / "jail.local", *self.jail.parent.glob("*")]
        for path in configs:
            if path == self.jail or path.suffix not in (".conf", ".local") or not path.is_file():
                continue
            sections = re.findall(r"(?m)^\s*\[([^\]]+)\]", path.read_text(encoding="utf-8"))
            if set(sections).intersection(JAILS):
                raise RuntimeError(f"其他配置包含同名 Jail {path}")
        if (self.f2b / "filter.d/cpamp-control.local").exists():
            raise RuntimeError("存在自定义 cpamp-control.local，请手工核对过滤规则")
        config = self.compose_config()
        service = config["services"][SERVICE]
        if not existing and (SOCKET_KEY in service.get("environment", {}) or
                             any(v["target"] == STATE for v in service.get("volumes", []))):
            raise RuntimeError("主配置已有桥接挂载或环境变量，请手动核对")
        if apply or action == "check":
            self.check_container(config, apply)
        return existing, current

    def check_container(self, config, apply):
        """重建前防止切换项目、镜像或数据源，检查时核对容器实际挂载。"""
        container = run("docker", "compose", "ps", "-q", SERVICE, cwd=self.directory)
        if not re.fullmatch("[a-f0-9]{12,64}", container):
            raise RuntimeError("请确认该项目仅运行一个 cpa-manager-plus 容器")
        info = json.loads(run("docker", "inspect", container))[0]
        labels = info["Config"]["Labels"]
        if labels.get("com.docker.compose.project.working_dir") != str(self.directory):
            raise RuntimeError("容器的 Compose 工作目录不一致")
        if not apply:
            if (f"{SOCKET_KEY}={SOCKET}" not in info["Config"]["Env"] or
                    group_id() not in (info["HostConfig"].get("GroupAdd") or []) or
                    not any(m["Destination"] == STATE and m["Source"] == STATE and not m["RW"]
                            for m in info["Mounts"])):
                raise RuntimeError("运行中容器尚未加载桥接配置，请核对后执行 install --apply")
            return
        service = config["services"][SERVICE]
        image = service.get("image")
        if (not image or info["Config"]["Image"] != image or
                run("docker", "image", "inspect", "--format", "{{.Id}}", image) != info["Image"]):
            raise RuntimeError("运行镜像与 Compose 本地镜像不一致，请先单独完成镜像升级")
        mount = next((v for v in service.get("volumes", []) if v["target"] == "/data"), {})
        source = mount.get("source")
        if mount.get("type") == "volume":
            source = config.get("volumes", {}).get(source, {}).get("name")
        if not source or not any(m["Destination"] == "/data" and m["Type"] == mount["type"]
                                 and (m.get("Name") or m["Source"]) == source for m in info["Mounts"]):
            raise RuntimeError("未能确认 /data 挂载与原容器一致，请手动核对 Compose")

    def compose_config(self):
        """依赖 Compose 自己解析合并结果，确认默认命令可加载本项目。"""
        config = json.loads(run("docker", "compose", "config", "--format", "json", cwd=self.directory))
        if SERVICE not in config["services"]:
            raise RuntimeError("该 Compose 项目缺少 cpa-manager-plus 服务")
        return config

    def verify(self, gid):
        """核实合并后的组、Socket 和只读挂载，再检查桥接与专属 Jail。"""
        service = self.compose_config()["services"][SERVICE]
        if (service.get("environment", {}).get(SOCKET_KEY) != SOCKET or
                gid not in service.get("group_add", []) or
                not any(v.get("type") == "bind" and v.get("source") == STATE and v["target"] == STATE
                        and v.get("read_only") for v in service.get("volumes", []))):
            raise RuntimeError("Compose 未正确加载补充文件，请检查 COMPOSE_FILE 和挂载冲突")
        run("systemctl", "is-active", UNIT)
        probe()
        print("桥接可达，三个专属 Jail 可读。实际流量拦截仍需用非管理出口验证。")

    def install(self, existing, current, protect):
        """首次创建规则，重复执行仅升级脚本与服务单元，保留本机策略。"""
        if existing and protect is not None:
            raise RuntimeError("已有保护名单，请编辑 /etc/cpamp-security.env 后重启桥接服务")
        changes = {self.bridge: template("bridge.py"), self.unit: template(UNIT)}
        if not existing:
            if protect is None:
                protect = input("请输入管理员及可信代理出口 IP 或 CIDR（多个用空格分隔）> ")
            allow = networks(protect)
            changes[self.env] = template("bridge.env.example").replace(
                'PROTECTED_NETWORKS=""', f'PROTECTED_NETWORKS="{allow}"')
            changes[self.filter] = template("cpamp-control.conf")
            changes[self.jail] = template("cpamp-security.local.example")
            changes[self.log] = ""
        gid = group_id(create=not existing)
        if not existing:
            changes[self.override] = re.sub(r"\$\{CPAMP_SECURITY_GID:[^}]+\}", gid, template("compose.example.yml"))
        self.home.mkdir(mode=0o755, exist_ok=True)
        self.change_files(changes, current, existing, gid)

    def uninstall(self, current):
        """有封禁或名单不可用时拒绝卸载，避免默默解除仍在使用的规则。"""
        if any(run(CLIENT, "get", name, "banip") for name in JAILS):
            raise RuntimeError("仍有专属封禁，请先关闭自动防护并核对、解禁")
        changes = {path: None for path in (*self.files, self.manifest)}
        if self.log.is_file() and self.log.stat().st_size == 0:
            changes[self.log] = None
        if hashlib.sha256(self.env.read_bytes()).hexdigest() != json.loads(
                self.manifest.read_text(encoding="utf-8"))["files"][self.env.name]:
            del changes[self.env]
            print("保留手工修改过的 /etc/cpamp-security.env，重新安装前请将其安全备份并移走。")
        self.change_files(changes, current, True, None)
        self.remove_socket()
        print("已移除专属服务和规则。保留系统组、目录、面板数据及其他 Jail。")

    def remove_socket(self):
        """清掉桥接退出后遗留的专属 Socket，保留目录及其他文件。"""
        sock = self.state / "control.sock"
        if sock.is_socket():
            sock.unlink()

    def change_files(self, changes, current, existing, gid):
        """以文件快照为界回退失败的部署，运行中的其他 Jail 不参与重载。"""
        removing = gid is None
        previous = {}
        touched = []
        service_changed = False
        try:
            if removing:
                service_changed = True
                run("systemctl", "disable", "--now", UNIT)
                for name in JAILS:
                    if run(CLIENT, "get", name, "banip"):
                        raise RuntimeError("检测到新增封禁，取消卸载")
                    touched.append(name)
                    run(CLIENT, "stop", name)
            for path, text in changes.items():
                data = text.encode("utf-8") if text is not None else None
                old = path.read_bytes() if path.exists() else None
                if data == old:
                    continue
                previous[path] = old
                replace_file(path, data, 0o600 if path in (self.env, self.manifest) else 0o644)
            run(CLIENT, "-t")
            if removing:
                run("systemctl", "daemon-reload")
                return
            for name in JAILS:
                if name not in current:
                    touched.append(name)
                    run(CLIENT, "reload", "--if-exists", name)
                run(CLIENT, "get", name, "bantime")
            if previous or not existing:
                service_changed = True
                run("systemctl", "daemon-reload")
                run("systemctl", "enable", UNIT)
                run("systemctl", "restart", UNIT)
            else:
                run("systemctl", "enable", "--now", UNIT)
            self.verify(gid)
            if previous:
                saved = json.loads(self.manifest.read_text(encoding="utf-8")) if existing else {
                    "override": str(self.override), "files": {}}
                for path in self.files:
                    if path in previous:
                        saved["files"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
                replace_file(self.manifest, json.dumps(saved).encode("utf-8"), 0o600)
        except (Exception, KeyboardInterrupt):
            print("接入操作失败，正在恢复改动。", file=sys.stderr)
            # 回调逆序执行，即使一个外部命令失败，也继续恢复文件和其余服务。
            with ExitStack() as undo:
                if service_changed:
                    if existing:
                        undo.callback(run, "systemctl", "restart", UNIT)
                        undo.callback(run, "systemctl", "enable", UNIT)
                    undo.callback(run, "systemctl", "daemon-reload")
                if removing:
                    for name in touched:
                        undo.callback(run, CLIENT, "reload", "--if-exists", name)
                for path, old in previous.items():
                    undo.callback(replace_file, path, old, 0o600 if path in (self.env, self.manifest) else 0o644)
                if service_changed and not existing:
                    undo.callback(self.remove_socket)
                    undo.callback(run, "systemctl", "disable", "--now", UNIT)
                if not removing and touched:
                    running = active_jails()
                    for name in touched:
                        if name in running:
                            undo.callback(run, CLIENT, "stop", name)
            raise


def main():
    """显式选择 --apply 才允许重建管理容器，默认不改动运行中容器。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", default="install", choices=("install", "check", "uninstall"),
                        help="首次安装或升级、只读检查、卸载")
    parser.add_argument("--compose-dir", type=Path, default=Path.cwd(), help="Compose 项目目录，默认当前目录")
    parser.add_argument("--protect", help="首次安装的管理员及代理出口 IP/CIDR，省略时交互输入")
    parser.add_argument("--apply", action="store_true", help="使用本地镜像应用 Compose 配置，仅重建管理容器")
    args = parser.parse_args()
    if (args.action != "install" and args.protect is not None) or (args.action == "check" and args.apply):
        parser.error("此操作不支持所给参数")
    if sys.platform != "linux" or sys.version_info < (3, 10) or os.geteuid() != 0:
        raise RuntimeError("请在 Linux 宿主机使用 sudo python3（3.10+）执行")
    import fcntl
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.environ["LC_ALL"] = "C"
    for command in (CLIENT, "/usr/sbin/ip", "/usr/bin/python3", "systemctl", "iptables", "docker"):
        if not shutil.which(command):
            raise RuntimeError(f"宿主机缺少 {command}，脚本不会自动安装软件")
    if os.environ.get("DOCKER_HOST") or run("docker", "context", "show") != "default":
        raise RuntimeError("请使用宿主机本地 Docker 默认上下文")
    deploy = Installer(args.compose_dir)
    lock = os.open(deploy.f2b, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        existing, current = deploy.preflight(args.action, args.apply)
        if args.action == "check":
            deploy.verify(group_id())
            print("运行中 CPAMP 容器已加载桥接挂载和组权限。")
            return
        if args.action == "uninstall":
            deploy.uninstall(current)
        else:
            deploy.install(existing, current, args.protect)
            print(f"已配置 {deploy.override}，未更改面板防护模式。")
        if args.apply:
            print("宿主机配置已生效，正在应用管理容器配置。若失败，修复后可单独重试 Compose 命令。")
            run("docker", "compose", "up", "-d", "--no-deps", "--no-build", "--pull", "never",
                SERVICE, cwd=deploy.directory)
            if args.action == "install":
                deploy.check_container(deploy.compose_config(), False)
            print("已应用管理容器配置。")
        else:
            print("未重建容器。在 Compose 项目目录执行 docker compose up -d --no-deps cpa-manager-plus 应用配置。")
    finally:
        os.close(lock)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, EOFError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"接入未完成，{exc}")
