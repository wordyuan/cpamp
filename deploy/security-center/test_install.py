import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import install


class TestInstall(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for directory in ("etc/fail2ban/jail.d", "etc/fail2ban/filter.d", "etc/systemd/system",
                          "opt", "var/log", "docker/cpa-mp"):
            (self.root / directory).mkdir(parents=True)
        self.project = self.root / "docker/cpa-mp"
        self.base = self.project / "docker-compose.yml"
        self.base.write_bytes(b"services:\n  cpa-manager-plus:\n    image: test\n")
        self.jails = {"sshd", "3x-ipl"}
        self.banned = {}
        self.history = []
        self.ignore_override = False
        self.failure = None
        self.container = {
            "Config": {"Image": "test", "Labels": {"com.docker.compose.project.working_dir": str(self.project)},
                       "Env": []},
            "HostConfig": {}, "Image": "sha256:abc",
            "Mounts": [{"Type": "bind", "Destination": "/data", "Source": "/srv/db"}],
        }
        self.probe = Mock()
        patches = [patch.object(install, "ROOT", self.root), patch.object(install, "run", self.command),
                   patch.object(install, "group_id", return_value="876"), patch.object(install, "probe", self.probe),
                   patch("builtins.print")]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        self.deploy = install.Installer(self.project)

    def command(self, *args, cwd=None):
        """仅模拟指定命令，遇到未预期的系统管理操作就让用例失败。"""
        self.history.append(args)
        if args == self.failure:
            raise RuntimeError("simulated failure")
        if args == (install.CLIENT, "status"):
            return "Status\n|- Number of jail:\t2\n`- Jail list:\t" + ", ".join(self.jails)
        if args in ((install.CLIENT, "ping"), (install.CLIENT, "-t")):
            return "OK"
        if args[:3] == (install.CLIENT, "reload", "--if-exists"):
            self.assertIn(args[3], install.JAILS)
            self.jails.add(args[3])
            return "OK"
        if args[:2] == (install.CLIENT, "stop"):
            self.assertIn(args[2], install.JAILS)
            self.jails.remove(args[2])
            return "OK"
        if args[:2] == (install.CLIENT, "get"):
            self.assertIn(args[2], self.jails)
            return self.banned.get(args[2], "") if args[3] == "banip" else "3600"
        if args[0] == "systemctl":
            self.assertIn(args[1], ("list-unit-files", "enable", "restart", "daemon-reload", "is-active", "disable"))
            return ""
        if args == ("docker", "compose", "config", "--format", "json"):
            self.assertEqual(cwd, self.project)
            service = {"image": "test", "volumes": [{"type": "bind", "source": "/srv/db", "target": "/data"}]}
            if self.deploy.override.exists() and not self.ignore_override:
                service["environment"] = {install.SOCKET_KEY: install.SOCKET}
                service["group_add"] = ["876"]
                service["volumes"].append({"type": "bind", "source": install.STATE,
                                           "target": install.STATE, "read_only": True})
            return json.dumps({"services": {install.SERVICE: service}})
        if args[:3] == ("docker", "compose", "ps"):
            return "a" * 64
        if args[:2] == ("docker", "inspect"):
            return json.dumps([self.container])
        if args[:3] == ("docker", "image", "inspect"):
            return self.image_id
        if args == ("docker", "context", "show"):
            return "default"
        if args == ("docker", "compose", "up", "-d", "--no-deps", "--no-build", "--pull", "never", install.SERVICE):
            self.assertEqual(cwd, self.project)
            self.container["HostConfig"]["GroupAdd"] = ["876"]
            self.container["Config"]["Env"] = [f"{install.SOCKET_KEY}={install.SOCKET}"]
            self.container["Mounts"].append({"Destination": install.STATE, "Source": install.STATE, "RW": False})
            return ""
        self.fail(f"unexpected command {args}")

    def setup_host(self, protect="192.0.2.1,2001:db8::/64"):
        existing, current = self.deploy.preflight("install", False)
        self.deploy.install(existing, current, protect)

    def test_install_and_repeat(self):
        base = self.base.read_bytes()
        self.setup_host()
        self.assertEqual(self.jails, {"sshd", "3x-ipl", *install.JAILS})
        self.assertIn('PROTECTED_NETWORKS="192.0.2.1/32 2001:db8::/64"', self.deploy.env.read_text("utf-8"))
        override = self.deploy.override.read_text("utf-8")
        self.assertEqual(self.deploy.override.name, "docker-compose.override.yml")
        self.assertIn('"876"', override)
        self.assertIn(install.SOCKET, override)
        self.assertIn("read_only: true", override)
        self.assertNotIn("fail2ban.sock", override)
        self.deploy.env.write_bytes(b'PROTECTED_NETWORKS="192.0.2.6"\n')
        self.deploy.jail.write_bytes(b"# local policy\n")
        self.history.clear()
        self.setup_host(None)
        self.assertEqual(self.base.read_bytes(), base)
        self.assertIn(b"192.0.2.6", self.deploy.env.read_bytes())
        self.assertEqual(self.deploy.jail.read_bytes(), b"# local policy\n")
        self.assertFalse(any(c[1] in ("restart", "reload") for c in self.history))
        with self.assertRaisesRegex(RuntimeError, "手工修改"):
            self.deploy.preflight("uninstall", False)

    def test_protection_validation(self):
        for value in ("", "x", "0.0.0.0/0", "::/0", "::ffff:192.0.2.1", "fe80::1%eth0", "192.0.2.1/24",
                      '192.0.2.1"\nCF_ENABLED=1'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.setup_host(value)
        self.assertFalse(self.deploy.env.exists())
        self.assertEqual(install.networks("192.0.2.1 192.0.2.1"), "192.0.2.1/32")

    def test_conflicts(self):
        self.deploy.override.write_bytes(b"custom")
        with self.assertRaisesRegex(RuntimeError, "同名文件"):
            self.setup_host()
        self.assertEqual(self.deploy.override.read_bytes(), b"custom")
        self.deploy.override.unlink()
        self.jails.add("cpamp-manual")
        with self.assertRaisesRegex(RuntimeError, "同名 Jail"):
            self.setup_host()
        self.jails.remove("cpamp-manual")
        (self.deploy.jail.parent / "existing.local").write_bytes(b"[cpamp-manual]\nenabled=false\n")
        with self.assertRaisesRegex(RuntimeError, "同名 Jail"):
            self.setup_host()
        self.assertFalse(self.deploy.manifest.exists())

    def test_failure_rollback(self):
        for command in [(install.CLIENT, "-t"), (install.CLIENT, "reload", "--if-exists", "cpamp-manual"),
                        ("systemctl", "restart", install.UNIT), None]:
            self.failure = command
            self.ignore_override = command is None
            with self.subTest(command=command), self.assertRaises(RuntimeError):
                self.setup_host()
            self.assertEqual(self.jails, {"sshd", "3x-ipl"})
            for path in (*self.deploy.files, self.deploy.manifest, self.deploy.log):
                self.assertFalse(path.exists(), path)

    def test_upgrade_and_restore_on_probe_failure(self):
        self.setup_host()
        old = self.deploy.bridge.read_bytes()
        updated = old.decode("utf-8") + "\n# updated\n"
        read = install.template
        with patch.object(install, "template", lambda name: updated if name == "bridge.py" else read(name)):
            self.probe.side_effect = RuntimeError("offline")
            with self.assertRaisesRegex(RuntimeError, "offline"):
                self.setup_host(None)
            self.assertEqual(self.deploy.bridge.read_bytes(), old)
            self.probe.side_effect = None
            self.setup_host(None)
        self.assertEqual(self.deploy.bridge.read_bytes(), updated.encode("utf-8"))
        self.deploy.preflight("install", False)
        self.deploy.bridge.write_bytes(b"locally modified")
        with self.assertRaisesRegex(RuntimeError, "手工修改"):
            self.setup_host(None)

    def test_uninstall_protects_bans(self):
        self.setup_host()
        _, current = self.deploy.preflight("uninstall", False)
        self.banned["cpamp-manual"] = "192.0.2.5"
        with self.assertRaisesRegex(RuntimeError, "仍有专属封禁"):
            self.deploy.uninstall(current)
        self.assertTrue(self.deploy.manifest.is_file())
        self.banned.clear()
        self.failure = (install.CLIENT, "-t")
        with self.assertRaisesRegex(RuntimeError, "simulated"):
            self.deploy.uninstall(current)
        self.assertEqual(self.jails, {"sshd", "3x-ipl", *install.JAILS})
        self.failure = None
        self.deploy.uninstall(current)
        self.assertEqual(self.jails, {"sshd", "3x-ipl"})
        self.assertTrue(self.base.is_file())
        self.assertFalse(self.deploy.override.exists())
        self.assertFalse(self.deploy.manifest.exists())

    def test_running_container(self):
        self.image_id = "sha256:different"
        with self.assertRaisesRegex(RuntimeError, "镜像"):
            self.deploy.preflight("install", True)
        self.image_id = self.container["Image"]
        self.container["Mounts"][0]["Source"] = "/srv/other"
        with self.assertRaisesRegex(RuntimeError, "/data"):
            self.deploy.preflight("install", True)
        self.container["Mounts"][0]["Source"] = "/srv/db"
        self.deploy.preflight("install", True)
        self.setup_host()
        with self.assertRaisesRegex(RuntimeError, "尚未加载"):
            self.deploy.preflight("check", False)

    def test_cli_apply_and_check(self):
        """模拟 Linux 入口，容器重建失败后保留已验证的接入配置，允许重试。"""
        self.image_id = self.container["Image"]
        args = ["install.py", "--compose-dir", str(self.project)]
        self.failure = ("docker", "compose", "up", "-d", "--no-deps", "--no-build", "--pull", "never", install.SERVICE)
        with (patch.object(sys, "platform", "linux"), patch.dict(sys.modules, fcntl=Mock(LOCK_EX=2, LOCK_NB=4)),
              patch.object(install.shutil, "which", return_value=True), patch.object(install, "os") as host):
            host.environ = {}
            host.geteuid.return_value = 0
            with patch.object(sys, "argv", args + ["--apply", "--protect", "192.0.2.1"]):
                with self.assertRaisesRegex(RuntimeError, "simulated"):
                    install.main()
            self.assertTrue(self.deploy.manifest.exists())
            self.failure = None
            with patch.object(sys, "argv", args + ["--apply"]):
                install.main()
            self.history.clear()
            with patch.object(sys, "argv", args + ["check"]):
                install.main()
            self.assertFalse(any(c[1] in ("restart", "enable", "reload", "stop") for c in self.history))
