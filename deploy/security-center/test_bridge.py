import unittest
from unittest.mock import Mock, patch

import bridge


class TestSecurityCenter(unittest.TestCase):
    @patch.object(bridge, "run")
    def test_read_only_status(self, run):
        for error, state in [(FileNotFoundError(), "client_missing"), (PermissionError(), "service_unavailable")]:
            run.side_effect = error
            self.assertEqual(bridge.dispatch({"Action": "status"})["State"], state)
        run.side_effect = ["pong", "1800", bridge.subprocess.CalledProcessError(1, "get")]
        self.assertEqual(bridge.status(), "jail_unavailable")
        run.reset_mock()
        run.side_effect = None
        self.assertEqual(bridge.status(), "ready")
        self.assertEqual([c.args[1:] for c in run.call_args_list],
                         [("ping",)] + [("get", jail, "bantime") for jail in bridge.JAILS.values()])

    @patch.object(bridge, "LIST_CACHE", None)
    @patch.object(bridge, "listing")
    def test_page_and_lookup(self, listing):
        listing.return_value = [{"IP": "192.0.2." + str(i), "Jail": "manual"} for i in range(30, 9, -1)]
        listing.return_value.append({"IP": "192.0.2.30", "Jail": "auto"})
        first = bridge.dispatch({"Action": "list"})
        last = bridge.dispatch({"Action": "list", "Page": 99, "PageSize": 20})
        self.assertEqual((first["Total"], len(first["Bans"]), last["Page"]), (22, 10, 2))
        self.assertEqual([b["IP"] for b in last["Bans"]], ["192.0.2.30"] * 2)
        req = {"Action": "lookup", "IPs": ["::ffff:192.0.2.30", "192.0.2.1"]}
        self.assertEqual(bridge.dispatch(req), {"OK": True, "Unique": 21, "Matches": ["192.0.2.30"]})
        self.assertEqual(bridge.dispatch(dict(req, Jail="permanent"))["Matches"], [])
        listing.assert_called_once()
        for invalid in ({"Action": "list", "PageSize": 1000}, {"Action": "lookup", "IPs": ["::1"] * 51}):
            with self.assertRaises(ValueError):
                bridge.dispatch(invalid)

    @patch.object(bridge.socket, "SO_PEERCRED", 17, create=True)
    @patch.object(bridge, "dispatch")
    def test_control_audit(self, dispatch):
        conn = Mock()
        conn.getsockopt.return_value = bridge.struct.pack("3i", 123, 456, 789)
        req = {"Action": "ban", "Jail": "manual", "IP": "::ffff:8.8.8.8", "Reason": "private"}
        dispatch.side_effect = [{"OK": True}, RuntimeError("private")]
        with self.assertLogs(level="INFO") as logs:
            self.assertTrue(bridge.audited_control(req, conn)["OK"])
            with self.assertRaises(RuntimeError):
                bridge.audited_control(dict(req, Action="unban"), conn)
            with self.assertRaises(ValueError):
                bridge.audited_control(dict(req, IP="private"), conn)
        self.assertIn("pid=123 uid=456 gid=789 action=ban", logs.output[0])
        self.assertIn("ip=8.8.8.8 result=confirmed", logs.output[0])
        self.assertIn("action=unban jail=all-dedicated ip=8.8.8.8 result=unconfirmed", logs.output[1])
        self.assertIn("ip=invalid", logs.output[2])
        self.assertNotIn("private", str(logs.output))

    def test_refuse_unsafe(self):
        with patch.object(bridge, "run") as run:
            for value in ("127.0.0.1", "172.22.0.1", "::ffff:172.24.0.1", "8.8.8.8/24",
                          "1.1.1.1;exit", "104.16.0.1", "2606:4700::1"):
                with self.assertRaises(ValueError):
                    bridge.dispatch({"Action": "ban", "Jail": "auto", "IP": value})
            with self.assertRaises(ValueError):
                bridge.dispatch({"Action": "ban", "Jail": "sshd", "IP": "8.8.8.8"})
            run.assert_not_called()

    @patch.object(bridge, "local_addresses", return_value=set())
    def test_roundtrip(self, _):
        data = {k: set() for k in bridge.JAILS}

        def fake(command, jail, op, *args):
            if command == "set":
                if op == "banip":
                    data[jail].add(args[0])
                else:
                    data[jail].remove(args[0])
                return "1"
            if args:
                return "\n".join(v + " 2026-01-01 + 3600 = 2026-01-02" for v in data[jail])
            return " ".join(data[jail])

        with patch.object(bridge, "client", side_effect=fake):
            for kind in ("auto", "permanent"):
                bridge.dispatch({"IP": "8.8.8.8", "Action": "ban", "Jail": kind})
            self.assertEqual(len(bridge.listing()), 2)
            bridge.dispatch({"IP": "8.8.8.8", "Action": "unban"})
            self.assertEqual(bridge.listing(), [])

    @patch.dict("os.environ", CF_LIST_ID="fixture")
    @patch.object(bridge, "listing", return_value=[])
    @patch.object(bridge, "cf", return_value={"name": "wrong", "kind": "ip"})
    def test_wrong_cf_list(self, cf, _):
        with self.assertRaises(ValueError):
            bridge.reconcile(None)
        self.assertEqual(cf.call_count, 1)

    @patch.object(bridge, "local_addresses", return_value={bridge.target("8.8.4.4")})
    @patch.object(bridge, "PROTECTED", [bridge.ipaddress.ip_network("8.8.8.0/24")])
    def test_local_and_protected(self, _):
        for ip in ("::ffff:8.8.8.8", "8.8.4.4"):
            with self.assertRaises(ValueError):
                bridge.dispatch({"Action": "ban", "Jail": "manual", "IP": ip})

    @patch.dict("os.environ", CF_LIST_ID="fixture")
    @patch.object(bridge, "local_addresses", return_value=set())
    @patch.object(bridge.time, "sleep")
    @patch.object(bridge, "listing")
    @patch.object(bridge, "cf")
    def test_cf_deduplicates_and_removes_expired(self, cf, listing, *_):
        sequence = [{"name": "cpamp_fail2ban", "kind": "ip"}, {"operation_id": "x"},
                    {"status": "completed"}]
        cf.side_effect = sequence * 2
        listing.return_value = [{"IP": "8.8.8.8"}, {"IP": "8.8.8.8"}]
        desired = bridge.reconcile(None)
        self.assertEqual(desired, ("8.8.8.8",))
        self.assertEqual(bridge.reconcile(desired), desired)
        listing.return_value = []
        self.assertEqual(bridge.reconcile(desired), ())
        self.assertEqual(cf.call_args_list[1].args, ("/fixture/items", [{"ip": "8.8.8.8"}]))
        self.assertEqual(cf.call_args_list[4].args, ("/fixture/items", []))

    @patch.object(bridge, "LIST_CACHE", None)
    @patch.object(bridge, "listing", return_value=[])
    @patch.object(bridge, "client", return_value="")
    def test_list_cache_invalidated_on_control(self, _, listing):
        for _ in range(2):
            bridge.dispatch({"Action": "list"})
        listing.assert_called_once()
        bridge.dispatch({"Action": "unban", "IP": "8.8.8.8"})
        bridge.dispatch({"Action": "list"})
        self.assertEqual(listing.call_count, 2)

    @patch.dict("os.environ", CF_LIST_ID="fixture")
    @patch.object(bridge, "local_addresses", return_value=set())
    @patch.object(bridge.time, "sleep")
    @patch.object(bridge, "listing", return_value=[{"IP": "8.8.8.8"}, {"IP": "8.8.4.4"}])
    @patch.object(bridge, "cf")
    def test_remote_drift_and_cursor(self, cf, *_):
        info = {"name": "cpamp_fail2ban", "kind": "ip"}
        desired = ("8.8.4.4", "8.8.8.8")
        cf.side_effect = [info, ([{"ip": "8.8.8.8"}], "+/="), ([{"ip": "8.8.4.4"}], None)]
        self.assertEqual(bridge.reconcile(desired, verify=True), desired)
        self.assertIn("cursor=%2B%2F%3D", cf.call_args.args[0])
        cf.side_effect = [info, ([], None), {"operation_id": "op"}, {"status": "completed"}]
        self.assertEqual(bridge.reconcile(desired, verify=True), desired)
        self.assertEqual(cf.call_args_list[-2].args, ("/fixture/items", [{"ip": v} for v in desired]))

    @patch.dict("os.environ", CF_TOKEN="fixture", CF_ACCOUNT_ID="account")
    @patch.object(bridge.urllib.request, "build_opener")
    def test_cf_response_pagination(self, opener):
        response = opener.return_value.open.return_value.__enter__.return_value
        response.read.return_value = b'{"success":true,"result":{"0":{"ip":"8.8.8.8"}},"result_info":{"cursors":{"after":"next"}}}'
        self.assertEqual(bridge.cf("/fixture/items", page=True), ([{"ip": "8.8.8.8"}], "next"))
