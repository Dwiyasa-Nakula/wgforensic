"""Validate the pilot DNS stimulus with a real loopback request."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path


class NetworkLabProtocol(unittest.TestCase):
    def test_dns_query_and_independent_server_log(self):
        script = Path(__file__).resolve().parents[2] / "scripts" / "run-ubuntu-netlab.py"
        spec = importlib.util.spec_from_file_location("wgforensic_netlab", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        lab = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lab)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        lab.INNER_SERVER = "127.0.0.1"
        lab.DNS_PORT = str(port)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ready, stop, log = root / "ready", root / "stop", root / "dns.jsonl"
            thread = threading.Thread(target=lab.dns_worker, args=(ready, log, stop), daemon=True)
            thread.start()
            deadline = time.monotonic() + 3
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(ready.exists(), "DNS server did not start")
            stdout = io.StringIO()
            try:
                with contextlib.redirect_stdout(stdout):
                    self.assertEqual(lab.dns_client(), 0)
            finally:
                stop.touch()
                thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            response = json.loads(stdout.getvalue())
            self.assertEqual(response["answer"], "127.0.0.1")
            self.assertEqual(response["query"], "pilot.test")
            server_event = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(server_event["query"], "pilot.test")


if __name__ == "__main__":
    unittest.main()
