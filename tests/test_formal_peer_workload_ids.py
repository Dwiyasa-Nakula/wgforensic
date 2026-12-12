"""Regression: the peer witness must accept formal lifecycle run IDs."""

from __future__ import annotations

import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTROL = ROOT / "scripts" / "Control-LinuxStudyPeerWorkload.sh"
SERVER = ROOT / "scripts" / "peer_linux_study_workload.py"


class PeerWorkloadRunIdTests(unittest.TestCase):
    def test_control_accepts_formal_and_rehearsal_ids(self) -> None:
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        bash = str(git_bash) if git_bash.is_file() else shutil.which("bash")
        if not bash:
            self.skipTest("bash unavailable")
        for run_id in ("rehearsal-S2-99", "linux-S2-99", "linux-S3-99", "linux-S5b-99"):
            with self.subTest(run_id=run_id):
                result = subprocess.run(
                    [bash, str(CONTROL), "start", run_id, "/tmp/missing-study-server.py"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("A copied /tmp Python server script is required", result.stderr)
                self.assertNotIn("Invalid S2 run ID", result.stderr)

    def test_control_rejects_non_workload_id(self) -> None:
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        bash = str(git_bash) if git_bash.is_file() else shutil.which("bash")
        if not bash:
            self.skipTest("bash unavailable")
        result = subprocess.run(
            [bash, str(CONTROL), "start", "linux-N0-99", "/tmp/missing-study-server.py"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Invalid study run ID", result.stderr)

    def test_server_accepts_formal_and_rehearsal_ids_before_filesystem_work(self) -> None:
        # Use a POSIX-shaped path and intercept the first effectful statement.
        probe = """
import importlib.util, sys
spec = importlib.util.spec_from_file_location('peer_witness', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
class FakePath(str):
    def mkdir(self, *_args, **_kwargs):
        raise RuntimeError('RUN_ID_ACCEPTED')
module.Path = FakePath
sys.argv = [sys.argv[1], sys.argv[2]]
try:
    module.main()
except RuntimeError as exc:
    print(str(exc))
"""
        for run_id in ("rehearsal-S2-99", "linux-S2-99", "linux-S3-99", "linux-S5b-99"):
            with self.subTest(run_id=run_id):
                path = f"/tmp/wg-peer-{run_id}"
                result = subprocess.run(
                    [sys.executable, "-c", probe, str(SERVER), path],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("RUN_ID_ACCEPTED", result.stdout)


if __name__ == "__main__":
    unittest.main()
