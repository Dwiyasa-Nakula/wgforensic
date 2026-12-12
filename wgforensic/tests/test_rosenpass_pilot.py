"""Test the hybrid gate without root, networking or a Rosenpass installation."""
import base64
import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/run-rosenpass-netlab.py'
spec = importlib.util.spec_from_file_location('rosenpass_lab', SCRIPT)
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)
prep_spec = importlib.util.spec_from_file_location('rosenpass_prepare', SCRIPT.with_name('prepare-rosenpass.py'))
preparer = importlib.util.module_from_spec(prep_spec)
prep_spec.loader.exec_module(preparer)


class ReleaseSelection(unittest.TestCase):
    def test_actual_release_list_selects_native_archive_not_oci(self):
        names = ['rosenpass-aarch64-darwin-0.2.3.tar',
                 'rosenpass-oci-image-aarch64-darwin-0.2.3.tar.gz',
                 'rosenpass-oci-image-x86_64-linux-0.2.3.tar.gz',
                 'rosenpass-x86_64-linux-0.2.3.tar']
        self.assertEqual(preparer.select_asset([{'name': n} for n in names])['name'], names[-1])

    def test_missing_native_asset_does_not_fall_back_to_container(self):
        with self.assertRaises(ValueError):
            preparer.select_asset([{'name': 'rosenpass-oci-image-x86_64-linux-0.2.3.tar.gz'}])


class HybridGate(unittest.TestCase):
    def test_output_files_alone_do_not_prove_wireguard_installation(self):
        self.check_gate(native_server_key=None, expected=False)

    def test_stale_notification_invalidates_equal_keys(self):
        self.check_gate(stale=True, expected=False)

    def test_partial_key_write_cannot_pass(self):
        self.check_gate(partial=True, expected=False)

    def test_both_exchanges_and_installed_keys_are_required(self):
        self.check_gate(expected=True)

    def check_gate(self, native_server_key=True, stale=False, partial=False, expected=False):
        key = bytes(range(1, 33))
        with tempfile.TemporaryDirectory() as folder:
            roles = {}
            for role in ('client', 'server'):
                psk = Path(folder) / (role + '.psk')
                psk.write_bytes(base64.b64encode(key)[:7] if partial and role == 'server' else base64.b64encode(key))
                log = Path(folder) / (role + '.log')
                log.write_text('output-key peer public-id key-file private-path exchanged\n')
                if stale and role == 'server':
                    with log.open('a') as stream:
                        stream.write('output-key peer public-id key-file private-path stale\n')
                roles[role] = {'psk': psk, 'stdout': log, 'namespace': role,
                               'wg_peer': 'public-peer', 'process': SimpleNamespace(poll=lambda: None)}
            def installed(ns, peer):
                return key if ns == 'client' or native_server_key else None
            with patch.object(pilot, 'installed_key', side_effect=installed):
                self.assertEqual(pilot.matched_psk(roles), key if expected else None)
