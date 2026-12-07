from management import docker as cli_docker
import shutil
import subprocess
import sys
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from management import client_build as b
from server.contracts import Invalid


class BuildTests(unittest.TestCase):
    def test_cross_targets_manifest_and_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/'client').mkdir()
            (root/'client/Cargo.toml').write_text(''); (root/'client/Cargo.lock').write_text('')
            calls=[]
            def run(args,**kwargs):
                calls.append(args)
                if args[0]=='rustup': return
                target=args[args.index('--target')+1]
                path=root/'client/target'/target/'release'/('marko-interconnect-dispatcher-client'+('.exe' if 'windows' in target else ''))
                path.parent.mkdir(parents=True); path.write_bytes(b'binary-fixture')
            with patch.object(b.shutil,'which',lambda _: '/tools/tool'):
                artifacts=b.build_clients(root,backend='cargo',install_targets=True,run=run)
            self.assertEqual(len(artifacts),2); self.assertTrue(all('--locked' in c for c in calls if c[0]=='cargo'))
            self.assertTrue((root/artifacts[1]['file']).is_file())
            with patch.object(b.shutil,'which',lambda _: None):
                with self.assertRaises(Invalid): b.build_clients(root)
            with patch.object(b.shutil,'which',lambda _: '/tools/tool'):
                with self.assertRaises(subprocess.CalledProcessError):
                    b.build_clients(root,run=lambda *a,**k: (_ for _ in ()).throw(subprocess.CalledProcessError(1,'cargo')))


class DockerRunnerTests(unittest.TestCase):
    def exercise(self, stderr='', sudo=True, host='unix:///run/user/1000/docker.sock'):
        calls=[]
        def run(args,**kwargs):
            calls.append((args,kwargs))
            if 'info' in args and stderr and args[0]!='sudo': return subprocess.CompletedProcess(args,1,'',stderr)
            return subprocess.CompletedProcess(args,0,'27.0.0','')
        with patch.object(shutil,'which',lambda _: '/tools/binary'), \
             patch.object(cli_docker,'_docker_target',lambda: (['docker','--host',host],host)), \
             patch.object(cli_docker,'_sudo_ready',side_effect=None if sudo else Invalid('sudo_authentication_failed')), \
             patch.object(subprocess,'run',run):
            result=cli_docker.compose_prefix(Path('/project with spaces'))
        return result,calls

    def test_plain_and_permission_denied_sudo_keep_target(self):
        result,calls=self.exercise(); self.assertFalse(result[1]); self.assertTrue(all(c[0][0]=='docker' for c in calls))
        result,calls=self.exercise('permission denied'); self.assertTrue(result[1])
        self.assertIn('unix:///run/user/1000/docker.sock',result[0])
        self.assertIn('/project with spaces/compose.yml',result[0])
        self.assertFalse(any('compose' in c[0] and 'info' in c[0] for c in calls))

    def test_unavailable_remote_and_denied_sudo_stop(self):
        for stderr,host in [('connection refused','unix:///var/run/docker.sock'),('permission denied','tcp://remote:2376')]:
            with self.assertRaisesRegex(Invalid,'docker_daemon_unreachable'): self.exercise(stderr,host=host)
        with self.assertRaisesRegex(Invalid,'sudo_authentication_failed'): self.exercise('permission denied',sudo=False)

    def test_maintenance_without_settings_and_propagated_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls=[]
            with patch.object(cli_docker,'compose_prefix',lambda root: (['docker','compose'],False)):
                for action in ('down','status','logs','diagnose'):
                    result=cli_docker.deploy(action,Path(tmp),run=lambda args,**kw: calls.append(args) or subprocess.CompletedProcess(args,7))
                    self.assertEqual(result.returncode,7)
            self.assertEqual(len(calls),4)

    def test_missing_plugin_and_sudo_cancel(self):
        with patch.object(shutil,'which',lambda _: None):
            with self.assertRaisesRegex(Invalid,'compose_unavailable'): cli_docker.compose_prefix()
            with self.assertRaisesRegex(Invalid,'sudo_missing'): cli_docker._sudo_ready()
        with patch.object(shutil,'which',lambda _: '/tools/sudo'), patch.object(sys.stdin,'isatty',lambda:True), \
             patch.object(subprocess,'run',return_value=subprocess.CompletedProcess([],1)):
            with self.assertRaisesRegex(Invalid,'sudo_authentication_failed'): cli_docker._sudo_ready()


class CaptureTests(unittest.TestCase):
    def test_failed_rebuild_preserves_previous_helper(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(b.shutil, 'which', return_value='/tools/go'):
            root = Path(tmp)
            def build(args, *, cwd, env, check):
                self.assertEqual(cwd, root / 'client/capture')
                self.assertEqual((env['GOOS'], env['GOARCH'], env['CGO_ENABLED']), ('windows', 'amd64', '0'))
                self.assertEqual(args[args.index('-tags') + 1], 'with_gvisor')
                self.assertTrue(check)
                Path(args[args.index('-o') + 1]).write_bytes(b'previous')
            dest = Path(b.build_capture(root, run=build))
            def fail(args, **kwargs):
                Path(args[args.index('-o') + 1]).write_bytes(b'partial')
                raise subprocess.CalledProcessError(1, args)
            with self.assertRaises(subprocess.CalledProcessError):
                b.build_capture(root, run=fail)
            self.assertEqual(dest.read_bytes(), b'previous')


class ManagedWindowsTests(unittest.TestCase):
    def test_unconfigured_then_prepared(self):
        target = b.TARGETS['windows']
        with tempfile.TemporaryDirectory() as tmp, patch.object(b.shutil, 'which', return_value='/tools/tool'):
            root = Path(tmp)
            (root/'client').mkdir()
            for f in ('Cargo.lock', 'Cargo.toml'):
                (root/'client'/f).touch()
            for ready in (False, True):
                calls = []
                def run(args, **kw):
                    calls.append(args)
                    self.assertEqual(kw['env']['RUSTUP_TOOLCHAIN'], '1.85.1')
                    if args[1] == 'target':
                        return subprocess.CompletedProcess(args, 0 if ready else 1, target if ready else '')
                    if args[1] == 'run':
                        self.assertEqual(args[:5], ['rustup','run','1.85.1','cargo','build'])
                        out = root/'client/target'/target/'release'
                        out.mkdir(parents=True, exist_ok=True)
                        (out/'marko-interconnect-dispatcher-client.exe').write_bytes(b'fixture')
                b.build_clients(root, 'windows', run=run)
                self.assertEqual([a[1] for a in calls], ['target', 'run'] if ready else ['target','toolchain','run'])
