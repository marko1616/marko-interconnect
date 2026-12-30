import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from management import client_build, windows_release
from management.release_paths import check_release_paths, configure_release
from server.contracts import Invalid


class ReleasePathTests(unittest.TestCase):
    def test_preserve_encoded_flags_and_order_nested_prefixes(self):
        root = Path('/work/tree with spaces')
        env = dict(CARGO_HOME='client/target/cargo', RUSTFLAGS='--cfg ignored',
                   CARGO_ENCODED_RUSTFLAGS='--cfg\x1fvalue="a b"')
        configure_release(root, env, 'x86_64-pc-windows-gnu', zig=True)
        args = env['CARGO_ENCODED_RUSTFLAGS'].split('\x1f')
        self.assertEqual(args[:4], ['--cfg', 'value="a b"', '-C', 'link-self-contained=no'])
        self.assertLess(args.index(f'--remap-path-prefix={root}=interconn'),
                        args.index(f'--remap-path-prefix={root}/client/target/cargo/registry/src=cargo-src'))

    def test_native_rpath_and_target_flags(self):
        env = dict(out='/dev shell/outputs/out',
                   NIX_LDFLAGS='-rpath /dev shell/outputs/out/lib -rpath /nix/store/keep/lib',
                   CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS='-C opt-level=2')
        configure_release(Path('/src'), env, 'x86_64-unknown-linux-musl', zig=False)
        self.assertEqual(env['NIX_LDFLAGS'], '-rpath /nix/store/keep/lib')
        self.assertEqual(env['CARGO_ENCODED_RUSTFLAGS'].split('\x1f')[:2], ['-C', 'opt-level=2'])
        check_release_paths(b'cargo-src/id/crate/src/lib.rs', 'client', Path('/src'), env)

    def test_reject_foreign_cache_and_wide_paths_without_echoing_them(self):
        for data in [b'/home/private/.cargo/registry/src/index/foo.rs',
                     r'C:\private\registry\src\index\foo.rs'.encode('utf-16-le'),
                     b'/work/private/client/target/release/build/out.rs']:
            with self.assertRaisesRegex(Invalid, 'local build path') as err:
                check_release_paths(data, 'client', Path('/work/private'), {})
            self.assertNotIn('private', str(err.exception))

    def test_iced_uses_its_actual_cargo_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            cache = root / 'client/target/cargo-home-iced'
            cache.mkdir(parents=True)
            binary = root / 'client/target' / client_build.TARGETS['windows'] / 'release' / windows_release.ICED_UI
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b'clean')
            with patch.object(windows_release, 'ensure_iced_fonts', return_value=root), \
                    patch.object(windows_release, 'ensure_patched_winit'), \
                    patch.object(windows_release.subprocess, 'run') as run:
                windows_release.build_iced_ui(root)
                flags = run.call_args.kwargs['env']['CARGO_ENCODED_RUSTFLAGS'].split('\x1f')
                self.assertIn(f'--remap-path-prefix={cache}=cargo-home', flags)
                self.assertIn('link-self-contained=no', flags)

    def test_native_build_rejects_leak_before_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source = root / 'client/target/release/marko-interconnect-dispatcher-client'
            source.parent.mkdir(parents=True)
            for name in ('Cargo.lock', 'Cargo.toml'):
                (root / 'client' / name).touch()
            prior = root / 'dist/native' / source.name
            prior.parent.mkdir(parents=True)
            prior.write_bytes(b'last good')

            def build(args, *, cwd, env, check):
                self.assertIn(f'--remap-path-prefix={root}=interconn', env['CARGO_ENCODED_RUSTFLAGS'])
                source.write_bytes(os.fsencode(root / 'client/src/main.rs'))

            with patch.object(client_build.shutil, 'which', return_value='/bin/cargo'):
                with self.assertRaisesRegex(Invalid, 'local build path'):
                    client_build.build_clients(root, 'native', run=build)
            self.assertEqual(prior.read_bytes(), b'last good')
