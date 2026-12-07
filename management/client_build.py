"""Reproducible Cargo/cross/zig client builds; independent of Docker service settings."""
import hashlib
import json
import os
import shlex
from pathlib import Path
import shutil
import subprocess
import tempfile

from server.contracts import Invalid

TARGETS = {'linux': 'x86_64-unknown-linux-musl', 'windows': 'x86_64-pc-windows-gnu'}


def build_clients(root, platform='all', backend='auto', install_targets=False, run=subprocess.run):
    if platform not in ('all', 'native', *TARGETS):
        raise Invalid('client_build_platform')
    managed = backend == 'auto' and platform == 'windows' and os.name == 'posix'
    if backend == 'auto':
        backend = 'zig' if managed else 'cargo'
    if backend not in ('cargo', 'cross', 'zig'):
        raise Invalid('client_build_backend')
    executable = 'cross' if backend == 'cross' else 'cargo'
    if not managed and not shutil.which(executable):
        raise Invalid('client_build_tool_missing')
    root = Path(root).resolve()
    manifest = root / 'client/Cargo.toml'
    if not manifest.is_file() or not manifest.with_name('Cargo.lock').is_file():
        raise Invalid('client_manifest_missing')
    targets = list(TARGETS.values()) if platform == 'all' else [TARGETS.get(platform)]
    target_dir = root / 'client/target'
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    if managed:
        if not shutil.which('rustup') or not shutil.which('zig'):
            raise Invalid('Windows cross-build needs rustup and Zig; open scripts/windows-build-shell.nix')
        version = '1.85.1'
        env.update(RUSTUP_TOOLCHAIN=version)
        env.setdefault('RUSTUP_HOME', str(target_dir / 'rustup'))
        env.setdefault('CARGO_HOME', str(target_dir / 'cargo-home'))
        windows_target = TARGETS['windows']
        probe = run(['rustup', 'target', 'list', '--installed', '--toolchain', version],
                    cwd=root, env=env, capture_output=True, text=True, check=False)
        if probe.returncode or windows_target not in probe.stdout.splitlines():
            run(['rustup', 'toolchain', 'install', version, '--no-self-update', '--profile', 'minimal',
                 '--target', windows_target], cwd=root, env=env, check=True)
    artifacts, completed = [], []
    for target in targets:
        if target and install_targets and not managed and backend != 'cross':
            if not shutil.which('rustup'):
                raise Invalid('rustup_missing')
            run(['rustup', 'target', 'add', target], cwd=root, env=env, check=True)
        build_env = dict(env)
        if backend == 'zig':
            if os.name == 'nt' or not target:
                raise Invalid('zig_backend_requires_unix_cross_target')
            zig = shutil.which('zig')
            if not zig:
                raise Invalid('zig_missing')
            zig_target = {'x86_64-unknown-linux-musl': 'x86_64-linux-musl',
                          'x86_64-pc-windows-gnu': 'x86_64-windows-gnu'}[target]
            wrapper_dir = target_dir / 'linkers'; wrapper_dir.mkdir(parents=True, exist_ok=True)
            wrapper = wrapper_dir / target
            wrapper.write_text('#!/usr/bin/env python3\nimport os, sys\n' +
                'args = [a for a in sys.argv[1:] if not a.startswith("--target=")]\n' +
                ('args = [a for a in args if a not in ("-Wl,-Bstatic", "-Wl,-Bdynamic", "-lgcc", "-lgcc_eh")]\n'
                 'args = ["-lmsvcrt-os" if a == "-lmsvcrt" else "-lpthread" if a == "-l:libpthread.a" else a for a in args]\n'
                 'if "-Wl,--dynamicbase" in args: args.append("-lunwind")\n'
                 if target == TARGETS['windows'] else '') +
                'os.execv(' + repr(str(Path(zig).resolve())) + ', [' + repr(str(Path(zig).resolve())) +
                ', "cc", "-target", ' + repr(zig_target) + '] + args)\n')
            ar = wrapper_dir / 'zig-ar'
            ar.write_text('#!/usr/bin/env python3\nimport os, sys\n' +
                         'os.execv(' + repr(str(Path(zig).resolve())) + ', [' + repr(str(Path(zig).resolve())) +
                         ', "ar"] + sys.argv[1:])\n')
            ar.chmod(0o755)
            dlltool = wrapper_dir / 'x86_64-w64-mingw32-dlltool'
            dlltool.write_text('#!/usr/bin/env python3\nimport os, sys\n' +
                'os.execv(' + repr(str(Path(zig).resolve())) + ', [' + repr(str(Path(zig).resolve())) +
                ', "dlltool"] + sys.argv[1:])\n')
            dlltool.chmod(0o755)
            build_env['PATH'] = str(wrapper_dir) + os.pathsep + build_env.get('PATH', '')
            build_env['AR_' + target.replace('-', '_')] = str(ar)
            wrapper.chmod(0o755)
            build_env['CARGO_TARGET_' + target.upper().replace('-', '_') + '_LINKER'] = str(wrapper)
            build_env['CC_' + target.replace('-', '_')] = str(wrapper)
            flag_key = 'CARGO_TARGET_' + target.upper().replace('-', '_') + '_RUSTFLAGS'
            flags = (build_env['CARGO_ENCODED_RUSTFLAGS'].split('\x1f') if 'CARGO_ENCODED_RUSTFLAGS' in build_env
                     else shlex.split(build_env.get('RUSTFLAGS', build_env.get(flag_key, ''))))
            build_env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(flags + ['-C', 'link-self-contained=no'])
            build_env['ZIG_GLOBAL_CACHE_DIR'] = str(target_dir / 'zig-cache')
        args = [executable, 'build', '--locked', '--release', '--manifest-path', str(manifest)]
        if target:
            args += ['--target', target]
        if managed:
            args = ['rustup', 'run', version, *args]
        run(args, cwd=root, env=build_env, check=True)
        windows = target == TARGETS['windows'] or (target is None and os.name == 'nt')
        filename = 'marko-interconnect-dispatcher-client' + ('.exe' if windows else '')
        source = target_dir / target / 'release' / filename if target else target_dir / 'release' / filename
        destination = root / 'dist' / (target or 'native') / filename
        completed.append((source, destination, target))
    # Publish artifacts only after every requested target built successfully.
    for source, destination, target in completed:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as f:
            temporary = Path(f.name)
        try:
            shutil.copy2(source, temporary)
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
        artifacts.append({'target': target or 'native', 'file': str(destination.relative_to(root)),
                          'sha256': hashlib.sha256(destination.read_bytes()).hexdigest(),
                          'bytes': destination.stat().st_size})
    (root / 'dist/build-manifest.json').write_text(json.dumps(artifacts, indent=2) + '\n')
    return artifacts


def build_capture(root, run=subprocess.run):
    """Cross-build the Windows amd64 Wintun worker; never install a driver."""
    if not shutil.which('go'):
        raise Invalid('capture_build_requires_go')
    root = Path(root).resolve()
    dest = root / 'dist' / TARGETS['windows'] / 'marko-capture.exe'
    dest.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GOOS='windows', GOARCH='amd64', CGO_ENABLED='0')
    with tempfile.TemporaryDirectory(dir=dest.parent) as stage:
        candidate = Path(stage) / dest.name
        run(['go', 'build', '-mod=readonly', '-trimpath', '-tags', 'with_gvisor',
             '-o', str(candidate), './cmd/marko-capture'],
            cwd=root / 'client/capture', env=env, check=True)
        candidate.replace(dest)
    return str(dest)
