"""Keep local build paths out of shipped executables (stdlib only)."""
import os
from pathlib import Path
import shlex

from server.contracts import Invalid


def _prefixes(root, env):
    # Cargo resolves relative homes from the build working directory. Both the
    # original spelling and the canonical path can reach rustc via dependencies.
    cargo = root / (env.get('CARGO_HOME') or Path.home() / '.cargo')
    rustup = root / (env.get('RUSTUP_HOME') or Path.home() / '.rustup')
    prefixes = {}
    for source, label in ((root, 'interconn'), (rustup, 'rustup'),
                          (cargo, 'cargo-home'), (cargo / 'registry/src', 'cargo-src')):
        for path in (source, source.resolve()):
            if path != path.parent:
                prefixes[str(path)] = label
    return prefixes


def configure_release(root, env, target, *, zig):
    """Apply to each Cargo subprocess, not to the user's shell or test builds."""
    key = 'CARGO_TARGET_' + target.upper().replace('-', '_') + '_RUSTFLAGS' if target else ''
    encoded = env.get('CARGO_ENCODED_RUSTFLAGS')
    if encoded is not None:
        flags = encoded.split('\x1f') if encoded else []
    else:
        flags = shlex.split(env.get('RUSTFLAGS', env.get(key, '')))
    if zig:
        flags.extend(['-C', 'link-self-contained=no'])
    # rustc uses the last matching mapping. Cargo homes may be inside the
    # checkout (or vice versa); put more specific paths last.
    for path, label in sorted(_prefixes(root, env).items(), key=lambda item: len(item[0])):
        flags.append(f'--remap-path-prefix={path}={label}')
    env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(flags)

    # nix develop injects the shell's writable output into native ELF RUNPATH.
    # Rust source remapping cannot change a linker argument. Keep Store RPATHs.
    out = env.get('out', '')
    if out.endswith('/outputs/out') and 'NIX_LDFLAGS' in env:
        ldflags = ' ' + env['NIX_LDFLAGS'] + ' '
        env['NIX_LDFLAGS'] = ldflags.replace(f' -rpath {out}/lib ', ' ').strip()


def check_release_paths(data, name, root, env):
    """Reject a known build root or an unremapped Cargo source path before publication."""
    # A checkout named /src or /build also occurs inside relative crate paths.
    markers = [path + ('/client' if label == 'interconn' and len(Path(path).parts) == 2 else '') + '/'
               for path, label in _prefixes(root, env).items()]
    for path in (*markers, '/registry/src/'):
        for spelling in {path, path.replace('\\', '/'), path.replace('/', '\\')}:
            if spelling.encode() in data or spelling.encode('utf-16-le') in data:
                raise Invalid(f'{name}: local build path embedded; rebuild with path remapping')
