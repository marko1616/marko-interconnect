"""Build-only Roslyn compilation to a conventional Windows .NET Framework PE.
No compiler, references, scripts or downloaded executable are run on the target.
"""
import os
from pathlib import Path
import shutil
import subprocess
from zipfile import ZipFile

REFERENCE_URL = 'https://api.nuget.org/v3-flatcontainer/microsoft.netframework.referenceassemblies.net48/1.0.3/microsoft.netframework.referenceassemblies.net48.1.0.3.nupkg'
REFERENCE_SHA256 = '8a7e348538e7eb91351696911689f49e3d4f63f8bab517432bbe159b8b1104a2'

def build_desktop(root):
    from .windows_release import verified_asset
    root = Path(root).resolve()
    cache = root / 'client/target/dotnet-references'
    archive = verified_asset(cache, REFERENCE_URL, REFERENCE_SHA256)
    refs = cache / 'net48'
    with ZipFile(archive) as z:
        # Pinned, build-only reference package; do not extract traversal entries.
        for member in z.infolist():
            target = (refs / member.filename).resolve()
            if not target.is_relative_to(refs.resolve()):
                raise ValueError('unsafe framework archive member')
        z.extractall(refs)
    nlog = verified_asset(root / 'client/target/runtime-downloads','https://api.nuget.org/v3-flatcontainer/nlog/6.2.2/nlog.6.2.2.nupkg','bd8772fb02cf9c16451d45a984cd32b01621c0234b02191923df8083d634326f')
    nlog_dll = cache / 'NLog.dll'
    with ZipFile(nlog) as z:
        nlog_dll.write_bytes(z.read('lib/net46/NLog.dll'))
    compiler = os.environ.get('MARKO_BUILD_PWSH') or shutil.which('pwsh')
    if not compiler:
        raise RuntimeError('Build requires PowerShell 7 with its shipped Roslyn assemblies (MARKO_BUILD_PWSH); target does not require PowerShell')
    output = root / 'client/target/interconn-client-ui.exe'
    subprocess.run([compiler, '-NoProfile', '-File', str(root / 'client/windows-desktop/build.ps1'),
                    '-NLog',str(nlog_dll),'-References', str(refs / 'build/.NETFramework/v4.8'), '-Output', str(output)],
                   check=True, env=dict(os.environ, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT='1'))
    return output
