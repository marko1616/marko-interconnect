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
    compiler = os.environ.get('MARKO_BUILD_PWSH') or shutil.which('pwsh')
    if not compiler:
        raise RuntimeError('Build requires PowerShell 7 with its shipped Roslyn assemblies (MARKO_BUILD_PWSH); target does not require PowerShell')
    output = root / 'client/target/interconn-client-ui.exe'
    subprocess.run([compiler, '-NoProfile', '-File', str(root / 'client/windows-desktop/build.ps1'),
                    '-References', str(refs / 'build/.NETFramework/v4.8'), '-Output', str(output)],
                   check=True, env=dict(os.environ, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT='1'))
    return output
