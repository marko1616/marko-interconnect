"""Static wiring and English/naming assertions, not Windows runtime acceptance."""
import re
from pathlib import Path

r = Path(__file__).resolve().parents[2]
ui = (r / 'windows-desktop/MainForm.cs').read_text()
common = (r / 'windows-desktop/Common.cs').read_text()
worker = (r / 'windows-desktop/Worker.cs').read_text()
portable = (r / 'src/v1/desktop/portable.rs').read_text()
entry = (r / 'src/v1/desktop/native.rs').read_text()
pipe_lib = (r / 'windows-selector-pipe/src/lib.rs').read_text()
session_cs = (r / 'windows-desktop/PortableSession.cs').read_text()
policy_cs = (r / 'windows-desktop/PortablePipePolicy.cs').read_text()
entry_bin = (r / 'src/bin/interconn-client.rs').read_text()
doc_md = (r.parent / 'docs/windows-desktop.md').read_text()

assert 'bool serviceMode' in ui and 'services.Checked=true' not in ui
assert '"--service-ui-task "' in worker and '"--ui-task "' in worker
assert 'SCM' not in portable and 'root()' not in portable
assert 'std::env::current_exe()' in portable and 'current_dir' not in portable
assert 'CurrentUser' in (r / 'windows-desktop/NativeSystem.cs').read_text()
assert '"machine_id"' in portable and '"uplink_guid"' in portable
assert 'Command::new(&path)' in entry and '.arg("--ui")' in entry
assert 'include_str!("gui.ps1")' not in entry
assert 'Add-Type' not in common and 'Process.Start' not in common
assert 'StandardInput.BaseStream' not in worker
assert 'Json.Wire(payload)' in worker and 'StandardInput.Close()' in worker
assert 'exchange_portable' in portable and 'ProcessWatch::open(parent)' in portable
assert 'self.stop_forward()?' in portable and 'self.stop_wg()?' in portable
assert 'bridge.Enabled=!Json.Yes(p,"elevated")' in ui
assert 'uplink.SelectedIndex=choices.Length==1&&!Json.Yes(choices[0],"manual")?0:-1' in ui
assert 'resumeAfterConfigure=false;' in ui
assert 'PortableLayout.PreferenceBase' in ui and 'Json.Text(storage,"credential")' in ui
assert 'before_change' in portable
assert 'path_probe::verify' in (r / 'src/v1/forward.rs').read_text()

# Control pipe ACL, peer verification, non-blocking broker exit, and error channel separation
assert '0x0010_0083' in pipe_lib and '0x100003' not in pipe_lib and '0x0010_0003' not in pipe_lib
assert '0x00100083' in policy_cs and '0x00100003' not in session_cs
assert 'PortablePipePolicy.OperatorPipeAccess' in session_cs and 'GetNamedPipeServerProcessId' in session_cs
assert 'PortablePipePolicy.FormatTransportError' in ui and 'PortablePipePolicy.FormatInvalidJsonError' in ui
assert '"--portable-broker" | "--portable-probe" | "--portable-recover"' in entry_bin
assert 'Pipe::portable_detailed' in portable and 'poll_detailed' in portable

# Product naming (interconn-client), Mixed + TUN separation, crash recovery, and English-only shipped assets
assert not (r / 'src/bin/Marko.rs').exists()
assert 'interconn-client.exe' in common and 'interconn-client.exe' in entry
assert 'interconn-client-ui.exe' in entry and 'interconn-client-ui.exe' in portable
assert 'Text="interconn-client"' in ui
assert 'apps must configure a proxy' in ui and 'apps must configure a proxy' in policy_cs
assert 'Allow LAN sharing' in ui and 'Enable TUN System Capture' in ui
assert 'runtime-state.json' in ui and 'runtime-state.json' in portable
assert '"recover" => portable::recover(manifest)' in entry
assert '# interconn-client (Windows x64 Portable)' in doc_md

cjk = re.compile(r'[\u4e00-\u9fff]')
for f in [
    *sorted((r / 'windows-desktop').glob('*.cs')),
    *sorted((r / 'src/bin').glob('*.rs')),
    r / 'src/v1/desktop/portable.rs',
    r / 'src/v1/desktop/native.rs',
    r / 'src/v1/desktop/installer.rs',
    r / 'src/v1/desktop/contract.rs',
    r / 'src/v1/desktop/mod.rs',
    r / 'src/v1/desktop/probe.rs',
    r / 'src/v1/desktop/lifecycle.rs',
    r / 'src/v1/path_probe.rs',
    r / 'src/v1/egress.rs',
    r / 'src/v1/forward.rs',
    r / 'src/v1/diagnostics.rs',
    r / 'capture/topology/model.go',
    r / 'capture/topology/socket_bind.go',
    r.parent / 'docs/windows-desktop.md',
]:
    assert not cjk.search(f.read_text(errors='ignore')), f'Unexpected CJK text in shipped file {f}'

print('Portable static wiring, interconn-client naming, and English-only checks passed (not OS/GUI behavior)')
