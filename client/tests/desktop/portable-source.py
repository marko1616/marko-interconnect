"""Static wiring assertions, not Windows runtime acceptance."""
from pathlib import Path
r=Path(__file__).resolve().parents[2]
ui=(r/'windows-desktop/MainForm.cs').read_text()
common=(r/'windows-desktop/Common.cs').read_text()
worker=(r/'windows-desktop/Worker.cs').read_text()
portable=(r/'src/v1/desktop/portable.rs').read_text()
entry=(r/'src/v1/desktop/native.rs').read_text()
assert 'bool serviceMode' in ui and 'services.Checked=true' not in ui
assert '"--service-ui-task "' in worker and '"--ui-task "' in worker
assert 'SCM' not in portable.replace('No SCM','No ') and 'root()' not in portable
assert 'std::env::current_exe()' in portable and 'current_dir' not in portable
assert 'CurrentUser' in (r/'windows-desktop/NativeSystem.cs').read_text()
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
print('Portable static wiring checks passed (not OS/GUI behavior)')

assert 'before_change' in portable
assert 'path_probe::verify' in (r/'src/v1/forward.rs').read_text()
pipe_lib=(r/'windows-selector-pipe/src/lib.rs').read_text()
session_cs=(r/'windows-desktop/PortableSession.cs').read_text()
policy_cs=(r/'windows-desktop/PortablePipePolicy.cs').read_text()
marko_rs=(r/'src/bin/Marko.rs').read_text()
assert '0x0010_0083' in pipe_lib and '0x100003' not in pipe_lib and '0x0010_0003' not in pipe_lib
assert '0x00100083' in policy_cs and '0x00100003' not in session_cs
assert 'PortablePipePolicy.OperatorPipeAccess' in session_cs and 'GetNamedPipeServerProcessId' in session_cs
assert 'PortablePipePolicy.FormatTransportError' in ui and 'PortablePipePolicy.FormatInvalidJsonError' in ui
assert '"--portable-broker" | "--portable-probe"' in marko_rs
assert 'Pipe::portable_detailed' in portable and 'poll_detailed' in portable
