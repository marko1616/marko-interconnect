"""Project ui responsibilities."""

import os
from enum import Enum
import subprocess
import sys
from server.contracts import Invalid
from .assets import ensure_geoip_foreign, ensure_iced_fonts, ensure_patched_winit, find_sing_box
from .client_build import build_capture, build_clients
from .windows_release import build_windows_release
from .lean_check import check_lean
from .paths import ROOT
from .docker import DEPLOY_ACTIONS, deploy
from .settings import render
from .onboarding import pair, setup
from .migration import migrate_v2
from .messages import explain


# Single-step actions. Guided flows and navigation are composed separately below.
MENU = [
    ("Set up or resume the publisher (recommended)", "setup",
     "Review settings first? Starting Docker requires a separate confirmation."),
    ("Pair a device", "pair", "Use this private terminal for pairing?"),
    ("Run all engineering checks", "verify", "Run the local suites and download missing test assets?"),
    (
        "Preview/migrate private settings to v2",
        "migrate-v2",
        "Preview the v2 migration? No deployment or container changes will be made.",
    ),
    (
        "Create and render new v2 settings only",
        "init",
        "Create v2 settings? Existing files are never overwritten.",
    ),
    (
        "Render private runtime settings",
        "render",
        "Validate the private settings and refresh runtime/? No container is started.",
    ),
    ("Build service image", "build", "Build the pinned image now?"),
    ("Start service", "up", "Start the Compose service now?"),
    ("Stop service", "down", "Stop and remove the Compose service now?"),
    ("Show service logs", "logs", "Show the last 100 log lines?"),
    ("Follow service logs", "logs-follow", "Stream logs until you press Ctrl+C?"),
    ("Show service status", "status", "Show Compose, publication and source status?"),
    (
        "Show last refresh error detail",
        "diagnose",
        "Print the container's recorded tool-failure detail? It can contain node names and endpoints.",
    ),
    ("Download verified build assets (fonts, winit & GeoIP)", "fetch-assets",
     "Download checksum-pinned UI fonts and GeoIP database locally?"),
    ("Build complete Windows x64 package (ZIP)", "windows-release",
     "Build all clients and download checksum-pinned runtime dependencies? No services or drivers are installed."),
    (
        "Build Rust clients only (development)",
        "build-clients",
        "Build client binaries locally? This does not start or deploy any service.",
    ),
    ("Build Windows x64 Wintun capture helper (Go)", "build-capture",
     "Build marko-capture.exe locally? Go may download modules; no driver is installed."),
    ("Check IRM-1 proofs (Lean 4)", "check-lean",
     "Compile the IRM-1 modules and audit proof dependencies in a temporary directory?"),
    ("Exit", None, None),
]


NETWORK_MENU = "Publisher IPv6 (check / enable / disable)"
SECTIONS = {
    "Service status and logs": ("status", "logs", "logs-follow", "diagnose"),
    "Publisher service and settings": ("build", "up", "down", "render", "migrate-v2", "init"),
    "Engineering checks and builds": ("verify", "fetch-assets", "windows-release",
                                     "build-clients", "build-capture", "check-lean"),
}


def prepare_assets(geoip=True):
    from rich.console import Console
    fonts = ensure_iced_fonts(ROOT)
    Console().print(f"UI fonts ready: {fonts}", markup=False)
    winit = ensure_patched_winit(ROOT)
    Console().print(f"Patched winit ready: {winit}", markup=False)
    if geoip:
        if find_sing_box():
            srs = ensure_geoip_foreign(ROOT)
            Console().print(f"GeoIP rule-set ready: {srs}", markup=False)
        else:
            Console().print(
                "Local sing-box not found; skipped server/data/geoip-foreign.srs "
                "(built automatically inside Docker during `cli.py build`).",
                markup=False,
            )


class IPv6Action(str, Enum):
    check = "check"
    enable = "enable"
    disable = "disable"


def ipv6_action(action, console, questionary):
    from .ipv6 import PublisherNetwork, NetworkError

    def say(text):
        console.print(text, markup=False, highlight=False)

    def confirm(prompt):
        return questionary.confirm(prompt, default=False).ask() is True

    try:
        return PublisherNetwork(ROOT, say, confirm).run(action)
    except (KeyboardInterrupt, EOFError):
        say("Interrupted. Check publisher status before retrying.")
    except NetworkError as exc:
        say(str(exc))
    except Invalid as exc:
        say("IPv6 check failed: " + explain(str(exc)))
    except (OSError, ValueError, AttributeError, TypeError, KeyError, IndexError, subprocess.SubprocessError):
        say("Cannot verify local Docker, network or runtime settings. Check permissions and bash start.sh status.")
    return 1


def ipv6_menu(console, questionary):
    actions = {
        "Check IPv6 connectivity": "check",
        "Enable IPv6 dual-stack": "enable",
        "Disable IPv6 dual-stack": "disable",
    }
    while True:
        label = questionary.select("Publisher IPv6", choices=[*actions, "Back"]).ask()
        if label not in actions:
            return
        ipv6_action(actions[label], console, questionary)


def menu():
    try:
        import questionary
        from rich.console import Console
    except ImportError:
        print(
            "Missing CLI dependencies. "
            "Run: bash start.sh"
        )
        return 1
    console = Console()
    while True:
        console.print("[bold]Interconn - local operations[/bold]")
        labels = {action: label for label, action, _ in MENU}
        home = [labels["setup"], labels["pair"], NETWORK_MENU, *SECTIONS, labels[None]]
        label = questionary.select("Select an action", choices=home).ask()
        if not label or label == labels[None]:
            return 0
        if label == NETWORK_MENU:
            ipv6_menu(console, questionary)
            continue
        if label in SECTIONS:
            options = [labels[key] for key in SECTIONS[label]]
            label = questionary.select(label, choices=[*options, "Back"]).ask()
            if not label or label == "Back":
                continue
        _, action, prompt = next(entry for entry in MENU if entry[0] == label)
        if action not in ("status", "logs", "logs-follow"):
            if not questionary.confirm(prompt, default=False).ask():
                continue
        try:
            if action == "migrate-v2":
                migration_wizard(console, questionary)
            elif action in ("setup", "init", "pair", "verify", "render"):
                if execute_action(action):
                    console.print("Operation not completed.", style="yellow")
            elif action == "fetch-assets":
                prepare_assets()
            elif action == "check-lean":
                try:
                    console.print(check_lean(ROOT, os.environ.get("LEAN", "lean"), audit=True),
                                  markup=False)
                except (Invalid, OSError) as exc:
                    console.print(f"Lean check failed: {exc}", markup=False, style="red")
            elif action == "windows-release":
                console.print(build_windows_release(ROOT), markup=False)
            elif action == "build-capture":
                console.print(build_capture(ROOT), markup=False)
            elif action == "build-clients":
                platform = questionary.select(
                    "Target platform",
                    choices=["all", "linux", "windows", "native", "Back"],
                ).ask()
                if not platform or platform == "Back":
                    continue
                if platform == "windows" and os.name == "posix":
                    console.print("Using Zig and Rust 1.85.1; missing toolchain/target and crates may be downloaded.")
                    console.print(build_clients(ROOT, platform))
                    continue
                backend = questionary.select(
                    "Build backend", choices=["cargo", "zig", "cross", "Back"]
                ).ask()
                if not backend or backend == "Back":
                    continue
                install = (
                    backend != "cross"
                    and questionary.confirm(
                        "Run rustup target add before building? No skips rustup only; Cargo may still download crates.",
                        default=True,
                    ).ask()
                )
                console.print(build_clients(ROOT, platform, backend, bool(install)))
            else:
                if deploy(action).returncode:
                    console.print("Not ready. Check messages above.", style="yellow")
        except subprocess.CalledProcessError as exc:
            console.print(f"Command failed (exit {exc.returncode}); see tool output above.")
        except FileExistsError:
            console.print(
                "[yellow]Private settings already exist; left untouched.[/yellow]"
            )
        except Invalid as exc:
            console.print("[red]failed: " + explain(str(exc)) + "[/red]")
        except Exception:
            console.print(
                "[red]failed: operation_failed - check local files, JSON syntax and permissions[/red]"
            )


def migration_wizard(console, questionary, root=ROOT):
    path = root / "private-config/settings.json"
    report = migrate_v2(path)
    console.print({k: v for k, v in report.items() if k != "digest"})
    if not report["changed"]:
        console.print("Already v2; nothing changed.")
        return
    console.print("Target: " + str(path), markup=False)
    console.print(
        "Stop other settings writers. Apply creates a private exact-byte backup and a separate secret file, then replaces settings atomically. No render/start is performed."
    )
    if not questionary.confirm("Apply this preview now?", default=False).ask():
        console.print("Cancelled; no files changed.")
        return
    result = migrate_v2(path, apply=True, expected_digest=report["digest"])
    console.print("Migrated. Backup: " + result["backup"], markup=False)
    console.print(
        "Next: review settings, then Render -> Build -> Start. To roll back, stop writers and restore the exact-byte backup; retained secret files are not deleted."
    )


def execute_action(action):
    try:
        if action == "menu":
            return menu()
        if action in ("init", "setup", "pair"):
            import questionary
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise Invalid("Use an interactive terminal for setup and pairing.")
            if action == "pair":
                pair(ROOT, questionary)
            else:
                setup(ROOT, questionary, start=action == "setup")
        elif action == "verify":
            from .verify import verify
            return verify(ROOT)
        elif action == "render":
            print(render())
        else:
            return deploy(action).returncode
    except Invalid as exc:
        print("failed: " + explain(str(exc)), file=sys.stderr)
        return 1
    except FileExistsError:
        print("Private settings exist; left untouched. Run bash start.sh setup to resume.", file=sys.stderr)
        return 1
    except Exception:
        print(
            "failed: operation_failed - check local files, tools and permissions",
            file=sys.stderr,
        )
        return 1
    return 0


def main():
    os.umask(0o077)
    try:
        import typer
        from rich.console import Console
    except ImportError:
        print(
            "CLI dependencies are missing; run bash start.sh.",
            file=sys.stderr,
        )
        return 1
    app = typer.Typer(
        help="Interconn service and Rust client builds.",
        no_args_is_help=False,
        invoke_without_command=True,
    )

    @app.callback()
    def entry(ctx: typer.Context):
        if ctx.invoked_subcommand is None:
            raise typer.Exit(menu())

    def command_for(action):
        def command():
            raise typer.Exit(execute_action(action))

        return command

    for action in ("setup", "init", "pair", "verify", "render", "menu", *DEPLOY_ACTIONS):
        app.command(name=action)(command_for(action))

    @app.command("ipv6")
    def ipv6(action: IPv6Action = typer.Argument(IPv6Action.check)):
        """Check publisher IPv6 (default), enable dual-stack or disable it."""
        import questionary

        raise typer.Exit(ipv6_action(action.value, Console(), questionary))

    @app.command("migrate-v2")
    def migrate():
        """Preview counts, explicitly confirm, then migrate without deploying."""
        import questionary

        try:
            migration_wizard(Console(), questionary)
        except Invalid as exc:
            Console(stderr=True).print("Migration stopped: " + str(exc), markup=False)
            raise typer.Exit(1)
        except (OSError, ValueError, KeyError, TypeError):
            Console(stderr=True).print(
                "Migration stopped: filesystem or encoding error. Retain any backup/secret recovery files; inspect settings before retrying."
            )
            raise typer.Exit(1)

    @app.command("fetch-assets")
    def fetch_assets(
        geoip: bool = typer.Option(True, "--geoip/--no-geoip"),
    ):
        """Download UI fonts, prepare patched winit and (when sing-box is available) build geoip-foreign.srs."""
        try:
            prepare_assets(geoip)
        except (Invalid, OSError, subprocess.CalledProcessError) as exc:
            Console(stderr=True).print(f"Asset fetch failed: {exc}", markup=False)
            raise typer.Exit(1)

    @app.command("check-lean")
    def proofs(
        lean: str = typer.Option("lean", "--lean", envvar="LEAN", help="Lean 4 executable."),
        audit: bool = typer.Option(False, "--audit", help="Check public theorem axiom dependencies."),
    ):
        """Compile IRM-1 in isolation, treating warnings as errors."""
        try:
            print(check_lean(ROOT, lean, audit))
        except (Invalid, OSError, subprocess.CalledProcessError) as exc:
            print(f"Lean check failed: {exc}", file=sys.stderr)
            raise typer.Exit(1)

    @app.command("windows-release")
    def windows_release():
        """Build the complete portable Windows x64 package."""
        try:
            Console().print(build_windows_release(ROOT), markup=False)
        except (Invalid, OSError, subprocess.CalledProcessError) as exc:
            Console(stderr=True).print(f"Packaging failed: {exc}", markup=False)
            raise typer.Exit(1)

    @app.command("build-capture")
    def capture():
        """Build the Windows x64 Wintun helper with Go."""
        try:
            Console().print(build_capture(ROOT), markup=False)
        except (Invalid, OSError, subprocess.CalledProcessError) as exc:
            Console(stderr=True).print(f"Build failed: {exc}", markup=False)
            raise typer.Exit(1)

    @app.command("build-clients")
    def clients(
        platform: str = typer.Option("all", "--platform"),
        backend: str = typer.Option("auto", "--backend"),
        install_targets: bool = typer.Option(False, "--install-targets"),
    ):
        """Build Linux/Windows/native clients without private service settings."""
        try:
            Console().print(build_clients(ROOT, platform, backend, install_targets))
        except Invalid as exc:
            Console(stderr=True).print("Build failed: " + str(exc), markup=False)
            raise typer.Exit(1)
        except (OSError, subprocess.CalledProcessError):
            Console(stderr=True).print(
                "Build failed: inspect Cargo/linker output; no artifact was published."
            )
            raise typer.Exit(1)

    app()
    return 0
