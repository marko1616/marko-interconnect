"""Local onboarding. No network access or secret output while editing settings."""

import copy
import os
import secrets
import sys
import uuid
from urllib.parse import urlencode, urlsplit

from server.configuration import normalize, resolve
from server.contracts import Invalid
from server.migration import migrate_document
from server.settings import decode, load_model, read_private
from server.storage import atomic_write, encode
from server.validation import validate_public_base_url
from .migration import exclusive_private
from .settings import private_dir, render


def new_settings(root, base, subscription):
    # Use the existing migration/validation boundary, not a second set of defaults.
    base = validate_public_base_url(base)
    if urlsplit(base).path.endswith("/v1"):
        raise Invalid("Use the server base URL, without the /v1 API suffix.")
    try:
        source = urlsplit(subscription)
        if (
            source.scheme != "https"
            or not source.hostname
            or source.username is not None
            or source.fragment
            or any(c.isspace() for c in subscription)
        ):
            raise ValueError
        _ = source.port
    except ValueError:
        raise Invalid("Enter the complete HTTPS subscription URL.") from None
    template = decode(
        (root / "server/templates/private-config/settings.json").read_bytes()
    )
    template["public_base_url"] = base
    template["shared"]["subscriptions"][0]["url"] = subscription
    desktop = copy.deepcopy(template["devices"][0])
    desktop["id"] = "windows"
    template["devices"].append(desktop)
    for d in template["devices"]:
        d["api_key"] = secrets.token_urlsafe(32)
    config, keys = migrate_document(template)
    config["devices"]["windows"]["platform"] = "windows"
    config["secrets_file"] = "secrets-" + uuid.uuid4().hex + ".json"
    normalize(config, keys)
    return config, keys


def install(root, config, keys):
    private = root / "private-config"
    private_dir(private)
    target = private / "settings.json"
    if target.exists() or target.is_symlink():
        raise FileExistsError
    # Publish the complete pair, never overwrite a concurrent writer's settings.
    exclusive_private(private / config["secrets_file"], encode(keys))
    staged = private / ("setup-" + uuid.uuid4().hex + ".tmp")
    exclusive_private(staged, encode(config))
    try:
        load_model(staged)
        os.link(staged, target)
    finally:
        staged.unlink()
    return target


def link(model, device):
    doc = model.document()
    base = doc["server"].get("public_base_url")
    if not base:
        raise Invalid(
            "This configuration has no public_base_url. Set the HTTPS origin first."
        )
    token = resolve(doc["devices"][device]["api_key"], model.credentials())
    return "interconn://connect?" + urlencode({"url": base.rstrip("/"), "token": token})


def pair(root, ask):
    if not sys.stdout.isatty():
        raise Invalid("Pair only in a private interactive terminal, not a log or pipe.")
    if not (root / "runtime/settings.json").is_file():
        raise Invalid("No rendered settings yet. Run bash start.sh setup first.")
    model = load_model(root / "runtime/settings.json")
    doc = model.document()
    devices = list(doc["devices"])
    device = ask.select(
        "Pair which device?", choices=sorted(devices, key=lambda d: d != "windows")
    ).ask()
    if (
        device
        and ask.confirm(
            "Show a reusable device secret here? Keep it out of logs and chat.",
            default=False,
        ).ask()
    ):
        url = link(model, device)
        if device == "phone":
            url = (
                doc["server"]["public_base_url"].rstrip("/")
                + "/api/config?"
                + urlencode(
                    {
                        "key": resolve(
                            doc["devices"][device]["api_key"], model.credentials()
                        )
                    }
                )
            )
            print("Copy the next line into SFA as a remote profile:")
        else:
            print(
                "Paste the next line into Interconn. Leave the separate token field blank:"
            )
        print(url)


def setup(root, ask, *, start=False):
    private = root / "private-config"
    target = private / "settings.json"
    draft = private / ".setup-draft"
    if target.exists() or target.is_symlink():
        load_model(target)
        if not start:
            raise FileExistsError
        print(
            "Using existing settings unchanged. If the service is already running, "
            "you may keep it and run bash start.sh pair instead."
        )
        if (root / "runtime/settings.json").is_file() and ask.confirm(
            "Check current publisher status first?", default=False
        ).ask():
            from .docker import deploy

            if (
                deploy("status", root).returncode == 0
                and ask.confirm("Keep the running service and go to pairing?").ask()
            ):
                pair(root, ask)
                return
    else:
        if private.is_symlink():
            raise Invalid("directory_ownership")
        saved = {}
        resume = draft.exists() and ask.confirm("Resume the private draft?").ask()
        if resume:
            saved = decode(read_private(draft))
        fields = [
            ("base", "Public HTTPS URL (or domain)"),
            ("feed", "HTTPS subscription URL"),
        ]
        print("Type :back, :save or :quit in either field. The subscription is hidden.")
        index = 0
        while True:
            name, title = fields[index]
            if name in saved:
                title += " (Enter keeps saved value)"
            answer = (ask.password if name == "feed" else ask.text)(title).ask()
            if answer is None or answer == ":quit":
                return
            if answer == ":save":
                private_dir(private)
                atomic_write(draft, encode(saved))
                print("Saved privately. Run setup again to resume.")
                return
            if answer == ":back":
                if not index:
                    return
                index -= 1
                continue
            value = answer.strip() or saved.get(name, "")
            if name == "base" and value and "://" not in value:
                value = "https://" + value
            try:
                if index == 0:
                    value = validate_public_base_url(value)
                    if urlsplit(value).path.endswith("/v1"):
                        raise Invalid("base")
                    saved[name] = value
                    index += 1
                    continue
                saved[name] = value
                config, keys = new_settings(root, saved["base"], value)
            except (Invalid, ValueError):
                print(
                    "Check the HTTPS base (no /v1 suffix, query or credentials)."
                    if index == 0
                    else "Check the subscription URL. It must be a complete HTTPS URL."
                )
                continue
            print(
                f"Create v2 settings for {saved['base']} in private-config/ with separate "
                "Windows and phone keys."
            )
            if not start:
                print("Render runtime/ and update local UID/GID in .env.")
            if not ask.confirm("Write these files now?", default=False).ask():
                return
            install(root, config, keys)
            if resume and draft.is_file() and not draft.is_symlink():
                draft.unlink()
            break
    if start:
        if not ask.confirm(
            "Render current settings, build the image and start/update this Compose service?",
            default=False,
        ).ask():
            print("Service unchanged. Run setup to continue.")
            return
    render(root)
    if not start:
        print("Ready. Run bash start.sh setup to build and start.")
        return
    from .docker import deploy

    for action in ("build", "up", "status"):
        if deploy(action, root, wait=90 if action == "status" else 0).returncode:
            raise Invalid(
                f"{action} not complete. Check the message above; retry with setup or status."
            )
    if ask.confirm("Pair a device now?", default=False).ask():
        pair(root, ask)
