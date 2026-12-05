"""IPython-friendly, preview-first country-selector migration; no deployment."""
import copy
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts.migrate_wg0 import MigrationError, _read_source, _decode, _validate, _replace


def migrate_countries(config_path, *, dry_run=True, expected_digest=None):
    path = Path(config_path).expanduser().absolute()
    raw, fingerprint = _read_source(path)
    digest = hashlib.sha256(raw).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        raise MigrationError('source_changed')
    candidate = _decode(raw)
    before = copy.deepcopy(candidate)
    candidate['shared'].setdefault('country_selectors', {'format': 'alpha3'})
    for device in candidate['devices']:
        device.setdefault('destination_rules', [])
    _validate(candidate)
    changed = candidate != before
    backup = None
    if changed and not dry_run:
        encoded = (json.dumps(candidate, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode()
        backup = _replace(path, raw, fingerprint, encoded)
    return {'changed': changed, 'dry_run': dry_run, 'backup': backup, 'digest': digest}


def main():
    try:
        print('Country selectors: add Alpha3 defaults and empty destination rules only.')
        print('Existing routes, keys, devices and subscriptions are preserved. Stop other writers.')
        path = input('Settings path [private-config/settings.json]: ').strip() or 'private-config/settings.json'
        preview = migrate_countries(path)
        print('Changes needed: ' + str(preview['changed']))
        if preview['changed'] and input('Type APPLY to write (otherwise dry-run): ').strip() == 'APPLY':
            result = migrate_countries(path, dry_run=False, expected_digest=preview['digest'])
            print('Applied. Exact-byte backup: ' + result['backup'])
    except MigrationError as error:
        print('Migration stopped: ' + str(error))
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print('Migration stopped: invalid settings or filesystem failure')
    except (EOFError, KeyboardInterrupt):
        print('Cancelled.')


if __name__ == '__main__':
    main()
