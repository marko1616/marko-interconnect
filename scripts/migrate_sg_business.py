"""Replace shared sg-business with country routes on every device, preview-first."""
import copy
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts.migrate_wg0 import MigrationError, _read_source, _decode, _validate, _replace


SG_TARGETS = {'sg', 'country:sg', 'country:sgp', 'country:702'}


def _same_match(left, right):
    fields = ('domain', 'domain_suffix', 'domain_regex', 'ip_cidr')
    return all(set(left.get(key, [])) == set(right.get(key, [])) for key in fields)


def plan_migration(root):
    """Pure, all-or-nothing transform. Never mutate the input or add capabilities."""
    _validate(root)
    candidate = copy.deepcopy(root)
    services = candidate.get('services', {})
    old = services.get('sg-business')
    if old is None:
        return candidate, {'removed_service': False, 'devices': 0, 'added_rules': 0,
                           'converted_routes': 0}
    if old['type'] != 'singapore':
        raise MigrationError('sg_business_type_conflict')
    if any(name != 'sg-business' and service['type'] == 'singapore'
           for name, service in services.items()):
        raise MigrationError('multiple_singapore_services')
    match = old['rules']
    active = any(match.values())
    added, converted = 0, 0
    for device in candidate['devices']:
        names = device['services']
        device['services'] = [name for name in names if name != 'sg-business']
        kinds = {services[name]['type'] for name in device['services']}
        # Include devices that never opted into the old service, as requested.
        existing = device.setdefault('destination_rules', [])
        needs_country = active or any(rule['route'] == 'sg' for rule in
                                     existing + device.get('application_rules', []))
        if needs_country and not {'proxy', 'dns'} <= kinds:
            raise MigrationError('every_device_requires_proxy_and_dns')
        for rule in existing + device.get('application_rules', []):
            if rule['route'] == 'sg':
                rule['route'] = 'country:SGP'
                converted += 1
        if active and not any(rule['route'].lower() in SG_TARGETS and
                              _same_match(rule['match'], match) for rule in existing):
            existing.append({'match': copy.deepcopy(match), 'route': 'country:SGP'})
            added += 1
    del services['sg-business']
    _validate(candidate)
    return candidate, {'removed_service': True, 'devices': len(candidate['devices']),
                       'added_rules': added, 'converted_routes': converted}


def migrate_sg_business(config_path, *, dry_run=True, expected_digest=None):
    path = Path(config_path).expanduser().absolute()
    raw, fingerprint = _read_source(path)
    digest = hashlib.sha256(raw).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        raise MigrationError('source_changed')
    original = _decode(raw)
    candidate, report = plan_migration(original)
    changed = candidate != original
    backup = None
    if changed and not dry_run:
        encoded = (json.dumps(candidate, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode()
        backup = _replace(path, raw, fingerprint, encoded)
    return dict(report, changed=changed, dry_run=dry_run, digest=digest, backup=backup)


def main():
    try:
        print('Move sg-business rules to EVERY device as country:SGP; remove the shared service.')
        print('Existing device rules stay first. Migrated rules precede default DIRECT/WG/mode rules.')
        print('Missing proxy/DNS capability aborts the whole migration. Stop other settings writers.')
        path = input('Settings path [private-config/settings.json]: ').strip() or 'private-config/settings.json'
        preview = migrate_sg_business(path)
        print(json.dumps({key: value for key, value in preview.items() if key not in ('digest', 'backup')}))
        if not preview['changed']:
            print('Already migrated or no sg-business service; no files changed.')
        elif input('Type APPLY to write (otherwise dry-run): ').strip() == 'APPLY':
            result = migrate_sg_business(path, dry_run=False, expected_digest=preview['digest'])
            print('Applied. Exact-byte backup: ' + result['backup'])
        else:
            print('Dry-run only; no files changed.')
    except MigrationError as error:
        print('Migration stopped: ' + str(error))
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print('Migration stopped: invalid settings or filesystem failure')
    except (EOFError, KeyboardInterrupt):
        print('Cancelled.')


if __name__ == '__main__':
    main()
