"""All-device conversion, preservation and fail-closed migration contracts."""
import copy
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import migrate_sg_business as migration
from server.settings import device_settings
from server.tests.reference.profiles import build_profile, client_variant
from server.probes import check_profile
from server.tests.reference.selection import select
from server.contracts import Invalid
from server.tests.test_composition import composed
from server.tests.test_service import nodes, no_check


class SgBusinessMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'settings.json'
        self.root = composed()
        second = copy.deepcopy(self.root['devices'][0])
        second.update(id='second', api_key='second_' + 'y' * 40)
        second['services'].remove('sg-business')
        self.root['devices'].append(second)
        self.saved_rule = {'match': {'domain':['keep.example.org'], 'domain_suffix':[], 'ip_cidr':[]},
                           'route':'direct'}
        for d in self.root['devices']:
            d['destination_rules'] = [copy.deepcopy(self.saved_rule)]
        self.save()

    def save(self):
        self.raw = (json.dumps(self.root, indent=3) + '\n\n').encode()
        self.path.write_bytes(self.raw)
        self.path.chmod(0o600)

    def test_plan_all_devices_and_preserve_other_fields(self):
        before = copy.deepcopy(self.root)
        after, report = migration.plan_migration(self.root)
        self.assertEqual(self.root, before)
        self.assertEqual(report['devices'],2)
        self.assertEqual(report['added_rules'],2)
        self.assertNotIn('sg-business',after['services'])
        expected=copy.deepcopy(before)
        del expected['services']['sg-business']
        for d in expected['devices']:
            d['services']=[n for n in d['services'] if n!='sg-business']
            d['destination_rules'].append({'match':copy.deepcopy(before['services']['sg-business']['rules']),
                                           'route':'country:SGP'})
        self.assertEqual(after,expected)
        self.assertTrue(all('singapore' not in s['features'] for s in device_settings(after).values()))

    def test_preview_apply_repeat_backup_and_no_secrets(self):
        report=migration.migrate_sg_business(self.path)
        self.assertEqual(self.path.read_bytes(),self.raw)
        self.assertNotIn(self.root['devices'][0]['api_key'],json.dumps(report))
        written=migration.migrate_sg_business(self.path,dry_run=False,expected_digest=report['digest'])
        self.assertEqual(Path(written['backup']).read_bytes(),self.raw)
        self.assertEqual(Path(written['backup']).stat().st_mode & 0o777,0o600)
        first=self.path.read_bytes()
        self.assertFalse(migration.migrate_sg_business(self.path,dry_run=False)['changed'])
        self.assertEqual(self.path.read_bytes(),first)
        self.assertEqual(len(list(self.path.parent.glob('*.bak-*'))),1)
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)

    def test_missing_capability_aborts_every_device(self):
        for missing in ('normal','resolver'):
            root=copy.deepcopy(self.root)
            root['devices'][1]['services'].remove(missing)
            # A direct destination rule itself requires DNS, so remove it for this fixture.
            root['devices'][1]['destination_rules']=[]
            self.root=root;self.save()
            with self.assertRaisesRegex(migration.MigrationError,'every_device_requires_proxy_and_dns'):
                migration.migrate_sg_business(self.path,dry_run=False)
            self.assertEqual(self.path.read_bytes(),self.raw)
            self.assertEqual(list(self.path.parent.glob('*.bak-*')),[])
            self.root=composed();second=copy.deepcopy(self.root['devices'][0]);second.update(id='second',api_key='second_'+'y'*40)
            self.root['devices'].append(second)

    def test_existing_sg_references_retargeted(self):
        self.root['devices']=self.root['devices'][:1]
        d=self.root['devices'][0]
        d.update(platform='linux',application_rules=[{'id':'curl','process_name':['curl'],
                            'route':'sg','force_proxy_chain':False}])
        d['destination_rules'][0]['route']='sg'
        after,report=migration.plan_migration(self.root)
        self.assertEqual(report['converted_routes'],2)
        self.assertEqual(after['devices'][0]['application_rules'][0]['route'],'country:SGP')
        self.assertEqual(after['devices'][0]['destination_rules'][0]['route'],'country:SGP')

    def test_same_rule_deduplicated_across_code_formats_and_order(self):
        for target in ('country:SG','country:SGP','country:702'):
            root=copy.deepcopy(self.root)
            match=copy.deepcopy(root['services']['sg-business']['rules'])
            match['domain_regex']=[]
            match['ip_cidr'].reverse()
            for d in root['devices']:
                d['destination_rules'].append({'match':copy.deepcopy(match),'route':target})
            after,report=migration.plan_migration(root)
            self.assertEqual(report['added_rules'],0)
            self.assertTrue(all(len(d['destination_rules'])==2 for d in after['devices']))

    def test_no_source_is_noop(self):
        after,_=migration.plan_migration(self.root)
        again,report=migration.plan_migration(after)
        self.assertEqual(after,again)
        self.assertFalse(report['removed_service'])

    def test_empty_source_removes_service_without_empty_route(self):
        self.root['services']['sg-business']['rules']={'domain':[],'domain_suffix':[],'ip_cidr':[]}
        after,report=migration.plan_migration(self.root)
        self.assertEqual(report['added_rules'],0)
        self.assertTrue(all(len(d['destination_rules'])==1 for d in after['devices']))

    def test_wrong_type_and_multiple_sg_definitions_rejected(self):
        root=copy.deepcopy(self.root);root['services']['sg-business']={'type':'direct','rules':self.saved_rule['match']}
        for d in root['devices']: d['services']=[n for n in d['services'] if n!='sg-business']
        with self.assertRaisesRegex(migration.MigrationError,'sg_business_type_conflict'):
            migration.plan_migration(root)
        root=copy.deepcopy(self.root);root['services']['custom-sg']=copy.deepcopy(root['services']['sg-business'])
        with self.assertRaisesRegex(migration.MigrationError,'multiple_singapore_services'):
            migration.plan_migration(root)

    def test_digest_mismatch_and_symlink_rejected(self):
        with self.assertRaisesRegex(migration.MigrationError,'source_changed'):
            migration.migrate_sg_business(self.path,dry_run=False,expected_digest='wrong')
        link=self.path.parent/'link.json';link.symlink_to(self.path)
        with self.assertRaisesRegex(migration.MigrationError,'symlink_not_allowed'):
            migration.migrate_sg_business(link,dry_run=False)
        self.assertEqual(self.path.read_bytes(),self.raw)

    def test_source_change_before_replace_rejected(self):
        altered=self.raw+b'\n'
        from scripts import migrate_wg0
        original=migrate_wg0._assert_unchanged
        def race(*args):
            self.path.write_bytes(altered)
            return original(*args)
        with patch.object(migrate_wg0,'_assert_unchanged',side_effect=race):
            with self.assertRaisesRegex(migration.MigrationError,'source_changed'):
                migration.migrate_sg_business(self.path,dry_run=False)
        self.assertEqual(self.path.read_bytes(),altered)
        self.assertEqual(list(self.path.parent.glob('*.bak-*')),[])

    def test_all_devices_modes_formats_pass_real_core_and_missing_sg_fails(self):
        after,_=migration.plan_migration(self.root)
        for fmt in ('alpha2','alpha3','numeric'):
            after['shared']['country_selectors']={'format':fmt}
            for settings in device_settings(after).values():
                chosen=select(nodes(),settings,lambda *_:1,no_check)[0]
                for mode in ('global','blacklist','whitelist'):
                    settings['mode']=mode
                    profile=client_variant(build_profile(settings,chosen),settings,
                                           foreign_url='https://example.invalid/rules.srs')
                    check_profile(profile)
                    self.assertFalse(any(n['tag']=='sg' for n in profile['outbounds']))
                missing=select([n for n in nodes() if n['tag'].startswith('HK')],settings,lambda *_:1,no_check)[0]
                with self.assertRaisesRegex(Invalid,'policy_target_unavailable'):
                    client_variant(build_profile(settings,missing),settings,
                                   foreign_url='https://example.invalid/rules.srs')

    def test_template_no_longer_exposes_sg_business(self):
        root=Path(__file__).resolve().parents[2]
        template=json.loads((root/'server/templates/private-config/settings.json').read_bytes())
        self.assertNotIn('sg-business',template['services'])
        self.assertTrue(all('sg-business' not in d['services'] for d in template['devices']))

    def test_console_preview_and_apply(self):
        for answers in ([str(self.path),''],[str(self.path),'APPLY'],[str(self.path)]):
            out=io.StringIO()
            with patch('builtins.input',side_effect=answers),redirect_stdout(out):migration.main()
            self.assertNotIn('Migration stopped',out.getvalue())
            self.assertNotIn(self.root['devices'][0]['api_key'],out.getvalue())
        self.assertNotIn('sg-business',json.loads(self.path.read_bytes())['services'])
