"""Country partition, route contracts, and private migration safety."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from server.countries import ROWS, classify, country_tag
from server.contracts import Invalid
from server.settings import device_settings
from server.tests.reference.selection import select
from server.tests.reference.profiles import build_profile, client_variant, client_contract
from server.probes import check_profile
from server.tests.test_composition import composed
from server.tests.test_service import no_check
from scripts.migrate_countries import migrate_countries
from scripts.migrate_wg0 import MigrationError


class CountryTests(unittest.TestCase):
    def test_complete_code_table(self):
        self.assertEqual(len(ROWS), 249)
        for row in ROWS:
            for key in ('alpha_2', 'alpha_3'):
                self.assertEqual(classify(row[key] + '-node'), row['alpha_2'])
            self.assertEqual(classify('ISO:' + row['numeric']), row['alpha_2'])
            for fmt, key in [('alpha2', 'alpha_2'), ('alpha3', 'alpha_3'), ('numeric', 'numeric')]:
                self.assertEqual(country_tag(row['alpha_2'], {'country_selectors': {'format': fmt}}), 'country-' + row[key])

    def test_names_and_ambiguity(self):
        examples = {'日本-AWS-004':'JP', 'hk-own-hy2':'HK', '英国-普通':'GB', '印尼-棉兰':'ID',
            '台湾-普通':'TW', '法属圭亚那-普通':'GF', '法属留尼汪-普通':'RE', '刚果（布）':'CG',
            '赤道几内亚':'GQ', '几内亚比绍':'GW', '澳大利亚-悉尼':'AU', '波黑共和国':'BA',
            '美国-日本':'ukn', 'HK-SG':'ukn', '科索沃':'ukn', 'XKX':'ukn', '剩余流量: 3.7 TB':'ukn',
            '套餐到期:长期有效':'ukn', 'login AWS 004':'ukn', '🇯🇵 Japan':'JP', '🇺🇸 日本':'ukn'}
        for name, expected in examples.items():
            self.assertEqual(classify(name), expected, name)

    def sample(self):
        settings = device_settings(composed())['phone']
        nodes = [{'type':'socks', 'tag':name, 'server':'127.0.0.1', 'server_port':10000+i}
                 for i,name in enumerate(['HK-1', 'SG-1', '日本-1', '美国-1', 'HK-SG', '未知-1'])]
        chosen = select(nodes, settings, lambda *_: 1, no_check)[0]
        return settings, chosen

    def test_partition_and_real_core(self):
        s, chosen = self.sample()
        self.assertEqual(sum(map(len, chosen['countries'].values())), len(chosen['all']))
        self.assertEqual(len(chosen['countries']['ukn']), 2)
        for fmt in ('alpha2','alpha3','numeric'):
            s['country_selectors']={'format':fmt}
            base = build_profile(s,chosen)
            check_profile(base)
            self.assertIn(country_tag('JP',s), next(n for n in base['outbounds'] if n['tag']=='proxy')['outbounds'])

    def test_fixed_destinations_and_app_all_modes(self):
        s,chosen=self.sample()
        s.update(platform='linux', application_rules=[{'id':'browser','process_name':['curl'],
                 'route':'country:JP','force_proxy_chain':False}],
                 destination_rules=[{'match':{'domain':['example.org'], 'domain_suffix':[],
                    'ip_cidr':['203.0.113.0/24']}, 'route':'country:USA'}])
        for fmt in ('alpha2','alpha3','numeric'):
            s['country_selectors']={'format':fmt}
            for mode in ('global','blacklist','whitelist'):
                s['mode']=mode
                p=client_variant(build_profile(s,chosen),s,foreign_url='https://example.invalid/rule.srs')
                check_profile(p)
                routes=[r for r in p['route']['rules'] if r.get('outbound')==country_tag('US',s)]
                self.assertEqual(len(routes),2)
                self.assertTrue(any(r.get('process_name')==['curl'] and r.get('outbound')==country_tag('JP',s) for r in p['route']['rules']))
                self.assertTrue(any(d.get('detour')==country_tag('US',s) for d in p['dns']['servers']))
        old=client_contract(s); s['destination_rules']=[]
        self.assertNotEqual(old,client_contract(s))

    def test_missing_country_fails_closed(self):
        s,chosen=self.sample()
        s['destination_rules']=[{'match':{'domain':['example.org'],'domain_suffix':[],'ip_cidr':[]}, 'route':'country:DE'}]
        with self.assertRaisesRegex(Invalid,'policy_target_unavailable'):
            client_variant(build_profile(s,chosen),s)

    def test_bad_config(self):
        for value in ({'format':'bad'}, None, {'format':'alpha2','extra':1}):
            root=composed();root['shared']['country_selectors']=value
            with self.assertRaises(Invalid): device_settings(root)
        for target in ('country:XK','country:XKX','country:ZZ','country:999'):
            root=composed();root['devices'][0]['destination_rules']=[{'match':{'domain':['example.org'],'domain_suffix':[],'ip_cidr':[]},'route':target}]
            with self.assertRaises(Invalid): device_settings(root)

    def test_migration(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'settings.json'; before=composed()
            before['shared'].pop('country_selectors', None)
            for device in before['devices']: device.pop('destination_rules', None)
            raw=json.dumps(before).encode();path.write_bytes(raw);path.chmod(0o600)
            preview=migrate_countries(path); self.assertEqual(path.read_bytes(),raw)
            with self.assertRaisesRegex(MigrationError,'source_changed'):
                migrate_countries(path,dry_run=False,expected_digest='wrong')
            result=migrate_countries(path,dry_run=False,expected_digest=preview['digest'])
            self.assertEqual(Path(result['backup']).read_bytes(),raw)
            after=json.loads(path.read_bytes());after['shared'].pop('country_selectors')
            for d in after['devices']: d.pop('destination_rules')
            self.assertEqual(after,before)
            self.assertFalse(migrate_countries(path,dry_run=False)['changed'])
            self.assertEqual(path.stat().st_mode & 0o777,0o600)

    def test_country_from_original_not_renamed_and_no_tag_collision(self):
        s, _ = self.sample()
        s['features'] = ['proxy', 'dns']
        nodes = [{'type':'socks','tag':'source-1','server':'127.0.0.1','server_port':10001},
                 {'type':'socks','tag':'ukn','server':'127.0.0.1','server_port':10002}]
        meta={'source-1': {'original':'日本-001', 'rename_rules':[]}}
        chosen=select(nodes,s,lambda *_:1,no_check,metadata=meta)[0]
        self.assertEqual(len(chosen['countries']['JP']),1)
        p=build_profile(s,chosen)
        tags=[n['tag'] for n in p['outbounds']]
        self.assertEqual(len(tags),len(set(tags)))
        check_profile(p)

    def test_numeric_sg_recognition_and_failed_nodes_excluded(self):
        s, _ = self.sample()
        nodes=[{'type':'socks','tag':name,'server':'127.0.0.1','server_port':10001+i}
               for i,name in enumerate(['SGP', 'HKG', 'JP'])]
        chosen=select(nodes,s,lambda n,_: None if n['tag'].startswith('other') else 1,no_check)[0]
        self.assertEqual(set(chosen['countries']),{'HK','SG'})

    def test_country_data_explicitly_allowed_in_docker_context(self):
        root = Path(__file__).resolve().parents[2]
        patterns = (root / '.dockerignore').read_text().splitlines()
        self.assertIn('!server/', patterns)
        self.assertIn('!server/data/', patterns)
        self.assertIn('!server/data/countries.json', patterns)
        self.assertTrue((root / 'server/data/countries.json').is_file())
