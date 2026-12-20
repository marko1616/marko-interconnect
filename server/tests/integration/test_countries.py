"""Country partition, route contracts, and private migration safety."""
import unittest

from server.contracts import Invalid
from server.countries import country_tag
from server.probes import check_profile
from server.settings import device_settings
from server.tests.fixtures import ROOT
from server.tests.fixtures.config import composed, no_check
from server.tests.fixtures.v2_helpers import (
    compile_effective,
    measured_catalog,
    model_for,
    plan_for,
)


class CountryTests(unittest.TestCase):
    def sample(self):
        settings = device_settings(composed())['phone']
        nodes = [{'type':'socks', 'tag':name, 'server':'127.0.0.1', 'server_port':10000+i}
                 for i,name in enumerate(['HK-1', 'SG-1', '日本-1', '美国-1', 'HK-SG', '未知-1'])]
        return settings, nodes

    def test_partition_and_real_core(self):
        s, chosen = self.sample()
        records = measured_catalog(chosen, s, lambda *_: 1, no_check)[0].document()['nodes']
        self.assertEqual(len(records), len(chosen))
        self.assertEqual(sum(r['country'] == 'ukn' for r in records), 2)
        for fmt in ('alpha2','alpha3','numeric'):
            s['country_selectors']={'format':fmt}
            base = compile_effective(s,chosen)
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
                p=compile_effective(s,chosen)
                check_profile(p)
                routes=[r for r in p['route']['rules'] if r.get('outbound')==country_tag('US',s)]
                # Each pass preserves both OR atoms; no conjunctive shortcut.
                self.assertEqual([(r.get('domain'), r.get('ip_cidr')) for r in routes],
                                 [(['example.org'], None), (None, ['203.0.113.0/24'])] * 2)
                self.assertTrue(any(r.get('process_name')==['curl'] and r.get('outbound')==country_tag('JP',s) for r in p['route']['rules']))
                self.assertTrue(any(d.get('detour')==country_tag('US',s) for d in p['dns']['servers']))
        old=plan_for(model_for(s)).contract; s['destination_rules']=[]
        self.assertNotEqual(old,plan_for(model_for(s)).contract)

    def test_missing_country_fails_closed(self):
        s,chosen=self.sample()
        s['destination_rules']=[{'match':{'domain':['example.org'],'domain_suffix':[],'ip_cidr':[]}, 'route':'country:DE'}]
        with self.assertRaisesRegex(Invalid,'country_unavailable'):
            compile_effective(s,chosen)

    def test_country_from_original_not_renamed_and_no_tag_collision(self):
        s, _ = self.sample()
        s['features'] = ['proxy', 'dns']
        nodes = [{'type':'socks','tag':'source-1','server':'127.0.0.1','server_port':10001},
                 {'type':'socks','tag':'ukn','server':'127.0.0.1','server_port':10002}]
        meta={'source-1': {'original':'日本-001', 'rename_rules':[]}}
        chosen=measured_catalog(nodes,s,lambda *_:1,no_check,metadata=meta)[0]
        self.assertEqual(sum(r['country'] == 'JP' for r in chosen.document()['nodes']),1)
        p=compile_effective(s,chosen)
        tags=[n['tag'] for n in p['outbounds']]
        self.assertEqual(len(tags),len(set(tags)))
        check_profile(p)

    def test_numeric_sg_recognition_and_failed_nodes_excluded(self):
        s, _ = self.sample()
        nodes=[{'type':'socks','tag':name,'server':'127.0.0.1','server_port':10001+i}
               for i,name in enumerate(['SGP', 'HKG', 'JP'])]
        chosen=measured_catalog(nodes,s,lambda n,_: None if n['tag']=='JP' else 1,no_check)[0]
        self.assertEqual({r['country'] for r in chosen.document()['nodes']},{'HK','SG'})

    def test_country_data_explicitly_allowed_in_docker_context(self):
        root = ROOT
        patterns = (root / '.dockerignore').read_text().splitlines()
        self.assertIn('!server/', patterns)
        self.assertIn('!server/data/', patterns)
        self.assertIn('!server/data/countries.json', patterns)
        self.assertTrue((root / 'server/data/countries.json').is_file())
