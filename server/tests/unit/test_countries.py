"""Country code lookup and configuration validation."""

import unittest

from server.contracts import Invalid
from server.countries import ROWS, classify, country_tag
from server.settings import device_settings
from server.tests.fixtures.config import composed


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

    def test_bad_config(self):
        for value in ({'format':'bad'}, None, {'format':'alpha2','extra':1}):
            root=composed();root['shared']['country_selectors']=value
            with self.assertRaises(Invalid): device_settings(root)
        for target in ('country:XK','country:XKX','country:ZZ','country:999'):
            root=composed();root['devices'][0]['destination_rules']=[{'match':{'domain':['example.org'],'domain_suffix':[],'ip_cidr':[]},'route':target}]
            with self.assertRaises(Invalid): device_settings(root)
