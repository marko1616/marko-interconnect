"""Regression gates for package ownership, entrypoints, and contract separation."""
import ast
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ArchitectureTests(unittest.TestCase):
    def test_server_entrypoint_propagates_exit_status(self):
        code = ('import runpy; import server.runtime; '
                'server.runtime.main = lambda: 7; '
                'runpy.run_module("server", run_name="__main__")')
        result = subprocess.run([sys.executable, '-c', code], cwd=ROOT, capture_output=True)
        self.assertEqual(result.returncode, 7, result.stderr.decode())

    def test_server_has_acyclic_explicit_module_dependencies(self):
        graph = {}
        for path in (ROOT / 'server').rglob('*.py'):
            if 'tests' in path.parts:
                continue
            module = '.'.join(path.relative_to(ROOT).with_suffix('').parts)
            package = module.split('.')[:-1]
            graph[module] = set()
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Import):
                    graph[module].update(alias.name for alias in node.names)
                if isinstance(node, ast.ImportFrom):
                    self.assertFalse(any(n.name == '*' for n in node.names), str(path))
                    if node.level:
                        base = package[:len(package) - node.level + 1]
                        target = '.'.join(base + ([node.module] if node.module else []))
                    else:
                        target = node.module or ''
                    graph[module].add(target)
                    graph[module].update(target + '.' + n.name for n in node.names)
            for target in graph[module]:
                self.assertFalse(target == 'tests' or target.startswith(('tests.', 'server.tests.', 'management.tests.'))
                                 or target in ('server.tests', 'management.tests'), (module, target))
        def visit(module, stack):
            self.assertNotIn(module, stack, ' -> '.join(stack + [module]))
            for target in graph.get(module, ()):
                visit(target, stack + [module])
        for module in graph:
            visit(module, [])

    def test_rust_constraints_and_implementations_are_separate(self):
        contracts = ROOT / 'client/src/contracts'
        for path in contracts.glob('*.rs'):
            code = re.sub(r'//[^\n]*', '', path.read_text())
            self.assertNotRegex(code, r'\bimpl\b', str(path))
            # Contract methods must end in ';', never have a default body.
            for match in re.finditer(r'\bfn\s+[^;{]+([;{])', code):
                self.assertEqual(match.group(1), ';', str(path))
        for path in (ROOT / 'client/src/implementation').glob('*.rs'):
            code = re.sub(r'//[^\n]*', '', path.read_text())
            self.assertNotRegex(code, r'\btrait\s+\w+', str(path))

    def test_assets_and_launchers_follow_component_layout(self):
        self.assertFalse((ROOT / 'service.py').exists())
        self.assertFalse((ROOT / 'application_policy.py').exists())
        self.assertTrue((ROOT / 'server/geoip_build.py').is_file())
        self.assertTrue((ROOT / 'server/templates/private-config/settings.json').is_file())
        dockerfile = (ROOT / 'Dockerfile').read_text()
        self.assertIn('COPY server/ /app/server/', dockerfile)
        self.assertIn('server.geoip_build', dockerfile)
        self.assertIn('[CMD, python3, -m, server, health]', (ROOT / 'compose.yml').read_text())
