#!/usr/bin/env python3
"""Test release preparation equivalence and certification selection."""
from support import SCRIPTS

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from release_test_inputs import fingerprint, candidates



class InputsTests(unittest.TestCase):
    def setUp(self):
        # Each fixture selects its own event and scope. In particular, an
        # ambient scheduled event must not turn a local assertion into an API call.
        environment = patch.dict(os.environ, {
            'GITHUB_EVENT_PATH': '', 'SYQ_TEST_CHANGED_PATHS_FILE': '',
            'SYQ_CI_SCOPE_COMMIT': '', 'SYQ_CI_DOCUMENTATION_ONLY': '',
        })
        environment.start()
        self.addCleanup(environment.stop)
        self.original = Path.cwd()
        self.temp = tempfile.TemporaryDirectory(prefix='syq-release-inputs.')
        self.root = Path(self.temp.name)
        os.chdir(self.root)
        self.git('init', '-q', '-b', 'master')
        self.git('config', 'user.name', 'Test')
        self.git('config', 'user.email', 'test@example.com')
        self.git('config', 'commit.gpgsign', 'false')
        Path('Cargo.toml').write_text('[package]\nname = "syq"\nversion = "0.6.0"\n[dependencies]\nexample = "1.0"\n')
        Path('Cargo.lock').write_text('version = 4\n[[package]]\nname = "example"\nversion = "1.0.0"\n[[package]]\nname = "syq"\nversion = "0.6.0"\ndependencies = ["example"]\n')
        Path('source.rs').write_text('fn main() {}\n')
        self.base = self.commit()

    def tearDown(self):
        os.chdir(self.original)
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.check_output(['git', *args], text=True).strip()

    def commit(self):
        self.git('add', '.')
        self.git('commit', '-qm', 'fixture')
        return self.git('rev-parse', 'HEAD')

    def prepare(self):
        for name in ['Cargo.toml', 'Cargo.lock']:
            p = Path(name)
            p.write_text(p.read_text().replace('0.6.0', '0.7.0'))
        Path('CHANGELOG.md').write_text('New release\n')
        return self.commit()

    def test_version_and_prose_reuse(self):
        head = self.prepare()
        self.assertEqual(fingerprint(self.base), fingerprint(head))
        self.assertEqual(list(candidates(head)), [head, self.base])

    def test_agent_skill_guidance_is_prose(self):
        for name in ['.claude/skills/example/SKILL.md', '.agents/skills/example/SKILL.md']:
            with self.subTest(name=name):
                self.git('reset', '--hard', self.base)
                p = Path(name)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('Guidance\n')
                self.assertEqual(fingerprint(self.base), fingerprint(self.commit()))
        self.git('reset', '--hard', self.base)
        p = Path('.agents/skills/example/agents/openai.yaml')
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('policy: {}\n')
        self.assertNotEqual(fingerprint(self.base), fingerprint(self.commit()))

    def test_dependency_and_other_manifest_changes_require_tests(self):
        for name, before, after in [('Cargo.toml', 'example = "1.0"', 'example = "2.0"'),
                                    ('Cargo.lock', 'version = "1.0.0"', 'version = "2.0.0"'),
                                    ('Cargo.toml', 'name = "syq"', 'name = "other"')]:
            with self.subTest(name=name, after=after):
                self.git('reset', '--hard', self.base)
                self.prepare()
                p = Path(name)
                p.write_text(p.read_text().replace(before, after))
                head = self.commit()
                self.assertNotEqual(fingerprint(self.base), fingerprint(head))
                self.assertEqual(list(candidates(head)), [head])

    def test_test_build_workflow_and_executable_docs_changes_require_tests(self):
        for name in ['tests/test.rs', 'build.rs', '.github/workflows/ci.yml',
                     'docs/mappings.md', 'docs/automation.md', 'docs/commands/map.md',
                     'scripts/check.sh', 'sdk/python/pyproject.toml']:
            with self.subTest(name=name):
                self.git('reset', '--hard', self.base)
                p = Path(name)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('changed\n')
                self.assertNotEqual(fingerprint(self.base), fingerprint(self.commit()))

    def test_scope_skips_version_only_but_not_dependency_edits(self):
        head = self.prepare()
        event = self.root / '.git/event.json'
        event.write_text(json.dumps({'before': self.base, 'after': head}))
        output = subprocess.check_output([SCRIPTS / 'ci-scope.py', event], text=True)
        self.assertIn('native=false\n', output)
        Path('docs').mkdir()
        Path('docs/automation.md').write_text('updated executable example')
        event.write_text(json.dumps({'before': self.base, 'after': self.commit()}))
        output = subprocess.check_output([SCRIPTS / 'ci-scope.py', event], text=True)
        self.assertIn('native=false\n', output)
        self.assertIn('mapping_docs=true\n', output)
        self.assertIn('macos=false\n', output)
        p = Path('Cargo.toml')
        p.write_text(p.read_text().replace('example = "1.0"', 'example = "2.0"'))
        event.write_text(json.dumps({'before': self.base, 'after': self.commit()}))
        output = subprocess.check_output([SCRIPTS / 'ci-scope.py', event], text=True)
        self.assertIn('native=true\n', output)

    def test_certification_reuse_does_not_hide_newer_failure_or_pending_run(self):
        head = self.prepare()
        fakebin = self.root / '.git/bin'
        fakebin.mkdir()
        gh = fakebin / 'gh'
        gh.write_text('''#!/usr/bin/env python3
import json, os, sys
url = sys.argv[-1]
if '/jobs?' in url:
    jobs = [] if '/runs/2/' in url else [{'name':'release-certification','status':'completed','conclusion':'success'}]
    if '/runs/2/' in url and os.environ.get('CURRENT_DOCS'):
        jobs = [{'name':'rust', 'steps':[{'name':'Test executable mapping documentation','status':'completed','conclusion':'success'}]}]
    if os.environ.get('NIGHTLY_SEQUENCE'):
        jobs = [{'name':'nightly-unchanged' if '/runs/2/' in url else 'release-certification','status':'completed','conclusion':'success'}]
    print(json.dumps([{'jobs': jobs}]))
else:
    sha = url.split('head_sha=')[1].split('&')[0]
    is_base = sha == os.environ['BASE']
    status = 'completed' if is_base else os.environ.get('CURRENT_STATUS', 'completed')
    conclusion = 'success' if is_base else os.environ.get('CURRENT_CONCLUSION', 'success')
    run = dict(id=1 if is_base else 2,run_attempt=1,run_number=1,head_sha=sha,head_branch='master',head_repository={'full_name':'greaber/syq'},event='push',status=status,conclusion=conclusion)
    if os.environ.get('NIGHTLY_SEQUENCE'):
        run.update(id=2, run_number=2, event='schedule', status=os.environ.get('CURRENT_STATUS', 'completed'), conclusion=os.environ.get('CURRENT_CONCLUSION', 'success'))
        older = dict(run, id=1, run_number=1, status='completed', conclusion='success')
        print(json.dumps([{'workflow_runs':[run, older]}]))
    else:
        print(json.dumps([{'workflow_runs':[run]}]))
''')
        gh.chmod(0o755)
        env = {**os.environ, 'PATH': str(fakebin) + os.pathsep + os.environ['PATH'], 'BASE': self.base}
        cmd = [SCRIPTS / 'verify-release-ci.py', '--json', 'greaber/syq', head]
        result = subprocess.run(cmd, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(all(w['evidence_commit'] == self.base for w in json.loads(result.stdout)['workflows']))
        for variables, expected in [({'CURRENT_CONCLUSION':'failure'}, 'repair'),
                                    ({'CURRENT_STATUS':'in_progress'}, 'wait')]:
            result = subprocess.run(cmd, env={**env, **variables}, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertTrue(all(w['state'] == expected for w in json.loads(result.stdout)['workflows']))


        # A skipped nightly on the same SHA must not hide the full certificate.
        sequence_env = {**env, 'NIGHTLY_SEQUENCE': '1'}
        result = subprocess.run(cmd, env=sequence_env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(all(w['run_id'] == 1 and w['evidence_commit'] == head
                            for w in json.loads(result.stdout)['workflows']))
        for variables, expected in [({'CURRENT_CONCLUSION': 'failure'}, 'repair'),
                                    ({'CURRENT_STATUS': 'in_progress'}, 'wait')]:
            result = subprocess.run(cmd, env={**sequence_env, **variables}, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertTrue(all(w['state'] == expected for w in json.loads(result.stdout)['workflows']))

        # Changed examples require their focused tests, not new native suites.
        Path('docs').mkdir()
        Path('docs/automation.md').write_text('changed executable example')
        doc_head = self.commit()
        self.assertEqual(fingerprint(self.base, native=True), fingerprint(doc_head, native=True))
        self.assertNotEqual(fingerprint(self.base), fingerprint(doc_head))
        cmd[-1] = doc_head
        result = subprocess.run(cmd, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        workflows = json.loads(result.stdout)['workflows']
        self.assertIn('documentation_only=true', workflows[0]['next_action'])
        self.assertTrue(all(w['state'] == 'ready' for w in workflows[1:]))
        result = subprocess.run(cmd, env={**env, 'CURRENT_DOCS':'true'}, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        workflows = json.loads(result.stdout)['workflows']
        self.assertEqual(workflows[0]['documentation_commit'], doc_head)
        self.assertTrue(all(w['evidence_commit'] == self.base for w in workflows))

    def test_all_executable_pages_select_focused_tests(self):
        for page in ['docs/mappings.md', 'docs/automation.md', 'docs/commands/map.md']:
            paths = self.root / '.git/changed-paths'
            paths.write_text(page + '\n')
            output = subprocess.check_output([SCRIPTS / 'ci-scope.py'], text=True,
                env={**os.environ, 'SYQ_TEST_CHANGED_PATHS_FILE': str(paths)})
            self.assertIn('native=false\n', output)
            self.assertIn('mapping_docs=true\n', output)
        output = subprocess.check_output([SCRIPTS / 'ci-scope.py'], text=True,
            env={**os.environ, 'SYQ_CI_DOCUMENTATION_ONLY':'true'})
        self.assertIn('native=false\n', output)
        self.assertIn('mapping_docs=true\n', output)
        self.assertIn('full_suite=false\n', output)

    def test_workspace_version_bump_and_crate_paths(self):
        Path('Cargo.toml').write_text(
            '[workspace]\nmembers = [".", "crates/syq-expr"]\n'
            '[workspace.package]\nversion = "0.11.0"\n'
            '[workspace.dependencies]\n'
            'syq-expr = { version = "=0.11.0", path = "crates/syq-expr" }\n'
            'syq-proto = { version = "=0.11.0", path = "crates/syq-proto" }\n'
            'example = "1.0"\n'
            '[package]\nname = "syq"\nversion.workspace = true\n'
        )
        lock = (
            'version = 4\n'
            '[[package]]\nname = "example"\nversion = "1.0.0"\n'
            '[[package]]\nname = "syq"\nversion = "0.11.0"\n'
            'dependencies = ["example", "syq-expr", "syq-proto"]\n'
            '[[package]]\nname = "syq-expr"\nversion = "0.11.0"\n'
            '[[package]]\nname = "syq-proto"\nversion = "0.11.0"\n'
        )
        Path('Cargo.lock').write_text(lock)
        base = self.commit()
        manifest = Path('Cargo.toml').read_text()
        for name in ('Cargo.toml', 'Cargo.lock'):
            p = Path(name)
            p.write_text(p.read_text().replace('0.11.0', '0.12.0'))
        bumped = self.commit()
        self.assertEqual(fingerprint(base), fingerprint(bumped))

        # Only a version bump coordinated with the workspace version is ignored:
        # one internal crate's pin or lock entry moving alone is a real change.
        proto_pin = 'syq-proto = { version = "=0.11.0"'
        for name, before, after in [
                ('Cargo.toml', proto_pin, proto_pin.replace('0.11.0', '0.12.0')),
                ('Cargo.toml', proto_pin, proto_pin.replace('=0.11.0', '0.11.0')),
                ('Cargo.lock', 'name = "syq-proto"\nversion = "0.11.0"',
                 'name = "syq-proto"\nversion = "0.12.0"')]:
            with self.subTest(name=name, after=after):
                Path('Cargo.toml').write_text(manifest)
                Path('Cargo.lock').write_text(lock)
                p = Path(name)
                self.assertEqual(p.read_text().count(before), 1)
                p.write_text(p.read_text().replace(before, after))
                self.assertNotEqual(fingerprint(base), fingerprint(self.commit()))
        Path('Cargo.toml').write_text(manifest)
        Path('Cargo.lock').write_text(lock)
        self.assertEqual(fingerprint(base), fingerprint(self.commit()))

        p = Path('Cargo.toml')
        p.write_text(p.read_text().replace('example = "1.0"', 'example = "2.0"'))
        self.assertNotEqual(fingerprint(base), fingerprint(self.commit()))

        paths = self.root / '.git/changed-paths'
        for changed, expected in [
            ('crates/syq-expr/src/lib.rs', ('native=true\n', 'macos=false\n', 'macos_lint=true\n')),
            ('crates/syq-rooted/src/inode_metadata/macos_acl.rs', ('native=true\n', 'macos=true\n')),
            ('crates/syq-expr/Cargo.toml', ('native=true\n', 'tooling_checks=package\n')),
        ]:
            paths.write_text(changed + '\n')
            output = subprocess.check_output(
                [SCRIPTS / 'ci-scope.py'],
                text=True,
                env={**os.environ, 'SYQ_TEST_CHANGED_PATHS_FILE': str(paths)},
            )
            for token in expected:
                self.assertIn(token, output, f'{changed}: {output}')


if __name__ == '__main__':
    unittest.main()
