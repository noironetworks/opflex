"""Exercise the build shell with fixture Docker and Maven commands."""

# The Docker fixture resolves the Dockerfile ARG/FROM prefix and records the build input.
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[2]
A = 'sha256:' + 'a' * 64
B = 'sha256:' + 'b' * 64
HUB = 'quay.io/noirolabs'
TAG = '6.1.1.8.fixture'

FAKE = r'''#!/usr/bin/env python3
import json, os, pathlib, re, subprocess, sys, time
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
log = pathlib.Path(os.environ['FIXTURE_LOG'])
def record(**data):
    with log.open('a') as stream: stream.write(json.dumps({'tool': name, **data}) + '\n')
if name == 'docker':
    data = {'argv': args}
    if args and args[0] == 'build':
        source = pathlib.Path(args[args.index('-f') + 1])
        values = {}
        for index, value in enumerate(args):
            if value == '--build-arg':
                key, item = args[index + 1].split('=', 1); values[key] = item
        def expand(value):
            return re.sub(r'\$\{([^}]+)\}', lambda match: values.get(match[1], ''), value)
        for line in source.read_text().splitlines():
            if line.startswith('ARG '):
                item = line[4:]; key, equal, default = item.partition('=')
                if key not in values: values[key] = expand(default) if equal else ''
            elif line.startswith('FROM '):
                data['resolved_from'] = expand(line[5:])
                data['resolved_base_digest'] = data['resolved_from'].split('@', 1)[1] if '@' in data['resolved_from'] else os.environ['FIXTURE_TAG_AT_BUILD_DIGEST']
                break
    record(**data)
    if args and args[0] == 'build' and os.environ.get('FIXTURE_BUILD_FAILURE'):
        raise SystemExit(int(os.environ['FIXTURE_BUILD_FAILURE']))
    if args[:2] == ['image', 'inspect']:
        print(os.environ.get('FIXTURE_REPODIGESTS', os.environ['FIXTURE_HUB'] + '/opflex-build-base@' + os.environ['FIXTURE_ACTUAL_DIGEST']))
    elif args and args[0] == 'create': print('fixture-container')
elif name == 'mvn': record(argv=args)
elif name == 'tar':
    if args and args[0] in ('czf', 'cvfz'):
        pathlib.Path(args[1]).write_bytes(b'fixture-source-archive')
    elif '-x' in args:
        sys.stdin.buffer.read()
        if '-C' in args:
            target = pathlib.Path(args[args.index('-C')+1]); (target/'bin').mkdir(parents=True, exist_ok=True)
    else: sys.stdin.buffer.read()
elif name == 'pgrep':
    record(argv=args)
    time.sleep(0.02)
    result = subprocess.run(['/usr/bin/pgrep', '-f', re.escape(str(pathlib.Path(sys.argv[0]).with_name('docker'))) + r' build'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sys.stdout.buffer.write(result.stdout); raise SystemExit(result.returncode)
elif name == 'sleep': time.sleep(0.005)
# tail intentionally exits; no background reader survives the fixture.
elif name == 'tail': record(argv=args)
'''


class ApprovedBaseInput(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='opflex-input-')
        self.directory = Path(self.temp.name)
        self.repo = self.directory / 'opflex'
        docker = self.repo / 'docker/travis'
        docker.mkdir(parents=True)
        for name in ('build-opflex-travis.sh', 'Dockerfile-opflex-build', 'Dockerfile-opflex-build-base', 'Dockerfile-opflex', 'Dockerfile-opflexserver'):
            shutil.copy2(ROOT / 'docker/travis' / name, docker / name)
        for name in ('launch-opflexagent.sh', 'launch-mcastdaemon.sh', 'launch-opflexserver.sh'):
            (docker / name).write_text('# fixture launcher\n')
        (self.repo / 'docker/licenses').mkdir()
        (self.repo / 'docker/licenses/fixture.txt').write_text('fixture license\n')
        (self.repo / 'genie').mkdir()
        self.bin = self.directory / 'bin'; self.bin.mkdir()
        for name in ('docker', 'mvn', 'tar', 'tail', 'sleep', 'pgrep'):
            path = self.bin / name; path.write_text(FAKE); path.chmod(0o755)
        self.log = self.directory / 'commands.jsonl'
        self.env = {'PATH': str(self.bin) + os.pathsep + os.environ['PATH'],
            'TRAVIS_TAG': '6.1.1.8', 'GITHUB_ACTIONS': 'true', 'GHA_OPFLEX_BUILD_PHASE': 'runtime',
            'GHA_PLATFORM': 'linux/amd64', 'CI_EVIDENCE_MODE': 'prepared-v1',
            'EXPECTED_OPFLEX_BASE_DIGEST': A, 'CI_ARTIFACT_DIR': str(self.repo / 'artifacts'),
            'FIXTURE_LOG': str(self.log), 'FIXTURE_ACTUAL_DIGEST': A, 'FIXTURE_HUB': HUB,
            'FIXTURE_TAG_AT_BUILD_DIGEST': B}

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, expected=0, build_args=''):
        result = subprocess.run(['/bin/bash', 'docker/travis/build-opflex-travis.sh', HUB, TAG, build_args],
            cwd=self.repo, env=self.env, text=True, capture_output=True, timeout=15)
        if expected == 0: self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else: self.assertNotEqual(result.returncode, 0)
        return result

    def commands(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def image_build(self):
        return next(item for item in self.commands() if item['tool']=='docker' and item['argv'][0]=='build'
                    and item['argv'][item['argv'].index('-f')+1].endswith('/Dockerfile-opflex-build'))

    def test_prepared_runtime_uses_digest_even_when_tag_moves_before_build(self):
        self.invoke()
        build = self.image_build()
        reference = HUB + '/opflex-build-base@' + A
        self.assertIn('OPFLEX_BUILD_BASE_IMAGE=' + reference, build['argv'])
        self.assertEqual(build['resolved_from'], reference)
        self.assertEqual(build['resolved_base_digest'], A)
        self.assertNotEqual(build['resolved_base_digest'], self.env['FIXTURE_TAG_AT_BUILD_DIGEST'])
        pulls = [item['argv'] for item in self.commands() if item['tool']=='docker' and item['argv'][0]=='pull']
        self.assertEqual(pulls, [['pull', reference]])
        recorded = dict(line.split('=',1) for line in (self.repo/'artifacts/opflex-build-base-input.txt').read_text().splitlines())
        self.assertEqual(recorded, {'opflex_build_base_ref':reference,'opflex_build_base_digest':A})

    def test_missing_or_malformed_prepared_digest_stops_before_pull_maven_and_build(self):
        for value in (None, '', 'sha256:'+'a'*63, 'sha256:'+'g'*64, A+' --evil'):
            with self.subTest(value=value):
                if self.log.exists(): self.log.unlink()
                if value is None: self.env.pop('EXPECTED_OPFLEX_BASE_DIGEST',None)
                else: self.env['EXPECTED_OPFLEX_BASE_DIGEST']=value
                self.invoke(expected=1)
                self.assertEqual(self.commands(), [])

    def test_actual_digest_mismatch_stops_before_maven_or_build(self):
        self.env['FIXTURE_ACTUAL_DIGEST']=B
        self.invoke(expected=1)
        calls=self.commands()
        self.assertTrue(any(item['tool']=='docker' and item['argv'][:2]==['image','inspect'] for item in calls))
        self.assertFalse(any(item['tool']=='mvn' or (item['tool']=='docker' and item['argv'][0]=='build') for item in calls))

    def test_absent_prepared_mode_retains_tag_based_dockerfile_default(self):
        self.env.pop('CI_EVIDENCE_MODE')
        self.invoke()
        build=self.image_build()
        self.assertFalse(any(value.startswith('OPFLEX_BUILD_BASE_IMAGE=') for value in build['argv']))
        self.assertEqual(build['resolved_from'], HUB + '/opflex-build-base:' + TAG)

    def test_missing_runtime_phase_has_no_prepared_tag_fallback(self):
        self.env.pop('GHA_OPFLEX_BUILD_PHASE')
        self.invoke(expected=1)
        self.assertEqual(self.commands(),[])

    def test_base_phase_builds_base_without_maven_or_runtime_digest(self):
        self.env['GHA_OPFLEX_BUILD_PHASE']='base'
        self.env.pop('EXPECTED_OPFLEX_BASE_DIGEST')
        self.invoke()
        calls=self.commands()
        builds=[item for item in calls if item['tool']=='docker' and item['argv'][0]=='build']
        self.assertEqual(len(builds),1)
        self.assertTrue(builds[0]['argv'][builds[0]['argv'].index('-f')+1].endswith('/Dockerfile-opflex-build-base'))
        self.assertFalse(any(item['tool']=='mvn' for item in calls))

    def test_hosted_build_preserves_inputs_and_propagates_docker_failure(self):
        self.env['FIXTURE_BUILD_FAILURE'] = '77'
        for phase, image in (('base', 'opflex-build-base'), ('runtime', 'opflex-build')):
            with self.subTest(phase=phase):
                if self.log.exists():
                    self.log.unlink()
                self.env['GHA_OPFLEX_BUILD_PHASE'] = phase
                label = '--label=ci.fixture=present'
                result = self.invoke(expected=77, build_args=label)
                self.assertEqual(result.returncode, 77)
                calls = self.commands()
                self.assertFalse(any(item['tool'] == 'pgrep' for item in calls))
                self.assertTrue(any(item['tool'] == 'tail' and item['argv'][0] == '-200' for item in calls))
                builds = [item for item in calls if item['tool'] == 'docker' and item['argv'][0] == 'build']
                self.assertEqual(len(builds), 1)
                expected_args = ['build', '--platform', 'linux/amd64', label]
                if phase == 'runtime':
                    base = f'{HUB}/opflex-build-base@{A}'
                    expected_args += ['--build-arg', f'OPFLEX_BUILD_BASE_IMAGE={base}',
                                      '--build-arg', f'DOCKER_HUB_ID={HUB}', '--build-arg', f'DOCKER_TAG={TAG}']
                expected_args += ['-t', f'{HUB}/{image}:{TAG}', '-f', f'docker/travis/Dockerfile-{image}', '.']
                self.assertEqual(builds[0]['argv'], expected_args)

    def test_runtime_selects_matching_repository_digest_after_unrelated_cached_entry(self):
        self.env['FIXTURE_REPODIGESTS']='example.test/cached/base@'+B+'\n'+HUB+'/opflex-build-base@'+A
        self.invoke()
        self.assertEqual(self.image_build()['resolved_base_digest'], A)

    def test_runtime_rejects_digest_from_only_an_unrelated_repository(self):
        self.env['FIXTURE_REPODIGESTS']='example.test/cached/base@'+A
        self.invoke(expected=1)
        self.assertFalse(any(item['tool']=='mvn' for item in self.commands()))

    def test_runtime_build_log_survives_failure_outside_the_archive_source(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/opflex-images.yml').read_text())
        step = next(step for step in workflow['jobs']['build-runtime']['steps'] if step.get('id') == 'build')
        cicd = self.directory / 'cicd/travis'
        cicd.mkdir(parents=True)
        helper = cicd / 'build-push-opflex-images.sh'
        helper.write_text(
            '#!/bin/bash\n'
            '[[ ! -e "${CI_ARTIFACT_DIR}/build-and-publish-runtime.log" ]] || exit 78\n'
            'echo "fixture runtime build output"\n'
            'exit 77\n'
        )
        helper.chmod(0o755)
        env = dict(self.env, CICD_DIR=str(cicd.parent), RUNNER_TEMP=str(self.directory))
        result = subprocess.run(['/bin/bash', '-c', step['run']], cwd=self.repo,
                                env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 77, result.stdout + result.stderr)
        uploaded_log = self.repo / 'artifacts/build-and-publish-runtime.log'
        self.assertEqual(uploaded_log.read_text(), 'fixture runtime build output\n')

    def test_actual_workflow_base_receipt_selects_exact_plain_reference(self):
        workflow=yaml.safe_load((ROOT/'.github/workflows/opflex-images.yml').read_text())
        step=next(step for step in workflow['jobs']['build-base']['steps'] if step.get('id')=='publish')
        cicd=self.directory/'cicd/travis';cicd.mkdir(parents=True)
        helper=cicd/'build-push-opflex-images.sh';helper.write_text('#!/bin/bash\nexit 0\n');helper.chmod(0o755)
        output=self.directory/'workflow-output'
        publication = self.repo/'artifacts/publication'
        publication.mkdir(parents=True)
        ref = f'{HUB}/opflex-build-base:6.1.1.8.81c2369'
        (publication/'opflex-build-base.json').write_text(json.dumps({'references': [
            {'reference': ref+'.120126.1', 'digest': B},
            {'reference': ref+'.z', 'digest': B},
            {'reference': ref, 'digest': A},
        ]}))
        env={**self.env,'CICD_DIR':str(cicd.parent),'GITHUB_OUTPUT':str(output),'UPSTREAM_ID':'81c2369'}
        result=subprocess.run(['/bin/bash','-c',step['run']],cwd=self.repo,env=env,capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn('quay_digest='+A,output.read_text())
        receipt = self.repo / 'artifacts/opflex-build-base-digest.txt'
        self.assertEqual(receipt.read_text(), f'opflex_build_base_digest={A}\n')


if __name__=='__main__': unittest.main()
