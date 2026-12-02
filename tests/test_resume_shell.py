"""Exercise the Bash resume boundary with synthetic commands."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / 'experiments/server/resume-runtime.sh'


@unittest.skipIf(os.name == 'nt', 'Bash execution is covered by Linux CI')
class ResumeNamespace(unittest.TestCase):
    def test_inherited_project_and_context_cannot_select_another_runtime(self):
        # Validate the Python binding separately. Here stop at the first Docker
        # call and record its real shell argument expansion and environment.
        driver = '''
python3() { printf '%s\\n' santa-zentral-eval-aaaaaaaaaaaa; }
mkdir() { return 0; }
sysctl() { printf '%s\\n' 1048576; }
docker() {
    printf 'DOCKER_CAPTURE'; printf ' <%s>' "$@"; printf '\\n'
    if test -z "${COMPOSE_PROJECT_NAME-}${COMPOSE_FILE-}${DOCKER_CONTEXT-}${DOCKER_HOST-}"; then
        echo OVERRIDES_CLEARED
    fi
    exit 91
}
source "$1" namespace-check chosen.json fixture.json sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
'''
        env = dict(os.environ, COMPOSE_PROJECT_NAME='unexpected-project', COMPOSE_FILE='wrong.json',
                   DOCKER_CONTEXT='wrong-context', DOCKER_HOST='tcp://127.0.0.1:1')
        result = subprocess.run(['bash', '-c', driver, 'test', str(SCRIPT)], env=env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 91, result.stderr)
        self.assertIn('OVERRIDES_CLEARED', result.stdout)
        self.assertIn('<--project-name> <santa-zentral-eval-aaaaaaaaaaaa>', result.stdout)
        self.assertIn('<--host> <unix:///var/run/docker.sock>', result.stdout)
        self.assertNotIn('unexpected-project', result.stdout)


@unittest.skipUnless(sys.platform.startswith('linux'), 'Manual VM resume uses GNU timeout on Linux')
class ResumeReadiness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Ubuntu can expose uutils as timeout and GNU coreutils as gnutimeout.
        # The fixture needs GNU's KILL status and process-group semantics.
        for name in ('gnutimeout', 'timeout'):
            command = shutil.which(name)
            if command:
                version = subprocess.run([command, '--version'], capture_output=True,
                                         text=True, timeout=5)
                if version.returncode == 0 and '(GNU coreutils)' in version.stdout:
                    cls.gnu_timeout = os.path.abspath(command)
                    return
        raise AssertionError('Resume readiness fixture requires GNU timeout (gnutimeout or timeout)')

    def run_resume(self, wedged=''):
        with tempfile.TemporaryDirectory(prefix='santa-resume-') as directory:
            root = Path(directory)
            for name, body in {
                'timeout': '''
case "$1" in
    --signal=KILL)
        printf '%s\n' "$2" >> "$TRACE.deadlines"
        shift 2
        exec "$REAL_TIMEOUT" --signal=KILL 0.75s "$@"
        ;;
    120) shift; exec "$@" ;;
    *) exit 92 ;;
esac
''',
                'sleep': 'test "$1" = 2',
                'docker': '''
shift 7  # Keep the command after the fixed host, project and file selection.
case "$*" in
    'config --quiet') phase=config ;;
    'up --detach db redis rabbitmq elastic') phase=dependencies ;;
    'exec -T db pg_isready -U zentral -d zentral') phase=database ;;
    'run --rm --no-deps --entrypoint python web server/manage.py shell --no-imports -c '*) phase=store ;;
    'up --detach --no-deps workers celery') phase=workers ;;
    'exec -T rabbitmq rabbitmqctl list_queues name consumers --formatter json') phase=rabbitmq ;;
    'up --detach --no-deps web') phase=web ;;
    *) exit 93 ;;
esac
printf '%s\n' "$phase" >> "$TRACE"
if [[ "$phase" == "$WEDGED" ]]; then
    trap '' TERM
    exec /bin/sleep 30
fi
case "$phase" in
    database)
        if [[ ! -e "$TRACE.database" ]]; then
            touch "$TRACE.database"
            exit 1
        fi
        ;;
    rabbitmq)
        if [[ ! -e "$TRACE.rabbitmq" ]]; then
            touch "$TRACE.rabbitmq"
            printf '[]\n'
        else
            printf '%s\n' '[{"name":"store_events_Elasticsearch","consumers":1},{"name":"enrich_events","consumers":1},{"name":"process_events","consumers":1}]'
        fi
        ;;
esac
''',
            }.items():
                command = root / name
                command.write_text('#!/bin/bash\n' + body + '\n')
                command.chmod(0o700)
            # Keep the output pipe open in a surviving probe even when its
            # standard streams are redirected by the resume script.
            driver = '''
exec 3>&1
python3() { printf '%s\n' santa-zentral-eval-aaaaaaaaaaaa; }
mkdir() { logs=$TEST_LOGS; command mkdir -m 700 "$logs"; }
sysctl() { printf '%s\n' 1048576; }
source "$1" probe-check chosen.json fixture.json sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
'''
            trace = root / 'trace'
            # Keep shell startup hooks and exported functions out of the driver
            # and its probe shells so command resolution stays inside the fixture.
            env = dict(PATH=f'{root}:{os.environ.get("PATH", os.defpath)}',
                       TEST_LOGS=str(root / 'logs'), TRACE=str(trace),
                       WEDGED=wedged, REAL_TIMEOUT=self.gnu_timeout)
            result = subprocess.run(['bash', '-c', driver, 'test', str(SCRIPT)], env=env,
                                    capture_output=True, text=True, timeout=5)
            return result, trace.read_text().splitlines(), (root / 'trace.deadlines').read_text().splitlines()

    def test_wedged_probe_stops_resume_without_replay(self):
        for wedged, phase, commands, deadlines in (
            ('database', 'database', ['database'], ['150s']),
            ('store', 'Django store', ['database', 'database', 'store'], ['150s', '120s']),
            ('rabbitmq', 'RabbitMQ', ['database', 'database', 'store', 'workers', 'rabbitmq'],
             ['150s', '120s', '150s']),
        ):
            with self.subTest(phase=phase):
                result, actual, budgets = self.run_resume(wedged)
                self.assertEqual(result.returncode, 137, result.stderr)
                self.assertIn(f'failed during {phase} readiness', result.stderr)
                self.assertIn('inspect the runtime before retrying', result.stderr)
                self.assertEqual(actual, ['config', 'dependencies', *commands])
                self.assertEqual(budgets, deadlines)
                self.assertNotIn('SANTA_PRIVATE_MANUAL_RESUME_STARTED', result.stdout)

    def test_ready_after_polling_starts_web_in_order(self):
        result, commands, budgets = self.run_resume()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(commands, ['config', 'dependencies', 'database', 'database',
                                    'store', 'workers', 'rabbitmq', 'rabbitmq', 'web'])
        self.assertEqual(budgets, ['150s', '120s', '150s'])
        self.assertIn('SANTA_PRIVATE_MANUAL_RESUME_STARTED', result.stdout)


if __name__ == '__main__':
    unittest.main()
