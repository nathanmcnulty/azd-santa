"""Hold a genuine inventory export across TERM on the pinned Celery service."""

import json
import re
import time
import uuid

from zentral_parent_fixture import DB, SUCCESSOR, docker, report, require, wait_for, with_lock

TASK = 'zentral.contrib.inventory.tasks.export_machine_snapshots'
TABLE = 'public.inventory_machinesnapshot'
QUEUE = 'celery'
EXPORT_PATH = r'exports/machine_snapshots-\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d\.zip'

PUBLISH = """
import os, sys
from importlib.metadata import version
os.environ['DJANGO_SETTINGS_MODULE'] = 'server.settings'
import django
django.setup()
from server.celery import app
app.autodiscover_tasks(force=True)
task = app.tasks[sys.argv[1]]
assert version('celery') == '5.4.0'
assert not task.acks_late and not task.ignore_result
assert app.conf.task_track_started and not app.conf.task_always_eager
assert app.conf.task_default_queue == 'celery' and app.conf.result_backend == 'django-db'
task.apply_async(kwargs={'source_name': 'synthetic-' + sys.argv[2]}, task_id=sys.argv[2], retry=False)
"""

READ_RESULT = DB + """
with database() as db, db.cursor() as cursor:
    cursor.execute('''
        SELECT status, result, task_name FROM django_celery_results_taskresult WHERE task_id = %s
    ''', (sys.argv[1],))
    result = cursor.fetchall()
"""
RESULT = READ_RESULT + """
    print(json.dumps(result))
"""

# Match the SELECT prefix because pg_stat_activity can truncate long queries.
OBSERVE = READ_RESULT + f"""
    cursor.execute('''
        SELECT activity.pid FROM pg_stat_activity AS activity
        JOIN pg_locks AS locks ON activity.pid = locks.pid
        WHERE activity.datname = current_database() AND activity.usename = current_user
          AND activity.client_addr = %s::inet AND activity.wait_event_type = 'Lock'
          AND activity.query LIKE '%%select ms.serial_number, ms.imei, ms.meid,%%'
          AND locks.relation = '{TABLE}'::regclass AND locks.mode = 'AccessShareLock'
          AND NOT locks.granted AND pg_blocking_pids(activity.pid) = ARRAY[%s]::int[]
    ''', (sys.argv[2], int(sys.argv[3])))
    print(json.dumps([result, [row[0] for row in cursor.fetchall()]]))
"""

FILES = """
import json, sys, zipfile
from pathlib import Path
root = Path('/var/zentral/exports')
files = list(root.glob('*'))
if len(sys.argv) == 1:
    assert not files
else:
    path = Path('/var/zentral') / sys.argv[1]
    assert files == [path] and path.is_file()
    with zipfile.ZipFile(path) as archive:
        assert archive.namelist() == [] and archive.testzip() is None
    print(json.dumps(path.stat().st_size))
"""


def qualify_celery(stack, approved):
    report('dependencies')
    broker, helper = stack.start()
    stack.initialize()
    require(stack.services['celery']['command'] == ['celery', '--concurrency', '1'])
    stack.run('up', '-d', '--no-deps', '--pull', 'never', 'celery')
    worker = stack.container('celery')
    cid = worker['Id']
    started = worker['State']['StartedAt']
    ip = worker['NetworkSettings']['Networks'][stack.network]['IPAddress']
    require(ip and worker['Image'] == approved['image_id'] and worker['State']['Running'])
    task_id = str(uuid.uuid4())

    def queue():
        rows = json.loads(docker('exec', broker, 'rabbitmqctl', '-q', '--formatter=json', 'list_queues',
                                 '-p', '/', 'name', 'messages_ready', 'messages_unacknowledged', 'consumers',
                                 timeout=5))
        return [(row['messages_ready'], row['messages_unacknowledged'], row['consumers'])
                for row in rows if row['name'] == QUEUE]

    def observe(holder):
        return json.loads(docker('exec', helper, 'python', '-c', OBSERVE, task_id, ip, str(holder), timeout=4))

    def logs():
        return docker('logs', '--since', started, cid, timeout=4)

    report('celery-readiness')
    wait_for(lambda: queue() == [(0, 0, 1)])
    require('Launch known command "celery"' in logs() and 'concurrency: 1 (prefork)' in logs())
    docker('exec', helper, 'python', '-c', FILES, timeout=4)

    def hold(holder):
        def blocked():
            rows, pids = observe(holder)
            if len(rows) == 1 and rows[0][0] == 'STARTED' and rows[0][2] == TASK and len(pids) == 1:
                return pids

        report('celery-task-entry')
        docker('exec', '-w', '/zentral/server', helper, 'python', '-c', PUBLISH, TASK, task_id, timeout=8)
        try:
            pids = wait_for(blocked, seconds=8)
        except TimeoutError:
            rows, lock_waiters = observe(holder)
            report(f'celery-entry-timeout result_states={[row[0] for row in rows]} '
                   f'task_names_match={bool(rows) and all(row[2] == TASK for row in rows)} '
                   f'export_lock_waiters={len(lock_waiters)} queue={queue()}')
            raise
        require(queue() == [(0, 0, 1)])
        report('celery-term-under-lock')
        sent = time.monotonic()
        require(docker('kill', '--signal=TERM', cid, timeout=4) == cid)
        wait_for(lambda: 'worker: Warm shutdown (MainProcess)' in logs(), seconds=5)
        require(blocked() == pids)
        broker_after = queue()
        require(len(broker_after) == 1 and broker_after[0][:2] == (0, 0))
        docker('exec', helper, 'python', '-c', FILES, timeout=4)
        return sent, list(broker_after[0])

    sent, broker_after = with_lock(helper, hold, lock_sql=f'LOCK TABLE {TABLE} IN ACCESS EXCLUSIVE MODE NOWAIT')
    report('celery-exit-and-result')
    require(docker('wait', cid, timeout=max(1, 30 - (time.monotonic() - sent))) == '0')
    stopped = stack.container('celery')['State']
    require(stopped['StartedAt'] == started and stopped['Status'] == 'exited'
            and stopped['ExitCode'] == 0 and stopped['Pid'] == 0 and not stopped['OOMKilled'])
    rows = json.loads(docker('exec', helper, 'python', '-c', RESULT, task_id, timeout=4))
    (status, raw, name), = rows
    require(status == 'SUCCESS' and name == TASK)
    result = json.loads(raw)
    path = result['filepath']
    require(re.fullmatch(EXPORT_PATH, path))
    size = json.loads(docker('exec', helper, 'python', '-c', FILES, path, timeout=4))
    require(result['headers'] == {
        'Content-Type': 'application/zip', 'Content-Length': size,
        'Content-Disposition': f'attachment; filename="{path.split("/")[1]}"',
    })
    require(queue() == [(0, 0, 0)])
    return dict(image=approved['image_id'], upstream=SUCCESSOR, celery='5.4.0', task=TASK, task_id=task_id,
                warm_shutdown_while_blocked=True, acknowledgement='early', broker_before_term=[0, 0, 1],
                broker_after_term=broker_after, broker_after_exit=[0, 0, 0], result=status,
                exports=1, export_members=0, exit_code=0)
