"""Opt-in pinned Zentral ORM test using a disposable PostgreSQL 18 Unix socket.

Run as a non-root user with the pinned upstream requirements installed:
  python -B tests/test_credential_rotation_orm.py --archive /path/to/source.tar.gz \
      --pg-bin /path/to/postgresql/18/bin
"""
import argparse
from contextlib import redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID


SERVER = Path(__file__).resolve().parents[1] / "experiments/server"
ARCHIVE_LIMIT = 50 * 1024 * 1024
EXERCISE_TIMEOUT = 120


class FixtureFailure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise FixtureFailure(message)


def extract_source(archive, root):
    sys.path.insert(0, str(SERVER))
    from prepare_source import ARCHIVE_SHA256, COMMIT, verify_archive

    lock = json.loads((SERVER / "zentral-source.lock.json").read_text())
    check((COMMIT, ARCHIVE_SHA256) == (lock["commit"], lock["archiveSha256"]),
          "Zentral source pins disagree")
    verified = root / "source.tar.gz"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(archive, flags)
    try:
        info = os.fstat(descriptor)
        check(stat.S_ISREG(info.st_mode), "Zentral archive must be a regular file")
        check(info.st_size <= ARCHIVE_LIMIT, "Zentral archive exceeds size limit")
        remaining = ARCHIVE_LIMIT
        with os.fdopen(descriptor, "rb", buffering=0, closefd=False) as source, verified.open("xb") as destination:
            while chunk := source.read(min(1024 * 1024, remaining + 1)):
                check(len(chunk) <= remaining, "Zentral archive exceeds size limit")
                destination.write(chunk)
                remaining -= len(chunk)
    finally:
        os.close(descriptor)
    verify_archive(verified)
    prefix = "zentral-" + COMMIT
    with tarfile.open(verified, "r:gz") as bundle:
        members = bundle.getmembers()
        check(all(Path(item.name).parts[0] == prefix for item in members), "Unexpected archive root")
        bundle.extractall(root, members=members, filter="data")
    return root / prefix


def exercise_rotation(source, socket_dir):
    sys.path[:0] = [str(source / "server"), str(source), str(SERVER)]
    os.environ.pop("B64GZIP_ZENTRAL_CONF", None)
    os.environ.update(
        DJANGO_SETTINGS_MODULE="server.settings",
        ZENTRAL_CONF_DIR=str(socket_dir),
        ZENTRAL_CONF=json.dumps({
            "apps": {"zentral.contrib.santa": {}},
            "api": {"fqdn": "synthetic.invalid"},
            "django": {
                "POSTGRES_HOST": str(socket_dir), "POSTGRES_PORT": 5432,
                "POSTGRES_NAME": "postgres", "POSTGRES_USER": "santa_fixture",
                "CELERY_BROKER_URL": "memory://",
            },
        }),
    )
    import django
    django.setup()

    from django.core.management import call_command
    from django.db import connection
    from tests.santa.utils import force_configuration
    from zentral.contrib.inventory.models import EnrollmentSecret, MetaBusinessUnit
    from zentral.contrib.santa.models import Enrollment

    import test_credential_rotation_live as rotation
    from test_live_zentral import MARKER, ORM_COMMON

    check(connection.pg_version // 10000 == 18, "Expected PostgreSQL 18")
    with connection.cursor() as cursor:
        cursor.execute("SELECT inet_server_addr(), current_setting('listen_addresses')")
        check(cursor.fetchone() == (None, ""), "Expected a Unix-socket-only server")
    call_command("migrate", verbosity=0, interactive=False, skip_checks=True)

    configuration = force_configuration()
    mbu = MetaBusinessUnit.objects.create(name="synthetic-rotation-orm")
    fixture = dict(name=configuration.name, configuration_id=configuration.pk,
                   meta_business_unit_id=mbu.pk, devices=[])
    for index in range(2):
        udid = str(UUID(int=index + 1, version=4))
        serial = f"synthetic-rotation-{index}"
        secret = EnrollmentSecret.objects.create(
            meta_business_unit=mbu, udids=[udid], serial_numbers=[serial], quota=1,
        )
        enrollment = Enrollment.objects.create(configuration=configuration, secret=secret)
        fixture["devices"].append(dict(uuid=udid, serial=serial, secret=secret.secret,
                                       secret_id=secret.pk, enrollment_id=enrollment.pk))

    def execute_orm(_compose, code):
        # Replace only the Docker transport. Both the fixture serialization and
        # the transaction body come from the live harness.
        output = io.StringIO()
        with redirect_stdout(output):
            exec(compile(ORM_COMMON + "\n" + code, "<rotation ORM>", "exec"), {})
        check(output.getvalue() == MARKER + '{"changed": true}\n', "Unexpected ORM receipt")
        return json.loads(output.getvalue()[len(MARKER):])

    def snapshot():
        # A new connection must see the committed rows.
        connection.close()
        return (
            {row["id"]: row for row in EnrollmentSecret.objects.values()},
            list(Enrollment.objects.order_by("pk").values()),
        )

    with patch.object(rotation, "live", SimpleNamespace(orm=execute_orm)):
        original = copy.deepcopy(fixture)
        before = snapshot()
        try:
            rotation.change_authority(None, fixture, 0, "rotate")
        except ValueError as exc:
            check(str(exc) == "Synthetic fixture database mismatch", "Unexpected active rejection")
        else:
            raise FixtureFailure("Active rotation succeeded")
        check(fixture == original and snapshot() == before, "Active rejection changed fixture or database")

        for index, action in enumerate(("revoke", "expire")):
            original = copy.deepcopy(fixture)
            secret_id = fixture["devices"][index]["secret_id"]
            timestamp = "revoked_at" if action == "revoke" else "expired_at"
            before_invalidation, before_enrollments = snapshot()
            check(before_invalidation[secret_id][timestamp] is None, "Selected timestamp already set")
            rotation.change_authority(None, fixture, index, action)
            secrets_before, enrollments_before = snapshot()
            check(secret_id in secrets_before, "Invalidation removed the selected authority")
            before_invalidation[secret_id][timestamp] = secrets_before[secret_id][timestamp]
            check(fixture == original and secrets_before == before_invalidation
                  and enrollments_before == before_enrollments,
                  "Invalidation changed more than the selected timestamp")
            selected = EnrollmentSecret.objects.get(pk=secret_id)
            check((selected.is_revoked, selected.is_expired) == (action == "revoke", action == "expire"),
                  "Expected exactly the selected invalidation")
            updated = rotation.change_authority(None, fixture, index, "rotate")
            check(fixture == original, "Rotation changed the caller fixture")
            replacement = updated["devices"][index]["secret"]
            check(re.fullmatch("[A-Za-z0-9]{64}", replacement), "Malformed replacement value")
            check(replacement != original["devices"][index]["secret"], "Replacement repeated the old value")
            expected = copy.deepcopy(original)
            expected["devices"][index]["secret"] = replacement
            check(updated == expected, "Rotation changed unrelated fixture fields")
            secrets_before[secret_id].update(secret=replacement, revoked_at=None, expired_at=None)
            check(snapshot() == (secrets_before, enrollments_before),
                  "Committed rotation changed unexpected rows or fields")
            fixture = updated
    connection.close()


def run_exercise(source, socket_dir, terminated):
    # Keep libpq and migration waits in a child that the fixture can kill and reap.
    worker = (
        "import runpy, sys; from pathlib import Path; "
        "runpy.run_path(sys.argv[1])['exercise_rotation'](Path(sys.argv[2]), Path(sys.argv[3]))"
    )
    deadline = time.monotonic() + EXERCISE_TIMEOUT
    with subprocess.Popen(
        [sys.executable, "-I", "-B", "-c", worker, __file__, source, socket_dir],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as process:
        try:
            while True:
                check(not terminated(), "Fixture received SIGTERM")
                remaining = deadline - time.monotonic()
                check(remaining > 0, "Migration and ORM exercise timed out")
                try:
                    status = process.wait(timeout=min(remaining, 0.2))
                except subprocess.TimeoutExpired:
                    continue
                check(status == 0, "Migration or ORM exercise failed")
                return
        finally:
            if process.poll() is None:
                process.kill()


def run_fixture(archive, pg_bin, terminated):
    check(os.geteuid() != 0, "Run the PostgreSQL fixture as a non-root user")
    for name in ("initdb", "pg_ctl", "postgres"):
        check(os.access(pg_bin / name, os.X_OK), f"Missing executable PG18 binary: {name}")
    for name in tuple(os.environ):
        if name.startswith("PG"):
            del os.environ[name]

    def pg(name, *args):
        result = subprocess.run([pg_bin / name, *args], capture_output=True, text=True, timeout=45)
        check(result.returncode == 0, f"PostgreSQL fixture command failed: {name} {args[0]}")
        return result.stdout

    version = pg("postgres", "--version")
    check(re.search(r"\(PostgreSQL\) 18(?:\.|\s|$)", version), "Expected native PostgreSQL 18 binaries")
    with tempfile.TemporaryDirectory(prefix="santa-orm-", dir="/tmp") as directory:
        root = Path(directory)
        source = extract_source(archive, root)
        data = root / "pgdata"
        check(not terminated(), "Fixture received SIGTERM")
        pg("initdb", "-D", data, "--username=santa_fixture", "--auth-local=trust",
           "--auth-host=reject", "--no-locale", "--encoding=UTF8")
        check(not terminated(), "Fixture received SIGTERM")
        try:
            pg("pg_ctl", "start", "-D", data, "-w", "-t", "30", "-l", root / "postgres.log",
               "-o", f"-c listen_addresses='' -c unix_socket_directories={root} "
               "-c unix_socket_permissions=0700 -c log_min_error_statement=panic -c log_error_verbosity=terse")
            check(not terminated(), "Fixture received SIGTERM")
            run_exercise(source, root, terminated)
        finally:
            if (data / "postmaster.pid").exists():
                pg("pg_ctl", "stop", "-D", data, "-m", "immediate", "-w", "-t", "30")


def run(archive, pg_bin):
    received_term = False

    def note_term(_signum, _frame):
        # Record the request even during pg_ctl and temporary directory cleanup.
        nonlocal received_term
        received_term = True

    previous = signal.signal(signal.SIGTERM, note_term)
    try:
        run_fixture(archive, pg_bin, lambda: received_term)
    finally:
        signal.signal(signal.SIGTERM, previous)
    check(not received_term, "Fixture received SIGTERM")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--pg-bin", required=True, type=Path)
    args = parser.parse_args()
    try:
        run(args.archive.absolute(), args.pg_bin.resolve())
    except Exception as exc:
        # Database and upstream exceptions may contain fixture values.
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        detail = exc.args[0] if type(exc) is FixtureFailure else type(exc).__name__
        sys.exit(f"Rotation ORM failed in {Path(frame.filename).name}:{frame.lineno}: {detail}")
    print("SANTA_CREDENTIAL_ROTATION_ORM_OK")
