"""Opt-in pinned Zentral ORM test using a disposable PostgreSQL 18 Unix socket.

Run as a non-root user with the pinned upstream requirements installed:
  python -B tests/test_credential_rotation_orm.py --archive /path/to/source.tar.gz \
      --pg-bin /path/to/postgresql/18/bin
"""
import argparse
from contextlib import redirect_stderr, redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import traceback
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID


SERVER = Path(__file__).resolve().parents[1] / "experiments/server"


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
    check(archive.stat().st_size <= 50 * 1024 * 1024, "Zentral archive exceeds size limit")
    verified = Path(shutil.copyfile(archive, root / "source.tar.gz"))
    verify_archive(verified)
    prefix = "zentral-" + COMMIT
    with tarfile.open(verified, "r:gz") as bundle:
        members = bundle.getmembers()
        check(all(Path(item.name).parts[0] == prefix for item in members), "Unexpected archive root")
        bundle.extractall(root, members=members, filter="data")
    return root / prefix


def exercise_rotation(source, socket_dir):
    sys.path[:0] = [str(source / "server"), str(source)]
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
            list(EnrollmentSecret.objects.order_by("pk").values()),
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
            other = 1 - index
            before_invalidation, before_enrollments = snapshot()
            rotation.change_authority(None, fixture, index, action)
            secrets_before, enrollments_before = snapshot()
            check(secrets_before[other] == before_invalidation[other]
                  and enrollments_before == before_enrollments,
                  "Invalidation changed the unselected authority or enrollment rows")
            selected = EnrollmentSecret.objects.get(pk=fixture["devices"][index]["secret_id"])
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
            for row in secrets_before:
                if row["id"] == selected.pk:
                    row.update(secret=replacement, revoked_at=None, expired_at=None)
            check(snapshot() == (secrets_before, enrollments_before),
                  "Committed rotation changed unexpected rows or fields")
            fixture = updated
    connection.close()


def run(archive, pg_bin):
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
        pg("initdb", "-D", data, "--username=santa_fixture", "--auth-local=trust",
           "--auth-host=reject", "--no-locale", "--encoding=UTF8")
        try:
            pg("pg_ctl", "start", "-D", data, "-w", "-t", "30", "-l", root / "postgres.log",
               "-o", f"-c listen_addresses='' -c unix_socket_directories={root} "
               "-c unix_socket_permissions=0700 -c log_min_error_statement=panic -c log_error_verbosity=terse")
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                exercise_rotation(source, root)
        finally:
            if (data / "postmaster.pid").exists():
                pg("pg_ctl", "stop", "-D", data, "-m", "immediate", "-w", "-t", "30")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--pg-bin", required=True, type=Path)
    args = parser.parse_args()
    try:
        run(args.archive.resolve(), args.pg_bin.resolve())
    except Exception as exc:
        # Database and upstream exceptions may contain fixture values.
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        detail = exc.args[0] if type(exc) is FixtureFailure else type(exc).__name__
        sys.exit(f"Rotation ORM failed in {Path(frame.filename).name}:{frame.lineno}: {detail}")
    print("SANTA_CREDENTIAL_ROTATION_ORM_OK")
