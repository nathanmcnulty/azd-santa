"""Executed with the pinned Zentral image and its actual Django registry."""
import sys

from django.apps import apps
from django.db import connections
from realms.models import RealmUser

import restore_census as census


def observe(mode, key):
    connection = connections['default']
    if mode != 'source':
        assert not connection.connection
        connection.settings_dict['HOST'] = '/fixture-socket'
        connection.settings_dict['PORT'] = '5432'
    connection.ensure_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT current_user, session_user, inet_server_addr(), current_setting('listen_addresses'),
                       rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
                FROM pg_roles WHERE rolname=current_user
            """)
            user, session, address, listeners, *privileged = cursor.fetchone()
            assert user == session == 'zentral_runtime' and not any(privileged)
            if mode != 'source':
                assert address is None and listeners == ''
        row = RealmUser.objects.get(username='fixture-scim')
        if mode == 'mutated':
            assert RealmUser.objects.filter(pk=row.pk, scim_external_id='fixture-external').update(
                scim_external_id='fixture-target-only') == 1
            row.refresh_from_db()
        assert row.scim_external_id == ('fixture-target-only' if mode == 'mutated' else 'fixture-external')
        observed = census.collect(connection, apps, fingerprint_key=key)
        assert observed.receipt['complete_supported_data'] and not observed.manifest['unsupported']
        return observed
    finally:
        connection.close()


def main():
    mode = sys.argv[1]
    key = sys.stdin.buffer.read(32)
    observed = observe(mode, key)
    # Only fingerprints go back to the private fixture driver. They cover the
    # registry, migrations, complete catalog and each supported table/sequence.
    print('FINGERPRINT=' + observed.receipt['fingerprint'])


main()
