"""One independent read of the runner's native ciphertext."""
from pathlib import Path
import sys
import types

from metadata_probe import checked
from physical_recipient import REJECTED

HISTORICAL = 'c61618d81dc53c1d9bbfad31526757be47bd88760ff12b7683cbdb4e51c86e78'
EXACT = 'e40c1d00f3f0e3320bf70aed2d88bee7c217ac2a23c7f19bcf2783c910b555e0'
READER = '51b2cb7db2f90e2c0a704a09d58edc95c31e8ddf1ef4beaaed40b2188ef292a0'


def main():
    mode, server, producer, scratch, digest, size, *portable = sys.argv[1:]
    server, scratch = Path(server), Path(scratch)
    checked(Path(producer), EXACT)
    path = server / 'restore_quarantine.py'
    raw = checked(path, READER)
    assert raw.count(HISTORICAL.encode()) == 1
    assert mode in ('reject', 'extract')
    sys.path.insert(0, str(server))
    if mode == 'reject':
        import restore_quarantine as reader
        assert reader.PROGRAMS['cold_backup.py'] == HISTORICAL
    else:
        reader = types.ModuleType('fixture_quarantine')
        exec(compile(raw.replace(HISTORICAL.encode(), EXACT.encode(), 1), str(path), 'exec'), reader.__dict__)
    encrypted = scratch / 'capture/backup.sealed'
    assert encrypted.stat().st_size == int(size)
    if mode == 'reject':
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        assert not portable
        key = load_pem_private_key((scratch / 'recipient.pem').read_bytes(), password=None)
        destination = scratch / 'historical-rejection'
        # The pinned reader reports one generic exception. Observe the exact
        # compatibility guard without changing its code, constants or imports.
        mismatches = []
        def trace(frame, event, arg):
            if frame.f_code is reader.compatibility.__code__ and event == 'exception':
                selection = frame.f_locals.get('selection', {})
                line = raw.decode().splitlines()[frame.f_lineno - 1]
                if ('selection[\'scope\']' in line and arg[0] is reader.QuarantineRejected
                        and selection['scope'] == 'azd-santa-native-cold-backup-selection-v1'
                        and selection['controller_sha256'] == reader.PROGRAMS['runtime_service.py']
                        and selection['backup_program_sha256'] == EXACT):
                    mismatches.append(True)
            return trace
        sys.settrace(trace)
        try:
            reader.extract(encrypted, digest, key, destination, maximum=512 * 1024**2)
        except reader.QuarantineRejected:
            assert mismatches == [True] and not (destination / 'complete.json').exists()
        else:
            raise AssertionError('Historical reader admitted the exact producer')
        finally:
            sys.settrace(None)
        # Authentication ran before the compatibility gate. Discard its
        # private staging copy before starting the independent positive read.
        (destination / 'archive.authenticated.tar').unlink()
    else:
        from restore_recipient_key import fingerprint, load

        bundle, encrypted_digest, recipient_digest, destination = portable
        key = load(Path(bundle), encrypted_digest)
        assert fingerprint(key) == recipient_digest
        receipt = reader.extract(encrypted, digest, key, destination, maximum=512 * 1024**2)
        assert receipt['ciphertext_sha256'] == digest and receipt['ciphertext_bytes'] == int(size)
        assert receipt['restore_accepted'] is False and receipt['current_authority_established'] is False


if __name__ == '__main__':
    if sys.argv[1:2] == ['extract']:
        try:
            main()
        except Exception:
            sys.exit(REJECTED.decode('ascii').rstrip('\n'))
    else:
        main()
