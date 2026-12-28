"""Local-only fresh install input. Only a sealed envelope may reach stdout."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


def read_settings(path):
    if path != path.resolve(strict=True):
        raise PermissionError('Canonical input required')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise PermissionError('Private input required')
        raw = stream.read(4097)
    pairs = [line.split('=', 1) for line in raw.decode('ascii').splitlines()]
    settings = dict(pairs)
    keys = {'AZD_SANTA_ENTRA_' + name for name in ('TENANT_ID', 'CLIENT_ID', 'OPERATOR_OBJECT_ID', 'CLIENT_SECRET')}
    if 'AZD_SANTA_ENTRA_MANAGED_IDENTITY_ID' in settings:
        keys.remove('AZD_SANTA_ENTRA_CLIENT_SECRET')
        keys.add('AZD_SANTA_ENTRA_MANAGED_IDENTITY_ID')
    if 'AZD_SANTA_ENTRA_ADMIN_GROUP_ID' in settings:
        keys.add('AZD_SANTA_ENTRA_ADMIN_GROUP_ID')
    if (len(raw) > 4096 or len(pairs) != len(keys) or set(settings) != keys or any(
            not re.fullmatch(r'[A-Za-z0-9_.~-]{1,512}' if name.endswith('_SECRET')
                             else r'/subscriptions/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/resourceGroups/rg-azd-santa-vm-[a-z0-9][a-z0-9-]{1,31}/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/id-santa-operator' if name == 'AZD_SANTA_ENTRA_MANAGED_IDENTITY_ID'
                             else r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', value)
            for name, value in settings.items())):
        raise ValueError('Invalid private input')
    return settings


def seal(settings, public, digest, instance, origin):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import sealed_setup as setup
    raw = base64.b64decode(public, validate=True)
    key = serialization.load_der_public_key(raw)
    setup.require(isinstance(key, rsa.RSAPublicKey) and key.key_size == 3072
                  and key.public_numbers().e == 65537 and setup.origin(origin) == origin
                  and re.fullmatch('[a-f0-9]{64}', digest))
    recipient = setup.Recipient(key, hashlib.sha256(raw).hexdigest(), digest,
                                setup.target_digest(instance, origin), 'install-entra', origin)
    return recipient._encrypt(settings)


if __name__ == '__main__':
    try:
        # -I excludes the working directory and user site packages.
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        environment, *args = sys.argv[1:]
        if not re.fullmatch('[a-z0-9-]{2,32}', environment):
            raise ValueError()
        settings = read_settings(Path.home() / '.config/azd-santa' / (environment + '.entra'))
        if args:
            print(json.dumps(seal(settings, *args), separators=(',', ':')))
    except ImportError:
        raise SystemExit(2) from None
    except OSError:
        raise SystemExit(3) from None
    except ValueError:
        raise SystemExit(4) from None
    except Exception:
        raise SystemExit(1) from None
