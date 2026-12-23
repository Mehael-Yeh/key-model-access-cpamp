"""Export CPAMP v2 client names. Never log or publish the output."""
import json
from pathlib import Path
import re
import sqlite3
import sys


def names(db):
    result = {}
    for digest, label in db.execute('''
        SELECT k.secret_hash, k.name FROM fresh_client_api_keys k
        JOIN gateway_api_key_identities i ON i.id = k.api_key_id
        WHERE i.lifecycle = 'active' AND k.name IS NOT NULL
    '''):
        if not label.strip():
            continue
        digest = digest.lower()
        if not re.fullmatch('[0-9a-f]{64}', digest) or digest in result:
            raise ValueError('Invalid or ambiguous identity')
        result[digest] = label.strip()
    return result


if __name__ == '__main__':
    uri = Path(sys.argv[1]).resolve(strict=True).as_uri() + '?mode=ro'
    with sqlite3.connect(uri, uri=True) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        data = json.dumps(names(db), sort_keys=True)
        if len(data) >= 1 << 20:
            raise ValueError('Directory too large')
        print(data)
