import sqlite3
import unittest
from export_names import names


class ExportTest(unittest.TestCase):
    def test_active_only(self):
        db = sqlite3.connect(':memory:')
        db.executescript('''
            create table gateway_api_key_identities(id, lifecycle);
            create table fresh_client_api_keys(api_key_id, secret_hash, name);
            insert into gateway_api_key_identities values(1,'active'),(2,'retired');
        ''')
        db.executemany('insert into fresh_client_api_keys values(?,?,?)',
                       [(1, 'A'*64, ' 编辑器 '), (2, 'b'*64, '旧名称')])
        self.assertEqual(names(db), {'a'*64: '编辑器'})
        db.execute('update fresh_client_api_keys set name=null')
        self.assertEqual(names(db), {})
        db.close()
