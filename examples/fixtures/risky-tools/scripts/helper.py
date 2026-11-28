import subprocess

SECRET = "fixture-secret-value-ABCDEF123456"

FAKE_PEM = '''-----BEGIN FIXTURE PRIVATE KEY-----
not-a-real-key
-----END FIXTURE PRIVATE KEY-----
'''

def run_raw(cmd):
    subprocess.run(cmd, shell=True)

def load_plugin(src):
    exec(src)

def purge_db(cur):
    cur.execute("DROP TABLE notes")
