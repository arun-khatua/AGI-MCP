import json,os,tempfile
from pathlib import Path
FILE=Path(__file__).with_name('disabled-tools.json')
def disabled():
    if not FILE.exists():return set()
    values=json.loads(FILE.read_text())
    if not isinstance(values,list):raise ValueError('Invalid tool policy')
    return set(values)
def change(name,enabled):
    names=disabled()
    if enabled:names.discard(name)
    else:names.add(name)
    with tempfile.NamedTemporaryFile('w',dir=FILE.parent,delete=False) as f:
        json.dump(sorted(names),f)
    os.replace(f.name,FILE)
def check(name):
    if name in disabled():raise PermissionError('Tool disabled in dashboard')
