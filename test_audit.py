import tempfile,json,tkinter as tk,time
from pathlib import Path
from audit_view import AuditView
with tempfile.TemporaryDirectory() as d:
 path=Path(d)/'activity.jsonl'
 r=tk.Tk();parent=tk.Frame(r);parent.pack();wrap=tk.Frame(parent);wrap.pack();box=tk.Text(wrap);box.pack()
 v=AuditView(r,parent,box,path);r.update()
 def data(name):return json.dumps(dict(ts='now',module=name,status='ok',action='demo',args='PRIVATE'))+'\n'
 def check(name):
    start=time.monotonic()
    while name not in box.get('1.0','1.end'):
        r.update()
        assert time.monotonic()-start<2,box.get('1.0','2.end')
    print(name,round((time.monotonic()-start)*1000,1),'ms')
 path.write_text(data('first'));check('first')
 with path.open('a') as f:f.write(data('next')[:-1])
 r.update();assert 'next' not in box.get('1.0','end')
 with path.open('a') as f:f.write('\n')
 check('next')
 path.write_text(data('other'));check('other')
 path.rename(path.with_suffix('.old'));path.write_text(data('rotate'));check('rotate')
 with path.open('a') as f:f.writelines(data(str(i)) for i in range(500))
 check('499')
 assert 'PRIVATE' not in box.get('1.0','end')
 print(v.status.get(),v.fd)
 r.destroy()
