"""Incremental, read-only JSONL view. Never render payloads or malformed lines."""
import tkinter as tk
import json,os,ctypes
from security import redact_secrets
from ui_theme import PALETTE as P

class AuditView:
    def __init__(self,root,parent,box,path):
        self.box,self.path,self.root=box,path,root
        self.identity=None
        self.pos=0
        self.pending=b''
        self.guard=b''
        self.follow=tk.BooleanVar(value=True)
        self.status=tk.StringVar(value='Waiting for activity')
        bar=tk.Frame(parent,bg=P['card'])
        bar.pack(before=box.master,fill='x',padx=14,pady=(10,0))
        tk.Label(bar,textvariable=self.status,bg=P['card'],fg=P['accent'],anchor='w').pack(side='left')
        tk.Checkbutton(bar,text='Follow latest',variable=self.follow,command=self.jump,
            bg=P['card'],fg=P['text'],selectcolor=P['bg'],activebackground=P['card']).pack(side='right')
        box.configure(state='disabled',wrap='char')
        self.fd=-1
        try:
            lib=ctypes.CDLL(None)
            fd=lib.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC)
            if fd>=0:
                if lib.inotify_add_watch(fd,os.fsencode(path.parent),0xFCE)>=0:
                    root.tk.createfilehandler(fd,tk.READABLE,self.event)
                    self.fd=fd
                    root.bind('<Destroy>',self.close,add='+')
                else:os.close(fd)
        except (OSError,AttributeError):pass
        self.tick()
    def close(self,e):
        if e.widget==self.root and self.fd>=0:
            self.root.tk.deletefilehandler(self.fd)
            os.close(self.fd)
            self.fd=-1
    def event(self,fd,mask):
        try:os.read(fd,65536)
        except BlockingIOError:return
        self.refresh()
    def tick(self):
        self.refresh()
        self.root.after(1000 if self.fd>=0 else 120,self.tick)
    def jump(self):
        if self.follow.get():self.box.yview_moveto(0)
    def refresh(self):
        try:
            with self.path.open('rb') as f:
                st=os.fstat(f.fileno())
                key=(st.st_dev,st.st_ino)
                reset=key!=self.identity or st.st_size<self.pos
                if not reset and self.guard:
                    f.seek(self.pos-len(self.guard))
                    reset=f.read(len(self.guard))!=self.guard
                if reset:
                    self.identity=key
                    self.pos=max(0,st.st_size-262144)
                    self.guard=self.pending=b''
                    f.seek(self.pos)
                    if self.pos:f.readline()
                else:f.seek(self.pos)
                chunk=f.read(262144)
                self.pos=f.tell()
                self.guard=(self.guard+chunk)[-64:]
                if not chunk and not reset:return
        except FileNotFoundError:
            self.status.set('Waiting for activity')
            self.identity=None
            return
        except OSError:
            self.status.set('Log unavailable • retrying')
            return
        lines=(self.pending+chunk).split(b'\n')
        self.pending=lines.pop()[-65536:]
        b=self.box
        b.config(state='normal')
        if reset:b.delete('1.0','end')
        for raw in lines[-300:]:
            try:
                row=json.loads(raw)
                fields=[redact_secrets(str(row.get(k,'')).replace('\n',' ').replace('\r',' ')[:240]) for k in ('ts','status','module','action','detail')]
                ts,state,module,action,detail=fields
            except (ValueError,AttributeError,RecursionError):continue
            tag='ok' if state=='ok' else 'error' if state=='error' else 'ts'
            title=module if module==action else module+'.'+action
            b.insert('1.0',ts+'  ','ts','['+state+']  ',tag,title+'  '+detail+'\n',())
        b.delete('301.0','end-1c')
        b.configure(state='disabled')
        n=int(b.index('end-1c').split('.')[0])-1
        self.status.set(f'● LIVE   ·   {n} recent events' if n else '● LIVE   ·   Waiting for activity')
        self.jump()
