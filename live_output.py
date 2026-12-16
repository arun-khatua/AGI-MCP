"""Short lived incremental output for existing approved handlers."""
import contextvars,json,os,secrets,selectors,signal,subprocess,threading,time,tempfile
import security,tool_policy
owner=contextvars.ContextVar('owner',default='stdio')
current=contextvars.ContextVar('current',default=None)
jobs={}
lock=threading.Lock()
def start(name,fn,args):
    who=owner.get()
    now=time.monotonic()
    with lock:
        for k in list(jobs):
            if jobs[k]['expires']<now:del jobs[k]
        if len(jobs)>=32 or sum(not j['done'] for j in jobs.values())>=3:raise ValueError('Job limit reached')
        key=secrets.token_urlsafe(20)
        j=jobs[key]=dict(owner=who,name=name,lines=[],done=False,expires=now+600,cv=threading.Condition(),result=None)
    def worker():
        current.set(j)
        try:
            result=json.loads(fn(args))
            for field in ('stdout','stderr'):
                if field in result:result[field]=security.redact_secrets(result[field])
        except Exception as e:result={'error':security.redact_secrets(str(e)[:500])}
        with j['cv']:
            j.update(done=True,result=result,expires=time.monotonic()+180)
            j['cv'].notify_all()
    threading.Thread(target=worker,daemon=True).start()
    return json.dumps({'job':key,'next':0,'poll':'read_output'})
def read(args):
    with lock:j=jobs.get(args['job'])
    if not j or j['owner']!=owner.get() or j['expires']<time.monotonic():raise PermissionError('Unknown or expired job')
    tool_policy.check(j['name'])
    if security.is_disconnected() or not security.ensure_permissions_file()['terminal.execute']['enabled']:raise PermissionError('Stopped')
    pos=max(0,int(args.get('offset',0)))
    with j['cv']:
        if not j['done'] and pos==len(j['lines']):j['cv'].wait(2)
        lines=j['lines'][pos:pos+32]
        end=pos+len(lines)
        done=j['done'] and end>=len(j['lines'])
        return json.dumps(dict(next=end,output=lines,done=done,result=j['result'] if done else None))
def run(argv,**kwargs):
    j=current.get()
    if j is None:return subprocess.run(argv,**kwargs)
    timeout=kwargs.pop('timeout')
    payload=kwargs.pop('input','') or ''
    kwargs.pop('capture_output');kwargs.pop('text')
    deadline=time.monotonic()+timeout
    data={'stdout':bytearray(),'stderr':bytearray()}
    pending={k:b'' for k in data}
    def emit(k,line):
        with j['cv']:
            if len(j['lines'])<256:
                j['lines'].append({k:security.redact_secrets(line.decode(errors='replace'))[:1500]})
            elif len(j['lines'])==256:j['lines'].append({'notice':'Preview capped at 256 lines'})
            j['cv'].notify_all()
    with tempfile.TemporaryFile() as inp,selectors.DefaultSelector() as sel:
        inp.write(payload.encode());inp.seek(0)
        proc=subprocess.Popen(argv,stdin=inp,stdout=-1,stderr=-1,start_new_session=True,**kwargs)
        try:
            for k in data:sel.register(getattr(proc,k),selectors.EVENT_READ,k)
            while sel.get_map() or proc.poll() is None:
                if time.monotonic()>deadline:raise TimeoutError('Execution timed out')
                if security.is_disconnected():raise PermissionError('Disconnected')
                tool_policy.check(j['name'])
                for item,_ in sel.select(.1):
                    k=item.data
                    b=os.read(item.fd,8192)
                    if not b:
                        sel.unregister(item.fd)
                        if pending[k]:emit(k,pending[k])
                        continue
                    data[k].extend(b)
                    if len(data[k])>1048576:raise ValueError('Output exceeded 1 MiB per stream')
                    lines=(pending[k]+b).replace(b'\r',b'\n').split(b'\n')
                    pending[k]=lines.pop()
                    for line in lines:emit(k,line)
            return subprocess.CompletedProcess(argv,proc.wait(),*(data[k].decode(errors='replace') for k in data))
        finally:
            if proc.poll() is None:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            proc.wait();proc.stdout.close();proc.stderr.close()
