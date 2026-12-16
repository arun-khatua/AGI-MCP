"""Offline capability lookup and consented local scratch files."""
import csv,datetime,json,os,re,stat
from pathlib import Path
import security as sec

BASE=Path(__file__).resolve().parent
ROOT=sec.WORKSPACE_ROOT/'Portable'
GRANT=BASE/'.portable-consent'
MAP={'exec_command':'terminal_run','apply_patch':'edit_file','view_image':'file_manage','web__run':'browser_control','mcp__nvidia_helper__window_step':'screen_capture, mouse_control','mcp__node_repl__js':'code_run','mcp__artifact_session__js':'code_run','mcp__codex_app__read_thread_terminal':'','mcp__codex_app__attach_worktree':'','mcp__codex_app__compile_latex_document':'terminal_run'}
def catalog(query=''):
    with (BASE/'inventory.csv').open() as f:
        for n,name in list(csv.reader(f))[1:]:
            if query.lower() not in name.lower() and query!=n: continue
            alt=None if name=="view_image" else MAP.get(name)
            state='native' if name in ('clock__curr_time','view_image','list_mcp_resources','list_mcp_resource_templates','read_mcp_resource') else 'partial alternative' if alt else 'requires external integration'
            yield {'id':int(n),'name':name,'status':state,'alternative':alt or None}

def shared(tool):
    return [
      tool('clock__curr_time','UTC time from the laptop',{},read_only=True),
      tool('capability_lookup','Look up reference names and availability. Catalog entries are not executable tools.',{'query':{'type':'string','maxLength':128},'offset':{'type':'integer','minimum':0}},read_only=True)]
def query(name,args):
    if name=='clock__curr_time':return datetime.datetime.now(datetime.timezone.utc).isoformat()
    items=list(catalog(args.get('query','')))
    start=args.get('offset',0)
    return json.dumps(dict(total=len(items),results=items[start:start+25]))
def scratch_schema(tool):
    return tool('portable_workspace','Local-only plain text scratch folder. List, read or create a new file. Never overwrites.',{'action':{'type':'string','enum':['list','read','create']},'name':{'type':'string'},'text':{'type':'string','maxLength':32768}},['action'])
def consent():
    if ROOT.resolve()!=ROOT:raise PermissionError('Invalid workspace')
    if GRANT.is_file() and not GRANT.is_symlink() and GRANT.read_text()==str(ROOT):return
    import tkinter as tk
    from tkinter import messagebox
    w=tk.Tk();w.withdraw()
    try:
        ok=messagebox.askyesno('Arun MCP • Local workspace',f'Allow local MCP clients running under this OS account to list, read and create plain text files in {ROOT}? This lasts until revoked. No overwrite, delete or execution.',default='no',parent=w)
    finally:w.destroy()
    if not ok:raise PermissionError('Consent declined')
    with GRANT.open('x') as f:f.write(str(ROOT))
def scratch(args):
    if sec.is_disconnected():raise PermissionError('Disconnected')
    act=args['action']
    scope='files.write' if act=='create' else 'files.read'
    if not sec.ensure_permissions_file()[scope]['enabled']:raise PermissionError('Disabled')
    pat=r'[a-zA-Z0-9_-]{1,64}\.(txt|md|json|csv)'
    name=args.get('name','')
    if act!='list' and not re.fullmatch(pat,name):raise ValueError('Use a simple .txt .md .json or .csv filename')
    consent()
    ROOT.mkdir(parents=True,exist_ok=True,mode=0o700)
    if ROOT.resolve()!=ROOT:raise PermissionError('Unsafe directory')
    directory=os.open(ROOT,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        if act=='list':return json.dumps(sorted(n for n in os.listdir(directory) if re.fullmatch(pat,n) and stat.S_ISREG(os.stat(n,dir_fd=directory,follow_symlinks=False).st_mode))[:200])
        if act=='create':
            raw=args['text'].encode()
            if len(raw)>32768:raise ValueError('32 KiB limit')
            fd=os.open(name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=directory)
            with os.fdopen(fd,'wb') as f:f.write(raw)
            return 'Created'
        if act!='read':raise ValueError('Unsupported action')
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>32768:raise PermissionError('Unsupported file')
            return sec.redact_secrets(f.read(32768).decode())
    finally:os.close(directory)

RESOURCE="arun://workspace/tools"
def extra(tool):
    return [
      tool('list_mcp_resources','List resources provided by this bridge',{},read_only=True),
      tool('list_mcp_resource_templates','List resource templates provided by this bridge',{},read_only=True),
      tool('read_mcp_resource','Read this bridge tool inventory',{'uri':{'type':'string','enum':[RESOURCE]}},['uri'],read_only=True),
      tool('view_image','Preview a local image scaled to 1280 pixels. Requires file approval.',{'path':{'type':'string','maxLength':4096}},['path'],read_only=True)]
def resources(name,args,tools):
    if name=='list_mcp_resources':return json.dumps([{'uri':RESOURCE,'name':'Arun tools','mimeType':'application/json'}])
    if name=='list_mcp_resource_templates':return '[]'
    if name=='read_mcp_resource':
        if args.get('uri')!=RESOURCE:raise ValueError('Unknown resource')
        return json.dumps([t['name'] for t in tools])
    if name!='view_image':raise ValueError('Unknown tool')
    import base64,io
    from PIL import Image
    path=sec.resolve_safe_path(args['path'],default_to_workspace=False)
    sec.authorize('files.read','view_image',f'Share image preview: {path}',sensitive=True)
    if not path.is_file() or path.stat().st_size>16_000_000:raise ValueError('Image must be under 16 MB')
    with Image.open(path,formats=['PNG','JPEG','WEBP']) as im:
        if im.width*im.height>24000000:raise ValueError('Image too large')
        im.thumbnail((1280,1280))
        out=io.BytesIO()
        im.convert('RGB').save(out,format='JPEG',quality=86)
    return [{'type':'image','mimeType':'image/jpeg','data':base64.b64encode(out.getvalue()).decode()}]
