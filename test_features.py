import os,time,json,tempfile,sys
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
from tkinter import ttk
import capability_tab,security,tool_policy,live_output,actions
from modules import desktop_mod as d
assert os.environ.get('TEST_VIRTUAL_SCREEN')=='yes'
with tempfile.TemporaryDirectory() as td:
    t=Path(td)
    tool_policy.FILE=t/'flags'
    security.DISCONNECT_FLAG=t/'stop'
    security.PERMISSIONS_FILE=t/'permissions'
    security.ACTIVITY_LOG=t/'activity'
    root=tk.Tk();nb=ttk.Notebook(root);nb.pack()
    tree,mode,q,b=capability_tab.build(nb);root.update()
    assert len(tree.get_children())==38
    mode.set('Reference');assert len(tree.get_children())==235
    q.set('clock__curr_time');assert len(tree.get_children())==1
    tree.selection_set('clock__curr_time');root.update();b.invoke()
    try:actions.call_tool('clock__curr_time',{});raise AssertionError()
    except PermissionError:pass
    b.invoke();actions.call_tool('clock__curr_time',{})
    print('dashboard 38 / 235 filter, disable, re-enable PASS')
    with patch.object(d,'authorize',return_value='synthetic test'):
        for fast in (False,True):
            times=[]
            for i in range(6):
                start=time.monotonic();res=d.handle_screen_capture({'fast':fast})
                assert res[1]['mimeType']=='image/jpeg'
                times.append(time.monotonic()-start)
            print('fast',fast,'median ms',round(sorted(times)[3]*1000))
        try:d.handle_screen_capture({'target':'monitor','monitor_index':999});raise AssertionError()
        except ValueError:pass
    root.destroy()
    def sample(args):
        r=live_output.run([sys.executable,'-u','-c','import time,sys;print("first");time.sleep(1);print("last",file=sys.stderr)'],capture_output=True,text=True,timeout=3)
        return json.dumps(dict(exit_code=r.returncode))
    job=json.loads(live_output.start('code_run',sample,{}))['job']
    token=live_output.owner.set('other')
    try:live_output.read(dict(job=job));raise AssertionError()
    except PermissionError:pass
    live_output.owner.reset(token)
    part=json.loads(live_output.read(dict(job=job)))
    assert not part['done'] and part['output']==[{'stdout':'first'}],part
    events=part['output']
    while not part['done']:
        part=json.loads(live_output.read(dict(job=job,offset=part['next'])))
        events+=part['output']
    assert events[-1]=={'stderr':'last'} and part['result']['exit_code']==0
    print('intermediate stdout, stderr, final exit and client isolation PASS')
