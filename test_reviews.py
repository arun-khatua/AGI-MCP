import tempfile,security as s,actions,portable,tool_policy,json
from unittest.mock import patch
from pathlib import Path
from jsonschema import Draft202012Validator
specs=actions.TOOLS+[portable.scratch_schema(actions._tool)]
for spec in specs:Draft202012Validator.check_schema(spec['inputSchema'])
assert len({t['name'] for t in specs})==38
with tempfile.TemporaryDirectory() as td:
 root=Path(td)
 s.PERMISSIONS_FILE=root/'permissions.json'
 s.ACTIVITY_LOG=root/'activity'
 s.DISCONNECT_FLAG=root/'stop'
 s.REALTIME_FLAG=root/'realtime'
 tool_policy.FILE=root/'off'
 perms=s.ensure_permissions_file()
 for cfg in perms.values():cfg['approval']='always'
 s.PERMISSIONS_FILE.write_text(json.dumps(perms))
 s.set_basic_readings(True)
 with patch.object(s,'_prompt_tk_approval',side_effect=PermissionError('asked')) as prompt:
    for metric in sorted(s.BASIC_READINGS):
        if metric.startswith('get_'):out=actions.call_tool('system_settings',{'action':metric})
        else:out=actions.call_tool('system_monitor',{'metric':metric})
        assert out and out!='{}',metric
    assert not prompt.called
    for scope,act in [('system.monitor','network'),('system.monitor','all'),('terminal.execute','run'),('files.delete','delete'),('screen.read','capture.full')]:
        try:s.authorize(scope,act,'test',risk='LOW')
        except PermissionError as e:assert str(e)=='asked'
        else:raise AssertionError(act)
    s.set_scope_permission('system.monitor',enabled=False)
    try:s.authorize('system.monitor','cpu','test',risk='LOW')
    except PermissionError:pass
    else:raise AssertionError()
    print('PASS 38 schemas, 7 basic readings, 5 approval boundaries and disabled scope')
