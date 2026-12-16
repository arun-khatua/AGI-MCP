"""Generate client entries from this installation, without changing other apps."""
import json,sys,os
from pathlib import Path
base=Path(__file__).resolve().parent
target=base/'clients'
target.mkdir(exist_ok=True)
python=base/'.localenv/bin/python'
if not python.exists():python=Path(sys.executable)
spec={'command':str(python),'args':[str(base/'local_stdio.py')]}
def write(name,obj):
    (target/name).write_text(json.dumps(obj,indent=2)+'\n')
write('mcpServers.json',{'mcpServers':{'arun_workspace':spec}})
write('servers.json',{'servers':{'arun_workspace':{'type':'stdio',**spec}}})
write('stdio.json',{'type':'stdio',**spec})
write('deepseek.patch.yml',[{'insert':[{'id':'mcp-server-arun-workspace','name':'@deepseek-ai/dsh-mcp-manager/server','config':{'serverName':'arun_workspace','transport':'stdio',**spec}}]}])
(target/'client.toml').write_text('[mcp_servers.arun_workspace]\n'+''.join(f'{key} = {json.dumps(val)}\n' for key,val in spec.items()))
