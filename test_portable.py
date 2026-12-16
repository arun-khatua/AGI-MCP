import asyncio,json,tempfile,time
from pathlib import Path
from unittest.mock import patch
from mcp.shared.memory import create_connected_server_and_client_session
import local_stdio as l, portable as p,security as s
async def test(root):
    s.ACTIVITY_LOG=root/'activity'
    s.PERMISSIONS_FILE=root/'permissions'
    s.DISCONNECT_FLAG=root/'stop'
    p.GRANT=root/'consent'
    p.ROOT=root/'scratch'
    async with create_connected_server_and_client_session(l.app) as client:
        ts=(await client.list_tools()).tools
        assert len(ts)==len(set(t.name for t in ts))==38
        resources=(await client.list_resources()).resources
        assert len(json.loads((await client.read_resource(resources[0].uri)).contents[0].text))==38
        async def call(n,**kw):
            r=await client.call_tool(n,kw)
            assert not r.isError,str(r.content)[:150]
            return r.content[0].text
        t=time.perf_counter()
        rows=[]
        for i in range(0,235,25):rows.extend(json.loads(await call('capability_lookup',offset=i))['results'])
        print(len(ts),len(rows),round((time.perf_counter()-t)*1000),'ms for 10 pages')
        assert len(set(x['name'] for x in rows))==235
        await call('clock__curr_time')
        assert len(json.loads(await call('read_mcp_resource',uri=p.RESOURCE)))==38
        p.GRANT.write_text(str(p.ROOT))
        await call('portable_workspace',action='create',name='demo.txt',text='OK')
        assert await call('portable_workspace',action='read',name='demo.txt')=='OK'
        for name in ['demo.txt','../other.txt','secret.key']:
            assert (await client.call_tool('portable_workspace',dict(action='create',name=name,text='overwrite'))).isError
        p.GRANT.unlink()
        with patch('tkinter.Tk',side_effect=PermissionError('No consent')):
            assert (await client.call_tool('portable_workspace',dict(action='list'))).isError
        s.DISCONNECT_FLAG.touch()
        assert (await client.call_tool('clock__curr_time',{})).isError
        print('PASS')
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:asyncio.run(test(Path(d)))
