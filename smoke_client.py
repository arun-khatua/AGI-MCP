import asyncio,json
from pathlib import Path
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
async def test():
    conf=json.loads((Path(__file__).parent/'clients/mcpServers.json').read_text())['mcpServers']['arun_workspace']
    async with stdio_client(StdioServerParameters(**conf)) as (r,w):
        async with ClientSession(r,w) as c:
            await c.initialize()
            names=[t.name for t in (await c.list_tools()).tools]
            assert len(set(names))==len(names)==38
            assert names==json.loads((await c.read_resource((await c.list_resources()).resources[0].uri)).contents[0].text)
            for name in ['clock__curr_time','capability_lookup','list_mcp_resources','list_mcp_resource_templates']:
                assert not (await c.call_tool(name,{})).isError
            print('PASS: stdio handshake, 38 unique tools, inventory and four read-only calls')
asyncio.run(test())
