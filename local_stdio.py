"""MCP stdio transport for a trusted client on the same desktop."""
import asyncio,os
import mcp.types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server
import actions,security,portable

app=Server('Arun Workspace')
schemas=actions.TOOLS+[portable.scratch_schema(actions._tool)]
@app.list_tools()
async def tools():
    return [types.Tool(**s) for s in schemas]

@app.list_resources()
async def list_resources():
    return [types.Resource(uri=portable.RESOURCE,name="Arun tools",mimeType="application/json")]
@app.read_resource()
async def read_resource(uri):
    if security.is_disconnected():raise PermissionError("Disconnected")
    return portable.resources('read_mcp_resource',{'uri':str(uri)},schemas)

@app.call_tool()
async def invoke(name,arguments):
    if security.is_disconnected():raise PermissionError('Disconnected')
    actions.tool_policy.check(name)
    security.check_rate_limit('local-stdio')
    if name=='read_mcp_resource':
        result=portable.resources(name,arguments,schemas)
    elif name=='portable_workspace':
        result=await asyncio.to_thread(portable.scratch,arguments)
        security.log_activity(name,arguments['action'],{},'ok','local workspace')
    else:
        result=await asyncio.to_thread(actions.call_tool,name,arguments)
    if isinstance(result,list):
        return [(types.ImageContent if x['type']=='image' else types.TextContent)(**x) for x in result]
    return [types.TextContent(type='text',text=str(result))]

async def main():
    async with stdio_server() as (reader,writer):
        await app.run(reader,writer,app.create_initialization_options())
if __name__=='__main__':
    os.umask(0o077)
    asyncio.run(main())
