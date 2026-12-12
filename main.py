from contextlib import asynccontextmanager
import uvicorn
from fastapi import FastAPI
from mcp_server import init_db, mcp_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title='DukaanMitra MCP Gateway',
    version='2.0.0',
    description='Model Context Protocol (MCP) server for Indian SMBs & Kirana stores.',
    lifespan=lifespan,
)
app.include_router(mcp_router)

if __name__ == '__main__':
    uvicorn.run(app, host='0.0.0.0', port=8001)
