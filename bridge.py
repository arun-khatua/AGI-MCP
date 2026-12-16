"""OAuth-protected AGI MCP bridge server for AGI MCP."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import html
import json
import os
import re
import secrets
import threading
import time
import urllib.parse as u
from pathlib import Path

from aiohttp import web

from actions import TOOLS, call_tool
import portable,live_output,tool_policy
from security import check_rate_limit, ensure_permissions_file, is_disconnected, log_activity, redact_secrets

base = Path(__file__).resolve().parent
root = Path.home() / "Documents/ArunWorkspace"
root.mkdir(parents=True, exist_ok=True)
if root.is_symlink() or root.resolve() != root:
    raise ValueError("ChatWorkspace must be a real directory, not a symlink")

pin = secrets.token_hex(8)


def private(name: str, data: str) -> None:
    p = base / name
    p.write_text(data, encoding="utf-8")
    p.chmod(0o600)


private("pin", pin)
ensure_permissions_file()

_reg_clients_file = base / "registered-clients.json"
_sessions_file = base / "oauth-sessions.json"

clients: dict[str, list[str]] = {}
if _reg_clients_file.exists():
    try:
        clients.update(json.loads(_reg_clients_file.read_text(encoding="utf-8")))
    except Exception:
        pass

refresh: dict[str, str] = {}
tokens: dict[str, float] = {}
if _sessions_file.exists():
    try:
        _sess = json.loads(_sessions_file.read_text(encoding="utf-8"))
        now_ts = time.time()
        tokens.update({k: float(v) for k, v in _sess.get("tokens", {}).items() if float(v) > now_ts})
        refresh.update({k: str(v) for k, v in _sess.get("refresh", {}).items()})
    except Exception:
        pass

codes: dict[str, tuple[str, str, str, float]] = {}
routes = web.RouteTableDef()


def _save_sessions() -> None:
    try:
        now_ts = time.time()
        live_tokens = {k: v for k, v in tokens.items() if v > now_ts}
        _sessions_file.write_text(json.dumps({"tokens": live_tokens, "refresh": refresh}) + "\n", encoding="utf-8")
        _sessions_file.chmod(0o600)
    except Exception:
        pass


def _save_clients() -> None:
    try:
        _reg_clients_file.write_text(json.dumps(clients) + "\n", encoding="utf-8")
        _reg_clients_file.chmod(0o600)
    except Exception:
        pass

# Persistent confidential OAuth client for Gemini / OAuth2 clients requiring Client ID + Client Secret
_oauth_secret_file = base / "oauth-secret.json"
if _oauth_secret_file.exists():
    _oauth_creds = json.loads(_oauth_secret_file.read_text(encoding="utf-8"))
else:
    _oauth_creds = {
        "client_id": "arunfixed-mcp-" + secrets.token_hex(6),
        "client_secret": secrets.token_urlsafe(32),
    }
    _oauth_secret_file.write_text(json.dumps(_oauth_creds, indent=2) + "\n", encoding="utf-8")
    _oauth_secret_file.chmod(0o600)

CONFIDENTIAL_CLIENT_ID: str = _oauth_creds["client_id"]
CONFIDENTIAL_CLIENT_SECRET: str = _oauth_creds["client_secret"]

# Short-lived idempotency cache to prevent duplicate execution during network retries
_IDEM_LOCK = threading.Lock()
_IDEM_CACHE: dict[str, tuple[float, dict]] = {}


def url() -> str:
    return (base / "origin").read_text(encoding="utf-8").strip()


def key() -> str:
    return secrets.token_urlsafe(32)


def j(o: dict, status: int = 200) -> web.Response:
    return web.Response(
        text=json.dumps(o, separators=(",", ":")),
        status=status,
        content_type="application/json",
        headers={"Cache-Control": "no-store"},
    )


@routes.get("/")
async def index(r: web.Request) -> web.Response:
    return web.Response(
        text=(
            "<meta name=viewport content='width=device-width'><title>AGI MCP</title>"
            "<link rel=icon type=image/png href=/logo.png>"
            "<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
            "background:#09090b;color:#fff;font:16px system-ui}"
            ".card{background:#111114;border:1px solid #27272d;border-radius:14px;padding:26px;text-align:center;max-width:420px}"
            "img{width:48px;height:48px;border-radius:12px;margin-bottom:10px}p{color:#a1a1aa;font-size:14px}</style>"
            "<div class=card><img src=/logo.png alt='AGI MCP'><h2>AGI MCP Server Online</h2>"
            "<p>Connect using your AI client's MCP / OAuth connector at <code>/mcp</code>.</p></div>"
        ),
        content_type="text/html",
    )


@routes.get("/.well-known/oauth-protected-resource/mcp")
@routes.get("/.well-known/oauth-protected-resource")
async def resource(r: web.Request) -> web.Response:
    return j(dict(resource=url() + "/mcp", authorization_servers=[url()], scopes_supported=["workspace"]))


@routes.get("/.well-known/oauth-authorization-server")
async def meta(r: web.Request) -> web.Response:
    a = url()
    return j(
        dict(
            issuer=a,
            authorization_endpoint=a + "/authorize",
            token_endpoint=a + "/token",
            registration_endpoint=a + "/register",
            response_types_supported=["code"],
            grant_types_supported=["authorization_code", "refresh_token"],
            token_endpoint_auth_methods_supported=["none", "client_secret_post", "client_secret_basic"],
            code_challenge_methods_supported=["S256"],
            scopes_supported=["workspace"],
            authorization_response_iss_parameter_supported=True,
        )
    )


def allowed(uri: str) -> bool:
    patterns = (
        r"https://chatgpt\.com/(connector_platform_oauth_redirect|connector/oauth/[a-zA-Z0-9_-]+)",
        r"https://([a-z0-9-]+\.)?google\.com/.*",
        r"https://([a-z0-9-]+\.)?googleapis\.com/.*",
        r"https://([a-z0-9-]+\.)?googleusercontent\.com/.*",
        r"https://claude\.ai/.*",
        r"http://(localhost|127\.0\.0\.1)(:\d+)?/.*",
    )
    return any(re.fullmatch(p, uri) for p in patterns)


@routes.post("/register")
async def register(r: web.Request) -> web.Response:
    a = await r.json()
    uris = a.get("redirect_uris", [])
    if len(clients) > 500 or not uris or not all(allowed(x) for x in uris):
        log_activity("oauth", "register", {"uris": uris}, "error", detail="invalid_redirect_uris")
        raise web.HTTPBadRequest(text="Invalid or unsupported redirect_uris")
    c = key()
    clients[c] = uris
    _save_clients()
    log_activity("oauth", "register", {"cid": c, "uris": uris}, "ok")
    return j(
        dict(
            client_id=c,
            redirect_uris=uris,
            token_endpoint_auth_method="none",
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
        ),
        201,
    )


@routes.get("/logo.png")
async def logo_png(r: web.Request) -> web.Response:
    lp = base / "logo.png"
    if not lp.is_file():
        raise web.HTTPNotFound()
    return web.FileResponse(lp, headers={"Cache-Control": "public, max-age=3600"})


@routes.route("*", "/authorize")
async def auth(r: web.Request) -> web.Response:
    a = r.query
    cid = a.get("client_id", "")
    uri = a.get("redirect_uri", "")
    is_confidential = secrets.compare_digest(cid, CONFIDENTIAL_CLIENT_ID)

    base_url = url().rstrip("/")
    res_param = (a.get("resource") or "").strip().rstrip("/")
    res_ok = (not res_param) or (res_param in (base_url, base_url + "/mcp"))

    if is_confidential:
        if not uri.startswith(("https://", "http://localhost", "http://127.0.0.1")) or a.get("response_type") != "code":
            log_activity("oauth", "authorize_get", {"cid": cid, "uri": uri}, "error", detail="bad_confidential_params")
            raise web.HTTPBadRequest(text="Invalid OAuth parameters (redirect_uri or response_type)")
        challenge = a.get("code_challenge", "")
        if challenge and a.get("code_challenge_method") != "S256":
            log_activity("oauth", "authorize_get", {"cid": cid}, "error", detail="bad_challenge_method")
            raise web.HTTPBadRequest(text="Unsupported code_challenge_method (expected S256)")
    else:
        if cid and cid not in clients and allowed(uri) and a.get("code_challenge_method") == "S256" and a.get("code_challenge"):
            clients[cid] = [uri]
            _save_clients()
            log_activity("oauth", "auto_register", {"cid": cid, "uri": uri}, "ok")
        if (
            uri not in clients.get(cid, [])
            or a.get("code_challenge_method") != "S256"
            or not a.get("code_challenge")
            or a.get("response_type") != "code"
            or not res_ok
        ):
            reason = f"cid_known={cid in clients},uri_ok={uri in clients.get(cid, [])},s256={a.get('code_challenge_method')=='S256'},has_chal={bool(a.get('code_challenge'))},rt={a.get('response_type')},res_ok={res_ok}"
            log_activity("oauth", "authorize_get", {"cid": cid}, "error", detail=f"bad_public_params:{reason}")
            raise web.HTTPBadRequest(text=f"OAuth invalid parameters ({reason}).")
        challenge = a["code_challenge"]

    if r.method == "GET":
        parsed_uri = u.urlparse(uri)
        redirect_origin = f"{parsed_uri.scheme}://{parsed_uri.netloc}" if parsed_uri.scheme and parsed_uri.netloc else ""
        csp_form = " ".join(x for x in ("'self'", "https://chatgpt.com", redirect_origin) if x)
        return web.Response(
            text=(
                "<meta name=viewport content='width=device-width'><title>AGI MCP</title>"
                "<link rel=icon type=image/png href=/logo.png>"
                "<style>"
                "@keyframes bgShift{0%,100%{background-position:0% 50%}50%{background-position:100% 50%}}"
                "@keyframes cardIn{from{opacity:0;transform:translateY(16px)}to{opacity:1;transform:translateY(0)}}"
                "@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(255,255,255,.55)}75%{box-shadow:0 0 0 11px rgba(255,255,255,0)}100%{box-shadow:0 0 0 0 rgba(255,255,255,0)}}"
                "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font:16px/1.5 system-ui,-apple-system,sans-serif;"
                "background:linear-gradient(-45deg,#050507,#111114,#09090b,#18181c);background-size:300% 300%;animation:bgShift 12s ease infinite;color:#ffffff}"
                ".card{width:min(460px,90vw);background:rgba(17,17,20,.92);border:1px solid #27272d;border-radius:16px;padding:28px;"
                "box-shadow:0 24px 70px rgba(0,0,0,.75);animation:cardIn .4s ease-out}"
                ".brand{display:flex;align-items:center;gap:12px;margin-bottom:8px}"
                ".brand img{width:40px;height:40px;border-radius:10px;border:1px solid #27272d}"
                ".badge{display:inline-flex;align-items:center;gap:8px;font-size:12px;font-weight:700;letter-spacing:.08em;color:#ffffff;text-transform:uppercase}"
                ".dot{width:9px;height:9px;border-radius:50%;background:#ffffff;animation:pulse 1.8s infinite}"
                "h1{margin:8px 0;font-size:24px;color:#ffffff}p{color:#a1a1aa;font-size:14px;margin:0 0 18px}"
                "input{width:100%;box-sizing:border-box;padding:13px 14px;border-radius:10px;border:1px solid #27272d;background:#09090b;color:#fff;font-size:16px;outline:none;transition:border-color .2s}"
                "input:focus{border-color:#ffffff}"
                "button{width:100%;margin-top:12px;padding:13px;border:0;border-radius:10px;background:#ffffff;color:#09090b;font-size:16px;font-weight:700;cursor:pointer;transition:transform .15s,background .2s}"
                "button:hover{background:#d4d4d8;transform:translateY(-1px)}"
                "</style>"
                "<div class=card><div class=brand><img src=/logo.png alt='AGI MCP'><div class=badge><span class=dot></span>AGI MCP</div></div>"
                "<h1>Connect AI to Laptop</h1>"
                "<p>Protected by 19 revocable permission scopes, isolated sandboxing, and audit logs.</p>"
                "<form method=post><input type=password name=pin placeholder='Paste local pairing code' required>"
                "<button type=submit>Authorize & Connect</button></form></div>"
            ),
            content_type="text/html",
            headers={
                "Content-Security-Policy": f"default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action {csp_form}",
                "Referrer-Policy": "same-origin",
                "Cache-Control": "no-store",
            },
        )

    if r.method != "POST" or (r.headers.get("Origin") and r.headers.get("Origin") != url()):
        log_activity("oauth", "authorize_post", {"cid": cid, "origin": r.headers.get("Origin")}, "error", detail="origin_mismatch")
        raise web.HTTPForbidden(text="Please reopen the login link from your AI client.")
    if is_disconnected():
        raise web.HTTPForbidden(text="Emergency disconnect is active. Run ./manage.sh reconnect locally first.")
    form_data = await r.post()
    if not secrets.compare_digest(form_data.get("pin", "").strip().encode(), pin.encode()):
        log_activity("oauth", "authorize_post", {"cid": cid}, "error", detail="pin_mismatch")
        raise web.HTTPForbidden(text="Pairing code did not match. Go back and copy the latest code from AGI MCP.")
    c = key()
    codes[c] = (cid, uri, challenge, time.time() + 90)
    redir_url = uri + ("&" if "?" in uri else "?") + u.urlencode(dict(code=c, state=a.get("state", ""), iss=url()))
    log_activity("oauth", "authorize_post", {"cid": cid, "uri": uri}, "ok")
    safe_url = html.escape(redir_url, quote=True)
    return web.Response(
        text=(
            f"<meta charset=utf-8><meta http-equiv=refresh content='0;url={safe_url}'>"
            "<title>Redirecting...</title>"
            "<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
            "background:#09090b;color:#fff;font:16px system-ui}"
            ".card{background:#111114;border:1px solid #27272d;border-radius:14px;padding:24px;text-align:center}"
            "a{display:inline-block;margin-top:12px;padding:10px 18px;background:#fff;color:#09090b;border-radius:8px;text-decoration:none;font-weight:700}</style>"
            f"<div class=card><h2>Authorized!</h2><p>Returning to your AI client...</p><a href='{safe_url}'>Continue</a></div>"
        ),
        content_type="text/html",
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


def _extract_client_creds(r: web.Request, post_data) -> tuple[str, str]:
    cid = post_data.get("client_id", "")
    csec = post_data.get("client_secret", "")
    auth_hdr = r.headers.get("Authorization", "")
    if auth_hdr.startswith("Basic "):
        try:
            raw = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8")
            if ":" in raw:
                b_id, b_sec = raw.split(":", 1)
                cid = cid or u.unquote_plus(b_id)
                csec = csec or u.unquote_plus(b_sec)
        except Exception:
            pass
    return cid, csec


@routes.post("/token")
async def token(r: web.Request) -> web.Response:
    if is_disconnected():
        tokens.clear()
        refresh.clear()
        return j({"error": "access_denied", "error_description": "Emergency disconnect active"}, 403)

    if (r.content_type or "").lower() == "application/json":
        try:
            a = await r.json()
        except Exception:
            a = {}
    else:
        a = await r.post()
    cid, csec = _extract_client_creds(r, a)
    is_conf = secrets.compare_digest(cid, CONFIDENTIAL_CLIENT_ID)
    if is_conf and not secrets.compare_digest(csec, CONFIDENTIAL_CLIENT_SECRET):
        log_activity("oauth", "token_post", {"cid": cid}, "error", detail="invalid_client_secret")
        return j({"error": "invalid_client"}, 401)

    if a.get("grant_type") == "refresh_token":
        old = refresh.pop(a.get("refresh_token"), None)
        if not old or old != cid:
            log_activity("oauth", "token_refresh", {"cid": cid}, "error", detail="invalid_grant")
            return j({"error": "invalid_grant"}, 400)
        log_activity("oauth", "token_refresh", {"cid": cid}, "ok")
        return issue(old)

    v = codes.pop(a.get("code"), None)
    if not v or v[0] != cid or v[1] != a.get("redirect_uri") or v[3] < time.time() or a.get("grant_type") != "authorization_code":
        log_activity("oauth", "token_post", {"cid": cid, "grant": a.get("grant_type")}, "error", detail="invalid_code_or_redirect")
        return j({"error": "invalid_grant"}, 400)

    expected_challenge = v[2]
    if expected_challenge:
        h = base64.urlsafe_b64encode(hashlib.sha256(a.get("code_verifier", "").encode()).digest()).decode().rstrip("=")
        if expected_challenge != h:
            log_activity("oauth", "token_post", {"cid": cid}, "error", detail="pkce_mismatch")
            return j({"error": "invalid_grant"}, 400)
    elif not is_conf:
        return j({"error": "invalid_grant"}, 400)

    log_activity("oauth", "token_post", {"cid": cid}, "ok")
    return issue(v[0])


def issue(cid: str) -> web.Response:
    t = key()
    rt = key()
    tokens[t] = time.time() + 86400
    refresh[rt] = cid
    _save_sessions()
    return j(dict(access_token=t, refresh_token=rt, token_type="Bearer", expires_in=86400, scope="workspace"))


@routes.route("*", "/mcp")
async def mcp(r: web.Request) -> web.Response:
    if is_disconnected():
        tokens.clear()
        refresh.clear()
        raise web.HTTPUnauthorized(
            headers={"WWW-Authenticate": f'Bearer resource_metadata="{url()}/.well-known/oauth-protected-resource/mcp", scope="workspace"'}
        )

    tok = r.headers.get("Authorization", "").removeprefix("Bearer ")
    if tokens.get(tok, 0) < time.time():
        raise web.HTTPUnauthorized(
            headers={"WWW-Authenticate": f'Bearer resource_metadata="{url()}/.well-known/oauth-protected-resource/mcp", scope="workspace"'}
        )
    if r.method != "POST":
        raise web.HTTPMethodNotAllowed(r.method, ["POST"])

    try:
        a = await r.json()
    except Exception:
        return j(dict(jsonrpc="2.0", id=None, error=dict(code=-32700, message="Parse error")), 400)

    if not isinstance(a, dict) or a.get("jsonrpc") != "2.0":
        return j(dict(jsonrpc="2.0", id=a.get("id") if isinstance(a, dict) else None, error=dict(code=-32600, message="Invalid Request")), 400)

    m = a.get("method")
    p = a.get("params", {}) or {}
    out = dict(jsonrpc="2.0", id=a.get("id"))
    if "id" not in a:
        return web.Response(status=202)

    if m == "initialize":
        v = dict(
            protocolVersion=p.get("protocolVersion", "2025-06-18"),
            capabilities={"tools": {}, "resources": {}},
            serverInfo=dict(name="AGI MCP", version="3.0"),
        )
    elif m == "resources/list":
        v={"resources":json.loads(portable.resources("list_mcp_resources",{},TOOLS))}
    elif m == "resources/templates/list":
        v={"resourceTemplates":[]}
    elif m == "resources/read":
        if p.get("uri")!=portable.RESOURCE:
            return j(dict(**out,error=dict(code=-32002,message="Unknown resource")))
        v={"contents":[{"uri":portable.RESOURCE,"mimeType":"application/json","text":portable.resources("read_mcp_resource",p,TOOLS)}]}
    elif m == "tools/list":
        v = {"tools": TOOLS}
    elif m == "tools/call":
        tname = p.get("name")
        targs = p.get("arguments", {})
        if not isinstance(tname, str) or not isinstance(targs, dict):
            return j(dict(**out, error=dict(code=-32602, message="Invalid tool call params")), 400)

        if tname in tool_policy.disabled():return j(dict(**out,result=dict(isError=True,content=[dict(type="text",text="Tool disabled")])))
        idem_key = r.headers.get("X-Idempotency-Key")
        if tname in ("read_output","screen_capture","screen_monitor"):idem_key=None
        if idem_key:
            idem_key = hashlib.sha256(json.dumps([tok,idem_key,tname,targs],sort_keys=True).encode()).hexdigest()
        if idem_key:
            now = time.time()
            with _IDEM_LOCK:
                for k in [k for k, (exp, _) in _IDEM_CACHE.items() if exp < now]:
                    del _IDEM_CACHE[k]
                if idem_key in _IDEM_CACHE:
                    return j(dict(**out, result=_IDEM_CACHE[idem_key][1]))

        try:
            check_rate_limit(tok)
            live_output.owner.set(hashlib.sha256(tok.encode()).digest())
            res = await asyncio.to_thread(call_tool, tname, targs)
            v = dict(content=res) if isinstance(res, list) else dict(content=[dict(type="text", text=str(res))])
            if idem_key:
                with _IDEM_LOCK:
                    _IDEM_CACHE[idem_key] = (time.time() + 60.0, v)
        except Exception as exc:
            v = dict(isError=True, content=[dict(type="text", text=redact_secrets(f"Error: {exc}"))])
    elif m == "ping":
        v = {}
    else:
        return j(dict(**out, error=dict(code=-32601, message="Unknown method")))

    return j(dict(**out, result=v))


if __name__ == "__main__":
    os.umask(0o077)
    app = web.Application(client_max_size=2_097_152)
    app.add_routes(routes)
    web.run_app(app, host="127.0.0.1", port=18796, access_log=None)
