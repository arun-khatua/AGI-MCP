#!/bin/bash
set -eu
umask 077
cd "$(dirname "$(realpath "$0")")"
active(){ systemctl --user is-active --quiet "$1.service"; }
run_unit(){ systemd-run --user --collect --quiet --unit="$1" --property=RuntimeMaxSec=infinity /usr/bin/python3 "$PWD/$2"; }

pair(){
 active arun-mcp-test && active arun-cloud-test || { echo "Run ./manage.sh start first"; exit 1; }
 if active arun-pair; then systemctl --user restart arun-pair.service; else run_unit arun-pair pair.py; fi
}

status(){
 for u in arun-mcp-test arun-cloud-test arun-pair; do printf '%s: ' "$u"; systemctl --user is-active "$u" || true; done
 if [ -f disconnect.flag ]; then echo "Emergency disconnect: ACTIVE"; else echo "Emergency disconnect: inactive"; fi
 python3 -c 'import security; mode="REALTIME" if security.is_realtime_mode() else "STRICT"; print(f"Control mode: {mode} | Cloudflare: free")'
 active arun-cloud-test && active arun-mcp-test || return 1
 addr=$(cat origin)
 [[ "$addr" =~ ^https://[a-z0-9-]+\.trycloudflare\.com$ ]] || return 1
 echo "Server URL: $addr/mcp"
 curl --max-time 10 -fsS "$addr/.well-known/oauth-authorization-server" | python3 -c 'import json,sys;assert json.load(sys.stdin)["issuer"]==sys.argv[1]' "$addr"
 code=$(curl --max-time 10 -sS -o /dev/null -w '%{http_code}' "$addr/mcp")
 echo "Anonymous access: HTTP $code (expected 401)"
 test "$code" = 401
}

case "${1:-status}" in
status) status;;
stdio) exec "$PWD/.localenv/bin/python" "$PWD/local_stdio.py";;
revoke-local) python3 -c 'from portable import GRANT; GRANT.unlink(missing_ok=True)' ;;

pair) pair;;
disconnect)
 python3 -c 'import security; security.trigger_emergency_disconnect("CLI disconnect")'
 for u in arun-cloud-test arun-mcp-test arun-pair; do if active "$u"; then systemctl --user stop "$u.service"; fi; done
 echo 'Emergency disconnect activated and services stopped.';;
reconnect)
 python3 -c 'import security; security.clear_disconnect()'
 echo 'Emergency disconnect cleared. Run ./manage.sh start to restart services.';;
mode)
 case "${2:-}" in
   realtime) python3 -c 'import security; security.set_realtime_mode(True); print("Realtime Control Mode: ON")';;
   strict) python3 -c 'import security; security.set_realtime_mode(False); print("Strict Approval Mode: ON")';;
   *) python3 -c 'import security; print("Mode:", "realtime" if security.is_realtime_mode() else "strict")';;
 esac;;
perms)
 shift
 python3 -c '
import json, sys, security
args = sys.argv[1:]
if not args:
    print(json.dumps(security.ensure_permissions_file(), indent=2))
elif len(args) >= 2:
    scope = args[0]
    enabled = None
    approval = None
    for a in args[1:]:
        if a in ("on", "true", "enable"): enabled = True
        elif a in ("off", "false", "disable"): enabled = False
        elif a in ("auto", "sensitive", "always"): approval = a
    print(json.dumps(security.set_scope_permission(scope, enabled, approval), indent=2))
else:
    print("Usage: ./manage.sh perms [scope] [on|off] [auto|sensitive|always]")
' "$@";;
dashboard)
 /usr/bin/python3 "$PWD/dashboard.py" &;;
logs)
 tail -n "${2:-30}" activity.jsonl 2>/dev/null || echo "No activity logs yet.";;
restart)
 for u in arun-mcp-test arun-pair; do if active "$u"; then systemctl --user stop "$u.service"; fi; done
 "$0" start;;
stop) for u in arun-cloud-test arun-mcp-test arun-pair; do if active "$u"; then systemctl --user stop "$u.service"; fi; done; echo 'Stopped.';;
start)
 mkdir -p "$HOME/Documents/Codex/ChatWorkspace"
 if ! active arun-mcp-test; then
   run_unit arun-mcp-test bridge.py
   for i in {1..30}; do if curl -s --max-time 1 -o /dev/null http://127.0.0.1:18796/mcp; then break; fi; sleep .3; done
   active arun-mcp-test || { echo 'Bridge failed. Check journalctl --user -u arun-mcp-test'; exit 1; }
 fi
 if ! active arun-cloud-test; then
   : > run.log
   systemd-run --user --collect --quiet --unit=arun-cloud-test --property=RuntimeMaxSec=infinity --property="StandardOutput=file:$PWD/run.log" --property=StandardError=inherit "$(realpath ../cloudflared)" tunnel --url http://127.0.0.1:18796 --protocol http2 --no-autoupdate
   for i in {1..40}; do
     addr=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' run.log | head -1)
     [ -n "$addr" ] && break
     sleep 1
   done
   [ -n "${addr:-}" ] || { echo 'No tunnel address yet. Retry start or stop the services.'; exit 1; }
   printf '%s\n' "$addr" >origin.tmp
   mv origin.tmp origin
 fi
 if ! active arun-pair; then pair; fi
 sleep 1
 status || { echo 'Tunnel not ready. Run ./manage.sh status again shortly.'; exit 1; };;
*) echo 'Usage: ./manage.sh start|stdio|revoke-local|restart|status|pair|stop|disconnect|reconnect|mode|perms|dashboard|logs'; exit 2;;
esac
