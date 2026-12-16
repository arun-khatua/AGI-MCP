# Security

Run AGI-MCP only for trusted clients under an unprivileged Linux account. The default workspace is `~/Documents/ArunWorkspace`. Desktop, shell and process tools can affect data outside that directory. Use a disposable desktop for unfamiliar tasks.

Fresh installs start with realtime mode off and approval settings set to always. Some basic readings have separate controls. Review prompts, disable unused tools in the dashboard and disconnect if an action looks unexpected. Stop the client and any active jobs separately.

Keep client settings, logs, OAuth data, private keys and screen recordings out of commits. Review screenshots and terminal output for private information before sharing.

The optional HTTP bridge is experimental. The management script expects systemd user services and an external cloudflared binary in the parent directory. Starting its tunnel can expose desktop controls over the internet. Leave it off for local use. No deployed client registration, session or tunnel settings are distributed.

Report vulnerabilities privately to the maintainer. Use GitHub private vulnerability reporting when available. Keep sensitive details out of public issues.
