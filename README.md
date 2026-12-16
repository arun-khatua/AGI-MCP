<div align="center">

<img src="logo.png" width="92" alt="AGI-MCP logo">

# AGI-MCP

**Connect an MCP client to your Linux desktop. Review actions as they happen.**

![Linux](https://img.shields.io/badge/Linux-X11-152238?style=flat-square&logo=linux&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.11%2B-286BA2?style=flat-square&logo=python&logoColor=white)
![Tools](https://img.shields.io/badge/stdio-38_tools-13786D?style=flat-square)
[![License](https://img.shields.io/badge/License-Apache_2.0-6542A6?style=flat-square)](LICENSE)

[Demo](#demo) · [Quick start](#quick-start) · [Client setup](#connect-your-client) · [Walkthrough](#guided-walkthrough) · [Security](SECURITY.md)

</div>

AGI-MCP lets a trusted assistant work with documents, inspect system status and control desktop apps through the Model Context Protocol. The local server runs as a child process of your client. No API key or public endpoint is required to run the server.

## Demo

[![Animated desktop demo showing VS Code, Chrome and Gmail](docs/preview.gif)](https://arun-khatua.github.io/AGI-MCP/)

**[Watch the full video with sound controls ↗](https://arun-khatua.github.io/AGI-MCP/)** · [Download MP4](https://github.com/arun-khatua/AGI-MCP/raw/refs/heads/main/docs/demo.mp4)

The animation loops silently. Open the player and select **Enable sound** for the English conversation.

| Time | What to watch |
| --- | --- |
| 00:06 | Open VS Code and run the current program in the terminal |
| 01:12 | Dismiss editor notifications and close the window |
| 02:01 | Switch browsers and find a particular tab |
| 03:58 | Inspect the Wi-Fi menu and return to Gmail |

The recording shows a voice client driving the desktop. Your client provides the conversation and voice interface. The English dub paraphrases unclear speech. Some screen areas are hidden for privacy.

## Quick start

Use a writable checkout on Linux with Python 3.11 or newer, Git, venv and Tk. On Debian-based systems the base packages are `git python3 python3-venv python3-tk`. Run the server as your regular desktop user.

```bash
git clone https://github.com/arun-khatua/AGI-MCP.git
cd AGI-MCP
bash setup_local.sh
```

Setup creates a virtual environment, installs dependencies, generates client settings and checks the local connection. Look for a PASS message covering 38 distinct tools and four read-only calls.

## Connect your client

1. Open the generated file matching your client. Merge its server entry into your current settings, keeping existing entries.
2. Reload the client. Look for **arun_workspace** in its server list.
3. Ask for the current UTC time. Check the tool result before enabling more actions.

| Client expects | Generated file |
| --- | --- |
| JSON with mcpServers | `clients/mcpServers.json` |
| JSON with servers | `clients/servers.json` |
| Command and arguments | `clients/stdio.json` |
| TOML configuration | `clients/client.toml` |
| DeepSeek Harness overlay | `clients/deepseek.patch.yml` |

Your client starts the server automatically. For a manual stdio configuration use absolute paths to `.localenv/bin/python` and its argument `local_stdio.py`. The process waits for protocol messages when launched directly.

```bash
# Open the optional local dashboard
.localenv/bin/python dashboard.py

# Recheck an installation
.localenv/bin/python smoke_client.py
```

## Guided walkthrough

| Exercise | Expected result |
| --- | --- |
| Ask for the current UTC time | A timestamp from the local clock |
| Open the dashboard and search for a tool | Filter the 38 available tools or browse 235 reference names |
| Disable a tool, repeat the request, then re-enable it | The policy blocks the disabled tool |
| Create a small practice file in the workspace | Review the prompt and verify the file contents |
| Run a short job with live output | Read successive output chunks using the returned job handle and offset |

The reference catalog is for lookup. External services need their own integrations. Review each request before approving desktop access.

## Optional capabilities

| Capability | Host requirements |
| --- | --- |
| Desktop and accessibility | X11, xdotool, xrandr, Python GI bindings, GTK and AT-SPI |
| Browser automation | Chromium at `/usr/bin/chromium` |
| Isolated code execution | bubblewrap, prlimit and the runtime for your chosen language |
| Network, audio and power | Compatible Linux services and user permissions |

## Project map

- **local_stdio.py** registers the local tools. **actions.py** dispatches requests to **modules/**.
- **security.py** and **tool_policy.py** handle approvals, scope settings and disabled tools.
- **dashboard.py**, **audit_view.py** and **live_output.py** show controls, events and job output.
- **bridge.py**, **pair.py** and **manage.sh** contain the experimental remote transport. Local setup leaves it off. See [security notes](SECURITY.md).

## Troubleshooting

- **Server missing** — check the client configuration format and absolute paths. After moving a checkout, rerun setup and replace the old entry.
- **No approval dialog** — use the same graphical session as the client and check that Tk is installed.
- **No desktop capture** — check the X11 session and host dependencies. A successful connection only verifies discovery and basic calls.

[Contributing](CONTRIBUTING.md) · [Report a problem](https://github.com/arun-khatua/AGI-MCP/issues) · [Apache License 2.0](LICENSE)
