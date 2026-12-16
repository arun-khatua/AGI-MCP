#!/bin/bash
set -eu
umask 077
cd "$(dirname "$(realpath "$0")")"
python3 -m venv --system-site-packages .localenv
.localenv/bin/python -m pip install -r requirements-local.txt
.localenv/bin/python export_clients.py
.localenv/bin/python smoke_client.py
