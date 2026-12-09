#!/usr/bin/with-contenv bashio
# Everything happens in the agent: registration, HA proxy trust, TLS (caddy), tunnel (frpc), sidebar panel.
exec python3 -u /agent.py
