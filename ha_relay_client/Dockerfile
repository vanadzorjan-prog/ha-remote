ARG BUILD_FROM
FROM $BUILD_FROM

ARG BUILD_ARCH
ARG FRP_VERSION=0.61.1
# caddy: TLS is terminated here, inside the customer's Home Assistant (end-to-end encryption)
# python3 + websocket-client: the agent (registration, HA proxy trust, sidebar panel)
RUN apk add --no-cache caddy python3 py3-websocket-client \
 && case "$BUILD_ARCH" in amd64) A=amd64 ;; aarch64) A=arm64 ;; *) echo "unsupported $BUILD_ARCH"; exit 1 ;; esac \
 && curl -fsSL "https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/frp_${FRP_VERSION}_linux_${A}.tar.gz" \
    | tar xz -C /tmp \
 && install -m 755 /tmp/frp_${FRP_VERSION}_linux_${A}/frpc /usr/bin/frpc \
 && rm -rf /tmp/frp_*

COPY run.sh agent.py /
RUN chmod +x /run.sh
CMD ["/run.sh"]
