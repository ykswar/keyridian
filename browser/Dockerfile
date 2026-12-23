FROM node:24-trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates chromium fonts-liberation fonts-noto-color-emoji fonts-noto-core openbox tigervnc-standalone-server tigervnc-tools x11-xkb-utils xkb-data \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json openbox.xml ./
COPY policies.json /etc/chromium/policies/managed/keyridian.json
COPY src src
USER node
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s CMD ["node", "-e", "const u = new URL('tcp://' + (process.env.KEYRIDIAN_BROWSER_LISTEN ?? '127.0.0.1:4823')); require('net').connect(u.port, u.hostname).on('connect', () => process.exit(0)).on('error', () => process.exit(1))"]
CMD ["node", "src/main.ts"]
