FROM node:24-alpine AS web
WORKDIR /app
COPY package.json package-lock.json ./
COPY server/package.json server/
COPY web/package.json web/
COPY browser/package.json browser/
RUN npm ci --workspace web --no-audit --no-fund
COPY web web
RUN npm run build --workspace web

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8080 KEYRIDIAN_DATA_DIR=/data
COPY package.json package-lock.json ./
COPY server/package.json server/
COPY web/package.json web/
COPY browser/package.json browser/
RUN npm ci --omit=dev --workspace server --no-audit --no-fund && mkdir /data /exchange && chown node:node /data /exchange && chmod 700 /exchange
COPY server/src server/src
COPY server/migrations server/migrations
COPY server/guard server/guard
COPY --from=web /app/web/dist web/dist
USER node
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
CMD ["node", "server/src/main.ts"]
