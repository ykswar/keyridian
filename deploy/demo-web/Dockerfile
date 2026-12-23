# For trying out Keyridian only. The password is public, so never expose this container.
FROM node:24-alpine
WORKDIR /app
RUN apk add --no-cache openssl \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=demo-web -keyout key.pem -out cert.pem && chown node key.pem
COPY server.mjs ./
USER node
CMD ["node", "server.mjs"]
