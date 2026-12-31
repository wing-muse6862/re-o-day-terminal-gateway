FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
# mosh: real mosh-client for gateway-bridged Mosh (SSP/UDP gateway->target).
# python3: PTY bridge (mosh-bridge.py) relaying the mosh-client terminal.
RUN apk add --no-cache mosh python3
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY server.js mosh-bridge.py ./
USER node
# Render/Railway inject PORT; 8080 is the local default.
EXPOSE 8080
CMD ["node", "server.js"]
