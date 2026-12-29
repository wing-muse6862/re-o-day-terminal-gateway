FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY server.js ./
USER node
# Render/Railway inject PORT; 8080 is the local default.
EXPOSE 8080
CMD ["node", "server.js"]
