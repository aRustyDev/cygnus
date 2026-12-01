FROM node:24-bookworm-slim
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --ignore-scripts
COPY server.mjs body.mjs stage-queue.mjs ./
USER node
EXPOSE 8080
CMD ["node", "server.mjs"]
