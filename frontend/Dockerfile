FROM node:24-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci && chown -R node:node /app
COPY src src
COPY vite.config.mjs index.html tsconfig.json ./
USER node
CMD ["npm","run","dev","--","--host","0.0.0.0"]
