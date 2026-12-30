# Standalone optional Lockbox Web UI container
# Builds the static React/Tailwind SPA and serves it via unprivileged nginx,
# supporting both HTTP and native HTTPS (LOCKBOX_WEBUI_TLS=true).

FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY index.html tsconfig.json vite.config.ts ./
COPY public ./public
COPY src ./src

RUN npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime

ENV LOCKBOX_BACKEND_URL=https://lockbox:8080
ENV LOCKBOX_WEBUI_TLS=true

COPY nginx.conf.template /etc/nginx/lockbox/nginx.conf.template
COPY nginx-ssl.conf.template /etc/nginx/lockbox/nginx-ssl.conf.template
COPY entrypoint.sh /usr/local/bin/lockbox-webui-entrypoint.sh
COPY --from=builder /app/dist /usr/share/nginx/html

USER root
RUN chmod +x /usr/local/bin/lockbox-webui-entrypoint.sh
USER 65532:65532

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/lockbox-webui-entrypoint.sh"]
