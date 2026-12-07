# Builds the Toolshop Angular UI once and serves it as static files.
#
# Why not `ng serve`, as upstream does: it starts a development server with a file watcher,
# which is slow to start and heavy for a test run. A static build starts in a second and
# behaves like a deployed site. The development build configuration is used on purpose: it
# keeps the environment file that points the UI at http://localhost:8091.
#
# The build context is the cloned upstream folder sprint5/UI (never copied into this
# repository). This file lives here, outside that context, and is referenced from compose.yml.

# Same Node line as upstream's own UI image (Angular 20 needs Node 20.19 or newer).
FROM node:20.19-alpine AS build
WORKDIR /app

# Dependencies first, so Docker can reuse this layer while the sources change.
# Upstream installs with --force; the lockfile has peer-dependency conflicts that
# --legacy-peer-deps accepts without changing which versions are installed.
COPY package.json package-lock.json ./
RUN npm ci --legacy-peer-deps

COPY . .
RUN npx ng build --configuration development

FROM nginx:1.23.3-alpine
COPY --from=build /app/dist/toolshop /usr/share/nginx/html
