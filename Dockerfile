# syntax=docker/dockerfile:1

# Build a Caddy image with the dbd auth module pulled straight from GitHub —
# no local checkout required:
#
#   docker build -t caddy-dbd https://github.com/xhr-consulting/caddy-auth-dbd.git
#   # or, from a clone:
#   docker build -t caddy-dbd .
#
# Pin versions if you want reproducible builds:
#   docker build --build-arg MODULE_VERSION=v0.1.0 --build-arg CADDY_VERSION=2.8 -t caddy-dbd .

# Caddy base/builder image tag (e.g. "2", "2.8", "2.8.4").
ARG CADDY_VERSION=2
# Module version to fetch: a git tag (v0.1.0), branch (main), commit, or "latest".
ARG MODULE_VERSION=latest

# ---- build stage -----------------------------------------------------------
# The official caddy "*-builder" image ships Go + xcaddy, the supported way to
# compile a custom Caddy binary with extra modules.
FROM caddy:${CADDY_VERSION}-builder AS builder

# ARGs declared before the first FROM are not visible inside a stage unless
# redeclared here.
ARG MODULE_VERSION

# Fetch and compile the module from its public repository. Nothing from the
# local build context is used, so anyone can build this without the source.
RUN xcaddy build \
    --with github.com/xhr-consulting/caddy-auth-dbd@${MODULE_VERSION} \
    --output /usr/bin/caddy

# ---- runtime stage ---------------------------------------------------------
FROM caddy:${CADDY_VERSION}

# Replace the stock Caddy binary with our module-enabled build.
COPY --from=builder /usr/bin/caddy /usr/bin/caddy

# Caddy reads /etc/caddy/Caddyfile by default. Mount your own at run time:
#
#   docker run --rm -p 80:80 -p 443:443 \
#       -v "$PWD/Caddyfile:/etc/caddy/Caddyfile" \
#       caddy-dbd
#
# Keep the DSN out of the image — pass it via the Caddyfile mount or an
# environment variable referenced from the Caddyfile ({env.DB_DSN}).
