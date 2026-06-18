# syntax=docker/dockerfile:1
# Eight.ly Backup Server — multi-stage build (frontend + Go binary -> small runtime)

# Base images are pinned by digest (multi-arch index) for reproducible, supply-chain-safe builds.
# Tags are kept in the comments so dependabot/renovate and humans can read what each digest is.
# node:22-alpine
FROM node:22-alpine@sha256:e58326d0d441090181ac150dc2078d3e2cf6a0d42e809aebba3ef5880935ffdd AS web
WORKDIR /src/web/ebs-dashboard
COPY web/ebs-dashboard/package*.json ./
RUN npm ci
COPY web/ebs-dashboard/ ./
RUN npm run build

# golang:1.26-alpine
FROM golang:1.26-alpine@sha256:f1ddd9fe14fffc091dd98cb4bfa999f32c5fc77d2f2305ea9f0e2595c5437c14 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags "-s -w -X main.buildVersion=${VERSION}" \
    -o /out/eightly-backup ./cmd/eightly-backup/

# alpine:3.20
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
# Run as a dedicated non-root user (uid/gid 10001). The data and config dirs
# are owned by it so the server can write users.json, the auth secret, and the
# chunk store without root.
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -g 10001 -S ebs \
 && adduser  -u 10001 -S -G ebs -h /var/lib/eightly-backup ebs \
 && mkdir -p /usr/share/eightly-backup/web /var/lib/eightly-backup /etc/eightly-backup \
 && chown -R ebs:ebs /var/lib/eightly-backup /etc/eightly-backup
COPY --from=build /out/eightly-backup /usr/bin/eightly-backup
COPY --from=web   /src/web/static     /usr/share/eightly-backup/web/static
WORKDIR /usr/share/eightly-backup
ENV EBS_PORT=8007 \
    EBS_USERS_PATH=/etc/eightly-backup/users.json \
    EBS_AUTH_SECRET_PATH=/etc/eightly-backup/auth-secret
EXPOSE 8007
VOLUME ["/var/lib/eightly-backup", "/etc/eightly-backup"]
USER ebs
ENTRYPOINT ["/usr/bin/eightly-backup"]
