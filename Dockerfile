# syntax=docker/dockerfile:1
# Eight.ly Backup Server — multi-stage build (frontend + Go binary -> small runtime)

# Base images are pinned by digest (multi-arch index) for reproducible, supply-chain-safe builds.
# Tags are kept in the comments so dependabot/renovate and humans can read what each digest is.
#
# Multi-arch (EOS-1185): the image publishes linux/amd64 AND linux/arm64 so the
# first arm64 appliances (EOS-1180/EOS-1184) can run EBS from the App Store.
# Both build stages run natively on the BUILD platform — the dashboard output
# is arch-independent and the Go compiler cross-compiles via TARGETARCH — so an
# amd64 runner never compiles under qemu emulation; only the final stage's tiny
# apk/adduser RUN executes emulated.
# node:22-alpine
FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:e58326d0d441090181ac150dc2078d3e2cf6a0d42e809aebba3ef5880935ffdd AS web
WORKDIR /src/web/ebs-dashboard
COPY web/ebs-dashboard/package*.json ./
RUN npm ci
COPY web/ebs-dashboard/ ./
RUN npm run build

# golang:1.26.10-alpine (GOLANG_VERSION=1.26.10) — MUST stay >= the `go` directive AND the `toolchain` line in
# go.mod. alpine images set GOTOOLCHAIN=local, so if this base is older than
# go.mod requires, `go mod download` fails with "requires go >= X (running Y;
# GOTOOLCHAIN=local)" instead of self-upgrading. Bump this digest whenever the
# go.mod toolchain moves (EBS-172; the 1.26.4 pin broke the v0.1.2 image build).
FROM --platform=$BUILDPLATFORM golang:1.26.10-alpine@sha256:a2012b4a1d1f9f7e9f44e0d39b805a901e856b1dd80b4e6ee4338db547050308 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -ldflags "-s -w -X main.buildVersion=${VERSION}" \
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
