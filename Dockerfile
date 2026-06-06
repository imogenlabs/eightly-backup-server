# syntax=docker/dockerfile:1
# Eight.ly Backup Server — multi-stage build (frontend + Go binary -> small runtime)

FROM node:22-alpine AS web
WORKDIR /src/web/ebs-dashboard
COPY web/ebs-dashboard/package*.json ./
RUN npm ci
COPY web/ebs-dashboard/ ./
RUN npm run build

FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags "-s -w -X main.buildVersion=${VERSION}" \
    -o /out/eightly-backup ./cmd/eightly-backup/

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata \
 && mkdir -p /usr/share/eightly-backup/web /var/lib/eightly-backup /etc/eightly-backup
COPY --from=build /out/eightly-backup /usr/bin/eightly-backup
COPY --from=web   /src/web/static     /usr/share/eightly-backup/web/static
WORKDIR /usr/share/eightly-backup
ENV EBS_PORT=8007 \
    EBS_USERS_PATH=/etc/eightly-backup/users.json \
    EBS_AUTH_SECRET_PATH=/etc/eightly-backup/auth-secret
EXPOSE 8007
VOLUME ["/var/lib/eightly-backup", "/etc/eightly-backup"]
ENTRYPOINT ["/usr/bin/eightly-backup"]
