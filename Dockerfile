FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json ./
RUN npm install --no-fund --no-audit
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.25.13-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY examples ./examples
COPY internal ./internal
COPY --from=web /src/internal/api/web/dist ./internal/api/web/dist
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /pico-personal ./cmd/pico-personal

FROM sipeed/picoclaw:v0.3.1 AS picoclaw
RUN apk add --no-cache ca-certificates tzdata jq \
    && addgroup -g 10001 -S picoclaw \
    && adduser -u 10001 -G picoclaw -S -D -h /var/lib/picoclaw picoclaw \
    && mkdir -p /var/lib/picoclaw/workspace/skills /data /config /incoming \
    && chown -R 10001:10001 /var/lib/picoclaw /data /config /incoming \
    && chmod 700 /data /config /incoming
COPY --from=build /pico-personal /usr/local/bin/pico-personal
COPY picoclaw/entrypoint.sh /usr/local/bin/picoclaw-entrypoint
COPY picoclaw/config.jq /etc/picoclaw/config.jq
RUN chmod 0755 /usr/local/bin/pico-personal /usr/local/bin/picoclaw-entrypoint \
    && chmod 0644 /etc/picoclaw/config.jq
ENV HOME=/var/lib/picoclaw \
    PICOCLAW_HOME=/var/lib/picoclaw \
    PICOCLAW_CONFIG=/var/lib/picoclaw/config.json \
    XDG_CONFIG_HOME=/config \
    XDG_DATA_HOME=/data \
    TZ=America/Sao_Paulo
WORKDIR /var/lib/picoclaw
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/picoclaw-entrypoint"]

FROM alpine:3.23
RUN apk add --no-cache ca-certificates tzdata && mkdir -p /data /config /skills && chown 10001:10001 /data /config /skills && chmod 700 /data /config /skills
COPY --from=build /pico-personal /usr/local/bin/pico-personal
ENV XDG_CONFIG_HOME=/config XDG_DATA_HOME=/data TZ=America/Sao_Paulo
USER 10001:10001
EXPOSE 8787
ENTRYPOINT ["pico-personal"]
CMD ["api","serve","--listen","0.0.0.0:8787","--allow-remote"]
