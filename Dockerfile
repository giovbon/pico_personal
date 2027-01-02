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

FROM alpine:3.23
RUN apk add --no-cache ca-certificates tzdata && mkdir -p /data /config /skills && chown 10001:10001 /data /config /skills && chmod 700 /data /config /skills
COPY --from=build /pico-personal /usr/local/bin/pico-personal
ENV XDG_CONFIG_HOME=/config XDG_DATA_HOME=/data TZ=America/Sao_Paulo
USER 10001:10001
EXPOSE 8787
ENTRYPOINT ["pico-personal"]
CMD ["api","serve","--listen","0.0.0.0:8787","--allow-remote"]
