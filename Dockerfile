# the Go release line, not "golang:1": that tag can lag behind a security release by days.
# fwdash's own check (tile "Known vulnerabilities", under "fwdash itself") says when a newer Go is needed.
# It runs on the build machine and cross-compiles, so an arm64 image needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
# the release version shown in the footer: the VERSION file, unless --build-arg VERSION=... says otherwise
ARG VERSION=
WORKDIR /src
COPY go/go.mod go/go.sum ./
RUN go mod download
COPY go/ ./
COPY VERSION /VERSION
# the tests draw the map, and check the page files for anything unsafe
COPY static/ /static/
RUN v="${VERSION:-$(tr -d ' \r\n' < /VERSION)}" && go test ./... && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=$v" -o /fwdash . && mkdir -p /empty

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /fwdash /fwdash
COPY static/ /static/
# /data belongs to the unprivileged user (65532), so a new volume does too
COPY --from=build --chown=65532:65532 /empty /data
ENV DATA_DIR=/data STATIC_DIR=/static HTTP_PORT=8080
EXPOSE 8080
# runs as "nonroot" (65532), not root
# Docker marks the container unhealthy when the web server stops answering
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD ["/fwdash", "healthcheck"]
USER 65532:65532
ENTRYPOINT ["/fwdash"]
