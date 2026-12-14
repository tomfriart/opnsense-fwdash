# the build runs on the build machine and cross-compiles, so an arm64 image needs no emulation
FROM --platform=$BUILDPLATFORM golang:1-alpine AS build
ARG TARGETOS TARGETARCH
# the release version, e.g. 1.2.0 (set by the image workflow); a local build is "dev"
ARG VERSION=dev
WORKDIR /src
COPY go/go.mod go/go.sum ./
RUN go mod download
COPY go/ ./
COPY static/geo/ /static/geo/
RUN go test ./... && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /fwdash .

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /fwdash /fwdash
COPY static/ /static/
ENV DATA_DIR=/data STATIC_DIR=/static HTTP_PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD ["/fwdash", "healthcheck"]
USER nonroot:nonroot
ENTRYPOINT ["/fwdash"]
