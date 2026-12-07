# Reproducible release build: tests, then binaries for every target.
#   scripts/build.sh                       (target dist: writes dist/)
#   scripts/container-check.sh             (target image: the NAS container)
# The build stage always runs on the build machine's platform and
# cross-compiles, so a multi-platform image needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN cd web/static/vendor && sha256sum -c SHA256SUMS >/dev/null
RUN unformatted=$(gofmt -l .) && [ -z "$unformatted" ] || { echo "not gofmt'ed: $unformatted"; exit 1; }
RUN go vet ./... && go vet -tags integration ./... && go test -count=1 ./...
ARG VERSION=dev
ARG COMMIT=unknown
ARG CHANNEL=dev
RUN scripts/release-build.sh "$VERSION" /out "$COMMIT" "$CHANNEL"
# The image's /config, owned by Unraid's nobody:users (99:100), so a named
# or anonymous volume starts writable.
RUN mkdir -p /rootfs/config

FROM scratch AS dist
COPY --from=build /out/ /

# The container for a NAS (Unraid, Synology, …): server mode, password
# sign-in, API key from HSADMIN_API_KEY or HSADMIN_API_KEY_FILE.
FROM scratch AS image
ARG TARGETARCH
ARG VERSION=dev
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=99:100 /rootfs/config /config
COPY --from=build /out/hsadmin_${VERSION}_linux_${TARGETARCH} /hsadmin
COPY --from=build /src/LICENSE /out/THIRD_PARTY_LICENSES.txt /licenses/
ENV HSADMIN_MODE=server \
    HSADMIN_CONFIG_DIR=/config
USER 99:100
VOLUME /config
EXPOSE 47800
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/hsadmin", "healthcheck"]
ENTRYPOINT ["/hsadmin"]
LABEL org.opencontainers.image.title="hsadmin" \
      org.opencontainers.image.description="Admin UI for headscale (server mode for NAS containers)" \
      org.opencontainers.image.source="https://github.com/nanosonde/hsadmin" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"
