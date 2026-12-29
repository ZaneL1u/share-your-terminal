# Registry index digests inspected 2026-10-15 (Go builder re-inspected 2026-12-13); supports linux/amd64 and linux/arm64.
FROM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
# internal/release embeds the one-line bootstrap templates (go:embed).
COPY scripts/bootstrap/ scripts/bootstrap/
ARG VERSION=private-candidate
ARG REVISION=unknown
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags='-s -w' -o /out/bin/share-your-terminal-server ./cmd/syt-server && \
    ln -s share-your-terminal-server /out/bin/syt-server && mkdir -p /out/var/lib/syt /out/tmp/syt && chmod 0700 /out/var/lib/syt /out/tmp/syt
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS trust
FROM scratch
COPY --from=trust /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=trust /etc/passwd /etc/passwd
COPY --from=trust /etc/group /etc/group
ARG VERSION=private-candidate
ARG REVISION=unknown
LABEL dev.orbstack.add-ca-certificates="false" \
      org.opencontainers.image.title="Share Your Terminal" \
      org.opencontainers.image.source="https://github.com/ZaneL1u/share-your-terminal" \
      org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.revision=$REVISION
COPY --from=build /out/bin/ /usr/local/bin/
COPY --from=build --chown=65532:65532 /out/var/ /var/
COPY --from=build --chown=65532:65532 /out/tmp/ /tmp/
USER 65532:65532
WORKDIR /var/lib/syt
EXPOSE 8080 2222
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=2s --timeout=5s --start-period=5s --retries=2 CMD ["/usr/local/bin/share-your-terminal-server", "health", "--config", "/var/lib/syt/config.toml", "--tls-ca-file", "/var/lib/syt/ca.pem"]
ENTRYPOINT ["/usr/local/bin/share-your-terminal-server"]
CMD ["serve", "--config", "/var/lib/syt/config.toml", "--issuer", "/tmp/syt/issuer.sock", "--bootstrap", "/tmp/syt/admin.sock"]
