# Reproducible build: same source + same base image = bit-identical file
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /out/mailcover ./cmd/mailcover \
 && mkdir -p /out/data && chown 65532:65532 /out/data && chmod 700 /out/data

# Only the binary and the CA certificates. No shell, no package manager, no libc.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/mailcover /mailcover
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
EXPOSE 2525
ENTRYPOINT ["/mailcover"]
CMD ["serve"]
