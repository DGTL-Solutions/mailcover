# Reproduzierbarer Build: gleiche Quelle + gleiches Basis-Image = bitgleiche Datei
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /out/mailcover . \
 && mkdir -p /out/data && chown 65532:65532 /out/data && chmod 700 /out/data

# Nur das Programm und die CA-Zertifikate. Keine Shell, kein Paketmanager, keine libc.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/mailcover /mailcover
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
EXPOSE 2525
ENTRYPOINT ["/mailcover"]
CMD ["serve"]
