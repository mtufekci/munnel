# Multi-stage build for the munnel tunnel server.
# The client is meant to run on developer machines; the server goes on a VPS.
FROM golang:1.25-alpine AS build
ARG VERSION=dev
WORKDIR /src
# CA roots for the final scratch image: the sign-in portal calls Google's
# token endpoint over TLS. (Usually present already; this makes sure.)
RUN apk add --no-cache ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/munnel-server ./cmd/server

# Prebuilt clients the sign-in portal serves at /download/ and /install.sh
# installs (munnel-server --downloads-dir /downloads).
RUN for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do \
      os=${t%/*}; arch=${t#*/}; \
      case $os in windows) ext=.exe ;; *) ext= ;; esac; \
      CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
        -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/downloads/munnel-$os-$arch$ext ./cmd/client || exit 1; \
    done

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/munnel-server /munnel-server
COPY --from=build /out/downloads /downloads
# Control plane (clients connect here: 7001 plaintext, 7002 TLS) and public
# HTTP ingress.
EXPOSE 7001 7002 8080
ENTRYPOINT ["/munnel-server"]
