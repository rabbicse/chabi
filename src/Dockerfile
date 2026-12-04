# syntax=docker/dockerfile:1

# ---- build ----
FROM golang:1.27-alpine AS build
WORKDIR /src
# The server binary is its own module: it carries the database drivers and
# links MongoDB, Redis, OPAQUE, WebAuthn and the GraphQL and gRPC transports, each a module too. All build
# against the dependency-free core module in src/, the build context:
#   docker build -t chabi src
COPY go.mod ./
COPY cache/redis/go.mod cache/redis/go.sum ./cache/redis/
COPY store/mongodb/go.mod store/mongodb/go.sum ./store/mongodb/
COPY opaque/go.mod opaque/go.sum ./opaque/
COPY webauthn/go.mod webauthn/go.sum ./webauthn/
COPY transport/graphql/go.mod transport/graphql/go.sum ./transport/graphql/
COPY transport/grpc/go.mod transport/grpc/go.sum ./transport/grpc/
COPY cmd/chabi/go.mod cmd/chabi/go.sum ./cmd/chabi/
RUN cd cmd/chabi && go mod download
COPY . .
ARG VERSION=dev
RUN cd cmd/chabi && CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION}" -o /out/chabi . \
 && mkdir -p /out/data

# ---- runtime ----
# Distroless static: no shell, no package manager, runs as an unprivileged user.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/chabi /usr/local/bin/chabi
COPY --from=build --chown=nonroot:nonroot /out/data /data

# REST and GraphQL on 8080, gRPC on 9090.
ENV CHABI_HTTP_ADDR=:8080 \
    CHABI_GRPC_ADDR=:9090 \
    CHABI_DB_DRIVER=sqlite \
    CHABI_DB_DSN=file:/data/chabi.db \
    CHABI_KEYS_DIR=/data/keys

VOLUME /data
EXPOSE 8080 9090
USER nonroot:nonroot
HEALTHCHECK --interval=15s --timeout=4s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/chabi", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/chabi"]
CMD ["serve"]
