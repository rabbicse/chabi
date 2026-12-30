// Command chabi is the Chabi server.
//
// It lives in its own Go module so that the third-party code it links — the
// database drivers, the Redis client and the GraphQL and gRPC transports —
// stays out of the dependency-free core module.
package main

import (
	"os"

	rediscache "github.com/rabbicse/chabi/src/cache/redis"
	"github.com/rabbicse/chabi/src/internal/server"
	"github.com/rabbicse/chabi/src/opaque"
	mongostore "github.com/rabbicse/chabi/src/store/mongodb"
	graphqlapi "github.com/rabbicse/chabi/src/transport/graphql"
	grpcapi "github.com/rabbicse/chabi/src/transport/grpc"
	"github.com/rabbicse/chabi/src/webauthn"

	_ "github.com/go-sql-driver/mysql" // registers the "mysql" driver
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver (PostgreSQL)
	_ "modernc.org/sqlite"             // registers the "sqlite" driver (pure Go, no cgo)
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(server.Main(os.Args[1:], version, os.Stdout, os.Stderr, extensions()...))
}

// extensions is what this program links besides the core. REST is built in.
// GraphQL is mounted on the HTTP listener; gRPC runs its own listener when
// CHABI_GRPC_ADDR is set. MongoDB is used when CHABI_DB_DRIVER is mongodb, and
// Redis when CHABI_REDIS_URL is set. OPAQUE sign-in is on when CHABI_OPAQUE_KEY
// is set. WebAuthn provides the verifier that checks security-key responses.
func extensions() []server.Extension {
	return []server.Extension{graphqlapi.Extension(), grpcapi.Extension(), mongostore.Extension(), rediscache.Extension(),
		opaque.Extension(), webauthn.Extension()}
}
