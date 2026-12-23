package chabi

import "fmt"

// Config is what New needs to reach Chabi.
type Config struct {
	Transport    string // CHABI_TRANSPORT: rest, graphql or grpc
	URL          string // CHABI_URL: REST and GraphQL
	ClientID     string // CHABI_CLIENT_ID
	ClientSecret string // CHABI_CLIENT_SECRET
	GRPCTarget   string // CHABI_GRPC_TARGET: host:port, plaintext (loopback or a private network only)
	Stack        string // the stack ID, for the gRPC channel's user agent
}

// New returns the client for cfg.Transport. Any other value than rest,
// graphql or grpc (lower case) is an error, so the backend refuses to start.
func New(cfg Config) (Client, error) {
	switch cfg.Transport {
	case "rest":
		return NewREST(cfg.URL, cfg.ClientID, cfg.ClientSecret), nil
	case "graphql":
		return NewGraphQL(cfg.URL, cfg.ClientID, cfg.ClientSecret), nil
	case "grpc":
		c, err := NewGRPC(cfg.GRPCTarget, cfg.ClientID, cfg.ClientSecret, cfg.Stack)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	return nil, fmt.Errorf("CHABI_TRANSPORT %q is not rest, graphql or grpc", cfg.Transport)
}
