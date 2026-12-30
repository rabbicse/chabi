package graphqlapi

import (
	"context"
	"maps"

	gqlerrors "github.com/graph-gophers/graphql-go/errors"
	"github.com/graph-gophers/graphql-go/introspection"
	"github.com/graph-gophers/graphql-go/trace/tracer"
)

// The engine's validation lets some values through that cannot be read, such
// as a list where a single value belongs. It finds them only while preparing
// the operation, notes the error and runs what it could prepare. So every
// request is first run dry: the engine parses, validates and reads every value
// as usual, but each field gets a cancelled context, for which the engine
// calls no resolver. A request with an error there is refused and never run.

type dryRunKey struct{}

// dryTracer cancels the context of every field of a dry run. It traces
// nothing otherwise.
type dryTracer struct{}

func (dryTracer) TraceQuery(ctx context.Context, _, _ string, _ map[string]any, _ map[string]*introspection.Type) (context.Context, tracer.QueryFinishFunc) {
	return ctx, func([]*gqlerrors.QueryError) {}
}

func (dryTracer) TraceField(ctx context.Context, _, _, _ string, _ bool, _ map[string]any) (context.Context, tracer.FieldFinishFunc) {
	if ctx.Value(dryRunKey{}) != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		cancel()
	}
	return ctx, func(*gqlerrors.QueryError) {}
}

// refusals are the errors for which the engine would not run the whole of the
// request. It runs no resolver.
func (h *Handler) refusals(ctx context.Context, query, operationName string, variables map[string]any) []*gqlerrors.QueryError {
	// The engine writes the defaults of variables into the map.
	res := h.schema.Exec(context.WithValue(ctx, dryRunKey{}, true), query, operationName, maps.Clone(variables))
	var out []*gqlerrors.QueryError
	for _, e := range res.Errors {
		// The fields that were not run report the cancelled context, with no
		// path either.
		if len(e.Path) == 0 && e.Message != context.Canceled.Error() {
			out = append(out, e)
		}
	}
	// A request whose caller has gone is left to the run itself, which calls
	// no resolver then.
	if ctx.Err() != nil {
		return nil
	}
	return out
}
