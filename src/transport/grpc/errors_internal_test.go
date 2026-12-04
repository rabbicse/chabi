package grpcapi

import (
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/rabbicse/chabi/src/internal/domain"
)

func TestCodeForPreconditionKinds(t *testing.T) {
	for kind, want := range map[domain.Kind]codes.Code{
		domain.KindPreconditionFailed: codes.FailedPrecondition,
		domain.KindUnprocessable:      codes.InvalidArgument,
	} {
		if got := codeFor(kind); got != want {
			t.Errorf("codeFor(%d) = %v, want %v", kind, got, want)
		}
	}
}
