package httpapi

import (
	"net/http"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
)

func TestStatusForPreconditionKinds(t *testing.T) {
	for kind, want := range map[domain.Kind]int{
		domain.KindPreconditionFailed: http.StatusPreconditionFailed,
		domain.KindUnprocessable:      http.StatusUnprocessableEntity,
	} {
		if got := statusFor(kind); got != want {
			t.Errorf("statusFor(%d) = %d, want %d", kind, got, want)
		}
	}
}
