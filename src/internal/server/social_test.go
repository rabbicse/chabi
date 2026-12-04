package server

import (
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/social"
)

func TestSocialExtension(t *testing.T) {
	plain := Extension{Name: "grpc"}
	one := Extension{Name: "first", Social: social.Default()}
	two := Extension{Name: "second", Social: social.Default()}

	c, err := socialClient([]Extension{plain, one})
	if err != nil || c != one.Social {
		t.Fatalf("one provider: %v, %v", c, err)
	}
	if c, err := socialClient([]Extension{plain}); c != nil || err != nil {
		t.Errorf("none: %v, %v", c, err)
	}
	_, err = socialClient([]Extension{one, two})
	if err == nil || !strings.Contains(err.Error(), `"first"`) || !strings.Contains(err.Error(), `"second"`) {
		t.Errorf("two providers: %v", err)
	}
}
