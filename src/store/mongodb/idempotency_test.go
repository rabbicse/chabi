package mongostore

import (
	"fmt"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// TestIdempotencyDocKeys needs no server: the document must use the key names
// that the filters and the index in schema.go use, and an _id of its own.
func TestIdempotencyDocKeys(t *testing.T) {
	raw, err := bson.Marshal(&idempotencyDoc{})
	if err != nil {
		t.Fatal(err)
	}
	elems, err := bson.Raw(raw).Elements()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range elems {
		got = append(got, e.Key())
	}
	want := []string{"_id", "fingerprint", "state", "token", "resource_id", "lease_until", "created_at", "expires_at"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("keys %v, want %v", got, want)
	}
}
