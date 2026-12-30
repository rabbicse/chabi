package main

import "testing"

// Webhooks go out only through the server's own sender, which refuses every
// address that is not public. Extension.Webhooks is there for tests: the
// program must not replace the sender.
func TestNoExtensionReplacesTheWebhookSender(t *testing.T) {
	exts := extensions()
	if len(exts) == 0 {
		t.Fatal("the program links no extensions")
	}
	for _, ext := range exts {
		if ext.Webhooks != nil {
			t.Errorf("the extension %q sets Webhooks", ext.Name)
		}
	}
}
