package webhook

// Control is the dialer's last check of a socket address.
var Control = (*HTTPSender).control

// Dial is what the transport connects with.
var Dial = (*HTTPSender).dial

// CheckRedirect is the client's redirect rule, the layer behind the removal of
// the Location header.
func CheckRedirect(s *HTTPSender) error {
	if s.client.CheckRedirect == nil {
		return nil
	}
	return s.client.CheckRedirect(nil, nil)
}
