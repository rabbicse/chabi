module example.com/keyora-fullstack-api

go 1.24

require github.com/rabbicse/keyora/src v0.0.0

// Inside this repository the API builds against the local source. In your own
// project, delete this line and run: go get github.com/rabbicse/keyora/src@latest
replace github.com/rabbicse/keyora/src => ../../../src
