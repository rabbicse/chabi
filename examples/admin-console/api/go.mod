module github.com/rabbicse/chabi/examples/admin-console/api

go 1.27.0

require github.com/rabbicse/chabi/src v0.0.0

// Inside this repository the backend builds against the local source. In your
// own project, delete this line and run: go get github.com/rabbicse/chabi/src@latest
replace github.com/rabbicse/chabi/src => ../../../src
