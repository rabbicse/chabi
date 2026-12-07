module example.com/chabi-nethttp

go 1.27.0

require github.com/rabbicse/chabi/src v0.0.0

// Inside this repository the example builds against the local source. In your
// own project, delete this line and run: go get github.com/rabbicse/chabi/src@latest
replace github.com/rabbicse/chabi/src => ../../../src
