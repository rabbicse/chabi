module example.com/chabi-fullstack-angular-go

go 1.27.0

require github.com/rabbicse/chabi/src v0.0.0

// Inside this repository the backend builds against the local source. In your
// own project, delete these lines and run: go get github.com/rabbicse/chabi/src@latest
replace github.com/rabbicse/chabi/src => ../../../../src

replace github.com/rabbicse/chabi/src/transport/grpc => ../../../../src/transport/grpc
