module example.com/chabi-fullstack-angular-go

go 1.27.0

require (
	github.com/rabbicse/chabi/src v0.0.0
	github.com/rabbicse/chabi/src/transport/grpc v0.0.0
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1
	google.golang.org/grpc v1.85.0
	google.golang.org/protobuf v1.36.12
)

require (
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

// Inside this repository the backend builds against the local source. In your
// own project, delete these lines and run:
//
//	go get github.com/rabbicse/chabi/src@latest github.com/rabbicse/chabi/src/transport/grpc@latest
replace github.com/rabbicse/chabi/src => ../../../../src

replace github.com/rabbicse/chabi/src/transport/grpc => ../../../../src/transport/grpc
