module github.com/rabbicse/chabi/sdk/go

go 1.27.0

// Not published yet. This version of src does not exist, and Go ignores a dependency's
// replace directives, so no other module can fetch this one by accident.
require github.com/rabbicse/chabi/src v0.0.0

replace github.com/rabbicse/chabi/src => ../../src
