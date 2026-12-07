module github.com/denny-bold/fleet-console/agent

go 1.25.0

replace (
	github.com/denny-bold/fleet-console/license => ../license/go
	github.com/denny-bold/fleet-console/protocol => ../protocol
)

require (
	github.com/creack/pty v1.1.24
	github.com/denny-bold/fleet-console/license v0.0.0
	github.com/denny-bold/fleet-console/protocol v0.0.0
	github.com/gosnmp/gosnmp v1.47.0
	golang.org/x/sys v0.47.0
	google.golang.org/grpc v1.83.2
	gopkg.in/yaml.v3 v3.0.1
)

require (
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/text v0.41.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260526163538-3dc84a4a5aaa // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)
