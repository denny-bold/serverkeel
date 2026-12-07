# Regenerate gen/fleetv1 from proto/. Needs protoc + plugins on PATH:
#   go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
#   go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
.PHONY: proto
proto:
	protoc -I proto \
	  --go_out=gen/fleetv1 --go_opt=paths=source_relative \
	  --go-grpc_out=gen/fleetv1 --go-grpc_opt=paths=source_relative \
	  fleet/v1/agent.proto
	mv gen/fleetv1/fleet/v1/*.go gen/fleetv1/ && rm -rf gen/fleetv1/fleet
