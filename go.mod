module github.com/limuhua/cdn-cert

go 1.27.1

require github.com/nginxui/plugin-sdk-go v0.1.2

replace github.com/nginxui/plugin-sdk-go => ./third_party/plugin-sdk-go

require (
	github.com/Microsoft/go-winio v0.6.2 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261202194610-22e8acf14972 // indirect
	google.golang.org/grpc v1.85.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
