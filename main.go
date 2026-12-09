package main

import (
	sdk "github.com/nginxui/plugin-sdk-go"
)

func main() {
	sdk.Serve(sdk.Plugin{Deploy: newDeployHandler()})
}
