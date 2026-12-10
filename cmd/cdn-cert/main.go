package main

import (
	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/deploy"
)

func main() {
	sdk.Serve(sdk.Plugin{Deploy: deploy.NewHandler()})
}
