package deploy

import (
	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/provider/aliyun"
	"github.com/limuhua/cdn-cert/internal/provider/baidu"
	"github.com/limuhua/cdn-cert/internal/provider/bunny"
	"github.com/limuhua/cdn-cert/internal/provider/cloudflare"
	"github.com/limuhua/cdn-cert/internal/provider/fastly"
	"github.com/limuhua/cdn-cert/internal/provider/huawei"
	"github.com/limuhua/cdn-cert/internal/provider/qiniu"
	"github.com/limuhua/cdn-cert/internal/provider/tencent"
	"github.com/limuhua/cdn-cert/internal/provider/ucloud"
	"github.com/limuhua/cdn-cert/internal/provider/volcengine"
)

// defaultProviders is the registry extension point for later vendors.
func defaultProviders() map[string]provider.Provider {
	providers := []provider.Provider{
		aliyun.New(),
		tencent.New(),
		huawei.New(),
		cloudflare.New(),
		baidu.New(),
		volcengine.New(),
		qiniu.New(),
		bunny.New(),
		ucloud.New(),
		fastly.New(),
	}

	registry := make(map[string]provider.Provider, len(providers))
	for _, p := range providers {
		registry[p.Kind()] = p
	}
	return registry
}
