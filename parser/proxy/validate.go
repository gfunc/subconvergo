package proxy

import (
	"fmt"

	"github.com/gfunc/subconvergo/parser/utils"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/impl"
)

func toValidatedMihomoProxy(p core.ParsableProxy) (core.ParsableProxy, error) {
	res, err := utils.ToMihomoProxy(p)
	if err != nil {
		return nil, err
	}
	mp, ok := res.(*impl.MihomoProxy)
	if !ok {
		return nil, fmt.Errorf("proxy options rejected by mihomo")
	}
	return mp, nil
}
