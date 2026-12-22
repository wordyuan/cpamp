package usageevent

import (
	"database/sql/driver"
	"net/netip"
	"strings"

	"modernc.org/sqlite"
)

// 单层代理追加的最后一跳才是它看到的来源，不能采用客户端自行填入的前缀。
// 转发链缺失、被截断或末尾地址无效时，由 SQL 回退到原始地址。
func init() {
	sqlite.MustRegisterDeterministicScalarFunction("cpamp_last_forwarded_ip", 1,
		func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			chain, _ := args[0].(string)
			last := chain[strings.LastIndexByte(chain, ',')+1:]
			addr, err := netip.ParseAddr(strings.TrimSpace(last))
			if err != nil || addr.Zone() != "" || addr.Unmap().IsUnspecified() {
				return nil, nil
			}
			return addr.Unmap().String(), nil
		})
}

// ClientIPExpression 只对显式指定的单层代理解析转发链。按查询计算可以保留原始记录，
// 同时让历史排名、筛选和请求明细共用相同的地址。只有无区域标识的 IP 字面量进入 SQL。
func (filter AnalyticsFilter) ClientIPExpression() string {
	proxy := filter.TrustedProxyIP.Unmap()
	if !proxy.IsValid() || proxy.Zone() != "" || proxy.IsUnspecified() {
		return "coalesce(client_ip, '')"
	}
	return "coalesce(case when client_ip = '" + proxy.String() +
		"' then cpamp_last_forwarded_ip(x_forwarded_for) end, client_ip, '')"
}
