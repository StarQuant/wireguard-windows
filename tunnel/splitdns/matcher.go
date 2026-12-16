/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splitdns

import "strings"

// MatchAction 表示域名命中分流规则后的出口策略。
type MatchAction uint8

const (
	ActionTunnel MatchAction = iota
	ActionDirect
	ActionServer
)

// DomainMatcher 按最长后缀优先匹配域名，完全同名冲突时 DirectDomains 优先于 ServerDomains。
type DomainMatcher struct {
	direct map[string]struct{}
	server map[string]struct{}
}

// NewDomainMatcher 构建域名分流匹配器。
func NewDomainMatcher(directDomains, serverDomains []string) *DomainMatcher {
	matcher := &DomainMatcher{
		direct: make(map[string]struct{}, len(directDomains)),
		server: make(map[string]struct{}, len(serverDomains)),
	}
	for _, raw := range directDomains {
		if norm := NormalizeDomain(raw); norm != "" {
			matcher.direct[norm] = struct{}{}
		}
	}
	for _, raw := range serverDomains {
		if norm := NormalizeDomain(raw); norm != "" {
			matcher.server[norm] = struct{}{}
		}
	}
	return matcher
}

// NormalizeDomain 统一转小写并去掉首尾点号及前导通配符。
func NormalizeDomain(raw string) string {
	domain := strings.ToLower(strings.TrimSpace(raw))
	domain = strings.TrimPrefix(domain, "*.")
	domain = strings.TrimPrefix(domain, ".")
	domain = strings.TrimSuffix(domain, ".")
	return domain
}

// Match 返回域名对应的分流动作。从完整域名逐级截断父级后缀，保证最长后缀优先且同类冲突时直连优先。
func (m *DomainMatcher) Match(host string) MatchAction {
	if m == nil || (len(m.direct) == 0 && len(m.server) == 0) {
		return ActionTunnel
	}
	candidate := NormalizeDomain(host)
	for candidate != "" {
		if _, ok := m.direct[candidate]; ok {
			return ActionDirect
		}
		if _, ok := m.server[candidate]; ok {
			return ActionServer
		}
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 {
			break
		}
		candidate = candidate[dot+1:]
	}
	return ActionTunnel
}

// HasDirect 返回是否配置了本机直连域名。
func (m *DomainMatcher) HasDirect() bool {
	return m != nil && len(m.direct) > 0
}

// HasServer 返回是否配置了服务器直出域名。
func (m *DomainMatcher) HasServer() bool {
	return m != nil && len(m.server) > 0
}
