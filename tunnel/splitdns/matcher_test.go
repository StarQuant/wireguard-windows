/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splitdns

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestDomainMatcherPriority(t *testing.T) {
	matcher := NewDomainMatcher(
		[]string{"openai.com", "api.claude.ai", "*.DeepMind.com."},
		[]string{"claude.ai", "openai.com", "sub.openai.com"},
	)

	cases := []struct {
		host string
		want MatchAction
	}{
		// 完全同名冲突：DirectDomains 优先于 ServerDomains
		{"openai.com", ActionDirect},
		{"chat.openai.com", ActionDirect},
		// 更具体子域名优先于父级后缀
		{"sub.openai.com", ActionServer},
		{"v1.sub.openai.com", ActionServer},
		{"claude.ai", ActionServer},
		{"api.claude.ai", ActionDirect},
		{"v2.api.claude.ai", ActionDirect},
		// 规范化（大小写、通配符、尾点）
		{"deepmind.com", ActionDirect},
		{"research.DEEPMIND.COM.", ActionDirect},
		// 避免部分字符串误匹配
		{"notopenai.com", ActionTunnel},
		{"example.org", ActionTunnel},
	}

	for _, tc := range cases {
		if got := matcher.Match(tc.host); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestDNSWireParseAndBuild(t *testing.T) {
	query := buildTestQuery("api.openai.com", dnsTypeA)
	qname, qtype, _, ok := ParseQuery(query)
	if !ok {
		t.Fatalf("ParseQuery failed")
	}
	if qname != "api.openai.com" || qtype != dnsTypeA {
		t.Fatalf("got (%q, %d), want (api.openai.com, %d)", qname, qtype, dnsTypeA)
	}

	resp, ok := BuildSingleAResponse(query, [4]byte{127, 19, 0, 5}, 30)
	if !ok {
		t.Fatalf("BuildSingleAResponse failed")
	}
	ips := ExtractResponseIPs(resp)
	if len(ips) != 1 || ips[0] != netip.MustParseAddr("127.19.0.5") {
		t.Fatalf("ExtractResponseIPs got %v, want [127.19.0.5]", ips)
	}

	emptyResp, ok := BuildEmptyNoErrorResponse(buildTestQuery("api.openai.com", dnsTypeAAAA))
	if !ok {
		t.Fatalf("BuildEmptyNoErrorResponse failed")
	}
	if len(ExtractResponseIPs(emptyResp)) != 0 {
		t.Fatalf("expected 0 IPs in empty NOERROR response")
	}
}

func buildTestQuery(domain string, qtype uint16) []byte {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], 0x1234)
	buf[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)
	start := 0
	for i := 0; i <= len(domain); i++ {
		if i == len(domain) || domain[i] == '.' {
			label := domain[start:i]
			buf = append(buf, byte(len(label)))
			buf = append(buf, label...)
			start = i + 1
		}
	}
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	buf = binary.BigEndian.AppendUint16(buf, dnsClassIN)
	return buf
}
