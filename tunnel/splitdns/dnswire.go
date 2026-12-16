/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package splitdns

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

const (
	dnsHeaderLen = 12
	dnsTypeA     = 1
	dnsTypeAAAA  = 28
	dnsClassIN   = 1
)

// ParseQuery 解析 DNS 请求中的第一个问题域名与查询类型。
func ParseQuery(pkt []byte) (qname string, qtype uint16, questionEnd int, ok bool) {
	if len(pkt) < dnsHeaderLen {
		return "", 0, 0, false
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return "", 0, 0, false
	}
	name, next, valid := readDNSName(pkt, dnsHeaderLen)
	if !valid || next+4 > len(pkt) {
		return "", 0, 0, false
	}
	qtype = binary.BigEndian.Uint16(pkt[next : next+2])
	return name, qtype, next + 4, true
}

// ExtractResponseIPs 从 DNS 响应的 Answer 区提取全部 A 与 AAAA 记录地址。
func ExtractResponseIPs(pkt []byte) []netip.Addr {
	if len(pkt) < dnsHeaderLen {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	if anCount == 0 {
		return nil
	}
	offset := dnsHeaderLen
	for i := 0; i < qdCount; i++ {
		next, ok := skipDNSName(pkt, offset)
		if !ok || next+4 > len(pkt) {
			return nil
		}
		offset = next + 4
	}
	ips := make([]netip.Addr, 0, anCount)
	for i := 0; i < anCount; i++ {
		next, ok := skipDNSName(pkt, offset)
		if !ok || next+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(pkt) {
			break
		}
		if rrType == dnsTypeA && rdLen == 4 {
			var addr4 [4]byte
			copy(addr4[:], pkt[rdataStart:rdataEnd])
			ips = append(ips, netip.AddrFrom4(addr4))
		} else if rrType == dnsTypeAAAA && rdLen == 16 {
			var addr6 [16]byte
			copy(addr6[:], pkt[rdataStart:rdataEnd])
			ips = append(ips, netip.AddrFrom16(addr6))
		}
		offset = rdataEnd
	}
	return ips
}

// BuildSingleAResponse 为指定 DNS 查询构造返回单个 IPv4 地址的 A 记录响应。
func BuildSingleAResponse(query []byte, ip [4]byte, ttl uint32) ([]byte, bool) {
	_, _, qEnd, ok := ParseQuery(query)
	if !ok {
		return nil, false
	}
	resp := make([]byte, qEnd+16)
	copy(resp[:qEnd], query[:qEnd])
	// 设置 QR=1, RA=1，保留原 RD 与 OPCODE，清除 RCODE。
	resp[2] = (query[2] & 0x79) | 0x80
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	// Answer: 名称压缩指针指向偏移 12 (0xC00C)
	ans := resp[qEnd:]
	binary.BigEndian.PutUint16(ans[0:2], 0xC00C)
	binary.BigEndian.PutUint16(ans[2:4], dnsTypeA)
	binary.BigEndian.PutUint16(ans[4:6], dnsClassIN)
	binary.BigEndian.PutUint32(ans[6:10], ttl)
	binary.BigEndian.PutUint16(ans[10:12], 4)
	copy(ans[12:16], ip[:])
	return resp, true
}

// BuildEmptyNoErrorResponse 构造空回答 NOERROR 响应（用于对 ServerDomains 的 AAAA 查询快速回退 IPv4）。
func BuildEmptyNoErrorResponse(query []byte) ([]byte, bool) {
	_, _, qEnd, ok := ParseQuery(query)
	if !ok {
		return nil, false
	}
	resp := make([]byte, qEnd)
	copy(resp[:qEnd], query[:qEnd])
	resp[2] = (query[2] & 0x79) | 0x80
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp, true
}

func readDNSName(pkt []byte, offset int) (string, int, bool) {
	var labels []string
	cur := offset
	nextAfterFirstPtr := -1
	jumps := 0
	for {
		if cur >= len(pkt) {
			return "", 0, false
		}
		length := int(pkt[cur])
		if length == 0 {
			if nextAfterFirstPtr < 0 {
				nextAfterFirstPtr = cur + 1
			}
			break
		}
		if length&0xC0 == 0xC0 {
			if cur+1 >= len(pkt) {
				return "", 0, false
			}
			jumps++
			if jumps > 16 {
				return "", 0, false
			}
			if nextAfterFirstPtr < 0 {
				nextAfterFirstPtr = cur + 2
			}
			ptr := int(binary.BigEndian.Uint16(pkt[cur:cur+2]) & 0x3FFF)
			if ptr >= len(pkt) {
				return "", 0, false
			}
			cur = ptr
			continue
		}
		if length&0xC0 != 0 {
			return "", 0, false
		}
		cur++
		if cur+length > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, strings.ToLower(string(pkt[cur:cur+length])))
		cur += length
	}
	return strings.Join(labels, "."), nextAfterFirstPtr, true
}

func skipDNSName(pkt []byte, offset int) (int, bool) {
	cur := offset
	for {
		if cur >= len(pkt) {
			return 0, false
		}
		length := int(pkt[cur])
		if length == 0 {
			return cur + 1, true
		}
		if length&0xC0 == 0xC0 {
			if cur+1 >= len(pkt) {
				return 0, false
			}
			return cur + 2, true
		}
		if length&0xC0 != 0 {
			return 0, false
		}
		cur += 1 + length
	}
}
