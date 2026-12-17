/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package tunnel

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/bits"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/tunnel/splitdns"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	splitDNSDefaultUpstream = "1.1.1.1:53"
	splitDNSQueryTimeout    = 4 * time.Second
	splitServerTTLSeconds   = 30
	splitServerMaxEntries   = 4096
	splitUDPIdleTimeout     = 60 * time.Second
	// Winsock2 IP_UNICAST_IF (ws2ipdef.h)
	winIPUnicastIF = 31
)

var (
	awsWorkSpacesPrefix = netip.MustParsePrefix("198.18.0.0/15")
	splitServerPortsTCP = []uint16{443, 80}
	splitServerPortsUDP = []uint16{443}
)

type physicalGateway struct {
	luid       winipcfg.LUID
	ifIndex    uint32
	nextHop    netip.Addr
	dnsServers []netip.Addr
}

type injectedRoute struct {
	luid    winipcfg.LUID
	prefix  netip.Prefix
	nextHop netip.Addr
}

type serverDomainProxy struct {
	domain   string
	loopIP   netip.Addr
	tcpLn    []net.Listener
	udpConns []*net.UDPConn
}

type splitTunnel struct {
	tunnelLUID    winipcfg.LUID
	matcher       *splitdns.DomainMatcher
	tunnelDNS     []netip.Addr
	serverAddr    netip.Addr
	listenIP      netip.Addr
	dnsConn       *net.UDPConn
	stopCh        chan struct{}
	closeOnce     sync.Once

	physMu sync.RWMutex
	physV4 *physicalGateway
	physV6 *physicalGateway

	routeMu        sync.Mutex
	injectedRoutes map[netip.Prefix]injectedRoute

	serverMu      sync.Mutex
	serverByName  map[string]*serverDomainProxy
	nextServerSeq uint16
}

func startSplitTunnel(config *conf.Config, tunnelLUID winipcfg.LUID) (*splitTunnel, error) {
	if len(config.Interface.DirectDomains) == 0 && len(config.Interface.ServerDomains) == 0 {
		return nil, nil
	}
	st := &splitTunnel{
		tunnelLUID:     tunnelLUID,
		matcher:        splitdns.NewDomainMatcher(config.Interface.DirectDomains, config.Interface.ServerDomains),
		tunnelDNS:      append([]netip.Addr(nil), config.Interface.DNS...),
		stopCh:         make(chan struct{}),
		injectedRoutes: make(map[netip.Prefix]injectedRoute),
		serverByName:   make(map[string]*serverDomainProxy),
		nextServerSeq:  1,
	}
	if config.Interface.ServerAddress.IsValid() {
		st.serverAddr = config.Interface.ServerAddress.Addr()
	}

	// 捕获物理网卡默认网关与原有 DNS（必须在设置隧道 DNS 与路由前执行）
	st.refreshPhysicalGateways()

	// 在 127.0.53.1..254 中寻找空闲回环地址监听 53/UDP，支持多隧道并发不冲突
	var listenErr error
	for host := 1; host <= 254; host++ {
		ip := netip.AddrFrom4([4]byte{127, 0, 53, byte(host)})
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip.AsSlice(), Port: 53})
		if err == nil {
			st.listenIP = ip
			st.dnsConn = conn
			listenErr = nil
			break
		}
		listenErr = err
	}
	if st.dnsConn == nil {
		return nil, fmt.Errorf("failed to bind split DNS listener: %w", listenErr)
	}

	log.Printf("Split domain routing enabled (dns=%s, direct=%d, server=%d)", st.listenIP.String(), len(config.Interface.DirectDomains), len(config.Interface.ServerDomains))
	go st.serveDNS()
	return st, nil
}

func (st *splitTunnel) ListenAddr() netip.Addr {
	return st.listenIP
}

func (st *splitTunnel) Close() {
	if st == nil {
		return
	}
	st.closeOnce.Do(func() {
		close(st.stopCh)
		if st.dnsConn != nil {
			_ = st.dnsConn.Close()
		}

		st.serverMu.Lock()
		for _, proxy := range st.serverByName {
			for _, ln := range proxy.tcpLn {
				_ = ln.Close()
			}
			for _, conn := range proxy.udpConns {
				_ = conn.Close()
			}
		}
		st.serverByName = nil
		st.serverMu.Unlock()

		st.routeMu.Lock()
		removed := 0
		for _, rt := range st.injectedRoutes {
			if err := rt.luid.DeleteRoute(rt.prefix, rt.nextHop); err == nil {
				removed++
			}
		}
		st.injectedRoutes = nil
		st.routeMu.Unlock()
		log.Printf("Split domain routing stopped (cleaned %d direct routes)", removed)
	})
}

func (st *splitTunnel) refreshPhysicalGateways() {
	v4 := discoverPhysicalGateway(windows.AF_INET, st.tunnelLUID)
	v6 := discoverPhysicalGateway(windows.AF_INET6, st.tunnelLUID)
	st.physMu.Lock()
	if v4 != nil {
		st.physV4 = v4
	}
	if v6 != nil {
		st.physV6 = v6
	}
	st.physMu.Unlock()
}

func discoverPhysicalGateway(family winipcfg.AddressFamily, excludeLUID winipcfg.LUID) *physicalGateway {
	rows, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return nil
	}
	var bestRow *winipcfg.MibIPforwardRow2
	bestMetric := ^uint32(0)
	for i := range rows {
		row := &rows[i]
		if row.DestinationPrefix.PrefixLength != 0 || row.InterfaceLUID == excludeLUID {
			continue
		}
		ifRow, err := row.InterfaceLUID.Interface()
		if err != nil || ifRow.OperStatus != winipcfg.IfOperStatusUp || ifRow.Type == winipcfg.IfTypeSoftwareLoopback {
			continue
		}
		ifMetric := uint32(0)
		if ipIf, err := row.InterfaceLUID.IPInterface(family); err == nil {
			ifMetric = ipIf.Metric
		}
		totalMetric := row.Metric + ifMetric
		if totalMetric < bestMetric {
			bestMetric = totalMetric
			bestRow = row
		}
	}
	if bestRow == nil {
		return nil
	}
	nextHop := bestRow.NextHop.Addr()
	if !nextHop.IsValid() {
		return nil
	}
	seenDNS := make(map[netip.Addr]struct{})
	var dnsList []netip.Addr
	appendDNS := func(luid winipcfg.LUID) {
		rawDNS, err := luid.DNS()
		if err != nil {
			return
		}
		for _, addr := range rawDNS {
			if !addr.IsLoopback() && addr.Is4() {
				if _, dup := seenDNS[addr]; !dup {
					seenDNS[addr] = struct{}{}
					dnsList = append(dnsList, addr)
				}
			}
		}
	}
	appendDNS(bestRow.InterfaceLUID)
	// 双网卡场景（如 AWS WorkSpaces）：补充收集其他活跃物理网卡上的 DNS（避免漏掉 AD 域控 DNS）
	if adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagDefault); err == nil {
		for _, adapter := range adapters {
			if adapter.LUID == excludeLUID || adapter.LUID == bestRow.InterfaceLUID {
				continue
			}
			if adapter.OperStatus != winipcfg.IfOperStatusUp || adapter.IfType == winipcfg.IfTypeSoftwareLoopback || adapter.IfType == winipcfg.IfTypePropVirtual {
				continue
			}
			appendDNS(adapter.LUID)
		}
	}
	return &physicalGateway{
		luid:       bestRow.InterfaceLUID,
		ifIndex:    bestRow.InterfaceIndex,
		nextHop:    nextHop,
		dnsServers: dnsList,
	}
}

func (st *splitTunnel) serveDNS() {
	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := st.dnsConn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-st.stopCh:
				return
			default:
				continue
			}
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go st.handleDNSQuery(pkt, clientAddr)
	}
}

func (st *splitTunnel) handleDNSQuery(query []byte, clientAddr *net.UDPAddr) {
	qname, qtype, _, ok := splitdns.ParseQuery(query)
	if !ok {
		return
	}
	action := st.matcher.Match(qname)
	switch action {
	case splitdns.ActionDirect:
		resp, err := st.forwardDirectDNS(query)
		if err != nil {
			log.Printf("Direct DNS query failed for %s: %v", qname, err)
			return
		}
		for _, ip := range splitdns.ExtractResponseIPs(resp) {
			st.injectDirectRoute(ip)
		}
		_, _ = st.dnsConn.WriteToUDP(resp, clientAddr)
	case splitdns.ActionServer:
		if !st.serverAddr.IsValid() {
			st.forwardDefaultDNS(query, clientAddr)
			return
		}
		// 仅对 IPv4 A 查询返回 127.19.x.y，对 AAAA 返回空 NOERROR 促使快速走 IPv4
		if qtype == 28 {
			if resp, built := splitdns.BuildEmptyNoErrorResponse(query); built {
				_, _ = st.dnsConn.WriteToUDP(resp, clientAddr)
			}
			return
		}
		if qtype == 1 {
			loopIP, err := st.ensureServerProxy(qname)
			if err != nil {
				log.Printf("ServerDomain proxy setup failed for %s: %v", qname, err)
				st.forwardDefaultDNS(query, clientAddr)
				return
			}
			if resp, built := splitdns.BuildSingleAResponse(query, loopIP.As4(), splitServerTTLSeconds); built {
				_, _ = st.dnsConn.WriteToUDP(resp, clientAddr)
				return
			}
		}
		st.forwardDefaultDNS(query, clientAddr)
	default:
		st.forwardDefaultDNS(query, clientAddr)
	}
}

func (st *splitTunnel) forwardDirectDNS(query []byte) ([]byte, error) {
	st.physMu.RLock()
	gw := st.physV4
	st.physMu.RUnlock()
	if gw == nil {
		st.refreshPhysicalGateways()
		st.physMu.RLock()
		gw = st.physV4
		st.physMu.RUnlock()
	}
	if gw == nil {
		return nil, fmt.Errorf("no physical IPv4 gateway available")
	}

	targets := make([]string, 0, len(gw.dnsServers)+1)
	for _, dnsIP := range gw.dnsServers {
		targets = append(targets, net.JoinHostPort(dnsIP.String(), "53"))
	}
	targets = append(targets, splitDNSDefaultUpstream)

	var lastErr error
	for _, target := range targets {
		resp, err := exchangeUDPBound(target, query, gw.ifIndex)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (st *splitTunnel) forwardDefaultDNS(query []byte, clientAddr *net.UDPAddr) {
	var resp []byte
	var err error
	if len(st.tunnelDNS) > 0 {
		for _, dnsIP := range st.tunnelDNS {
			target := net.JoinHostPort(dnsIP.String(), "53")
			resp, err = exchangeUDP(target, query)
			if err == nil {
				break
			}
		}
	} else {
		// 配置未指定 DNS（如 AWS WorkSpaces 需保留 AD 域控 DNS）：直接转发至物理网卡原 DNS
		resp, err = st.forwardDirectDNS(query)
	}
	if err != nil {
		return
	}
	_, _ = st.dnsConn.WriteToUDP(resp, clientAddr)
}

func (st *splitTunnel) injectDirectRoute(ip netip.Addr) {
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return
	}
	if awsWorkSpacesPrefix.Contains(ip) {
		return
	}
	prefix := netip.PrefixFrom(ip, ip.BitLen())

	st.routeMu.Lock()
	if st.injectedRoutes == nil {
		st.routeMu.Unlock()
		return
	}
	if _, exists := st.injectedRoutes[prefix]; exists {
		st.routeMu.Unlock()
		return
	}
	st.routeMu.Unlock()

	st.physMu.RLock()
	var gw *physicalGateway
	if ip.Is4() {
		gw = st.physV4
	} else {
		gw = st.physV6
	}
	st.physMu.RUnlock()
	if gw == nil {
		return
	}

	err := gw.luid.AddRoute(prefix, gw.nextHop, 0)
	if err != nil && err != windows.ERROR_OBJECT_ALREADY_EXISTS {
		log.Printf("Failed to add direct route %s via %s: %v", prefix.String(), gw.nextHop.String(), err)
		return
	}

	st.routeMu.Lock()
	if st.injectedRoutes != nil {
		st.injectedRoutes[prefix] = injectedRoute{
			luid:    gw.luid,
			prefix:  prefix,
			nextHop: gw.nextHop,
		}
	}
	st.routeMu.Unlock()
}

func (st *splitTunnel) ensureServerProxy(domain string) (netip.Addr, error) {
	norm := splitdns.NormalizeDomain(domain)
	st.serverMu.Lock()
	defer st.serverMu.Unlock()

	if st.serverByName == nil {
		return netip.Addr{}, fmt.Errorf("split tunnel closed")
	}
	if existing, ok := st.serverByName[norm]; ok {
		return existing.loopIP, nil
	}
	if len(st.serverByName) >= splitServerMaxEntries {
		return netip.Addr{}, fmt.Errorf("server domain proxy table full")
	}

	seq := st.nextServerSeq
	st.nextServerSeq++
	if st.nextServerSeq == 0 {
		st.nextServerSeq = 1
	}
	loopIP := netip.AddrFrom4([4]byte{127, 19, byte(seq >> 8), byte(seq & 0xff)})

	proxy := &serverDomainProxy{
		domain: norm,
		loopIP: loopIP,
	}
	for _, port := range splitServerPortsTCP {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: loopIP.AsSlice(), Port: int(port)})
		if err != nil {
			for _, opened := range proxy.tcpLn {
				_ = opened.Close()
			}
			return netip.Addr{}, err
		}
		proxy.tcpLn = append(proxy.tcpLn, ln)
		go st.serveServerTCP(ln, norm, port)
	}
	for _, port := range splitServerPortsUDP {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopIP.AsSlice(), Port: int(port)})
		if err != nil {
			continue
		}
		proxy.udpConns = append(proxy.udpConns, conn)
		go st.serveServerUDP(conn, norm, port)
	}

	st.serverByName[norm] = proxy
	return loopIP, nil
}

func (st *splitTunnel) resolveServerTargetIPv4(domain string) (netip.Addr, error) {
	query := buildSimpleAQuery(domain)
	var resp []byte
	var err error
	if len(st.tunnelDNS) > 0 {
		for _, dnsIP := range st.tunnelDNS {
			resp, err = exchangeUDP(net.JoinHostPort(dnsIP.String(), "53"), query)
			if err == nil {
				break
			}
		}
	} else {
		resp, err = exchangeUDP(splitDNSDefaultUpstream, query)
	}
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range splitdns.ExtractResponseIPs(resp) {
		if ip.Is4() {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 record for %s", domain)
}

func (st *splitTunnel) serveServerTCP(ln net.Listener, domain string, port uint16) {
	for {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		go func(src net.Conn) {
			defer src.Close()
			targetIP, err := st.resolveServerTargetIPv4(domain)
			if err != nil {
				return
			}
			dialer := net.Dialer{
				Timeout:   10 * time.Second,
				LocalAddr: &net.TCPAddr{IP: st.serverAddr.AsSlice(), Port: 0},
			}
			dst, err := dialer.Dial("tcp4", net.JoinHostPort(targetIP.String(), fmt.Sprintf("%d", port)))
			if err != nil {
				return
			}
			defer dst.Close()

			done := make(chan struct{}, 2)
			go func() {
				_, _ = io.Copy(dst, src)
				done <- struct{}{}
			}()
			go func() {
				_, _ = io.Copy(src, dst)
				done <- struct{}{}
			}()
			<-done
		}(client)
	}
}

func (st *splitTunnel) serveServerUDP(localConn *net.UDPConn, domain string, port uint16) {
	type udpSession struct {
		remote   *net.UDPConn
		lastSeen time.Time
	}
	var mu sync.Mutex
	sessions := make(map[string]*udpSession)

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-st.stopCh:
				mu.Lock()
				for k, s := range sessions {
					_ = s.remote.Close()
					delete(sessions, k)
				}
				mu.Unlock()
				return
			case <-ticker.C:
				now := time.Now()
				mu.Lock()
				for k, s := range sessions {
					if now.Sub(s.lastSeen) > splitUDPIdleTimeout {
						_ = s.remote.Close()
						delete(sessions, k)
					}
				}
				mu.Unlock()
			}
		}
	}()

	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := localConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		key := clientAddr.String()
		mu.Lock()
		sess := sessions[key]
		if sess != nil {
			sess.lastSeen = time.Now()
		}
		mu.Unlock()

		if sess == nil {
			targetIP, err := st.resolveServerTargetIPv4(domain)
			if err != nil {
				continue
			}
			remote, err := net.DialUDP("udp4",
				&net.UDPAddr{IP: st.serverAddr.AsSlice(), Port: 0},
				&net.UDPAddr{IP: targetIP.AsSlice(), Port: int(port)},
			)
			if err != nil {
				continue
			}
			sess = &udpSession{remote: remote, lastSeen: time.Now()}
			mu.Lock()
			sessions[key] = sess
			mu.Unlock()

			go func(cAddr *net.UDPAddr, rConn *net.UDPConn, sKey string) {
				rbuf := make([]byte, 4096)
				for {
					_ = rConn.SetReadDeadline(time.Now().Add(splitUDPIdleTimeout))
					rn, rerr := rConn.Read(rbuf)
					if rerr != nil {
						mu.Lock()
						delete(sessions, sKey)
						mu.Unlock()
						_ = rConn.Close()
						return
					}
					_, _ = localConn.WriteToUDP(rbuf[:rn], cAddr)
				}
			}(clientAddr, remote, key)
		}
		_, _ = sess.remote.Write(buf[:n])
	}
}

func addServerAddressSkipAsSource(luid winipcfg.LUID, prefix netip.Prefix) error {
	row := &winipcfg.MibUnicastIPAddressRow{}
	row.Init()
	row.InterfaceLUID = luid
	row.DadState = winipcfg.DadStatePreferred
	row.ValidLifetime = 0xffffffff
	row.PreferredLifetime = 0xffffffff
	row.SkipAsSource = true
	if err := row.Address.SetAddr(prefix.Addr()); err != nil {
		return err
	}
	row.OnLinkPrefixLength = uint8(prefix.Bits())
	err := row.Create()
	if err == windows.ERROR_OBJECT_ALREADY_EXISTS {
		return nil
	}
	return err
}

func exchangeUDP(target string, query []byte) ([]byte, error) {
	conn, err := net.DialTimeout("udp", target, splitDNSQueryTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(splitDNSQueryTimeout))
	if _, err = conn.Write(query); err != nil {
		return nil, err
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	return resp[:n], nil
}

func exchangeUDPBound(target string, query []byte, ifIndex uint32) ([]byte, error) {
	dialer := net.Dialer{
		Timeout: splitDNSQueryTimeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			ctrlErr := c.Control(func(fd uintptr) {
				// Windows Winsock 要求 IP_UNICAST_IF 传入网络字节序（大端）接口索引
				netOrderIdx := int(bits.ReverseBytes32(ifIndex))
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, winIPUnicastIF, netOrderIdx)
			})
			if ctrlErr != nil {
				return ctrlErr
			}
			return sockErr
		},
	}
	conn, err := dialer.Dial("udp4", target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(splitDNSQueryTimeout))
	if _, err = conn.Write(query); err != nil {
		return nil, err
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	return resp[:n], nil
}

func buildSimpleAQuery(domain string) []byte {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], uint16(time.Now().UnixNano()))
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
	buf = binary.BigEndian.AppendUint16(buf, 1) // A
	buf = binary.BigEndian.AppendUint16(buf, 1) // IN
	return buf
}
