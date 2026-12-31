package main

import (
	"bufio"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestSS2022KeyAndInbound(t *testing.T) {
	wantLen := map[string]int{
		"2022-blake3-aes-128-gcm":        16,
		"2022-blake3-aes-256-gcm":        32,
		"2022-blake3-chacha20-poly1305": 32,
	}
	for method, n := range wantLen {
		k := ss2022Key(method)
		b, err := base64.StdEncoding.DecodeString(k)
		if err != nil {
			t.Fatalf("%s 密钥解码失败: %v", method, err)
		}
		if len(b) != n {
			t.Fatalf("%s 密钥字节数 = %d，预期 %d", method, len(b), n)
		}
	}

	key := ss2022Key("2022-blake3-aes-128-gcm")
	st := &State{
		IP4: "203.0.113.5",
		SS2022: &SS2022{
			Port:     28388,
			PubPort:  28388,
			Method:   "2022-blake3-aes-128-gcm",
			Password: key,
		},
	}
	if !st.installed() {
		t.Fatal("仅安装 SS2022 时 installed() 应为 true")
	}
	cfg, n := sbConfig(st)
	if n != 1 {
		t.Fatalf("inbound 数量 = %d，预期 1", n)
	}
	inbs, _ := cfg["inbounds"].([]any)
	if len(inbs) != 1 {
		t.Fatalf("inbounds 切片长度 = %d，预期 1", len(inbs))
	}
	inb, _ := inbs[0].(map[string]any)
	if inb["type"] != "shadowsocks" || inb["tag"] != "ss2022" || inb["listen_port"] != 28388 || inb["method"] != "2022-blake3-aes-128-gcm" || inb["password"] != key {
		t.Fatalf("SS2022 inbound 不符合预期: %#v", inb)
	}
	route, _ := cfg["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	hasBT, hasPriv := false, false
	for _, r := range rules {
		rm, _ := r.(map[string]any)
		if rm["protocol"] == "bittorrent" && rm["action"] == "reject" {
			hasBT = true
		}
		if rm["ip_is_private"] == true && rm["action"] == "reject" {
			hasPriv = true
		}
	}
	if !hasBT || !hasPriv {
		t.Fatalf("默认安全规则缺失: hasBT=%v hasPriv=%v", hasBT, hasPriv)
	}
}

func TestSS2022LinkRoundTripAndNotInSub(t *testing.T) {
	key := ss2022Key("2022-blake3-aes-256-gcm")
	for _, tc := range []struct {
		name   string
		ip4    string
		ip6    string
		server string
	}{
		{"IPv4", "203.0.113.5", "", "203.0.113.5"},
		{"IPv6", "", "2001:db8::5", "2001:db8::5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &State{
				IP4:      tc.ip4,
				IP6:      tc.ip6,
				NodeName: "SG-OCI",
				SS2022: &SS2022{
					Port:     28388,
					PubPort:  28388,
					Method:   "2022-blake3-aes-256-gcm",
					Password: key,
				},
			}
			link := linkSS2022(st, nodeNameOf(st)+"-SS2022")
			outs, errs := parseOutbounds(link)
			if len(errs) > 0 || len(outs) != 1 {
				t.Fatalf("parseOutbounds(%q) 失败: %v", link, errs)
			}
			o := outs[0]
			if o.Name != "SG-OCI-SS2022" {
				t.Fatalf("节点名 = %q，预期 SG-OCI-SS2022", o.Name)
			}
			if o.Config["type"] != "shadowsocks" || o.Config["method"] != "2022-blake3-aes-256-gcm" || o.Config["password"] != key {
				t.Fatalf("解析配置不一致: %#v", o.Config)
			}
			if o.Config["server"] != tc.server || o.Config["server_port"] != 28388 {
				t.Fatalf("解析地址端口不一致: %#v", o.Config)
			}
		})
	}

	st := &State{
		IP4:      "203.0.113.5",
		NodeName: "SG-OCI",
		Token:    "tok123",
		TLS:      &TLSHost{Host: "a.b.example.com"},
		Reality:  &Reality{Port: 443, PubPort: 443, Fallback: 20443, UUID: "uuid-1", PrivateKey: "priv", PublicKey: "pub", ShortID: "ab12"},
		SS2022:   &SS2022{Port: 28388, PubPort: 28388, Method: "2022-blake3-aes-128-gcm", Password: ss2022Key("2022-blake3-aes-128-gcm")},
	}
	ns := buildNodes(st)
	if len(ns) != 1 || ns[0].name != "SG-OCI-Reality" {
		t.Fatalf("buildNodes 不应包含 SS2022: %+v", ns)
	}
	subRaw, err := base64.StdEncoding.DecodeString(subV2ray(st))
	if err != nil {
		t.Fatalf("subV2ray 解码失败: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(subRaw)), "\n") {
		if strings.HasPrefix(line, "ss://") {
			t.Fatalf("subV2ray 不应包含 ss:// 节点: %s", line)
		}
	}
	if strings.Contains(string(subRaw), "SS2022") || strings.Contains(string(subRaw), "28388") {
		t.Fatalf("subV2ray 不应包含 SS2022: %s", string(subRaw))
	}
	clash := subClash(st)
	if strings.Contains(clash, "shadowsocks") || strings.Contains(clash, "SS2022") || strings.Contains(clash, "28388") {
		t.Fatalf("subClash 不应包含 SS2022:\n%s", clash)
	}
}

func TestNodeNameOf(t *testing.T) {
	def := nodeName()
	st := &State{}
	if got := nodeNameOf(st); got != def {
		t.Fatalf("空 NodeName 应回退 %q，实际 %q", def, got)
	}
	st.NodeName = "  SG-OCI\n\"\\ \r"
	if got := nodeNameOf(st); got != "SG-OCI" {
		t.Fatalf("清洗后节点名 = %q，预期 SG-OCI", got)
	}
	st.TLS = &TLSHost{Host: "a.b.example.com"}
	st.Reality = &Reality{Port: 443, PubPort: 443, UUID: "u", PublicKey: "p", ShortID: "s"}
	ns := buildNodes(st)
	if len(ns) != 1 || ns[0].name != "SG-OCI-Reality" {
		t.Fatalf("自定义节点名未应用到订阅节点: %+v", ns)
	}
	st.NodeName = ""
	ns = buildNodes(st)
	if len(ns) != 1 || ns[0].name != def+"-Reality" {
		t.Fatalf("清空后应回退主机名 %q，实际 %+v", def+"-Reality", ns)
	}
}

func TestParsePortRangeAndAskHy2Range(t *testing.T) {
	validCases := []struct {
		raw      string
		mainPort int
		s, e     int
	}{
		{"20000-20500", 10000, 20000, 20500},
		{" 20000 : 20500 ", 10000, 20000, 20500},
		{"0", 10000, 0, 0},
		{"OFF", 10000, 0, 0},
	}
	for _, tc := range validCases {
		s, e, err := parsePortRange(tc.raw, tc.mainPort)
		if err != nil || s != tc.s || e != tc.e {
			t.Fatalf("parsePortRange(%q, %d) = (%d, %d, %v)，预期 (%d, %d, nil)", tc.raw, tc.mainPort, s, e, err, tc.s, tc.e)
		}
	}

	invalidCases := []struct {
		raw      string
		mainPort int
	}{
		{"0-100", 10000},
		{"20000-70000", 10000},
		{"30000-20000", 10000},
		{"20000-20000", 10000},
		{"20000-20500", 20250},
		{"20000-20500", 20000},
		{"abc", 10000},
	}
	for _, tc := range invalidCases {
		if _, _, err := parsePortRange(tc.raw, tc.mainPort); err == nil {
			t.Fatalf("parsePortRange(%q, %d) 预期报错但返回 nil", tc.raw, tc.mainPort)
		}
	}

	oldIn := in
	oldHop := hopUsable
	t.Cleanup(func() {
		in = oldIn
		hopUsable = oldHop
	})
	hopUsable = func() bool { return true }

	h := &Hy2{Port: 15000}
	in = bufio.NewReader(strings.NewReader("21000-22000\n"))
	askHy2Range(&State{PortMode: portDirect}, h)
	if h.HopStart != 21000 || h.HopEnd != 22000 {
		t.Fatalf("自定义跳跃范围 = %d-%d，预期 21000-22000", h.HopStart, h.HopEnd)
	}

	in = bufio.NewReader(strings.NewReader("\n"))
	askHy2Range(&State{PortMode: portDirect}, h)
	if h.HopStart != 21000 || h.HopEnd != 22000 {
		t.Fatalf("回车应保留原范围 21000-22000，实际 %d-%d", h.HopStart, h.HopEnd)
	}

	in = bufio.NewReader(strings.NewReader("0\n"))
	askHy2Range(&State{PortMode: portDirect}, h)
	if h.HopStart != 0 || h.HopEnd != 0 {
		t.Fatalf("输入 0 应走单端口，实际 %d-%d", h.HopStart, h.HopEnd)
	}

	in = nil
	askHy2Range(&State{PortMode: portDirect}, h)
	if h.HopStart <= 0 || h.HopEnd <= h.HopStart || (h.Port >= h.HopStart && h.Port <= h.HopEnd) {
		t.Fatalf("in==nil 应分配合法随机范围，实际 %d-%d", h.HopStart, h.HopEnd)
	}

	in = bufio.NewReader(strings.NewReader("21000-22000\n"))
	askHy2Range(&State{PortMode: portMapped}, h)
	if h.HopStart != 0 || h.HopEnd != 0 {
		t.Fatalf("映射端口模式不应启用跳跃，实际 %d-%d", h.HopStart, h.HopEnd)
	}
}

func TestIPModeAndDualStackNodes(t *testing.T) {
	if got := effectiveIPMode(&State{IP4: "203.0.113.5"}); got != ipModeV4 {
		t.Fatalf("单 v4 模式 = %q", got)
	}
	if got := effectiveIPMode(&State{IP6: "2001:db8::5"}); got != ipModeV6 {
		t.Fatalf("单 v6 模式 = %q", got)
	}
	if got := effectiveIPMode(&State{IP4: "203.0.113.5", IP6: "2001:db8::5"}); got != ipModeV4 {
		t.Fatalf("双栈未设置应兼容回退 v4，实际 %q", got)
	}
	if got := effectiveIPMode(&State{IP4: "203.0.113.5", IP6: "2001:db8::5", IPMode: ipModeDual}); got != ipModeDual {
		t.Fatalf("双栈模式 = %q", got)
	}

	st := &State{
		IP4:      "203.0.113.5",
		IP6:      "2001:db8::5",
		IPMode:   ipModeDual,
		NodeName: "SG-OCI",
		Token:    "tok123",
		TLS:      &TLSHost{Host: "n1.m1.example.com"},
		Reality:  &Reality{Port: 443, PubPort: 443, Fallback: 20443, UUID: "uuid-1", PrivateKey: "priv", PublicKey: "pub", ShortID: "ab12"},
		AnyTLS:   &AnyTLS{Port: 28101, PubPort: 28101, Password: "pw1"},
		Hy2:      &Hy2{Port: 28202, PubPort: 28202, Password: "pw2", Obfs: "ob1", MinPkt: 400, MaxPkt: 900, CMinPkt: 400, CMaxPkt: 900, HopStart: 20000, HopEnd: 20500, HopSec: 20},
		SS2022:   &SS2022{Port: 28388, PubPort: 28388, Method: "2022-blake3-aes-128-gcm", Password: ss2022Key("2022-blake3-aes-128-gcm")},
	}
	tgs := nodeTargets(st)
	if len(tgs) != 2 || tgs[0].addr != "203.0.113.5" || tgs[0].suffix != "" || tgs[1].addr != "2001:db8::5" || tgs[1].suffix != "-v6" {
		t.Fatalf("nodeTargets 不符合预期: %+v", tgs)
	}
	ttgs := tlsTargets(st)
	if len(ttgs) != 2 || ttgs[0].addr != "203.0.113.5" || ttgs[1].addr != "2001:db8::5" {
		t.Fatalf("tlsTargets 不符合预期: %+v", ttgs)
	}

	ns := buildNodes(st)
	if len(ns) != 6 {
		t.Fatalf("双栈 3 协议应生成 6 个节点，实际 %d: %+v", len(ns), ns)
	}
	wantNames := []string{
		"SG-OCI-Reality", "SG-OCI-Reality-v6",
		"SG-OCI-AnyTLS", "SG-OCI-AnyTLS-v6",
		"SG-OCI-Hy2", "SG-OCI-Hy2-v6",
	}
	for i, w := range wantNames {
		if ns[i].name != w {
			t.Fatalf("第 %d 个节点名 = %q，预期 %q", i, ns[i].name, w)
		}
	}
	if !strings.Contains(ns[1].link, "[2001:db8::5]:443") {
		t.Fatalf("Reality-v6 链接未包含 IPv6 地址: %s", ns[1].link)
	}
	if !strings.Contains(ns[3].link, "[2001:db8::5]:28101") || !strings.Contains(ns[3].link, "sni=n1.m1.example.com") {
		t.Fatalf("AnyTLS-v6 链接异常: %s", ns[3].link)
	}
	if !strings.Contains(ns[5].link, "[2001:db8::5]:28202") || !strings.Contains(ns[5].link, "sni=n1.m1.example.com") {
		t.Fatalf("Hy2-v6 链接异常: %s", ns[5].link)
	}

	clash := subClash(st)
	if !strings.Contains(clash, `server: "2001:db8::5"`) {
		t.Fatalf("Clash YAML 中 IPv6 server 应加双引号:\n%s", clash)
	}
	if strings.Contains(clash, "shadowsocks") || strings.Contains(clash, "SS2022") || strings.Contains(clash, "28388") {
		t.Fatalf("subClash 不应包含 SS2022:\n%s", clash)
	}

	subRaw, err := base64.StdEncoding.DecodeString(subV2ray(st))
	if err != nil {
		t.Fatalf("subV2ray 解码失败: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(subRaw)), "\n") {
		if strings.HasPrefix(line, "ss://") {
			t.Fatalf("subV2ray 不应包含 ss://: %s", line)
		}
	}

	var sb strings.Builder
	var qrs []string
	appendSS2022Links(st, nodeNameOf(st), &sb, &qrs)
	if len(qrs) != 2 {
		t.Fatalf("双栈 SS2022 应输出 2 条单节点链接，实际 %d", len(qrs))
	}
	outs, errs := parseOutbounds(strings.Join(qrs, "\n"))
	if len(errs) > 0 || len(outs) != 2 {
		t.Fatalf("双栈 SS2022 链接解析失败: %v", errs)
	}
	if outs[0].Name != "SG-OCI-SS2022" || outs[0].Config["server"] != "203.0.113.5" ||
		outs[1].Name != "SG-OCI-SS2022-v6" || outs[1].Config["server"] != "2001:db8::5" {
		t.Fatalf("双栈 SS2022 解析结果异常: %+v %+v", outs[0], outs[1])
	}
}

func TestDualStackDNSAndCleanup(t *testing.T) {
	f := newFakeCF()
	mockCF(t, f.RoundTrip)
	f.add("za", DNSRecord{Type: "CNAME", Name: "n1.m1.a.test", Content: "old.example.org"})
	bk := []DNSRecord{{Type: "CNAME", Name: "n1.m1.a.test", Content: "old.example.org"}}

	st := &State{
		IP4:    "203.0.113.7",
		IP6:    "2001:db8::7",
		IPMode: ipModeDual,
		Zone:   &Zone{ID: "za", Name: "a.test"},
	}
	c := &CF{Token: "ta"}
	id, err := dnsPut(st, c, "n1.m1.a.test", false)
	if err != nil {
		t.Fatalf("dnsPut 双栈失败: %v", err)
	}
	if !strings.Contains(id, ",") {
		t.Fatalf("双栈应返回逗号分隔的两个 RecordID，实际 %q", id)
	}
	want := []string{
		"A n1.m1.a.test 203.0.113.7",
		"AAAA n1.m1.a.test 2001:db8::7",
	}
	if got := f.names("za"); !slices.Equal(got, want) {
		t.Fatalf("双栈写入后的 DNS 记录 = %v，预期 %v", got, want)
	}

	if err := dnsDrop(st, c, "n1.m1.a.test", id, bk); err != nil {
		t.Fatalf("dnsDrop 双栈清理失败: %v", err)
	}
	if got := f.names("za"); !slices.Equal(got, []string{"CNAME n1.m1.a.test old.example.org"}) {
		t.Fatalf("dnsDrop 后未清理干净或未还原备份: %v", got)
	}

	// 验证第二条创建失败时自动回滚第一条
	failSecond := 0
	mockCF(t, func(req *http.Request) (*http.Response, error) {
		if req.Method == "POST" && strings.HasSuffix(req.URL.Path, "/dns_records") {
			failSecond++
			if failSecond == 2 {
				return cfResponse(403, `{"success":false,"errors":[{"code":9109,"message":"mock fail"}]}`), nil
			}
		}
		return f.RoundTrip(req)
	})
	if _, err := dnsPut(st, c, "n1.m1.a.test", false); err == nil {
		t.Fatal("第二条记录失败时 dnsPut 应返回错误")
	}
	if got := f.names("za"); len(got) != 0 {
		t.Fatalf("第二条创建失败后第一条未回滚: %v", got)
	}
}

func TestPerProtoSubscriptions(t *testing.T) {
	st := &State{
		IP4:      "203.0.113.5",
		IP6:      "2001:db8::5",
		IPMode:   ipModeDual,
		NodeName: "SG-OCI",
		Token:    "tok123",
		TLS:      &TLSHost{Host: "n1.m1.example.com"},
		Reality:  &Reality{Port: 443, PubPort: 443, Fallback: 20443, UUID: "uuid-r", PrivateKey: "priv", PublicKey: "pub", ShortID: "ab12"},
		AnyTLS:   &AnyTLS{Port: 28101, PubPort: 28101, Password: "pw1"},
		Hy2:      &Hy2{Port: 28202, PubPort: 28202, Password: "pw2", Obfs: "ob1", MinPkt: 400, MaxPkt: 900, CMinPkt: 400, CMaxPkt: 900, HopStart: 20000, HopEnd: 20500, HopSec: 20},
		WS:       &WS{Host: "w1.m1.example.com", Port: 28303, PubPort: 28303, Inner: 28304, UUID: "uuid-w", Path: "/ws123"},
		SS2022:   &SS2022{Port: 28388, PubPort: 28388, Method: "2022-blake3-aes-128-gcm", Password: ss2022Key("2022-blake3-aes-128-gcm")},
		CFIP:     CFIPOpt{NoWetest: true, NoDomains: true},
	}

	cases := []struct {
		proto     string
		wantLines int
		prefix    string
		wantNames []string
		forbid    []string
	}{
		{
			proto:     "reality",
			wantLines: 2,
			prefix:    "vless://",
			wantNames: []string{"SG-OCI-Reality", "SG-OCI-Reality-v6"},
			forbid:    []string{"AnyTLS", "Hy2", "CF-WS", "SS2022"},
		},
		{
			proto:     "anytls",
			wantLines: 2,
			prefix:    "anytls://",
			wantNames: []string{"SG-OCI-AnyTLS", "SG-OCI-AnyTLS-v6"},
			forbid:    []string{"Reality", "Hy2", "CF-WS", "SS2022"},
		},
		{
			proto:     "hy2",
			wantLines: 2,
			prefix:    "hysteria2://",
			wantNames: []string{"SG-OCI-Hy2", "SG-OCI-Hy2-v6"},
			forbid:    []string{"Reality", "AnyTLS", "CF-WS", "SS2022"},
		},
		{
			proto:     "ws",
			wantLines: 1,
			prefix:    "vless://",
			wantNames: []string{"SG-OCI-CF-WS"},
			forbid:    []string{"Reality", "AnyTLS", "Hy2", "SS2022"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.proto, func(t *testing.T) {
			enc, ok := subV2rayProto(st, tc.proto)
			if !ok || enc == "" {
				t.Fatalf("subV2rayProto(%q) 失败: ok=%v", tc.proto, ok)
			}
			rawBytes, err := base64.StdEncoding.DecodeString(enc)
			if err != nil {
				t.Fatalf("subV2rayProto(%q) Base64 解码失败: %v", tc.proto, err)
			}
			raw := string(rawBytes)
			lines := strings.Split(strings.TrimSpace(raw), "\n")
			if len(lines) != tc.wantLines {
				t.Fatalf("subV2rayProto(%q) 行数 = %d，预期 %d:\n%s", tc.proto, len(lines), tc.wantLines, raw)
			}
			for _, l := range lines {
				if !strings.HasPrefix(l, tc.prefix) {
					t.Fatalf("subV2rayProto(%q) 协议前缀异常: %s", tc.proto, l)
				}
			}
			for _, w := range tc.wantNames {
				if !strings.Contains(raw, "#"+w) {
					t.Fatalf("subV2rayProto(%q) 缺少节点 %s:\n%s", tc.proto, w, raw)
				}
			}
			for _, f := range tc.forbid {
				if strings.Contains(raw, f) {
					t.Fatalf("subV2rayProto(%q) 不应包含 %s:\n%s", tc.proto, f, raw)
				}
			}

			clash, ok := subClashProto(st, tc.proto)
			if !ok || clash == "" {
				t.Fatalf("subClashProto(%q) 失败: ok=%v", tc.proto, ok)
			}
			for _, w := range tc.wantNames {
				if !strings.Contains(clash, q(w)) {
					t.Fatalf("subClashProto(%q) 缺少节点 %s:\n%s", tc.proto, w, clash)
				}
			}
			for _, f := range tc.forbid {
				if strings.Contains(clash, f) {
					t.Fatalf("subClashProto(%q) 不应包含 %s:\n%s", tc.proto, f, clash)
				}
			}
		})
	}

	// SS-2022 仅提供 /sub/ss2022（Base64），严禁提供 /clash/ss2022
	ssEnc, ok := subV2rayProto(st, "ss2022")
	if !ok || ssEnc == "" {
		t.Fatalf("subV2rayProto(ss2022) 应成功")
	}
	ssRaw, err := base64.StdEncoding.DecodeString(ssEnc)
	if err != nil {
		t.Fatalf("subV2rayProto(ss2022) Base64 解码失败: %v", err)
	}
	outs, errs := parseOutbounds(string(ssRaw))
	if len(errs) > 0 || len(outs) != 2 {
		t.Fatalf("subV2rayProto(ss2022) 解析失败: outs=%d errs=%v", len(outs), errs)
	}
	if outs[0].Name != "SG-OCI-SS2022" || outs[0].Config["server"] != "203.0.113.5" ||
		outs[1].Name != "SG-OCI-SS2022-v6" || outs[1].Config["server"] != "2001:db8::5" {
		t.Fatalf("subV2rayProto(ss2022) 节点异常: %+v %+v", outs[0], outs[1])
	}
	if _, ok := subClashProto(st, "ss2022"); ok {
		t.Fatal("subClashProto(ss2022) 必须返回 false，严禁开放 Clash 测速订阅")
	}

	// 聚合订阅仍排除 SS-2022
	allSub, ok := subV2rayProto(st, "")
	if !ok {
		t.Fatal("聚合 /sub 应兼容可用")
	}
	allRaw, _ := base64.StdEncoding.DecodeString(allSub)
	if strings.Contains(string(allRaw), "SS2022") || strings.Contains(string(allRaw), "28388") {
		t.Fatalf("聚合 /sub 不应包含 SS-2022:\n%s", string(allRaw))
	}
	allClash, ok := subClashProto(st, "")
	if !ok || strings.Contains(allClash, "shadowsocks") || strings.Contains(allClash, "SS2022") {
		t.Fatalf("聚合 /clash 异常或泄露了 SS-2022")
	}

	// 未安装协议应返回 false
	onlyR := &State{
		IP4:      "203.0.113.5",
		NodeName: "SG-OCI",
		Token:    "tok123",
		TLS:      &TLSHost{Host: "n1.m1.example.com"},
		Reality:  st.Reality,
	}
	for _, p := range []string{"anytls", "hy2", "ws", "ss2022", "unknown"} {
		if _, ok := subV2rayProto(onlyR, p); ok {
			t.Fatalf("未安装 %q 时 subV2rayProto 应返回 false", p)
		}
		if _, ok := subClashProto(onlyR, p); ok {
			t.Fatalf("未安装 %q 时 subClashProto 应返回 false", p)
		}
	}
}

func TestDispatchSubRoutes(t *testing.T) {
	st := &State{
		IP4:      "203.0.113.5",
		NodeName: "TW",
		Token:    "secret99",
		TLS:      &TLSHost{Host: "tw.x.example.com"},
		Reality:  &Reality{Port: 443, PubPort: 443, Fallback: 20443, UUID: "uuid-r", PrivateKey: "priv", PublicKey: "pub", ShortID: "ab12"},
		SS2022:   &SS2022{Port: 28388, PubPort: 28388, Method: "2022-blake3-aes-128-gcm", Password: ss2022Key("2022-blake3-aes-128-gcm")},
	}

	check := func(path string, wantHandled bool, wantDisposition string) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		got := dispatchSub(st, st.Token, rec, req)
		if got != wantHandled {
			t.Fatalf("dispatchSub(%q) = %v，预期 %v", path, got, wantHandled)
		}
		if !wantHandled {
			return
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("%q HTTP 状态码 = %d，预期 200", path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Fatalf("%q Content-Type = %q", path, ct)
		}
		if wantDisposition != "" {
			if cd := rec.Header().Get("Content-Disposition"); cd != wantDisposition {
				t.Fatalf("%q Content-Disposition = %q，预期 %q", path, cd, wantDisposition)
			}
		}
	}

	check("/secret99/sub", true, "")
	check("/secret99/clash", true, "attachment; filename*=UTF-8''dun")
	check("/secret99/sub/reality", true, "")
	check("/secret99/clash/reality", true, "attachment; filename*=UTF-8''dun-reality")
	check("/secret99/sub/ss2022", true, "")

	// 禁止 / 未安装 / 错误路径均必须回退伪装站（返回 false）
	check("/secret99/clash/ss2022", false, "")
	check("/secret99/sub/anytls", false, "")
	check("/secret99/clash/anytls", false, "")
	check("/secret99/sub/hy2", false, "")
	check("/secret99/sub/ws", false, "")
	check("/secret99/sub/unknown", false, "")
	check("/secret99/sub/reality/", false, "")
	check("/wrongtok/sub/reality", false, "")
	check("/", false, "")
}

func TestAppendSubLinks(t *testing.T) {
	// 1) 仅安装 1 种协议（Reality）：只输出 1 组独立订阅，不额外打印聚合订阅
	st1 := &State{
		IP4:     "203.0.113.5",
		Token:   "tok1",
		TLS:     &TLSHost{Host: "n1.example.com"},
		Reality: &Reality{Port: 443, PubPort: 443, UUID: "u", PublicKey: "p", ShortID: "s"},
	}
	var b1 strings.Builder
	var q1 []string
	appendSubLinks(st1, &b1, &q1)
	out1 := b1.String()
	if !strings.Contains(out1, "/tok1/sub/reality") || !strings.Contains(out1, "/tok1/clash/reality") {
		t.Fatalf("单协议缺少 Reality 独立订阅:\n%s", out1)
	}
	if strings.Contains(out1, "聚合订阅") || strings.Contains(out1, "/sub/anytls") || strings.Contains(out1, "/sub/ss2022") {
		t.Fatalf("单协议不应输出聚合订阅或未装协议:\n%s", out1)
	}
	if len(q1) != 1 || !strings.HasSuffix(q1[0], "/tok1/sub/reality") {
		t.Fatalf("单协议二维码列表异常: %v", q1)
	}

	// 2) 安装 Reality + AnyTLS + SS2022：各自分开，SS2022 仅输出 /sub/ss2022，且带聚合兼容提示
	st3 := &State{
		IP4:     "203.0.113.5",
		Token:   "tok3",
		TLS:     &TLSHost{Host: "n3.example.com"},
		Reality: st1.Reality,
		AnyTLS:  &AnyTLS{Port: 18201, PubPort: 18201, Password: "pw"},
		SS2022:  &SS2022{Port: 18211, PubPort: 18211, Method: "2022-blake3-aes-128-gcm", Password: ss2022Key("2022-blake3-aes-128-gcm")},
	}
	var b3 strings.Builder
	var q3 []string
	appendSubLinks(st3, &b3, &q3)
	out3 := b3.String()
	for _, want := range []string{
		"/tok3/sub/reality", "/tok3/clash/reality",
		"/tok3/sub/anytls", "/tok3/clash/anytls",
		"/tok3/sub/ss2022",
		"聚合订阅", "/tok3/sub\n", "/tok3/clash\n",
	} {
		if !strings.Contains(out3, want) {
			t.Fatalf("多协议输出缺少 %q:\n%s", want, out3)
		}
	}
	if strings.Contains(out3, "/clash/ss2022") {
		t.Fatalf("输出绝不应出现 /clash/ss2022:\n%s", out3)
	}
	if len(q3) != 3 {
		t.Fatalf("3 协议应生成 3 个订阅二维码，实际 %d: %v", len(q3), q3)
	}

	// 3) 纯落地仅装 SS2022（无域名/HTTPS 订阅服务）：不输出任何订阅链接
	stSSOnly := &State{
		IP4:    "203.0.113.5",
		Token:  "tokss",
		SS2022: st3.SS2022,
	}
	var bSS strings.Builder
	var qSS []string
	appendSubLinks(stSSOnly, &bSS, &qSS)
	if bSS.Len() != 0 || len(qSS) != 0 {
		t.Fatalf("纯落地无 HTTPS 订阅服务时不应输出订阅链接: %q %v", bSS.String(), qSS)
	}
}

func TestUDPPortBusyAndReservedSS2022(t *testing.T) {
	st := &State{
		Hy2:    &Hy2{Port: 30001, HopStart: 31000, HopEnd: 31010},
		SS2022: &SS2022{Port: 32001},
		Outbounds: []*Outbound{
			{Name: "warp", Config: map[string]any{"listen_port": 33001}},
		},
	}

	if !st.udpPortBusy(30001, "") {
		t.Fatal("应检测到 Hy2 主端口占用")
	}
	if st.udpPortBusy(30001, "hy2") {
		t.Fatal("skip=hy2 时不应报 Hy2 主端口冲突")
	}
	if !st.udpPortBusy(31005, "") {
		t.Fatal("应检测到 Hy2 跳跃范围占用")
	}
	if st.udpPortBusy(31005, "hy2") {
		t.Fatal("skip=hy2 时不应报 Hy2 跳跃范围冲突")
	}
	if !st.udpPortBusy(32001, "") || !st.udpPortBusy(32001, "hy2") {
		t.Fatal("应检测到 SS2022 端口占用")
	}
	if st.udpPortBusy(32001, "ss2022") {
		t.Fatal("skip=ss2022 时不应报 SS2022 自身端口冲突")
	}
	if !st.udpPortBusy(33001, "") || !st.udpPortBusy(33001, "ss2022") || !st.udpPortBusy(33001, "hy2") {
		t.Fatal("应检测到 WARP listen_port 占用")
	}
	if st.udpPortBusy(34001, "") {
		t.Fatal("空闲端口不应误报占用")
	}
	if !reservedNames["ss2022"] {
		t.Fatal("reservedNames 应保留 ss2022 以防出站与入站 tag 撞名")
	}
}

func TestHy2BandwidthBrutalAndBBR(t *testing.T) {
	valid := []struct {
		raw      string
		up, down int
	}{
		{"0", 0, 0},
		{"off", 0, 0},
		{"BBR", 0, 0},
		{"reset", 0, 0},
		{"", 0, 0},
		{"30/200", 30, 200},
		{"30, 200", 30, 200},
		{"30 200", 30, 200},
		{"30Mbps/200m", 30, 200},
	}
	for _, tc := range valid {
		up, down, err := parseHy2Bandwidth(tc.raw)
		if err != nil || up != tc.up || down != tc.down {
			t.Fatalf("parseHy2Bandwidth(%q) = (%d, %d, %v)，预期 (%d, %d, nil)", tc.raw, up, down, err, tc.up, tc.down)
		}
	}

	for _, bad := range []string{"30", "0/200", "30/0", "-1/100", "30/100001", "abc/def", "30/200/300"} {
		if _, _, err := parseHy2Bandwidth(bad); err == nil {
			t.Fatalf("parseHy2Bandwidth(%q) 预期报错但返回 nil", bad)
		}
	}

	st := &State{
		IP4:      "203.0.113.5",
		NodeName: "OSA",
		Token:    "tok1",
		TLS:      &TLSHost{Host: "n1.example.com"},
		Hy2:      &Hy2{Port: 28202, PubPort: 28202, Password: "pw2", Obfs: "ob1", MinPkt: 400, MaxPkt: 900, CMinPkt: 400, CMaxPkt: 900, HopSec: 20},
	}

	// 1) 默认 0/0：BBR 模式，服务端与 Clash 订阅均不输出带宽字段
	cfg, _ := sbConfig(st)
	inb := cfg["inbounds"].([]any)[0].(map[string]any)
	if _, has := inb["up_mbps"]; has {
		t.Fatalf("BBR 模式不应写入 up_mbps: %#v", inb)
	}
	if _, has := inb["down_mbps"]; has {
		t.Fatalf("BBR 模式不应写入 down_mbps: %#v", inb)
	}
	clashBBR, ok := subClashProto(st, "hy2")
	if !ok || strings.Contains(clashBBR, "up:") || strings.Contains(clashBBR, "down:") {
		t.Fatalf("BBR 模式 Clash 订阅不应输出 up/down:\n%s", clashBBR)
	}
	if got := hy2BandwidthLabel(st.Hy2); got != "BBR" {
		t.Fatalf("hy2BandwidthLabel = %q，预期 BBR", got)
	}

	// 2) 设为客户端上行 30 / 下行 200：服务端方向自动对调，Clash 订阅原样下发客户端视角
	st.Hy2.UpMbps, st.Hy2.DownMbps = 30, 200
	cfg, _ = sbConfig(st)
	inb = cfg["inbounds"].([]any)[0].(map[string]any)
	if inb["up_mbps"] != 200 || inb["down_mbps"] != 30 {
		t.Fatalf("Brutal 服务端方向未正确对调: up_mbps=%v down_mbps=%v（预期 200/30）", inb["up_mbps"], inb["down_mbps"])
	}
	clashBrutal, ok := subClashProto(st, "hy2")
	if !ok || !strings.Contains(clashBrutal, `up: "30 Mbps"`) || !strings.Contains(clashBrutal, `down: "200 Mbps"`) {
		t.Fatalf("Brutal 模式 Clash 订阅缺少正确 up/down:\n%s", clashBrutal)
	}
	if got := hy2BandwidthLabel(st.Hy2); got != "Brutal 上30/下200M" {
		t.Fatalf("hy2BandwidthLabel = %q，预期 Brutal 上30/下200M", got)
	}

	// 3) 交互输入验证：设置 -> 回车保留 -> 填 0 恢复 BBR
	oldIn := in
	t.Cleanup(func() { in = oldIn })
	h := &Hy2{}
	in = bufio.NewReader(strings.NewReader("40/150\n"))
	askHy2Bandwidth(h)
	if h.UpMbps != 40 || h.DownMbps != 150 {
		t.Fatalf("交互设置后带宽 = %d/%d，预期 40/150", h.UpMbps, h.DownMbps)
	}
	in = bufio.NewReader(strings.NewReader("\n"))
	askHy2Bandwidth(h)
	if h.UpMbps != 40 || h.DownMbps != 150 {
		t.Fatalf("回车应保留原值 40/150，实际 %d/%d", h.UpMbps, h.DownMbps)
	}
	in = bufio.NewReader(strings.NewReader("0\n"))
	askHy2Bandwidth(h)
	if h.UpMbps != 0 || h.DownMbps != 0 {
		t.Fatalf("输入 0 应恢复 BBR (0/0)，实际 %d/%d", h.UpMbps, h.DownMbps)
	}
}
