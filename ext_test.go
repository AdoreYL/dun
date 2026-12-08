package main

import (
	"bufio"
	"encoding/base64"
	"net/http"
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
	askHy2Range(h, portDirect)
	if h.HopStart != 21000 || h.HopEnd != 22000 {
		t.Fatalf("自定义跳跃范围 = %d-%d，预期 21000-22000", h.HopStart, h.HopEnd)
	}

	in = bufio.NewReader(strings.NewReader("\n"))
	askHy2Range(h, portDirect)
	if h.HopStart != 21000 || h.HopEnd != 22000 {
		t.Fatalf("回车应保留原范围 21000-22000，实际 %d-%d", h.HopStart, h.HopEnd)
	}

	in = bufio.NewReader(strings.NewReader("0\n"))
	askHy2Range(h, portDirect)
	if h.HopStart != 0 || h.HopEnd != 0 {
		t.Fatalf("输入 0 应走单端口，实际 %d-%d", h.HopStart, h.HopEnd)
	}

	in = nil
	askHy2Range(h, portDirect)
	if h.HopStart <= 0 || h.HopEnd <= h.HopStart || (h.Port >= h.HopStart && h.Port <= h.HopEnd) {
		t.Fatalf("in==nil 应分配合法随机范围，实际 %d-%d", h.HopStart, h.HopEnd)
	}

	in = bufio.NewReader(strings.NewReader("21000-22000\n"))
	askHy2Range(h, portMapped)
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
	if got := f.names("za"); !slices.Equal(got, []string{"CNAME n1.m1.a.test old.example.org"}) {
		t.Fatalf("第二条创建失败后第一条未回滚: %v", got)
	}
}
