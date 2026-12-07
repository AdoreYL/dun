package main

import (
	"bufio"
	"encoding/base64"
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
