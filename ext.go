package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	ipModeV4   = "v4"
	ipModeV6   = "v6"
	ipModeDual = "dual"
)

// SS2022 保存 Shadowsocks 2022 纯落地入站配置（不进入订阅）
type SS2022 struct {
	Port     int    `json:"port"`
	PubPort  int    `json:"pub_port"`
	Method   string `json:"method"`
	Password string `json:"password"`
}

var ss2022Methods = []struct {
	method  string
	keySize int
}{
	{"2022-blake3-aes-128-gcm", 16},
	{"2022-blake3-aes-256-gcm", 32},
	{"2022-blake3-chacha20-poly1305", 32},
}

// ss2022Key 生成符合 SS-2022 密钥字节长度要求的标准 Base64 密钥
func ss2022Key(method string) string {
	n := 16
	for _, m := range ss2022Methods {
		if m.method == method {
			n = m.keySize
			break
		}
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		die("生成 SS-2022 密钥失败: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// ss2022Inbound 构造 sing-box shadowsocks 入站配置
func ss2022Inbound(s *SS2022) map[string]any {
	return map[string]any{
		"type":        "shadowsocks",
		"tag":         "ss2022",
		"listen":      listenAll(),
		"listen_port": s.Port,
		"method":      s.Method,
		"password":    s.Password,
	}
}

// linkSS2022 生成标准 SIP002 ss:// 单节点链接
func linkSS2022(st *State, name string) string {
	return linkSS2022At(st, strings.Trim(st.srvAddr(), "[]"), name)
}

func linkSS2022At(st *State, addr, name string) string {
	s := st.SS2022
	cred := base64.StdEncoding.EncodeToString([]byte(s.Method + ":" + s.Password))
	return fmt.Sprintf("ss://%s@%s#%s", cred, hostPort(strings.Trim(addr, "[]"), s.PubPort), frag(name))
}

func randSS2022Port(st *State) int {
	used := st.usedPorts("ss2022")
	for i := 0; i < 100; i++ {
		p := r2(20000, 59999)
		if _, u := used[p]; !u && !st.udpPortBusy(p, "ss2022") && portOwner(p) == "" && udpOwner(p) == "" {
			return p
		}
	}
	die("找不到空闲端口")
	return 0
}

func askSS2022Port(st *State, def int) int {
	used := st.usedPorts("ss2022")
	current, _ := curPorts(st, "ss2022")
	for {
		p := askInt("SS-2022 监听端口（TCP+UDP）", def, 1, 65535)
		if _, u := used[p]; u || st.udpPortBusy(p, "ss2022") {
			warn("%d 已经分给本脚本的其他协议了", p)
			continue
		}
		if o := portOwner(p); o != "" && o != "ours" && p != current {
			warn("TCP %d 被 %s 占用，换一个", p, o)
			continue
		}
		if o := udpOwner(p); o != "" && o != "ours" && p != current {
			warn("UDP %d 被 %s 占用，换一个", p, o)
			continue
		}
		return p
	}
}

func installSS2022(st *State) {
	if st.SS2022 != nil {
		warn("Shadowsocks 2022 已经装过了，改端口、换密钥走管理菜单")
		return
	}
	hr()
	info("安装 Shadowsocks 2022（纯落地使用，不进总订阅，不建议直接过墙）")
	ensureIPMode(st)
	items := make([]string, 0, len(ss2022Methods))
	for i, m := range ss2022Methods {
		label := m.method
		if i == 0 {
			label += "（推荐）"
		}
		items = append(items, label)
	}
	idx := choose(items, 1)
	if idx < 0 {
		return
	}
	method := ss2022Methods[idx].method
	port := askSS2022Port(st, randSS2022Port(st))
	pub := askPubPort(st, port)
	st.SS2022 = &SS2022{
		Port:     port,
		PubPort:  pub,
		Method:   method,
		Password: ss2022Key(method),
	}
	fwOpen(port)
	fwOpenProto(fmt.Sprint(port), "udp")
	applyAll(st)
	ok("Shadowsocks 2022 安装完成（纯落地模式，不进总订阅）")
	info("甲骨文、谷歌云、AWS 这类机器，请在云后台安全组同时放行 TCP %d 和 UDP %d", pub, pub)
	if m := effectiveIPMode(st); m == ipModeV6 || m == ipModeDual {
		info("若通过 IPv6 连接，请同时在云安全组放行 IPv6 (::/0) 的 TCP/UDP %d", pub)
	}
}

func removeSS2022(st *State) {
	if st.SS2022 == nil {
		warn("Shadowsocks 2022 没装")
		return
	}
	st.SS2022 = nil
	applyAll(st)
	ok("Shadowsocks 2022 已卸载")
}

func resetSS2022Secret(st *State) {
	if st.SS2022 == nil {
		return
	}
	st.SS2022.Password = ss2022Key(st.SS2022.Method)
}

func cleanNodeName(s string) string {
	s = strings.NewReplacer("\r", "", "\n", "", `"`, "", `\`, "").Replace(s)
	return strings.TrimSpace(s)
}

// nodeNameOf 优先返回自定义节点名，未设置时回退到系统主机名
func nodeNameOf(st *State) string {
	if st != nil {
		if n := cleanNodeName(st.NodeName); n != "" {
			return n
		}
	}
	return nodeName()
}

func setNodeNameMenu(st *State) {
	cur := nodeNameOf(st)
	if st.NodeName == "" {
		info("当前节点名称：%s（默认主机名）", cur)
	} else {
		info("当前节点名称：%s（自定义）", cur)
	}
	raw := ask("输入新的节点名称（回车不变，输入 reset 恢复默认主机名）", "")
	if raw == "" {
		info("节点名称未改动")
		return
	}
	setNodeNameCmd(st, raw)
}

func setNodeNameCmd(st *State, name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		setNodeNameMenu(st)
		return
	}
	if strings.EqualFold(name, "reset") || name == "-" {
		st.NodeName = ""
		st.save()
		ok("节点名称已恢复默认：%s（订阅与链接实时生效）", nodeNameOf(st))
		return
	}
	cleaned := cleanNodeName(name)
	if cleaned == "" {
		warn("节点名称不能为空或仅包含无效字符")
		return
	}
	st.NodeName = cleaned
	st.save()
	ok("节点名称已设为 %s（订阅与链接实时生效，无需重启 sing-box）", cleaned)
}

// parsePortRange 校验并解析 Hy2 端口跳跃范围（支持 start-end、start:end 或 0/off 关闭）
func parsePortRange(raw string, mainPort int) (int, int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "0" || strings.EqualFold(raw, "off") {
		return 0, 0, nil
	}
	a, b, hasSep := strings.Cut(raw, "-")
	if !hasSep {
		a, b, hasSep = strings.Cut(raw, ":")
	}
	if !hasSep {
		return 0, 0, errors.New("格式不对，请输入 起-止（例如 20000-20500）或 0")
	}
	start, e1 := strconv.Atoi(strings.TrimSpace(a))
	end, e2 := strconv.Atoi(strings.TrimSpace(b))
	if e1 != nil || e2 != nil || start < 1 || end > 65535 || start >= end {
		return 0, 0, errors.New("端口范围需满足 1 <= 起始 < 结束 <= 65535")
	}
	if mainPort >= start && mainPort <= end {
		return 0, 0, fmt.Errorf("跳跃范围 %d-%d 不能包含主端口 %d", start, end, mainPort)
	}
	return start, end, nil
}

func freeUDPRangeAvoid(st *State, width, avoid int) (int, int) {
	for i := 0; i < 20; i++ {
		a, b := freeUDPRange(st, width, avoid)
		if a == 0 {
			return 0, 0
		}
		if !(avoid >= a && avoid <= b) {
			return a, b
		}
	}
	return 0, 0
}

// askHy2Range 交互设置 Hy2 端口跳跃范围，保留随机范围作默认值
func askHy2Range(st *State, h *Hy2) {
	mode := ""
	if st != nil {
		mode = st.PortMode
	}
	if mode == portMapped {
		h.HopStart, h.HopEnd = 0, 0
		info("使用服务商分配的 UDP 端口，Hy2 走单端口")
		return
	}
	if !hopUsable() {
		h.HopStart, h.HopEnd = 0, 0
		warn("这台机器加不了 iptables 的端口转发规则，Hy2 走单端口")
		return
	}
	defStart, defEnd := h.HopStart, h.HopEnd
	if defStart <= 0 || defEnd <= defStart || (h.Port >= defStart && h.Port <= defEnd) {
		defStart, defEnd = freeUDPRangeAvoid(st, r2(2000, 6000), h.Port)
	}
	if in == nil {
		h.HopStart, h.HopEnd = defStart, defEnd
		return
	}
	defStr := "0"
	if defStart > 0 && defEnd > defStart {
		defStr = fmt.Sprintf("%d-%d", defStart, defEnd)
	}
	for {
		raw := ask("端口跳跃范围（如 20000-20500，填 0 走单端口）", defStr)
		s, e, err := parsePortRange(raw, h.Port)
		if err != nil {
			warn("%v", err)
			continue
		}
		h.HopStart, h.HopEnd = s, e
		return
	}
}

// parseHy2Bandwidth 解析客户端视角上/下行带宽（Mbps），0/off/bbr/reset 返回 0,0 恢复 BBR
func parseHy2Bandwidth(raw string) (int, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" || strings.EqualFold(s, "off") || strings.EqualFold(s, "bbr") || strings.EqualFold(s, "reset") {
		return 0, 0, nil
	}
	var a, b string
	var ok bool
	switch {
	case strings.Contains(s, "/"):
		a, b, ok = strings.Cut(s, "/")
	case strings.Contains(s, ","):
		a, b, ok = strings.Cut(s, ",")
	case strings.Contains(s, "，"):
		a, b, ok = strings.Cut(s, "，")
	default:
		fs := strings.Fields(s)
		if len(fs) == 2 {
			a, b, ok = fs[0], fs[1], true
		}
	}
	if !ok {
		return 0, 0, errors.New("格式不对，请输入 上行/下行（例如 30/200）或 0 恢复 BBR")
	}
	cleanNum := func(v string) (int, error) {
		v = strings.ToLower(strings.TrimSpace(v))
		v = strings.TrimSuffix(v, "mbps")
		v = strings.TrimSuffix(v, "m")
		v = strings.TrimSpace(v)
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100000 {
			return 0, errors.New("带宽需为 1-100000 的整数（单位 Mbps）")
		}
		return n, nil
	}
	up, err := cleanNum(a)
	if err != nil {
		return 0, 0, err
	}
	down, err := cleanNum(b)
	if err != nil {
		return 0, 0, err
	}
	return up, down, nil
}

func hy2BandwidthLabel(h *Hy2) string {
	if h != nil && h.UpMbps > 0 && h.DownMbps > 0 {
		return fmt.Sprintf("Brutal 上%d/下%dM", h.UpMbps, h.DownMbps)
	}
	return "BBR"
}

func askHy2Bandwidth(h *Hy2) {
	if in == nil || h == nil {
		return
	}
	defStr := "0"
	if h.UpMbps > 0 && h.DownMbps > 0 {
		defStr = fmt.Sprintf("%d/%d", h.UpMbps, h.DownMbps)
	}
	for {
		raw := ask("客户端上行/下行带宽 Mbps（如 30/200 启 Brutal，填 0 或回车默认 BBR）", defStr)
		up, down, err := parseHy2Bandwidth(raw)
		if err != nil {
			warn("%v", err)
			continue
		}
		h.UpMbps, h.DownMbps = up, down
		return
	}
}

func setHy2BandwidthCmd(st *State, raw string) {
	if st.Hy2 == nil {
		warn("Hysteria2 没装")
		return
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		askHy2Bandwidth(st.Hy2)
	} else {
		up, down, err := parseHy2Bandwidth(raw)
		if err != nil {
			warn("%v", err)
			return
		}
		st.Hy2.UpMbps, st.Hy2.DownMbps = up, down
	}
	applyAll(st)
	if st.Hy2.UpMbps > 0 && st.Hy2.DownMbps > 0 {
		ok("Hy2 已启用 Brutal：客户端上行 %d / 下行 %d Mbps（服务端已自动对调方向，请刷新 Clash/mihomo 订阅生效）", st.Hy2.UpMbps, st.Hy2.DownMbps)
		return
	}
	ok("Hy2 已恢复默认 BBR（请刷新 Clash/mihomo 订阅生效）")
}

// ── 双栈 IP 模式与双节点生成 ─────────────────────────

func effectiveIPMode(st *State) string {
	if st == nil {
		return ipModeV4
	}
	has4, has6 := st.IP4 != "", st.IP6 != ""
	switch {
	case has4 && !has6:
		return ipModeV4
	case !has4 && has6:
		return ipModeV6
	case has4 && has6:
		switch st.IPMode {
		case ipModeV4, ipModeV6, ipModeDual:
			return st.IPMode
		default:
			return ipModeV4
		}
	default:
		return ipModeV4
	}
}

func ipModeLabel(st *State) string {
	switch effectiveIPMode(st) {
	case ipModeV6:
		return "仅 IPv6"
	case ipModeDual:
		return "双栈（IPv4 + IPv6）"
	default:
		return "仅 IPv4"
	}
}

// ensureIPMode 首次安装协议时识别单栈/双栈并记录 IP 模式
func ensureIPMode(st *State) {
	has4, has6 := st.IP4 != "", st.IP6 != ""
	if has4 && !has6 {
		if st.IPMode != ipModeV4 {
			st.IPMode = ipModeV4
			st.save()
		}
		return
	}
	if !has4 && has6 {
		if st.IPMode != ipModeV6 {
			st.IPMode = ipModeV6
			st.save()
		}
		return
	}
	if !has4 && !has6 {
		return
	}
	if st.IPMode == ipModeV4 || st.IPMode == ipModeV6 || st.IPMode == ipModeDual {
		return
	}
	if in == nil {
		st.IPMode = ipModeV4
		st.save()
		return
	}
	info("检测到双栈服务器（IPv4: %s，IPv6: %s）", st.IP4, st.IP6)
	opts := []string{
		"仅 IPv4",
		"仅 IPv6",
		"双栈独立节点（IPv4 + IPv6，推荐防封）",
	}
	i := choose(opts, 3)
	switch i {
	case 0:
		st.IPMode = ipModeV4
	case 1:
		st.IPMode = ipModeV6
	case 2:
		st.IPMode = ipModeDual
	default:
		die("已取消")
	}
	st.save()
	ok("IP 模式已设为 %s", ipModeLabel(st))
}

func setIPModeMenu(st *State) {
	if st.IP4 == "" && st.IP6 == "" {
		detectIP(st)
	}
	info("当前公网 IP：IPv4=%s  IPv6=%s", first(st.IP4, "无"), first(st.IP6, "无"))
	info("当前 IP 模式：%s", ipModeLabel(st))
	if st.IP4 == "" || st.IP6 == "" {
		warn("当前服务器只有单栈 IP，无法切换其他 IP 模式")
		return
	}
	opts := []string{
		"仅 IPv4",
		"仅 IPv6",
		"双栈独立节点（IPv4 + IPv6，推荐防封）",
	}
	def := 1
	switch effectiveIPMode(st) {
	case ipModeV6:
		def = 2
	case ipModeDual:
		def = 3
	}
	i := choose(opts, def)
	if i < 0 {
		return
	}
	modes := []string{ipModeV4, ipModeV6, ipModeDual}
	setIPModeCmd(st, modes[i])
}

func setIPModeCmd(st *State, mode string) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		setIPModeMenu(st)
		return
	}
	switch mode {
	case "4", "ipv4", ipModeV4:
		mode = ipModeV4
	case "6", "ipv6", ipModeV6:
		mode = ipModeV6
	case ipModeDual:
		mode = ipModeDual
	default:
		warn("未知模式 %q，可选：v4 / v6 / dual", mode)
		return
	}
	if st.IP4 == "" && st.IP6 == "" {
		detectIP(st)
	}
	if mode != ipModeV6 && st.IP4 == "" {
		warn("本机没有公网 IPv4，无法切到 %s", mode)
		return
	}
	if mode != ipModeV4 && st.IP6 == "" {
		warn("本机没有公网 IPv6，无法切到 %s", mode)
		return
	}
	st.IPMode = mode
	st.save()
	if st.TLS != nil || st.WS != nil {
		c := cfLoad()
		if c == nil {
			c = cfLogin()
		}
		syncDNSByMode(st, c)
	}
	ok("IP 模式已设为 %s（订阅与链接实时生效）", ipModeLabel(st))
	if mode == ipModeV6 || mode == ipModeDual {
		info("若使用 IPv6 节点，请在云厂商安全组放行 IPv6 (::/0) 的对应端口")
	}
}

func syncDNSByMode(st *State, c *CF) {
	if c == nil || st.Zone == nil {
		return
	}
	if st.TLS != nil {
		st.TLS.RecordID = dnsSet(st, c, st.TLS.Host, false)
		ok("解析 %s → %s（仅 DNS）", st.TLS.Host, srvAddrLabel(st))
	}
	if st.WS != nil {
		st.WS.RecordID = dnsSet(st, c, st.WS.Host, true)
		ok("解析 %s → %s（CF 代理）", st.WS.Host, srvAddrLabel(st))
	}
	st.save()
}

func srvAddrLabel(st *State) string {
	switch effectiveIPMode(st) {
	case ipModeV6:
		return st.IP6
	case ipModeDual:
		return st.IP4 + " / " + st.IP6
	default:
		return st.IP4
	}
}

func dnsRecordsForMode(st *State, host string, proxied bool) []DNSRecord {
	switch effectiveIPMode(st) {
	case ipModeV6:
		if st.IP6 == "" {
			return nil
		}
		return []DNSRecord{{Type: "AAAA", Name: host, Content: st.IP6, Proxied: proxied, TTL: 1, Comment: "dun"}}
	case ipModeDual:
		var recs []DNSRecord
		if st.IP4 != "" {
			recs = append(recs, DNSRecord{Type: "A", Name: host, Content: st.IP4, Proxied: proxied, TTL: 1, Comment: "dun"})
		}
		if st.IP6 != "" {
			recs = append(recs, DNSRecord{Type: "AAAA", Name: host, Content: st.IP6, Proxied: proxied, TTL: 1, Comment: "dun"})
		}
		return recs
	default:
		if st.IP4 == "" {
			return nil
		}
		return []DNSRecord{{Type: "A", Name: host, Content: st.IP4, Proxied: proxied, TTL: 1, Comment: "dun"}}
	}
}

// dnsPutByMode 按当前 IP 模式写入 A / AAAA 解析记录，多个记录 ID 用逗号连接
func dnsPutByMode(st *State, c *CF, host string, proxied bool) (string, error) {
	if rs, err := c.DNSList(st.Zone.ID, host); err == nil {
		for _, r := range rs {
			c.DNSDelete(st.Zone.ID, r.ID)
		}
	}
	recs := dnsRecordsForMode(st, host, proxied)
	if len(recs) == 0 {
		return "", errors.New("没有可用的公网 IP 写入解析")
	}
	var ids []string
	for _, rec := range recs {
		id, err := c.DNSCreate(st.Zone.ID, rec)
		if err != nil {
			for _, created := range ids {
				c.DNSDelete(st.Zone.ID, created)
			}
			return "", err
		}
		ids = append(ids, id)
	}
	return strings.Join(ids, ","), nil
}

// dnsDropByIDs 删除逗号分隔的一个或多个 DNS 记录 ID，再还原备份记录
func dnsDropByIDs(st *State, c *CF, host, id string, backup []DNSRecord) error {
	if c == nil || st.Zone == nil {
		warn("没有 CF 凭据，%s 的解析请自己去 CF 后台删", host)
		return errors.New("没有 CF 凭据")
	}
	for _, rid := range strings.Split(id, ",") {
		rid = strings.TrimSpace(rid)
		if rid == "" {
			continue
		}
		var apiErr *cfAPIError
		if err := c.DNSDelete(st.Zone.ID, rid); err != nil && !(errors.As(err, &apiErr) && apiErr.status == http.StatusNotFound) {
			return err
		}
	}
	for _, r := range backup {
		if _, err := c.DNSCreate(st.Zone.ID, r); err == nil {
			info("已还原 %s 原有的 %s 解析", host, r.Type)
		}
	}
	return nil
}

type ipTarget struct {
	addr   string
	suffix string
}

func nodeTargets(st *State) []ipTarget {
	switch effectiveIPMode(st) {
	case ipModeV6:
		return []ipTarget{{addr: st.IP6, suffix: ""}}
	case ipModeDual:
		return []ipTarget{
			{addr: st.IP4, suffix: ""},
			{addr: st.IP6, suffix: "-v6"},
		}
	default:
		return []ipTarget{{addr: st.IP4, suffix: ""}}
	}
}

func tlsTargets(st *State) []ipTarget {
	if effectiveIPMode(st) == ipModeDual {
		return []ipTarget{
			{addr: st.IP4, suffix: ""},
			{addr: st.IP6, suffix: "-v6"},
		}
	}
	return []ipTarget{{addr: st.TLS.Host, suffix: ""}}
}

func yamlHost(addr string) string {
	addr = strings.Trim(addr, "[]")
	if strings.Contains(addr, ":") {
		return q(addr)
	}
	return addr
}

func linkRealityAt(st *State, addr, name string) string {
	r := st.Reality
	return fmt.Sprintf("vless://%s@%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#%s",
		r.UUID, hostPort(strings.Trim(addr, "[]"), r.PubPort), st.TLS.Host, r.PublicKey, r.ShortID, frag(name))
}

func linkAnyTLSAt(st *State, server, name string) string {
	a := st.AnyTLS
	return fmt.Sprintf("anytls://%s@%s/?sni=%s#%s", a.Password, hostPort(strings.Trim(server, "[]"), a.PubPort), st.TLS.Host, frag(name))
}

func linkHy2At(st *State, server, name string) string {
	h := st.Hy2
	v := url.Values{}
	v.Set("sni", st.TLS.Host)
	v.Set("obfs", "gecko")
	v.Set("obfs-password", h.Obfs)
	if h.HopStart > 0 {
		v.Set("mport", fmt.Sprintf("%d-%d", h.HopStart, h.HopEnd))
	}
	return fmt.Sprintf("hysteria2://%s@%s/?%s#%s", h.Password, hostPort(strings.Trim(server, "[]"), h.PubPort), v.Encode(), frag(name))
}

func buildRealityNodes(st *State, base string) []node {
	if st == nil || st.Reality == nil || st.TLS == nil {
		return nil
	}
	r := st.Reality
	var ns []node
	for _, tg := range nodeTargets(st) {
		n := base + "-Reality" + tg.suffix
		ns = append(ns, node{n, linkRealityAt(st, tg.addr, n), fmt.Sprintf(`  - name: %s
    type: vless
    server: %s
    port: %d
    uuid: %s
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: %s
    client-fingerprint: chrome
    reality-opts:
      public-key: %s
      short-id: %s
`, q(n), yamlHost(tg.addr), r.PubPort, r.UUID, st.TLS.Host, r.PublicKey, q(r.ShortID))})
	}
	return ns
}

func buildAnyTLSNodes(st *State, base string) []node {
	if st == nil || st.AnyTLS == nil || st.TLS == nil {
		return nil
	}
	a := st.AnyTLS
	var ns []node
	for _, tg := range tlsTargets(st) {
		n := base + "-AnyTLS" + tg.suffix
		ns = append(ns, node{n, linkAnyTLSAt(st, tg.addr, n), fmt.Sprintf(`  - name: %s
    type: anytls
    server: %s
    port: %d
    password: %s
    sni: %s
    client-fingerprint: chrome
    udp: true
`, q(n), yamlHost(tg.addr), a.PubPort, q(a.Password), st.TLS.Host)})
	}
	return ns
}

func buildHy2Nodes(st *State, base string) []node {
	if st == nil || st.Hy2 == nil || st.TLS == nil {
		return nil
	}
	h := st.Hy2
	extra := ""
	if h.HopStart > 0 {
		extra += fmt.Sprintf("    ports: %d-%d\n    hop-interval: %d\n", h.HopStart, h.HopEnd, h.HopSec)
	}
	extra += fmt.Sprintf("    obfs: gecko\n    obfs-password: %s\n    obfs-min-packet-size: %d\n    obfs-max-packet-size: %d\n",
		q(h.Obfs), h.CMinPkt, h.CMaxPkt)
	if h.UpMbps > 0 && h.DownMbps > 0 {
		extra += fmt.Sprintf("    up: \"%d Mbps\"\n    down: \"%d Mbps\"\n", h.UpMbps, h.DownMbps)
	}
	var ns []node
	for _, tg := range tlsTargets(st) {
		n := base + "-Hy2" + tg.suffix
		ns = append(ns, node{n, linkHy2At(st, tg.addr, n), fmt.Sprintf(`  - name: %s
    type: hysteria2
    server: %s
    port: %d
%s    password: %s
    sni: %s
    alpn: [h3]
`, q(n), yamlHost(tg.addr), h.PubPort, extra, q(h.Password), st.TLS.Host)})
	}
	return ns
}

// buildDirectNodes 生成 Reality / AnyTLS / Hysteria2 节点（支持单栈与双栈独立节点，不含 SS2022）
func buildDirectNodes(st *State, base string) []node {
	var ns []node
	ns = append(ns, buildRealityNodes(st, base)...)
	ns = append(ns, buildAnyTLSNodes(st, base)...)
	ns = append(ns, buildHy2Nodes(st, base)...)
	return ns
}

// ── 分协议独立订阅 ───────────────────────────────────

func buildProtoNodes(st *State, proto string) []node {
	if st == nil {
		return nil
	}
	base := nodeNameOf(st)
	switch proto {
	case "reality":
		return buildRealityNodes(st, base)
	case "anytls":
		return buildAnyTLSNodes(st, base)
	case "hy2":
		return buildHy2Nodes(st, base)
	case "ws":
		return buildWSNodes(st, base)
	default:
		return nil
	}
}

func encodeV2rayLinks(links []string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
}

func subV2rayProto(st *State, proto string) (string, bool) {
	if st == nil {
		return "", false
	}
	switch proto {
	case "":
		return subV2ray(st), true
	case "ss2022":
		if st.SS2022 == nil {
			return "", false
		}
		base := nodeNameOf(st)
		var ls []string
		for _, tg := range nodeTargets(st) {
			if tg.addr == "" {
				continue
			}
			ls = append(ls, linkSS2022At(st, tg.addr, base+"-SS2022"+tg.suffix))
		}
		if len(ls) == 0 {
			return "", false
		}
		return encodeV2rayLinks(ls), true
	case "reality", "anytls", "hy2", "ws":
		ns := buildProtoNodes(st, proto)
		if len(ns) == 0 {
			return "", false
		}
		ls := make([]string, 0, len(ns))
		for _, n := range ns {
			ls = append(ls, n.link)
		}
		return encodeV2rayLinks(ls), true
	default:
		return "", false
	}
}

func subClashProto(st *State, proto string) (string, bool) {
	if st == nil {
		return "", false
	}
	switch proto {
	case "":
		return subClash(st), true
	case "reality", "anytls", "hy2", "ws":
		ns := buildProtoNodes(st, proto)
		if len(ns) == 0 {
			return "", false
		}
		return renderClash(ns), true
	default:
		// 显式拒绝 ss2022 与未知协议，防止 Clash url-test 直连测速落地节点
		return "", false
	}
}

func parseSubPath(token, path string) (proto string, clash bool, ok bool) {
	if token == "" {
		return "", false, false
	}
	prefix := "/" + token + "/"
	if !strings.HasPrefix(path, prefix) {
		return "", false, false
	}
	rest := strings.TrimPrefix(path, prefix)
	switch rest {
	case "sub":
		return "", false, true
	case "clash":
		return "", true, true
	case "sub/reality", "sub/anytls", "sub/hy2", "sub/ws", "sub/ss2022":
		return strings.TrimPrefix(rest, "sub/"), false, true
	case "clash/reality", "clash/anytls", "clash/hy2", "clash/ws":
		return strings.TrimPrefix(rest, "clash/"), true, true
	default:
		return "", false, false
	}
}

func dispatchSub(cur *State, token string, w http.ResponseWriter, r *http.Request) bool {
	proto, clash, ok := parseSubPath(token, r.URL.Path)
	if !ok {
		return false
	}
	var body string
	if clash {
		body, ok = subClashProto(cur, proto)
	} else {
		body, ok = subV2rayProto(cur, proto)
	}
	if !ok {
		return false
	}
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Profile-Update-Interval", "6")
	if clash {
		fname := "dun"
		if proto != "" {
			fname = "dun-" + proto
		}
		h.Set("Content-Disposition", "attachment; filename*=UTF-8''"+fname)
	}
	io.WriteString(w, body)
	return true
}

// handleSubRoute 匹配订阅路径并现读状态输出；未匹配或协议未安装时返回 false 交给伪装站
func handleSubRoute(token string, w http.ResponseWriter, r *http.Request) bool {
	if _, _, ok := parseSubPath(token, r.URL.Path); !ok {
		return false
	}
	return dispatchSub(loadState(), token, w, r)
}

type subProtoEntry struct {
	key      string
	title    string
	subLabel string
	hasClash bool
}

func installedSubEntries(st *State) ([]subProtoEntry, int) {
	if st == nil {
		return nil, 0
	}
	var entries []subProtoEntry
	mainCount := 0
	if st.Reality != nil && st.TLS != nil {
		entries = append(entries, subProtoEntry{"reality", "Reality", "通用 (v2rayN/小火箭/Sub-Store)", true})
		mainCount++
	}
	if st.AnyTLS != nil && st.TLS != nil {
		entries = append(entries, subProtoEntry{"anytls", "AnyTLS", "通用 (v2rayN/小火箭/Sub-Store)", true})
		mainCount++
	}
	if st.WS != nil {
		entries = append(entries, subProtoEntry{"ws", "CF WS（含优选地址）", "通用 (v2rayN/小火箭/Sub-Store)", true})
		mainCount++
	}
	if st.Hy2 != nil && st.TLS != nil {
		entries = append(entries, subProtoEntry{"hy2", "Hysteria2", "通用 (v2rayN/小火箭/Sub-Store)", true})
		mainCount++
	}
	if st.SS2022 != nil {
		entries = append(entries, subProtoEntry{"ss2022", "Shadowsocks 2022（纯落地，仅通用节点，不提供 Clash，不进总订阅）", "通用 (Sub-Store 配合中转使用)", false})
	}
	return entries, mainCount
}

// appendSubLinks 按已安装协议分别输出独立订阅链接；未启用 HTTPS 订阅服务时不输出
func appendSubLinks(st *State, b *strings.Builder, qrs *[]string) {
	base := subBase(st)
	if base == "" {
		return
	}
	entries, mainCount := installedSubEntries(st)
	for _, e := range entries {
		subURL := base + "/sub/" + e.key
		fmt.Fprintf(b, "【订阅 · %s】\n", e.title)
		fmt.Fprintf(b, "  %s: %s\n", e.subLabel, subURL)
		if e.hasClash {
			fmt.Fprintf(b, "  Clash / mihomo: %s/clash/%s\n", base, e.key)
		}
		b.WriteString("\n")
		if qrs != nil {
			*qrs = append(*qrs, subURL)
		}
	}
	if mainCount >= 2 {
		b.WriteString("【聚合订阅 · 全部主协议（不含 SS-2022）】\n")
		fmt.Fprintf(b, "  通用: %s/sub\n", base)
		fmt.Fprintf(b, "  Clash / mihomo: %s/clash\n\n", base)
	}
}

func printMovedSubLinks(st *State) {
	base := subBase(st)
	if base == "" {
		return
	}
	entries, mainCount := installedSubEntries(st)
	for _, e := range entries {
		fmt.Printf("  %s/sub/%s\n", base, e.key)
		if e.hasClash {
			fmt.Printf("  %s/clash/%s\n", base, e.key)
		}
	}
	if mainCount >= 2 {
		fmt.Printf("  %s/sub （全部主协议）\n", base)
		fmt.Printf("  %s/clash （全部主协议）\n", base)
	}
}

// appendDirectLinks 输出 Reality / AnyTLS / Hy2 单栈或双栈链接文本与二维码列表
func appendDirectLinks(st *State, base string, b *strings.Builder, qrs *[]string) {
	if st.Reality != nil {
		b.WriteString("【Reality 偷自己】直连，速度最好\n")
		for _, tg := range nodeTargets(st) {
			l := linkRealityAt(st, tg.addr, base+"-Reality"+tg.suffix)
			b.WriteString(l + "\n")
			*qrs = append(*qrs, l)
		}
		b.WriteString("\n")
	}
	if st.AnyTLS != nil {
		b.WriteString("【AnyTLS】直连，客户端要支持 AnyTLS\n")
		for _, tg := range tlsTargets(st) {
			l := linkAnyTLSAt(st, tg.addr, base+"-AnyTLS"+tg.suffix)
			b.WriteString(l + "\n")
			*qrs = append(*qrs, l)
		}
		b.WriteString("\n")
	}
	if st.WS != nil {
		l := linkWS(st, CFAddr{Addr: st.WS.Host, Port: 443, Name: base + "-CF-WS"})
		b.WriteString("【CF WS】走 Cloudflare，IP 被墙也能用\n" + l + "\n")
		b.WriteString(fmt.Sprintf("订阅里另外带了 %d 个优选地址的 CF WS 节点\n\n", len(cfAddrs(st))))
		*qrs = append(*qrs, l)
	}
	if st.Hy2 != nil {
		if st.Hy2.HopStart > 0 {
			b.WriteString("【Hysteria2】UDP，gecko 混淆 + 端口跳跃，线路差的机器用\n")
		} else {
			b.WriteString("【Hysteria2】UDP，gecko 混淆，单端口，线路差的机器用\n")
		}
		for _, tg := range tlsTargets(st) {
			l := linkHy2At(st, tg.addr, base+"-Hy2"+tg.suffix)
			b.WriteString(l + "\n")
			*qrs = append(*qrs, l)
		}
		if st.Hy2.HopStart > 0 {
			b.WriteString(fmt.Sprintf("端口跳跃 %d-%d，订阅里已经带上\n", st.Hy2.HopStart, st.Hy2.HopEnd))
		}
		b.WriteString(hy2ClientHint + "\n\n")
	}
}

// appendSS2022Links 输出单栈或双栈 SS-2022 单节点链接（不进入订阅）
func appendSS2022Links(st *State, base string, b *strings.Builder, qrs *[]string) {
	if st.SS2022 == nil {
		return
	}
	b.WriteString(fmt.Sprintf("【Shadowsocks 2022】纯落地使用，不进总订阅，不建议直接过墙（%s，端口 %d）\n", st.SS2022.Method, st.SS2022.PubPort))
	for _, tg := range nodeTargets(st) {
		l := linkSS2022At(st, tg.addr, base+"-SS2022"+tg.suffix)
		b.WriteString(l + "\n")
		*qrs = append(*qrs, l)
	}
	b.WriteString("\n")
}
