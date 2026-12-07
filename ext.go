package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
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
	s := st.SS2022
	cred := base64.StdEncoding.EncodeToString([]byte(s.Method + ":" + s.Password))
	return fmt.Sprintf("ss://%s@%s#%s", cred, hostPort(strings.Trim(st.srvAddr(), "[]"), s.PubPort), frag(name))
}

func installSS2022(st *State) {
	if st.SS2022 != nil {
		warn("Shadowsocks 2022 已经装过了，改端口、换密钥走管理菜单")
		return
	}
	hr()
	info("安装 Shadowsocks 2022（纯落地使用，不进订阅，不建议直接过墙）")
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
	port := askPort(st, "SS-2022 监听端口（TCP+UDP）", randPort(st), "ss2022")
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
	ok("Shadowsocks 2022 安装完成（纯落地模式，不进订阅）")
	info("甲骨文、谷歌云、AWS 这类机器，请在云后台安全组同时放行 TCP %d 和 UDP %d", pub, pub)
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

func freeUDPRangeAvoid(width, avoid int) (int, int) {
	for i := 0; i < 20; i++ {
		a, b := freeUDPRange(width)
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
func askHy2Range(h *Hy2, mode string) {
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
		defStart, defEnd = freeUDPRangeAvoid(r2(2000, 6000), h.Port)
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
