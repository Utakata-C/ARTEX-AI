// Package keystuff 是「私钥 + 助记词」提取引擎（key_extract 工具的底层）。
//
// 为什么单独成库：私钥/助记词是目标 3（拿私钥/助记词/热钱包）的核心物，之前在
// 每次任务里靠模型现写正则 + js_extract 的 wallets 预设（那个只找"含关键词的行"，
// 不提取内容）。这里把提取规则收在一处、可单测，主动（抓 URL/扫文件）与被动
// （从已有文本提取）共用同一套判据。
//
// 提取范围：
//   - private_key：PEM/OpenSSH/PGP 私钥块（-----BEGIN ... PRIVATE KEY----- 完整块，
//     含加密块 -----BEGIN ENCRYPTED PRIVATE KEY-----）；以及无 BEGIN 头的裸 base64
//     (不提取——裸 base64 噪音太大，交给模型结合上下文判断)。
//   - mnemonic：12/15/18/21/24 词的种子短语（空格分隔、全小写、词长 3-8）。不依赖
//     完整 BIP39 词表（2048 词手写不现实），用「结构 + 词形 + 上下文」三重判据过滤
//     噪音：足够数量的合法形态英文词 + 命中助记词上下文（mnemonic/seed phrase/
//     助记词/恢复短语/backup phrase 等）或前后有 key/value 冒号。
//   - Both 字段同一条结果的来源行（供 worker 判断语境）。
package keystuff

import (
	"regexp"
	"sort"
	"strings"
)

// Kind 标记提取结果类型。
type Kind string

const (
	KindPrivateKey Kind = "private_key"
	KindMnemonic   Kind = "mnemonic"
)

// Item 是一条提取结果。
type Item struct {
	Kind  Kind   `json:"kind"`
	Value string `json:"value"`
	Line  string `json:"line,omitempty"` // 来源行（截断），供判断语境
}

// rePrivateKeyBlock 匹配完整 PEM/OpenSSH/PGP 私钥块（多行）。
// 覆盖 RSA PRIVATE KEY / EC PRIVATE KEY / OPENSSH PRIVATE KEY / PGP PRIVATE KEY
// / ENCRYPTED PRIVATE KEY / PRIVATE KEY（泛化）等。
var rePrivateKeyBlock = regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`)

// reMnemonicContext 是助记词附近的上下文关键词（中英）。
var reMnemonicContext = regexp.MustCompile(`(?i)(mnemonic|seed\s*(?:phrase)?|助记词|恢复短语|备份短语|backup\s*phrase|recovery\s*phrase|keystore|imToken|MetaMask|wallet)`)

// mnemonicWordCounts 是 BIP39 支持的字数（词序列长度）。
var mnemonicWordCounts = map[int]bool{12: true, 15: true, 18: true, 21: true, 24: true}

// isLikelyMnemonicWord 判断一个词是否"像助记词词":全小写、长度 3-8、
// 只含字母(可含少量数字,如 "2nd"),不是常见短词/停用词。
func isLikelyMnemonicWord(w string) bool {
	if len(w) < 3 || len(w) > 8 {
		return false
	}
	for _, r := range w {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') {
			return false
		}
	}
	// 排除明显非词（全数字、单字母重复等）。
	if strings.Trim(w, "0123456789") == "" {
		return false
	}
	switch w {
	case "the", "and", "for", "are", "but", "not", "you", "all", "any", "can", "had", "her", "was", "one", "our", "out", "per", "its", "may", "let", "get", "set", "use", "new", "top", "key", "wallet", "seed", "word",
		// 助记词上下文词:它们常出现在序列开头/引号后,不应算进词序列。
		"mnemonic", "phrase", "backup", "recovery", "keystore", "metamask":
		return false
	}
	return true
}

// ExtractKeys 从一段文本里提取私钥块与助记词候选。
// limit 是每类最大条数；0=默认 50。返回按出现顺序去重后的结果。
func ExtractKeys(text string, limit int) []Item {
	if limit <= 0 {
		limit = 50
	}
	out := []Item{}
	seen := map[string]bool{}
	add := func(k Kind, val, line string) {
		val = strings.TrimSpace(val)
		if val == "" || seen[val] {
			return
		}
		// 私钥块可能很大,截断到合理展示长度(保留头尾标识)。
		if k == KindPrivateKey && len(val) > 600 {
			val = val[:600] + "…(截断)"
		}
		seen[val] = true
		out = append(out, Item{Kind: k, Value: val, Line: clip(line, 160)})
	}

	// 1) 私钥块。
	for _, m := range rePrivateKeyBlock.FindAllString(text, -1) {
		if len(out) >= limit {
			break
		}
		add(KindPrivateKey, m, lineAround(text, strings.Index(text, m)))
	}

	// 2) 助记词候选:在上下文行附近找合法词序列。
	//    策略:逐行扫描,行内提取 12/15/18/21/24 个连续"像词"的 token 序列;
	//    若该行命中助记词上下文关键词,优先采纳;否则仅在序列全是合法形态词时采纳
	//    (避免普通英文句子被误判)。
	for _, ln := range lines(text) {
		if len(out) >= limit {
			break
		}
		seq, ok := mnemonicSequence(ln)
		if !ok {
			continue
		}
		ctx := reMnemonicContext.MatchString(ln)
		// 行内含上下文关键词 → 直接采纳;否则要求词序列占整行主导(前后无多余英文)。
		if ctx || seqDominates(ln, seq) {
			add(KindMnemonic, seq, ln)
		}
	}
	return out
}

// reMnemonicWordToken 匹配一个"助记词形态"的单词 token（全小写字母/数字，3-8 位）。
// 用正则从行里提取,忽略 JSON 引号/冒号/标点——助记词常藏在 "mnemonic":"..." 里。
var reMnemonicWordToken = regexp.MustCompile(`[a-z0-9]{3,8}`)

// mnemonicSequence 从一行里提取「连续的候选词 token」序列。
// 返回 (序列文本, 是否构成合法助记词长度)。token = 连续小写字母/数字串。
func mnemonicSequence(line string) (string, bool) {
	// 先整行小写,用正则抓所有候选词;再逐个过词形过滤,遇到非词中断。
	low := strings.ToLower(line)
	words := []string{}
	for _, tok := range reMnemonicWordToken.FindAllString(low, -1) {
		if !isLikelyMnemonicWord(tok) {
			if len(words) > 0 {
				break // 遇到非词即中断(助记词是连续词序列)
			}
			continue
		}
		words = append(words, tok)
	}
	if len(words) >= 12 && mnemonicWordCounts[len(words)] {
		return strings.Join(words, " "), true
	}
	// 12 词以上的连续候选也可能有效(冗余词):截断到最接近的合法长度。
	if len(words) > 24 {
		words = words[:24]
		if mnemonicWordCounts[len(words)] {
			return strings.Join(words, " "), true
		}
	}
	return "", false
}

// seqDominates 判断一个词序列是否"主导"该行(行内除序列外无大量其他英文词)。
// 用于无上下文关键词时减少误报:助记词行通常是"仅助记词"或"前缀标签+助记词"。
func seqDominates(line, seq string) bool {
	nonSeq := strings.TrimSpace(strings.Replace(line, seq, "", 1))
	nonSeqWords := 0
	for _, tok := range strings.Fields(nonSeq) {
		if strings.ContainsAny(tok, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			nonSeqWords++
		}
	}
	return nonSeqWords <= 2
}

// lineAround 取包含 offset 的那一行（截断），用于定位来源。
func lineAround(text string, offset int) string {
	if offset < 0 || offset > len(text) {
		return ""
	}
	start := strings.LastIndex(text[:offset], "\n") + 1
	end := strings.Index(text[offset:], "\n")
	if end < 0 {
		end = len(text)
	} else {
		end += offset
	}
	return strings.TrimSpace(text[start:end])
}

func lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// Summary 把提取结果压缩成去重后的值列表（供工具返回，减少上下文占用）。
func Summary(items []Item) map[string][]string {
	by := map[string][]string{}
	for _, it := range items {
		by[string(it.Kind)] = append(by[string(it.Kind)], it.Value)
	}
	for k := range by {
		sort.Strings(by[k])
	}
	return by
}

