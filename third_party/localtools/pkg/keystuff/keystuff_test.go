package keystuff

import (
	"strings"
	"testing"
)

const sampleRSAKey = `-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0XjJzQw2oJm+62lGxYpD3bJ6kF3eX8oQ7vR5s2Q8k3aGfK8w
-----END RSA PRIVATE KEY-----`

const sampleOpenSSHKey = `-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAEAAAA
-----END OPENSSH PRIVATE KEY-----`

func TestExtractPrivateKeyBlocks(t *testing.T) {
	text := "some code\n" + sampleRSAKey + "\nmore\n" + sampleOpenSSHKey + "\n"
	items := ExtractKeys(text, 50)
	var keys []string
	for _, it := range items {
		if it.Kind == KindPrivateKey {
			keys = append(keys, it.Value)
		}
	}
	if len(keys) != 2 {
		t.Fatalf("私钥块应提取 2 条, got %d: %v", len(keys), keys)
	}
	if !strings.Contains(keys[0], "BEGIN RSA PRIVATE KEY") || !strings.Contains(keys[0], "END RSA PRIVATE KEY") {
		t.Fatalf("RSA 块不完整: %q", keys[0])
	}
	if !strings.Contains(keys[1], "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("OpenSSH 块缺失: %q", keys[1])
	}
}

func TestExtractMnemonicContextLine(t *testing.T) {
	// 命中助记词上下文关键词 → 采纳,即使行内有多余词。
	text := `{"mnemonic":"abandon able about above absent absorb abstract absurd abuse access accident account"}`
	items := ExtractKeys(text, 50)
	if len(items) == 0 {
		t.Fatal("助记词行应被提取")
	}
	found := false
	for _, it := range items {
		if it.Kind == KindMnemonic && strings.Contains(it.Value, "abandon able about") {
			found = true
		}
	}
	if !found {
		t.Fatalf("未提取到助记词内容: %v", items)
	}
}

func TestExtractMnemonicBareLine(t *testing.T) {
	// 无上下文关键词,但整行就是 12 词 → 采纳。
	text := "abandon able about above absent absorb abstract absurd abuse access accident account"
	items := ExtractKeys(text, 50)
	found := false
	for _, it := range items {
		if it.Kind == KindMnemonic && strings.Contains(it.Value, "abandon able") {
			found = true
		}
	}
	if !found {
		t.Fatalf("整行 12 词应被提取: %v", items)
	}
}

func TestRejectsOrdinarySentence(t *testing.T) {
	// 普通英文句子(长度接近但非助记词)不应误报。
	text := "the quick brown fox jumps over the lazy dog and then continues running far away into the woods today"
	items := ExtractKeys(text, 50)
	for _, it := range items {
		if it.Kind == KindMnemonic {
			t.Fatalf("普通句子不应判为助记词: %q", it.Value)
		}
	}
}

func TestSummaryDedupAndSort(t *testing.T) {
	items := []Item{
		{Kind: KindPrivateKey, Value: "k1"},
		{Kind: KindPrivateKey, Value: "k2"},
		{Kind: KindMnemonic, Value: "m2"},
		{Kind: KindMnemonic, Value: "m1"},
	}
	s := Summary(items)
	if len(s[string(KindPrivateKey)]) != 2 || s[string(KindPrivateKey)][0] != "k1" {
		t.Fatalf("private summary: %v", s[string(KindPrivateKey)])
	}
	if s[string(KindMnemonic)][0] != "m1" || s[string(KindMnemonic)][1] != "m2" {
		t.Fatalf("mnemonic summary should be sorted: %v", s[string(KindMnemonic)])
	}
}
