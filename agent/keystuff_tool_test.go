package agent

import (
	"encoding/json"
	einotool "github.com/cloudwego/eino/components/tool"
	"strings"
	"testing"
)

// key_extract 工具:从 text 被动提取私钥块与助记词,返回结构化 items。
func TestKeyExtractToolFromText(t *testing.T) {
	ts := NewToolSet(nil, "")
	text := `{"mnemonic":"abandon able about above absent absorb abstract absurd abuse access accident account"}
-----BEGIN EC PRIVATE KEY-----
MHQCAQEEIGR4m8Y7wQvHnqJq5JcFZ1q8rLmTfS2xNQ6s3DvK9K3o=
-----END EC PRIVATE KEY-----`
	in := map[string]any{"text": text}
	raw, _ := json.Marshal(in)
	body, err := ts.keyExtract().(einotool.InvokableTool).InvokableRun(t.Context(), string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "private_key") || !strings.Contains(body, "mnemonic") {
		t.Fatalf("key_extract 应同时返回 private_key 与 mnemonic: %s", body)
	}
	if !strings.Contains(body, "BEGIN EC PRIVATE KEY") {
		t.Fatalf("应提取 EC 私钥块: %s", body)
	}
	if !strings.Contains(body, "abandon able") {
		t.Fatalf("应提取助记词: %s", body)
	}
}
