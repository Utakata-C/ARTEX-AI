// Package filequery is the engine behind the file_query tool: read a local text
// file safely and return only what was asked for (matching lines, one line range,
// or metadata) instead of dumping the whole file into the agent's context.
//
// It is deliberately a plain library (no tool/schema concerns) so it can be unit
// tested and reused. Confinement to a root directory is part of the contract.
package filequery

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// MaxChars caps a single tool response; the caller surfaces truncation.
	MaxChars = 8000
	// MaxDecomp bounds gzip expansion (zip-bomb guard).
	MaxDecomp = 32 << 20
	// MaxFileSize refuses absurdly large inputs; callers should slice first.
	MaxFileSize = 64 << 20
)

// Resolve maps path into root and refuses anything outside it.
//
// 边界是硬约束:平台配置、其它任务的数据都在 root 之外,这个库不该成为读它们的通道。
func Resolve(root, path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("path 不能为空")
	}
	if strings.TrimSpace(root) == "" {
		return "", fmt.Errorf("当前运行没有可用的工作目录")
	}
	full := path
	if !filepath.IsAbs(full) {
		full = filepath.Join(root, full)
	}
	full = filepath.Clean(full)
	rel, err := filepath.Rel(root, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("拒绝访问工作目录之外的文件: %s", path)
	}
	st, err := os.Stat(full)
	if err != nil {
		return "", fmt.Errorf("读取失败: %v", err)
	}
	if st.IsDir() {
		return "", fmt.Errorf("%s 是目录;请给出具体文件", path)
	}
	if st.Size() > MaxFileSize {
		return "", fmt.Errorf("文件过大(%d MB),请先切片", st.Size()>>20)
	}
	return full, nil
}

// Read loads a file and transparently decodes gzip / UTF-16 (BOM-detected).
func Read(path string) ([]byte, os.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("读取失败: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("读取失败: %v", err)
	}
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, nil, fmt.Errorf("gzip 解压失败: %v", err)
		}
		defer zr.Close()
		out, err := io.ReadAll(io.LimitReader(zr, MaxDecomp))
		if err != nil {
			return nil, nil, fmt.Errorf("gzip 解压失败: %v", err)
		}
		raw = out
	}
	if len(raw) >= 2 {
		if raw[0] == 0xff && raw[1] == 0xfe {
			return utf16ToUTF8(raw[2:], binary.LittleEndian), info, nil
		}
		if raw[0] == 0xfe && raw[1] == 0xff {
			return utf16ToUTF8(raw[2:], binary.BigEndian), info, nil
		}
	}
	return raw, info, nil
}

func utf16ToUTF8(b []byte, order binary.ByteOrder) []byte {
	n := len(b) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = order.Uint16(b[i*2:])
	}
	return []byte(string(utf16.Decode(u)))
}

// Match is one search hit.
type Match struct {
	Line    int      `json:"line"`
	Text    string   `json:"text"`
	Context []string `json:"context,omitempty"`
}

// SearchResult is the compact answer to mode=search.
type SearchResult struct {
	Total      int     `json:"total_matches"`
	Returned   int     `json:"returned"`
	Matches    []Match `json:"matches"`
	Truncated  bool    `json:"truncated"`
	NextOffset int     `json:"next_offset"`
}

// Search finds lines matching pattern. Invalid regex falls back to a literal
// (case-folded when ignoreCase) substring match — a typo in a regex should not
// fail the whole investigation.
func Search(text, pattern string, ignoreCase bool, context, offset, limit int) SearchResult {
	lines := SplitLines(text)
	if limit <= 0 {
		limit = 40
	}
	re, literal := compile(pattern, ignoreCase)
	var out SearchResult
	out.Matches = []Match{}
	skipped := offset
	for i, line := range lines {
		hit := false
		if literal != "" {
			if ignoreCase {
				hit = strings.Contains(strings.ToLower(line), literal)
			} else {
				hit = strings.Contains(line, literal)
			}
		} else if re != nil {
			hit = re.MatchString(line)
		}
		if !hit {
			continue
		}
		out.Total++
		if skipped > 0 {
			skipped--
			continue
		}
		if len(out.Matches) >= limit {
			continue
		}
		m := Match{Line: i + 1, Text: Clip(line, 500)}
		if context > 0 {
			for j := max(0, i-context); j <= min(len(lines)-1, i+context); j++ {
				if j == i {
					continue
				}
				m.Context = append(m.Context, fmt.Sprintf("%d: %s", j+1, Clip(lines[j], 300)))
			}
		}
		out.Matches = append(out.Matches, m)
	}
	out.Returned = len(out.Matches)
	out.Truncated = out.Total > out.Returned
	if out.Truncated {
		out.NextOffset = offset + out.Returned
	}
	return out
}

// SliceResult is the answer to mode=slice.
type SliceResult struct {
	Offset     int    `json:"offset"`
	Returned   int    `json:"returned"`
	Lines      int    `json:"lines"`
	Content    string `json:"content"`
	Truncated  bool   `json:"truncated"`
	NextOffset int    `json:"next_offset"`
}

// Slice returns a 1-based-numbered range of lines.
func Slice(text string, offset, limit, maxChars int) SliceResult {
	lines := SplitLines(text)
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 200
	}
	res := SliceResult{Offset: offset, Lines: len(lines)}
	if offset >= len(lines) {
		return res
	}
	end := min(offset+limit, len(lines))
	var b strings.Builder
	for i := offset; i < end; i++ {
		fmt.Fprintf(&b, "%d: %s\n", i+1, lines[i])
	}
	res.Content, res.Truncated = CapChars(b.String(), maxChars)
	res.Returned = end - offset
	if res.Truncated && end < len(lines) {
		res.NextOffset = end
	}
	return res
}

// InfoResult is the answer to mode=info.
type InfoResult struct {
	Size     int64  `json:"size"`
	Lines    int    `json:"lines"`
	Binary   bool   `json:"binary"`
	Hash     string `json:"sha256"`
	Encoding string `json:"encoding"`
}

// Info summarizes a file without returning its body.
func Info(data []byte) InfoResult {
	return InfoResult{
		Size: int64(len(data)), Lines: len(SplitLines(string(data))),
		Binary: !utf8.Valid(data), Hash: Hash(data), Encoding: encodingLabel(data),
	}
}

func encodingLabel(b []byte) string {
	if !utf8.Valid(b) {
		return "binary"
	}
	return "utf-8"
}

// LooksMinified 判断「单行大文件」特征:最长行超过 2000 字符。
//
// minified JS / 单行 JSON 都属于这类。在它们上面按行检索或按行切片是**没有意义**的
// ——"一行"就是整个文件。task 5 实测:60 次 Get-Content 里绝大多数是
// `-Raw + IndexOf + Substring` 或 `[regex]::Matches` 带字符窗口,正是因为按行的
// search/slice 在这种文件上退化成了"返回整个 bundle"。
func LooksMinified(text string) bool {
	const maxLine = 2000
	start := 0
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			if i-start > maxLine {
				return true
			}
			start = i + 1
		}
	}
	return len(text)-start > maxLine
}

// WindowMatch 是一个「字符窗口」命中。
type WindowMatch struct {
	Offset  int    `json:"char_offset"`
	Snippet string `json:"snippet"`
}

// WindowResult 是 Window 的结果。
type WindowResult struct {
	Total      int           `json:"total_matches"`
	Returned   int           `json:"returned"`
	Matches    []WindowMatch `json:"matches"`
	Truncated  bool          `json:"truncated"`
	NextOffset int           `json:"next_offset"`
}

// Window 定位 pattern 的每个命中点,返回其前后各 before/after 个**字符**的窗口。
// 这是给单行大文件用的:不能按行返回,否则一行就是整个文件。
func Window(text, pattern string, ignoreCase bool, before, after, limit int) WindowResult {
	out := WindowResult{Matches: []WindowMatch{}}
	if strings.TrimSpace(pattern) == "" {
		return out
	}
	if before <= 0 {
		before = 120
	}
	if after <= 0 {
		after = 120
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	add := func(idx, mlen int) {
		start := idx - before
		if start < 0 {
			start = 0
		}
		end := idx + mlen + after
		if end > len(text) {
			end = len(text)
		}
		out.Matches = append(out.Matches, WindowMatch{Offset: idx, Snippet: oneLine(text[start:end])})
	}
	re, literal := compile(pattern, ignoreCase)
	if literal != "" {
		hay := text
		if ignoreCase {
			hay = strings.ToLower(text)
		}
		from := 0
		for from < len(hay) {
			i := strings.Index(hay[from:], literal)
			if i < 0 {
				break
			}
			idx := from + i
			out.Total++
			if len(out.Matches) < limit {
				add(idx, len(literal))
			}
			from = idx + len(literal)
		}
	} else if re != nil {
		locs := re.FindAllStringIndex(text, -1)
		out.Total = len(locs)
		for _, l := range locs {
			if len(out.Matches) >= limit {
				break
			}
			add(l[0], l[1]-l[0])
		}
	}
	out.Returned = len(out.Matches)
	out.Truncated = out.Total > out.Returned
	if out.Truncated && len(out.Matches) > 0 {
		out.NextOffset = out.Matches[len(out.Matches)-1].Offset + 1
	}
	return out
}

// CharResult 是按字符切片的结果。
type CharResult struct {
	Offset     int    `json:"char_offset"`
	Returned   int    `json:"returned"`
	Total      int    `json:"total_chars"`
	Content    string `json:"content"`
	Truncated  bool   `json:"truncated"`
	NextOffset int    `json:"next_offset"`
}

// CharSlice 按字符偏移取窗口(单行大文件里代替按行 slice)。
func CharSlice(text string, offset, limit, maxChars int) CharResult {
	res := CharResult{Offset: offset, Total: len(text)}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 2000
	}
	if offset >= len(text) {
		return res
	}
	end := offset + limit
	if end > len(text) {
		end = len(text)
	}
	res.Content, res.Truncated = CapChars(text[offset:end], maxChars)
	res.Returned = end - offset
	if end < len(text) {
		res.NextOffset = end
	}
	return res
}

// oneLine 把窗口内的换行折成可见符号,避免 snippet 在多行内容里"撑开"。
func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\\n")
	s = strings.ReplaceAll(s, "\n", "\\n")
	return s
}

// Hash returns a short content fingerprint for "did this change?" checks.
func Hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// SplitLines splits on \n (after normalizing CRLF) and drops a trailing empty line.
func SplitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// CapChars truncates at a UTF-8 boundary.
func CapChars(s string, maxLen int) (string, bool) {
	if len(s) <= maxLen {
		return s, false
	}
	end := maxLen
	for end > 0 && !utf8.ValidString(s[:end]) {
		end--
	}
	return s[:end] + "\n…(已截断)", true
}

// Clip shortens a single line for display.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	end := n
	for end > 0 && !utf8.ValidString(s[:end]) {
		end--
	}
	return s[:end] + "…"
}

func compile(pattern string, ignoreCase bool) (*regexp.Regexp, string) {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return nil, ""
	}
	expr := pattern
	if ignoreCase {
		expr = "(?i)" + expr
	}
	if re, err := regexp.Compile(expr); err == nil {
		return re, ""
	}
	lit := pattern
	if ignoreCase {
		lit = strings.ToLower(lit)
	}
	return nil, lit
}
