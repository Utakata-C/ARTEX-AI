// Package exec exposes a programmatic, side-effect-free entry point to the
// httpagent request pipeline, for embedding in another Go program.
//
// 为什么需要它：核心实现在 internal/ 下，按 Go 的 internal 规则，只有
// httpagent 自身模块内的包能导入。外部项目（如 ARTEX）要复用这套 uTLS 浏览器
// 指纹 + 请求编排，就必须有一个位于 httpagent/ 路径下的公开包。
//
// 与 internal/cli.ExecuteRequest 的关系：
//   - 复用的是同一套下层（internal/body / internal/auth / internal/client），所以
//     请求构造、TLS 指纹、代理、重定向语义完全一致；
//   - 不同的是**没有** CLI 的副作用：不打印、不写 history、不碰 session 存储。
//     嵌入方拿到 model.ResponseSummary 自己决定怎么用（截断/落盘/回给模型）。
package exec

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"

	"httpagent/internal/auth"
	"httpagent/internal/body"
	"httpagent/internal/client"
	"httpagent/pkg/model"
)

// Do executes one HTTP request and returns the response summary.
//
// opts 由调用方准备（见 model.DefaultOptions）。ctx 会绑定到请求上，取消即断开。
// HTTP 4xx/5xx 属于**正常响应**，不返回 error——渗透测试里 403/500 往往是关键信息。
func Do(ctx context.Context, opts model.Options) (*model.ResponseSummary, error) {
	opts.Method = strings.ToUpper(strings.TrimSpace(opts.Method))
	if opts.Method == "" {
		opts.Method = http.MethodGet
	}
	if err := opts.Validate(); err != nil {
		return nil, err
	}

	bodyProvider, err := body.NewBodyProvider(opts)
	if err != nil {
		return nil, fmt.Errorf("build request body: %w", err)
	}
	authProvider, err := auth.NewAuthProvider(opts)
	if err != nil {
		return nil, fmt.Errorf("build auth: %w", err)
	}

	var timing model.TimingStats
	httpClient, err := client.NewClientWithTrace(opts, &timing)
	if err != nil {
		return nil, fmt.Errorf("build client: %w", err)
	}

	req, err := client.NewRequest(opts, bodyProvider, authProvider)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req = req.WithContext(ctx)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}

	// Digest: the first request is intentionally sent without credentials and the
	// server answers 401; that is a successful exchange, so it must be handled here
	// rather than in the error branch.
	if d, ok := authProvider.(*auth.DigestAuth); ok && !d.IsInitialized() && resp.StatusCode == http.StatusUnauthorized {
		challenge := resp.Header.Get("WWW-Authenticate")
		if strings.HasPrefix(challenge, "Digest ") {
			resp.Body.Close()
			if err := d.ProcessChallenge(challenge); err != nil {
				return nil, fmt.Errorf("digest challenge: %w", err)
			}
			retry, rerr := client.NewRequest(opts, bodyProvider, authProvider)
			if rerr != nil {
				return nil, fmt.Errorf("rebuild request for digest: %w", rerr)
			}
			timing = model.TimingStats{}
			resp, err = httpClient.Do(retry.WithContext(ctx))
			if err != nil {
				return nil, err
			}
		}
	}
	defer resp.Body.Close()

	var bodyBytes []byte
	if !opts.NoBody {
		if opts.MaxBodySize > 0 {
			bodyBytes, err = io.ReadAll(io.LimitReader(resp.Body, opts.MaxBodySize))
		} else {
			bodyBytes, err = io.ReadAll(resp.Body)
		}
		if err != nil {
			return nil, fmt.Errorf("read response body: %w", err)
		}
	}

	summary := &model.ResponseSummary{
		StatusCode:    resp.StatusCode,
		Status:        resp.Status,
		Proto:         resp.Proto,
		Headers:       resp.Header,
		Body:          bodyBytes,
		Timing:        timing,
		RequestMethod: opts.Method,
		RequestURL:    opts.URL,
	}
	if resp.TLS != nil {
		summary.TLSInfo = &model.TLSInfo{
			Version:     tls.VersionName(resp.TLS.Version),
			CipherSuite: tls.CipherSuiteName(resp.TLS.CipherSuite),
			ServerName:  resp.TLS.ServerName,
		}
	}
	return summary, nil
}
