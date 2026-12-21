package scan

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestExpandTargetsCIDR(t *testing.T) {
	hosts, err := ExpandTargets("192.168.1.0/30")
	if err != nil {
		t.Fatalf("expand: %v", err)
	}
	// /30 去掉网络地址与广播后剩 2 个可用地址。
	if len(hosts) != 2 || hosts[0] != "192.168.1.1" || hosts[1] != "192.168.1.2" {
		t.Fatalf("unexpected hosts: %v", hosts)
	}
	// 单主机与逗号分隔。
	hosts, err = ExpandTargets("a.example.com, 10.0.0.5")
	if err != nil || len(hosts) != 2 {
		t.Fatalf("multi target: %v %v", hosts, err)
	}
	if _, err := ExpandTargets("/bad"); err == nil {
		t.Fatal("非法 CIDR 应报错")
	}
}

func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts("80,443,100-102")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := []int{80, 443, 100, 101, 102}
	if len(ports) != len(want) {
		t.Fatalf("got %v want %v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("got %v want %v", ports, want)
		}
	}
	for _, bad := range []string{"0", "70000", "10-5", "abc"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Fatalf("非法端口 %q 应报错", bad)
		}
	}
}

// Scan 对真实监听 socket 应报 open,对关闭端口不报。
func TestScanFindsOpenPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port
	// 取一个几乎肯定关闭的高位端口。
	closedPort := 1

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var got []Open
	_, err = Scan(ctx, Options{
		Targets: []string{"127.0.0.1"},
		Ports:   []int{openPort, closedPort},
		Threads: 4,
		Timeout: 500 * time.Millisecond,
	}, func(o Open) { got = append(got, o) })
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	found := false
	for _, o := range got {
		if o.Port == openPort {
			found = true
		}
		if o.Port == closedPort {
			t.Fatalf("关闭端口 %d 不应报告为 open", closedPort)
		}
	}
	if !found {
		t.Fatalf("未发现监听端口 %d, got %v", openPort, got)
	}
}

// 取消应立即返回,而不是等完全部探测。
func TestScanCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_, err := Scan(ctx, Options{
		Targets: []string{"127.0.0.1"}, Ports: []int{1, 2, 3}, Timeout: time.Second,
	}, func(Open) {})
	if err == nil {
		t.Fatal("取消后应返回错误")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("取消后返回过慢: %v", time.Since(start))
	}
}

// 端口范围上界检查(避免 65536+ 溢出到非法端口)。
func TestPortUpperBound(t *testing.T) {
	if _, err := ParsePorts("65535"); err != nil {
		t.Fatalf("65535 合法: %v", err)
	}
	if _, err := ParsePorts(strconv.Itoa(65536)); err == nil {
		t.Fatal("65536 应报错")
	}
}
