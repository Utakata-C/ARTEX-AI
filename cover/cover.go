// Package cover 集中管理所有「会落到目标侧」的标识串。
//
// 为什么必须集中：临时文件名、HTTP User-Agent、马体内的域分隔串、注入模块的
// 标记字节，这几类都会留在目标上。只要其中任意一处带产品名，防守方一条
// `grep -r artex /tmp` 或一条 UA 规则就能把同一场活动的所有产物串成一条链，
// 前面为「静态特征最小化」做的随机化（随机马名、随机变量名、随机密钥）全部作废。
//
// 取值原则：
//   - Name 要中性、可解释：它会被拼成 /tmp/.<Name>_ 这类临时文件前缀，
//     最好像某个常见系统服务的缩写，`ls -la /tmp` 里看不出来源。
//   - UA 必须是真实存在过的浏览器 UA。自造串（如 "Mozilla/5.0 (XX)"）本身
//     就是最强的指纹——没有哪个真实浏览器会这么发。
//   - Name/UA 可用 -ldflags -X 在构建期覆盖；Labels 不行（见下）。
//
// 构建期覆盖示例：
//
//	go build -ldflags "-X github.com/jaykwok/artex/cover.Name=upd \
//	                   -X github.com/jaykwok/artex/cover.UA=<真实UA>"
package cover

var (
	// Name 是目标侧可见的命名空间代号（临时文件前缀、隧道目录、认证用户名）。
	Name = "svc"

	// UA 是 HTTP 马的默认 User-Agent。
	UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

// TmpPrefix 是目标侧临时文件默认前缀。
func TmpPrefix() string { return "/tmp/." + Name + "_" }

// TunnelDir 是目标侧隧道工作目录（chisel/suo5 落盘处）。
func TunnelDir(tag string) string { return "/tmp/." + Name + "-" + tag }

// AuthUser 是隧道认证用户名（chisel --auth、suo5 --auth）。
func AuthUser() string { return Name }

// EncLabel 是加密马密钥派生的加密域分隔串。
func EncLabel() string { return Name + "-enc-v1" }

// MacLabel 是加密马密钥派生的 MAC 域分隔串。
func MacLabel() string { return Name + "-mac-v1" }

// Magic 是 LD_PRELOAD 注入模块内「路径槽」的定位标记（定长 16 字节）。
//
// 刻意做成 const 而非可覆盖的 var：它已经烧进已提交的 ldpreload_x86_64.so，
// 单独改 Go 侧会让补丁找不到槽位。改它必须同时重新生成 .so：
//
//	go run ./session/ldpreloadgen
//
// 取值也刻意不像产品名——`strings` 一个注入模块时，这串会原样出现。
const Magic = "GLIBC_SLOT_V1\x00\x00\x00"
