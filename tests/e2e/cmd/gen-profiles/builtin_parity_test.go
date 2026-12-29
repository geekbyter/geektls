package main

// 「内置预设 == 生成器产物」守门：凡由生成器链路产出的内置预设，其 JSON 必须与
// 用同一输入重新生成的结果**逐字节一致**。此前没有这道门，familyH3 省略
// max_udp_payload_size / max_datagram_frame_size（理由"quic-go 里硬编码不生效"已过时：
// quic-go-utls fork 已把这两项接到 Config，core/h3 也已映射），而 7 条内置预设带着
// 这两个键，两边各说各话——离线 check、文档示例与真实产出自相矛盾。
//
// 输入两类：抓包标本（specimens.All）与 E1 真浏览器记录（profiles/evidence/browsers）。
// 记录文件用 go:embed 不可行（不在本包目录下），改为按相对路径读取；找不到时 skip。

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/geekbyter/geektls/tests/e2e/specimens"
)

// e1RecordsDir 是 E1 记录目录（相对本包）。
const e1RecordsDir = "../../../../profiles/evidence/browsers"

func render(p interface{}) []byte {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		panic(err)
	}
	b = renderByteSliceFields(b)
	return append(b, '\n')
}

func TestBuiltinPresetsMatchGeneratorOutput(t *testing.T) {
	builtinDir := filepath.Join("..", "..", "..", "..", "core", "profiles", "builtin")

	type input struct {
		name string
		it   specimens.Item
	}
	var inputs []input
	for _, it := range specimens.All() {
		inputs = append(inputs, input{it.Name, it})
	}
	entries, err := os.ReadDir(e1RecordsDir)
	if err != nil {
		t.Logf("读不到 E1 记录目录 %s（%v），只校验抓包标本", e1RecordsDir, err)
	}
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		it, err := loadRecord(filepath.Join(e1RecordsDir, de.Name()))
		if err != nil {
			// 不是 E1 记录（如 peetws 抓包、h3 证据）——生成器本身也会拒绝，跳过。
			continue
		}
		inputs = append(inputs, input{it.Name, it})
	}
	if len(inputs) == 0 {
		t.Fatal("没有任何生成器输入（标本与 E1 记录都为空？）")
	}
	sort.Slice(inputs, func(i, j int) bool { return inputs[i].name < inputs[j].name })

	checked, missing := 0, 0
	for _, in := range inputs {
		p, err := build(in.it)
		if err != nil {
			t.Errorf("%s: build: %v", in.name, err)
			continue
		}
		want := render(p)
		builtinPath := filepath.Join(builtinDir, in.name+".json")
		got, err := os.ReadFile(builtinPath)
		if err != nil {
			// 生成器能产出、内置集没有的版本不算漂移（内置集是精选子集）。
			missing++
			continue
		}
		checked++
		if !bytes.Equal(got, want) {
			t.Errorf("%s: 内置预设与生成器产物不一致（重新生成：go run ./cmd/gen-profiles -out ../../core/profiles/builtin）\n  builtin: %s\n  diff 首个不同处: %s",
				in.name, builtinPath, firstDiff(got, want))
		}
	}
	t.Logf("校验了 %d 条内置预设（另有 %d 条生成器输入无对应内置预设）", checked, missing)
	if checked < 10 {
		t.Fatalf("只校验到 %d 条内置预设（预期 10+；输入路径是否变了？）", checked)
	}
}

// firstDiff 返回两段文本首个不同行的简述。
func firstDiff(a, b []byte) string {
	as := strings.Split(string(a), "\n")
	bs := strings.Split(string(b), "\n")
	n := len(as)
	if len(bs) < n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		if as[i] != bs[i] {
			return "builtin «" + strings.TrimSpace(as[i]) + "» vs 生成 «" + strings.TrimSpace(bs[i]) + "»"
		}
	}
	if len(as) != len(bs) {
		return "行数不同"
	}
	return "(内容相同但字节不同，如行尾/尾换行)"
}
