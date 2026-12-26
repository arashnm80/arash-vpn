package engine

import (
	"path/filepath"
	"slices"
	"strings"
)

// coreNames are the programs that v2rayN, PattN and similar apps run to reach
// a server. Some servers need two of them: one offers the local proxy, and
// passes everything on to the other, which connects to the server.
var coreNames = []string{
	"xray", "v2ray", "sing-box", "mihomo", "clash", "hysteria", "naive",
	"tuic", "juicity", "brook", "overtls", "shadowquic", "mieru",
}

// WithCores returns the program that provides a local proxy, and the other
// cores in the same app, which are next to each other in its bin folder.
func WithCores(program string) []string {
	out := []string{program}
	isBin := func(dir string) bool { return strings.EqualFold(filepath.Base(dir), "bin") }
	bin := filepath.Dir(program)
	if !isBin(bin) {
		if bin = filepath.Dir(bin); !isBin(bin) {
			return out
		}
	}
	for _, pattern := range []string{"*", filepath.Join("*", "*")} {
		files, _ := filepath.Glob(filepath.Join(bin, pattern))
		for _, f := range files {
			name := strings.ToLower(filepath.Base(f))
			ext := filepath.Ext(f)
			if strings.EqualFold(f, program) || !strings.EqualFold(ext, filepath.Ext(program)) || len(out) >= 16 ||
				!slices.ContainsFunc(coreNames, func(core string) bool { return strings.HasPrefix(name, core) }) {
				continue
			}
			out = append(out, f)
		}
	}
	return out
}
