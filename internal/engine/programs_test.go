package engine

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestWithCores(t *testing.T) {
	dir := t.TempDir()
	path := func(p string) string { return filepath.Join(dir, filepath.FromSlash(p)) }
	for _, p := range []string{"v2rayN.exe", "bin/geoip.dat", "bin/xray/xray.exe", "bin/xray/notes.txt", "bin/sing_box/sing-box.exe", "bin/other/tool.exe", "app/xray.exe", "app/sing-box.exe"} {
		os.MkdirAll(filepath.Dir(path(p)), 0o700)
		os.WriteFile(path(p), nil, 0o600)
	}
	if got, want := WithCores(path("bin/xray/xray.exe")), []string{path("bin/xray/xray.exe"), path("bin/sing_box/sing-box.exe")}; !reflect.DeepEqual(got, want) {
		t.Error(got)
	}
	if got := WithCores(path("app/xray.exe")); len(got) != 1 {
		t.Error("not such an app:", got)
	}
}
