//go:build darwin

package wxhostmac

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestPrepareEmbedderSwitches(t *testing.T) {
	home := t.TempDir()
	documents := filepath.Join(home, "Library", "Containers", "com.tencent.xinWeChat", "Data", "Documents")
	root := filepath.Join(documents, "app_data", "radium")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	files := filepath.Join(documents, "xwechat_files")
	switches, cleanup, err := prepareEmbedderSwitches(home, "/wechat/Frameworks", "", "", false)
	if err != nil || cleanup != nil {
		t.Fatalf("expected existing radium root: %v", err)
	}
	want := []embedderSwitch{
		{"user-lib-dir", "/wechat/Frameworks"},
		{"log-level", "2"},
		{"lang", "en"},
		{"wechat-files-path", files},
		{"product-id", "1002"},
		{"wechat-sub-user-agent", "MicroMessenger/7.0.20.1781(0x6700143B) MacWechat/3.8.7(0x13080712) UnifiedPCMacWechat(0xf264210c)"},
		{"web-translate", ""},
		{"appshim-flags", "15"},
		{"client_version", "4066648332"},
		{"wmpf_root_dir", root},
		{"wmpf-drm-plugin-path", ""},
		{"instance-index", "0"},
		{"bundle-id", "5A4RE8SF68.com.tencent.xinWeChat"},
	}
	if !reflect.DeepEqual(switches, want) {
		t.Fatalf("switches = %v, want %v", switches, want)
	}
	if info, err := os.Stat(files); err != nil || !info.IsDir() {
		t.Fatalf("wechat files directory was not created: %v", err)
	}
}

func TestPrepareEmbedderSwitchesInOwnContainer(t *testing.T) {
	home := t.TempDir()
	data := filepath.Join(home, "Library", "Containers", "com.capx.wxshim", "Data", "Documents")
	switches, cleanup, err := prepareEmbedderSwitches(home, "/wechat/Frameworks", "", data, false)
	if err != nil || cleanup == nil {
		t.Fatalf("expected temporary root in the new container: %v", err)
	}
	defer cleanup()
	values := make(map[string]string)
	for _, sw := range switches {
		values[sw.name] = sw.value
	}
	if want := filepath.Join(data, "xwechat_files"); values["wechat-files-path"] != want {
		t.Fatalf("wechat-files-path = %q, want %q", values["wechat-files-path"], want)
	}
	if got := filepath.Dir(values["wmpf_root_dir"]); got != data {
		t.Fatalf("wmpf_root_dir parent = %q, want %q", got, data)
	}

	file := filepath.Join(home, "not a data directory")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepareEmbedderSwitches(home, "", "", file, false); err == nil {
		t.Fatal("accepted a file as the data directory")
	}
}

func TestPrepareEmbedderVerboseSwitches(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "radium")
	normal, _, err := prepareEmbedderSwitches(home, "/wechat/Frameworks", root, "", false)
	if err != nil {
		t.Fatal(err)
	}
	verbose, _, err := prepareEmbedderSwitches(home, "/wechat/Frameworks", root, "", true)
	if err != nil {
		t.Fatal(err)
	}
	for i, sw := range normal {
		if sw.name == "log-level" {
			normal[i].value = "0"
		}
	}
	want := append(normal, embedderSwitch{"enable-logging", "stderr"}, embedderSwitch{"v", "1"})
	if !reflect.DeepEqual(verbose, want) {
		t.Fatalf("verbose switches = %v, want %v", verbose, want)
	}
}

func TestPrepareEmbedderRoot(t *testing.T) {
	base := t.TempDir()
	missing := filepath.Join(base, "radium")
	root, cleanup, err := prepareEmbedderRoot(base, missing, "")
	if err != nil || cleanup == nil || root == missing {
		t.Fatalf("expected temporary root, got %q: %v", root, err)
	}
	if err := os.WriteFile(filepath.Join(root, "probe"), []byte("writable"), 0600); err != nil {
		cleanup()
		t.Fatal(err)
	}
	cleanup()
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("temporary root was not removed: %v", err)
	}

	override := filepath.Join(base, "custom radium")
	root, cleanup, err = prepareEmbedderRoot(base, missing, override)
	if err != nil || cleanup != nil || root != override {
		t.Fatalf("expected persistent override, got %q: %v", root, err)
	}
	if info, err := os.Stat(override); err != nil || !info.IsDir() {
		t.Fatalf("override directory was not created: %v", err)
	}

	file := filepath.Join(base, "not a directory")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepareEmbedderRoot(base, file, ""); err == nil {
		t.Fatal("accepted a file as the default root")
	}
	if _, _, err := prepareEmbedderRoot(base, override, file); err == nil {
		t.Fatal("accepted a file as the override root")
	}
}
