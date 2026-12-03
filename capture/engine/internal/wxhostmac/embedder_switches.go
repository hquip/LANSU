//go:build darwin

package wxhostmac

import (
	"fmt"
	"os"
	"path/filepath"
)

type embedderSwitch struct {
	name, value string
}

const macSubUserAgent = "MicroMessenger/7.0.20.1781(0x6700143B) MacWechat/3.8.7(0x13080712) UnifiedPCMacWechat(0xf264210c)"

func prepareEmbedderSwitches(home, frameworks, rootOverride, dataOverride string, verbose bool) ([]embedderSwitch, func(), error) {
	documents := filepath.Join(home, "Library", "Containers", "com.tencent.xinWeChat", "Data", "Documents")
	var tempBase string
	if dataOverride != "" {
		dir, err := filepath.Abs(dataOverride)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve CAPX_WMPF_MAC_DATA_DIR: %w", err)
		}
		documents, tempBase = dir, dir
	}
	wechatFiles := filepath.Join(documents, "xwechat_files")
	if err := os.MkdirAll(wechatFiles, 0700); err != nil {
		return nil, nil, fmt.Errorf("prepare wechat-files-path: %w", err)
	}
	root, cleanup, err := prepareEmbedderRoot(tempBase, filepath.Join(documents, "app_data", "radium"), rootOverride)
	if err != nil {
		return nil, nil, fmt.Errorf("prepare wmpf_root_dir: %w", err)
	}

	// Official WeChat 4.2.1 browser switches, plus user-lib-dir from the embedder probe.
	// libmmmojo appends --mojo-platform-channel-handle itself.
	logLevel := "2"
	if verbose {
		logLevel = "0"
	}
	switches := []embedderSwitch{
		{"user-lib-dir", frameworks},
		{"log-level", logLevel},
		{"lang", "en"},
		{"wechat-files-path", wechatFiles},
		{"product-id", "1002"},
		{"wechat-sub-user-agent", macSubUserAgent},
		{"web-translate", ""},
		{"appshim-flags", "15"},
		{"client_version", "4066648332"},
		{"wmpf_root_dir", root},
		{"wmpf-drm-plugin-path", ""},
		{"instance-index", "0"},
		{"bundle-id", TencentTeamID + ".com.tencent.xinWeChat"},
	}
	if verbose {
		switches = append(switches, embedderSwitch{"enable-logging", "stderr"}, embedderSwitch{"v", "1"})
	}
	return switches, cleanup, nil
}

func prepareEmbedderRoot(tempBase, defaultRoot, override string) (string, func(), error) {
	if override != "" {
		root, err := filepath.Abs(override)
		if err != nil {
			return "", nil, err
		}
		if err := os.MkdirAll(root, 0700); err != nil {
			return "", nil, err
		}
		return root, nil, nil
	}

	info, err := os.Stat(defaultRoot)
	switch {
	case err == nil && info.IsDir():
		return defaultRoot, nil, nil
	case err == nil:
		return "", nil, fmt.Errorf("%s is not a directory", defaultRoot)
	case !os.IsNotExist(err):
		return "", nil, err
	}

	root, err := os.MkdirTemp(tempBase, "capx-wmpf-radium-")
	if err != nil {
		return "", nil, err
	}
	return root, func() { _ = os.RemoveAll(root) }, nil
}
