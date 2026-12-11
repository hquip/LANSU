//go:build windows

package setup

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testCAPEM(t *testing.T) ([]byte, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "capx-win-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	tp, _, err := certThumbprint(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return pemBytes, tp
}

func TestPlanWindowsBrowserRestartsSkipsChildAndDesktopProcesses(t *testing.T) {
	psOut := strings.Join([]string{
		`100|C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe|msedge.exe --app=http://127.0.0.1:5000/ --user-data-dir=C:\Users\a\AppData\Local\capx\state-desktop\desktop-profile`,
		`101|C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe|msedge.exe --type=renderer --lang=zh-CN`,
		`102|C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe|msedge.exe --type=gpu-process --no-sandbox`,
		`200|C:\Program Files\Google\Chrome\Application\chrome.exe|chrome.exe --user-data-dir=C:\Users\a\AppData\Local\capx\chrome-capture-profile`,
		`201|C:\Program Files\Google\Chrome\Application\chrome.exe|chrome.exe --type=utility`,
		`300|C:\Program Files\Google\Chrome\Application\chrome.exe|chrome.exe --user-data-dir="C:\Users\a\AppData\Local\Google\Chrome\User Data"`,
		`301|C:\Program Files\Google\Chrome\Application\chrome.exe|chrome.exe --type=renderer --user-data-dir="C:\Users\a\AppData\Local\Google\Chrome\User Data"`,
	}, "\n")

	pids, jobs := planWindowsBrowserRestarts(psOut)
	if len(pids) != 1 || pids[0] != "300" {
		t.Fatalf("pids = %v, want [300] (must skip desktop, capture, and --type= children)", pids)
	}
	if len(jobs) != 1 || jobs[0].exe != `C:\Program Files\Google\Chrome\Application\chrome.exe` || jobs[0].profile != `C:\Users\a\AppData\Local\Google\Chrome\User Data` {
		t.Fatalf("jobs = %+v, unexpected relaunch plan", jobs)
	}
}

func TestStoreHasCertChineseWindowsCompatibility(t *testing.T) {
	origRun := certutilRun
	t.Cleanup(func() { certutilRun = origRun })

	tp := "AABBCCDDEEFF00112233445566778899AABBCCDD"

	// Chinese Windows failure output: no English "error", echoes thumbprint, non-zero exit code.
	certutilRun = func(name string, args ...string) (string, error) {
		return "Root \"受信任的根证书颁发机构\"\nCertUtil: -store 命令失败: 0x80092004 找不到 " + tp, errors.New("exit status 1")
	}
	if storeHasCert([]string{"-user", "-store", "Root", tp}, tp) {
		t.Fatal("storeHasCert returned true on non-zero exit code with Chinese output")
	}

	// Valid cert installed (err == nil) even if subject contains the word "error".
	certutilRun = func(name string, args ...string) (string, error) {
		return "使用者: CN=capx-error-test\n证书哈希(sha1): " + strings.ToLower(tp) + "\nCertUtil: -store 命令成功完成。", nil
	}
	if !storeHasCert([]string{"-user", "-store", "Root", tp}, tp) {
		t.Fatal("storeHasCert returned false when certutil succeeded with matching thumbprint")
	}
}

func TestUninstallCAWindowsStores(t *testing.T) {
	origRun := certutilRun
	origAdmin := windowsIsAdmin
	t.Cleanup(func() {
		certutilRun = origRun
		windowsIsAdmin = origAdmin
	})

	pemBytes, tp := testCAPEM(t)

	// Case 1: Cert only in machine store, running as admin.
	// -user -delstore fails (not found), -delstore succeeds, caInstalled becomes false -> nil.
	machineInstalled := true
	windowsIsAdmin = func() bool { return true }
	certutilRun = func(name string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "-user -delstore"):
			return "找不到对象", errors.New("exit status 1")
		case strings.Contains(joined, "-delstore"):
			machineInstalled = false
			return "已删除", nil
		case strings.Contains(joined, "-user -store"):
			return "找不到", errors.New("exit status 1")
		case strings.Contains(joined, "-store"):
			if machineInstalled {
				return "证书哈希(sha1): " + tp, nil
			}
			return "找不到", errors.New("exit status 1")
		}
		return "", nil
	}
	if err := uninstallCA(pemBytes); err != nil {
		t.Fatalf("expected nil when admin -delstore removed cert, got: %v", err)
	}

	// Case 2: Cert remains in machine store while running non-admin -> must return error.
	machineInstalled = true
	windowsIsAdmin = func() bool { return false }
	if err := uninstallCA(pemBytes); err == nil {
		t.Fatal("expected error when cert still remains installed after uninstallCA")
	}
}
