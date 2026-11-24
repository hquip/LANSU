package wxshim

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBrokerInitAnchors(t *testing.T) {
	if IpczNodeGlobalOffset != 0x5C8EF0 {
		t.Fatalf("IpczNodeGlobalOffset = 0x%x, want 0x5C8EF0", IpczNodeGlobalOffset)
	}
	if IpczNodeInitOffset != 0x116C00 {
		t.Fatalf("IpczNodeInitOffset = 0x%x, want 0x116C00", IpczNodeInitOffset)
	}
	if ServiceCtorOffset != 0x1B17B0 || ServiceMojoInitTaskOffset != 0x1B1CD0 {
		t.Fatalf("service ctor/mojo task offsets = 0x%x/0x%x", ServiceCtorOffset, ServiceMojoInitTaskOffset)
	}
	if ServiceInitBrowsingSlot != 5 || ServiceInitBrowsingOffset != 0x1B9080 {
		t.Fatalf("init browsing slot/offset = %d/0x%x", ServiceInitBrowsingSlot, ServiceInitBrowsingOffset)
	}
	if MojoBrokerConfigSize != 0x28 {
		t.Fatalf("MojoBrokerConfigSize = 0x%x, want 0x28", MojoBrokerConfigSize)
	}
	if AuthManagerSingletonOffset != 0x5CCFE0 || AuthManagerVTableOffset != 0x4E0780 {
		t.Fatalf("auth manager offsets = 0x%x/0x%x", AuthManagerSingletonOffset, AuthManagerVTableOffset)
	}
	if PlayableApiSingletonOffset != 0x5CD078 || PlayableApiVTableOffset != 0x4E08A0 {
		t.Fatalf("playable api offsets = 0x%x/0x%x", PlayableApiSingletonOffset, PlayableApiVTableOffset)
	}
	if AppletManagerLaunchCallbackStackOffset != 0x260 {
		t.Fatalf("launch callback stack offset = 0x%x, want 0x260", AppletManagerLaunchCallbackStackOffset)
	}
}

func TestQIInterfacesCompleteAndUnique(t *testing.T) {
	if len(QIInterfaces) != 11 {
		t.Fatalf("got %d QI interfaces, want 11", len(QIInterfaces))
	}
	seen := map[string]bool{}
	for _, iface := range QIInterfaces {
		if iface.Name == "" || iface.LiteralRVA == 0 || iface.GetterRVA == 0 {
			t.Fatalf("incomplete QI entry: %+v", iface)
		}
		if seen[iface.Name] {
			t.Fatalf("duplicate QI interface %q", iface.Name)
		}
		seen[iface.Name] = true
	}
	for _, want := range []string{"IAppletManagerV3", "IILinkAuthManager", "IILinkAuthManager2", "IWePlayableApi"} {
		if !seen[want] {
			t.Errorf("missing expected QI interface %q", want)
		}
	}
}

func TestBuildHostInitConfigDefaultsPassProductGate(t *testing.T) {
	raw, err := BuildHostInitConfig(HostInitConfig{
		WmpfRootDir:           `C:\temp\wmpf`,
		DisableHeartbeatCheck: true,
		EnableAppletV3:        true,
	})
	if err != nil {
		t.Fatalf("BuildHostInitConfig: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	pid, ok := parsed["product-id"].(float64)
	if !ok || !ProductPasses(int(pid)) {
		t.Fatalf("product-id = %v does not pass ProductPasses", parsed["product-id"])
	}
	if parsed["wmpf_root_dir"] != `C:\temp\wmpf` {
		t.Fatalf("wmpf_root_dir = %v", parsed["wmpf_root_dir"])
	}
	if parsed["wechat-sub-user-agent"] != DefaultSubUserAgent {
		t.Fatalf("wechat-sub-user-agent = %v", parsed["wechat-sub-user-agent"])
	}
	if parsed["disable-heartbeat-check"] != true {
		t.Fatalf("disable-heartbeat-check = %v", parsed["disable-heartbeat-check"])
	}
}

func TestBrokerInitNoteMentionsKeyFacts(t *testing.T) {
	for _, want := range []string{"0x1B1CD0", "0x5C8EF0", "0x1B9080", "0x2434D0", "code=101"} {
		if !strings.Contains(BrokerInitNote, want) {
			t.Errorf("BrokerInitNote missing %q", want)
		}
	}
	for _, want := range []string{"bservice_on_login_finish", "0x27F0600", "StartILinkLaunchApplet", "cservice_event_ilink_proxy_auth"} {
		if !strings.Contains(LoginFinishNote, want) {
			t.Errorf("LoginFinishNote missing %q", want)
		}
	}
}

func TestLoginFinishAndForceEncryptConstants(t *testing.T) {
	if ServiceCallCommonCommandSlot != 9 || ServiceCallCommonCommandOffset != 0x1B20F0 {
		t.Fatalf("CallCommonCommand = slot %d / 0x%x", ServiceCallCommonCommandSlot, ServiceCallCommonCommandOffset)
	}
	if ServiceHandlerEventSlot != 5 {
		t.Fatalf("ServiceHandlerEventSlot = %d, want 5", ServiceHandlerEventSlot)
	}
	if !ProductPasses(FlueForceEncryptBypassProductID) {
		t.Fatalf("FlueForceEncryptBypassProductID %d must clear ProductPasses", FlueForceEncryptBypassProductID)
	}
	if FlueForceEncryptBypassProductID != 0xB48 {
		t.Fatalf("FlueForceEncryptBypassProductID = 0x%x, want 0xB48", FlueForceEncryptBypassProductID)
	}
	payload, err := BuildLoginFinishPayload("10001", "")
	if err != nil {
		t.Fatalf("BuildLoginFinishPayload: %v", err)
	}
	if !strings.Contains(payload, `"uin":"10001"`) || !strings.Contains(payload, `"username":"wxid_capx"`) {
		t.Fatalf("unexpected login finish payload: %s", payload)
	}
	if _, err := BuildLoginFinishPayload("", "u"); err == nil {
		t.Fatal("empty uin should fail")
	}
}
