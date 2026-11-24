package wxshim

import (
	"encoding/json"
	"fmt"
)

// BrokerInitNote records why the shim's own bring-up works cleanly with zero binary
// patches once the initialisation order matches the shipped client.
//
// Earlier rounds hit three linked failures:
//
//  1. Calling SeedMojoCore (0x2235A0) BEFORE GetBrowsingService with a 4-byte zero
//     buffer created a non-broker ipcz node (flags=0 at 0x116C30 -> 0x116CEF) and read
//     36 bytes past the buffer (0x2235C2 reads 0x28 bytes into 0x59B4A8..0x59B4CF).
//     Because the node was not a broker, OutgoingInvitation::AttachMessagePipe
//     (0x360A80 -> 0x20A8E0 -> 0x1167A0 -> 0x1197A0 -> ipcz::OpenPortals) produced a
//     null box, causing the guard at 0x21F76C/0x21F772 to skip HostInterface bind.
//  2. GetBrowsingService (0xCC890 -> 0x1B20B0 -> 0x1B17B0) ALREADY starts a real
//     Chromium base::Thread("task_thread", MessagePumpType::IO=3 at 0x1B1960), stores
//     its task_runner at svc+0x28, and asynchronously posts 0x1B1CD0 onto task_thread.
//     0x1B1CD0 calls 0x2235A0 with the real 0x28-byte broker Configuration
//     (is_broker_process=1, +0x08=0xF4240, +0x10=0x8000000, +0x18=0x40000000) and then
//     installs ScopedIPCSupport (0x24D720) at svc+0x30.
//  3. Calling svc->vtable[5] (InitilizeBrowsingCore at 0x1B9080) with
//     (svc, config_json_cstr, product_dir_utf8_cstr, 0) AFTER task_thread finishes
//     0x1B1CD0 runs 0x1B8F50 -> 0x1B4710 (setting svc+0x10=1 and g_err=3000), converts
//     product_dir to UTF-16 (0x1F31F0), and posts TaskBody (0x1B8370) onto task_thread
//     (svc+0x28) itself.
//
// Measured live with zero patches and zero TLS fabrication:
//
//   - t=25ms after GetBrowsingService: mojo_state=0x178, ipcz_node!=0 (0x5C8EF0),
//     svc+0x28!=0, svc+0x30!=0.
//   - Immediately after slot[5]: svc+0x10=1, g_err=3000.
//   - t=0.7s: svc+0x38 proxy (vtable 0x4E5590), proxy+0x38 HostInterface remote
//     (vtable 0x4E0EC0), IAppletManagerV3 manager+0x10 runner & manager+0x18 host
//     both populated, IILinkAuthManager (0x5CCFE0) +0x10 runner populated, and
//     WeChatAppEx.exe spawned with --product-id=3000 --mojo-platform-channel-handle=...
//     plus NetworkService utility and gpu-process children.
//   - Calling IAppletManagerV3::LaunchApplet (0x2434D0) with FIVE arguments
//     (mgr, app_id, cfg_ptr, cfg_len, launch_callback_fn) delivers mojo 0x4AB78011 to
//     flue.dll (0x2C4D3DE -> 0x2D0EAB0 -> 0x2D0A920 -> 0x2D0AD00) and invokes our
//     fifth-argument callback with (app_id, 101, "Failed") when field 27 / encryption
//     is absent.
const BrokerInitNote = "GetBrowsingService (0x1B20B0 -> 0x1B17B0) 自己启动名为 task_thread 的 " +
	"Chromium IO 线程（MessagePumpType::IO=3，runner 写入 svc+0x28），并异步投递 0x1B1CD0 " +
	"在其上以 0x28 字节 broker 配置（is_broker_process=1, 0xF4240, 0x8000000, 0x40000000）调 " +
	"0x2235A0 创建 broker IpczNode（shim+0x5C8EF0），随后把 ScopedIPCSupport（0x24D720）写入 " +
	"svc+0x30。此前在 GetBrowsingService 之前用 4 字节全零调 SeedMojoCore，建出的是非 broker " +
	"node 并越界读 36 字节，直接导致 0x360A80（OutgoingInvitation::AttachMessagePipe -> " +
	"0x1167A0 -> 0x1197A0 -> ipcz::OpenPortals）返回空盒、0x21F772 跳过 HostInterface bind。" +
	"改为等 svc+0x30/0x5C8EF0/0x5CCD78 就绪后直接调 svc->vtable[5]（InitilizeBrowsingCore " +
	"0x1B9080，传含 product-id:3000 与 wmpf_root_dir 的 JSON、UTF-8 产品目录、handler=0），" +
	"零补丁零伪造 TLS 即可在约 0.7s 内打通 proxy+0x38（vtable 0x4E0EC0）、manager+0x10/+0x18、" +
	"IILinkAuthManager+0x10 并拉起 WeChatAppEx.exe（含 NetworkService 与 gpu-process）。" +
	"同时修正 0x2434D0（LaunchApplet）确有第五参回调（[rsp+0x260]，签名 (app_id, code, msg)）：" +
	"无 field 27 发起实测已收到来自 flue.dll（0x2C4D3DE -> 0x2D0EAB0 -> 0x2D0A920 -> " +
	"0x2D0AD00）的跨进程往返回调 code=101, msg=\"Failed\"。"

// Offsets pinned by BrokerInitNote (all RVAs in wmpf_host_export_x64.dll).
const (
	// IpczNodeGlobalOffset holds the process-wide IpczHandle created by 0x116C00.
	IpczNodeGlobalOffset = 0x5C8EF0
	// IpczNodeGetOffset returns the global IpczNode handle.
	IpczNodeGetOffset = 0x116BF0
	// IpczNodeInitOffset initializes the ipcz node (flags bit 0 = IPCZ_CREATE_NODE_AS_BROKER).
	IpczNodeInitOffset = 0x116C00

	// ServiceSingletonGlobalOffset holds the WmpfBrowsingService singleton pointer.
	ServiceSingletonGlobalOffset = 0x5CC738
	// ServiceGetOffset is the target of the GetBrowsingService export (0xCC890 -> 0x1B20B0).
	ServiceGetOffset = 0x1B20B0
	// ServiceCtorOffset constructs WmpfBrowsingService (0x1A0 bytes), starts task_thread,
	// and posts ServiceMojoInitTaskOffset onto it.
	ServiceCtorOffset = 0x1B17B0
	// ServiceMojoInitTaskOffset runs on task_thread to call 0x2235A0 (broker=1) and
	// install ScopedIPCSupport at svc+0x30.
	ServiceMojoInitTaskOffset = 0x1B1CD0
	// ServiceTaskThreadField is svc+0x20 (base::Thread* "task_thread").
	ServiceTaskThreadField = 0x020
	// ServiceTaskRunnerField is svc+0x28 (scoped_refptr<SingleThreadTaskRunner>).
	ServiceTaskRunnerField = 0x028
	// ServiceIPCSupportField is svc+0x30 (mojo::core::ScopedIPCSupport*).
	ServiceIPCSupportField = 0x030
	// ServiceRuntimeProxyField is svc+0x38 (WmpfRuntimeProxy*, vtable 0x4E5590).
	ServiceRuntimeProxyField = 0x038

	// ServiceInitBrowsingSlot is vtable slot 5 (InitilizeBrowsingCore).
	ServiceInitBrowsingSlot = 5
	// ServiceInitBrowsingOffset is the target of slot 5: calls 0x1B8F50 then posts
	// TaskBody (0x1B8370, mode=1) to svc+0x28.
	ServiceInitBrowsingOffset = 0x1B9080
	// ServiceInitAppletSlot is vtable slot 6 (InitilizeAppletCore).
	ServiceInitAppletSlot = 6
	// ServiceInitAppletOffset is the target of slot 6: calls 0x1B8F50 then posts
	// TaskBody (0x1B8370, mode=2) to svc+0x28.
	ServiceInitAppletOffset = 0x1B9410

	// ServiceConfigToArgsOffset (0xF7030) translates the config JSON parsed by 0x1B4710
	// into child WeChatAppEx.exe switches (wmpf_root_dir, product-id, lang, log-level,
	// wechat-sub-user-agent, disable-heartbeat-check, ...).
	ServiceConfigToArgsOffset = 0x0F7030

	// MojoBrokerConfigSize is the true byte width read by 0x2235A0 (0x28 bytes).
	MojoBrokerConfigSize = 0x28

	// AppletManagerLaunchCallbackStackOffset is where 0x2434D0 reads its fifth argument
	// (launch completion callback fn(app_id, err_code, err_msg)) at 0x24389C.
	AppletManagerLaunchCallbackStackOffset = 0x260

	// AuthManagerGetterOffset is the singleton getter for IILinkAuthManager / IILinkAuthManager2.
	AuthManagerGetterOffset = 0x245230
	// AuthManagerSingletonOffset is the IILinkAuthManager singleton object itself.
	AuthManagerSingletonOffset = 0x5CCFE0
	// AuthManagerVTableOffset is the primary vtable of IILinkAuthManager.
	AuthManagerVTableOffset = 0x4E0780
	// AuthManagerRunnerField is auth+0x10, populated by 0x245300 during TaskBody.
	AuthManagerRunnerField = 0x010
	// AuthManagerGetUserInfoSlot is vtable slot 3 (0x2456D0).
	AuthManagerGetUserInfoSlot = 3
	// AuthManagerGetUserInfoOffset is IILinkAuthManager::GetUserInfo.
	AuthManagerGetUserInfoOffset = 0x2456D0
	// AuthManagerLogoutSlot is vtable slot 6 (0x2461E0).
	AuthManagerLogoutSlot = 6
	// AuthManagerLogoutOffset is IILinkAuthManager::Logout.
	AuthManagerLogoutOffset = 0x2461E0
	// AuthManagerCallbackSlot is vtable slot 7 (0x246430, xchg [rcx+0x78], rdx).
	AuthManagerCallbackSlot = 7
	// AuthManagerCallbackOffset installs the auth callback at auth+0x78.
	AuthManagerCallbackOffset = 0x246430

	// PlayableApiGetterOffset is the singleton getter for IWePlayableApi (0x2495C0).
	PlayableApiGetterOffset = 0x2495C0
	// PlayableApiSingletonOffset is the IWePlayableApi singleton object itself.
	PlayableApiSingletonOffset = 0x5CD078
	// PlayableApiVTableOffset is the vtable of IWePlayableApi.
	PlayableApiVTableOffset = 0x4E08A0

	// FlueLaunchMojoDispatchOffset is where flue.dll dispatches inbound 0x4AB78011.
	FlueLaunchMojoDispatchOffset = 0x2C4D3DE
	// FlueLaunchBridgeOffset is the stub called by 0x2C4D51E.
	FlueLaunchBridgeOffset = 0x2D0EAB0
	// FlueLaunchEventDispatchOffset parses LaunchConfig protobuf and validates appid.
	FlueLaunchEventDispatchOffset = 0x2D0A920
	// FlueLaunchAppletCoreOffset is the target called by 0x2D0AB8B.
	FlueLaunchAppletCoreOffset = 0x2D0AD00
	// FlueLaunchFailedCode is the round-trip error code observed when field 27 / encrypt
	// verification rejects the request.
	FlueLaunchFailedCode = 101

	// ServiceCallCommonCommandSlot is browsing-service vtable slot 9 (0x1B20F0):
	// CallCommonCommand(svc, cmd_name_cstr, cmd_id_u32, payload_ptr, payload_len_u32).
	ServiceCallCommonCommandSlot   = 9
	ServiceCallCommonCommandOffset = 0x1B20F0
	// ServiceHandlerEventSlot is s_handler->vtable[5] (+0x28), invoked by
	// OnCommonEventHappened (0x1B8030), OnCommonEventHappenedWithResult (0x1B95E0),
	// SendCloudProxyAuthRequest (0x1B7580), and SendCloudProxyTransferRequest (0x1B7A60).
	ServiceHandlerEventSlot              = 5
	ServiceOnCommonEventOffset           = 0x1B8030
	ServiceOnCommonEventWithResultOffset = 0x1B95E0
	ServiceSendCloudProxyAuthOffset      = 0x1B7580
	ServiceSendCloudProxyTransferOffset  = 0x1B7A60

	// ServiceCommandLoginFinish notifies the browser that a PC WeChat user logged in,
	// triggering flue.dll OnLoginFinish (0x27F0600) -> ILinkServiceInstanceImpl::Initialize
	// with ("wechat", "wxd7f003a9a2679061", sdk_mode=0) at product-id=1002.
	ServiceCommandLoginFinish   = "bservice_on_login_finish"
	ServiceCommandProxyAuth     = "cservice_event_ilink_proxy_auth"
	ServiceCommandProxyTransfer = "cservice_event_ilink_proxy_transfer"

	// AuthManagerThirdAppLoginSlot / AutoLoginSlot complete the IILinkAuthManager vtable.
	AuthManagerThirdAppLoginSlot   = 4
	AuthManagerThirdAppLoginOffset = 0x245940
	AuthManagerAutoLoginSlot       = 5
	AuthManagerAutoLoginOffset     = 0x245E50

	// Mojo message IDs on flue.mojom.ILinkProviderBridge (shim -> flue.dll 0x2C74B71).
	ILinkBridgeGetUserInfoMsgID   uint32 = 0x7ADACD27
	ILinkBridgeAutoLoginMsgID     uint32 = 0x5C06EC69
	ILinkBridgeThirdAppLoginMsgID uint32 = 0x660293CA

	// PlayableApiInitSlot / StartSlot trigger playable_manager.cc -> VisitorLogin.
	PlayableInitApiSlot   = 0
	PlayableInitApiOffset = 0x249AF0
	PlayableStartSlot     = 1
	PlayableStartOffset   = 0x249EB0

	// Flue.dll login & encrypt-gate anchors (build 25819).
	FlueLoginGateOffset             = 0x264E0E0
	FlueLoginGateInitializedField   = 0x131
	FlueLoginGateLoggedInField      = 0x132
	FlueForceEncryptBypassProductID = 2888 // 0xB48: clears ProductGate AND skips force-encrypt
	FlueILinkInitializeOffset       = 0x2645D10
	FlueVisitorLoginOffset          = 0x2652F40
	FlueOnLoginFinishOffset         = 0x27F0600

	// WeChatPCProductID / HostAppID / ILinkAppID are the hardcoded non-SDK PC WeChat
	// constants flue.dll 0x27F074E..0x27F07EF passes to ILinkServiceInstanceImpl::Initialize.
	WeChatPCProductID  = 1002
	WeChatPCHostAppID  = "wxd7f003a9a2679061"
	WeChatPCILinkAppID = "wechat"
)

// LoginFinishNote documents the verified non-SDK PC WeChat login & proxy chain.
const LoginFinishNote = "在 product-id=1002 模式下，给 InitilizeBrowsingCore(slot 5) 传入 16 槽 C++ " +
	"s_handler 对象（vtable[5] 即 +0x28 接收 (this, event_name, task_id, payload, payload_len)），" +
	"再经 browsing service vtable slot 9 (CallCommonCommand 0x1B20F0) 发送 bservice_on_login_finish " +
	"({\"uin\":\"...\",\"username\":\"...\"})，flue.dll 0x27F0600 (OnLoginFinish) 会建立 " +
	"users/<md5(uin)> 目录并自动以 (\"wechat\", \"wxd7f003a9a2679061\", sdk_mode=0) 调 " +
	"0x2645D10 (ILinkServiceInstanceImpl::Initialize)，自动拉起 flue.mojom.ILinkServiceHost " +
	"并置 initialized(+0x131)=1、logged_in(+0x132)=1，同时因 1002<1003 原生跳过 force-encrypt。" +
	"随后不带 f27 调用 5 参 IAppletManagerV3::LaunchApplet 可完整穿过 LoginGate，" +
	"实测收到 JSAPI_CB(reportKeyValue: LaunchAppletStandalone) 以及 s_handler[5] 的 " +
	"LifetimeStarted -> StartILinkLaunchApplet -> xweb_call_query_expt_info 与 " +
	"cservice_event_ilink_proxy_auth（此时 WeChatAppEx.exe 等待宿主代发 ilink 代理鉴权请求）。"

// QIInterface describes one interface exposed by WmpfBrowsingService::QueryInterface
// (vtable slot 0 at shim+0x1B8150).
type QIInterface struct {
	Name       string
	LiteralRVA uintptr
	GetterRVA  uintptr
}

// QIInterfaces lists every interface string checked by shim+0x1B8150 in order.
var QIInterfaces = []QIInterface{
	{Name: "IWebViewManager", LiteralRVA: 0x4FA719, GetterRVA: 0x223C60},
	{Name: "IWebViewManager2", LiteralRVA: 0x4FA729, GetterRVA: 0x223C60},
	{Name: "IOSRManager", LiteralRVA: 0x4FA73A, GetterRVA: 0x2349C0},
	{Name: "ICookieManager", LiteralRVA: 0x4FA746, GetterRVA: 0x235280},
	{Name: "IResourceManager", LiteralRVA: 0x4FA755, GetterRVA: 0x23B9A0},
	{Name: "IWeChatBrowserManager", LiteralRVA: 0x4FA766, GetterRVA: 0x23E640},
	{Name: "IAppletManagerV3", LiteralRVA: 0x4FA77C, GetterRVA: 0x2411E0},
	{Name: "IILinkAuthManager", LiteralRVA: 0x4FA78D, GetterRVA: 0x245230},
	{Name: "IILinkAuthManager2", LiteralRVA: 0x4FA79F, GetterRVA: 0x245230},
	{Name: "IPrintManager", LiteralRVA: 0x4FA7B2, GetterRVA: 0x247C20},
	{Name: "IWePlayableApi", LiteralRVA: 0x4FA7C0, GetterRVA: 0x2495C0},
}

// DefaultSubUserAgent is the sub user-agent passed to WeChatAppEx.exe so WMPF matches
// the expected Windows WeChat runtime identity.
const DefaultSubUserAgent = "MicroMessenger/3.7.6(0x03070006) WindowsWechat"

// HostInitConfig captures the verified JSON keys read by 0x1B4710 and 0xF7030 when
// InitilizeBrowsingCore (slot 5) constructs the child WeChatAppEx.exe command line.
type HostInitConfig struct {
	ProductID             int    `json:"product-id"`
	WmpfRootDir           string `json:"wmpf_root_dir,omitempty"`
	WeChatFilesPath       string `json:"wechat-files-path,omitempty"`
	Lang                  string `json:"lang,omitempty"`
	LogLevel              int    `json:"log-level,omitempty"`
	WeChatSubUserAgent    string `json:"wechat-sub-user-agent,omitempty"`
	DisableHeartbeatCheck bool   `json:"disable-heartbeat-check,omitempty"`
	EnableConsoleLog      bool   `json:"enable-console-log,omitempty"`
	EnableAppletV3        bool   `json:"enable-applet-v3,omitempty"`
}

// BuildHostInitConfig normalizes defaults and encodes the JSON string passed as arg2 to
// InitilizeBrowsingCore (slot 5) or ServiceInitWrapper (0x1B8F50).
func BuildHostInitConfig(cfg HostInitConfig) (string, error) {
	if cfg.ProductID == 0 {
		cfg.ProductID = ProductReferenceHost
	}
	if cfg.Lang == "" {
		cfg.Lang = "zh-CN"
	}
	if cfg.LogLevel == 0 {
		cfg.LogLevel = 2
	}
	if cfg.WeChatSubUserAgent == "" {
		cfg.WeChatSubUserAgent = DefaultSubUserAgent
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("wxshim: marshal host init config: %w", err)
	}
	return string(raw), nil
}

// BuildLoginFinishPayload encodes the JSON payload accepted by
// CallCommonCommand(svc, "bservice_on_login_finish", 0, payload, len).
func BuildLoginFinishPayload(uin, username string) (string, error) {
	if uin == "" {
		return "", fmt.Errorf("wxshim: login finish payload needs a non-empty uin")
	}
	if username == "" {
		username = "wxid_capx"
	}
	raw, err := json.Marshal(struct {
		Uin      string `json:"uin"`
		Username string `json:"username"`
	}{
		Uin:      uin,
		Username: username,
	})
	if err != nil {
		return "", fmt.Errorf("wxshim: marshal login finish payload: %w", err)
	}
	return string(raw), nil
}
