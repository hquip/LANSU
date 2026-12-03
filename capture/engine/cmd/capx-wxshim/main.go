// Command capx-wxshim tries WMPF host-shim entry points in a throwaway process.
//
// The shim's browsing-service object is reachable from any process, but its init
// slots are not: a wrong argument shape lands on an illegal instruction
// (0xc000001d) or a null dereference and kills the caller. Running each attempt
// here means the daemon shells out, reads an exit code, and survives.
//
// Modes:
//
//	dump             load the shim, print the browsing-service object and stop
//	status           same as dump but only the verdict fields
//	init-browsing    call vtable slot 5 (InitilizeBrowsingCore)
//	init-applet      call vtable slot 6 (InitilizeAppletCore)
//	init-core        call slots 5 then 6, then report loaded modules and children
//	launch-standalone call LaunchAppletStandalone with the applet host
//	launch-applet    call LaunchProcessAndApplet on the browsing service
//	manager-launch   resolve IAppletManagerV3 and ask it to launch the applet
//	broker-launch    official zero-patch bring-up: GetBrowsingService -> wait broker mojo -> slot 5 -> manager LaunchApplet
//	parent-read      read the applet protocol's parent side off a platform channel
//
// manager-launch is the route the shipped client takes: the browser writes a request
// out on the platform channel and waits, and the answer in the real product is not a
// frame but a manager call in the client's own process. Asking the service for
// IAppletManagerV3 and calling LaunchApplet on it therefore does what the embedder
// does, rather than imitating what the browser asks for. See wxshim.AppletManagerNote
// for the four-argument signature and the manager+0x10 gate that decides the outcome.
//
// parent-read is the only mode that does not need the shim: it is our own implementation of the half
// the shipped embedder provides. The browser writes its first frame out on the channel and nothing in
// the shim ever reads that channel inside our host process, which is what parent-read exists to fix;
// see wxshim.ParentReaderNote.
//
// -reply and -echo make it a peer rather than a listener. A channel's opening exchange needs an answer,
// and without one the browser leaves its pending read on a request nobody acknowledges for the rest of
// its life. Replaying a captured frame is enough to prove the writer works, but not enough to finish
// the handshake: the frame carries duplicated handle values, which are only meaningful in the process
// that owns them, so the invitation has to be minted here instead - see wxshim.ParentMintNote.
//
// Every slot call is gated by the shim's own mojo readiness check: each mojo thunk
// loads a dword at shim+0x5ccd78 and aborts when it is below 0x19, and nothing in
// the shim ever writes it. -seed-mojo writes the value a live Weixin.exe carries
// (0x178) first, which is what turns the abort into a reachable argument contract.
//
// The init slots take (this, config, arg3, arg4). Passing fewer arguments leaves
// r8/r9 holding whatever the previous instruction left there, and slot 5 runs
// strlen on arg3, so a stale register decides whether the call survives. arg3 and
// arg4 are therefore explicit flags rather than implied zeros.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	runtimeDir := flag.String("runtime-dir", "", "WMPF runtime directory that contains (or sits beside) wmpf_host_export_x64.dll")
	mode := flag.String("mode", "dump", "dump|status|host|init-browsing|init-applet|init-core|slot-run|launch-standalone|launch-applet|manager-launch|broker-launch|broker-serve|parent-read")
	asJSON := flag.Bool("json", true, "print one JSON object instead of a readable report")
	config := flag.String("config", "", "config string passed to init slots as the second argument")
	arg3 := flag.String("arg3", "", "third argument to init slots (slot 5 runs strlen on it)")
	arg4 := flag.String("arg4", "", "fourth argument to init slots (slot 5 stores it at +0x60)")
	thisObj := flag.String("this", "browsing", "which object to pass as this for launch-standalone: browsing|applet")
	appID := flag.String("app-id", "", "app_id passed to LaunchAppletInternal")
	entryPath := flag.String("entry-path", "", "optional mini-program page path for -mode host")
	login := flag.Bool("login", false, "with -mode host: sign in with PCSDK credentials and mint launch config")
	remote := flag.Bool("remote", false, "pass a live mojo remote to LaunchAppletInternal instead of the local launch path")
	slots := flag.String("slots", "5,6", "comma separated vtable slot indexes for -mode slot-run")
	thenLaunch := flag.Bool("then-launch", false, "after -mode slot-run, call LaunchProcessAndApplet in the same process")
	seedMojo := flag.Bool("seed-mojo", true, "write the shim's mojo state word before any slot call; without it every thunk aborts")
	ownSequence := flag.Bool("own-sequence", false, "force the sequence-ownership predicate at shim+0x386740 to answer true; LaunchAppletStandalone never returns without it from a thread this process created itself")
	pipeName := flag.String("pipe", "", "pipe name for -mode parent-read, e.g. \\\\.\\pipe\\mojo.1234.5678.90")
	ownPipe := flag.Bool("own", false, "with -mode parent-read -pipe <name>: create the pipe instead of joining it")
	hostPID := flag.Uint("host-pid", 0, "with -mode parent-read: find the channel the host owns and read its server end instead of opening -pipe by name")
	parentSeconds := flag.Int("seconds", 10, "how long -mode parent-read keeps reading before it reports what it saw")
	replyHex := flag.String("reply", "", "with -mode parent-read: hex of one frame to write back after the first inbound frame")
	echoReply := flag.Bool("echo", false, "with -mode parent-read: answer the first inbound frame with itself")
	productID := flag.Int("product-id", 0, "with -mode broker-launch/broker-serve: product-id in init config JSON (0=default 3000; 1002=PC WeChat non-SDK; 2888=SDK bypass force-encrypt)")
	loginUin := flag.String("login-uin", "", "with -mode broker-launch/broker-serve: send slot 9 bservice_on_login_finish with this uin (e.g. 10001)")
	loginUser := flag.String("login-user", "", "with -mode broker-launch/broker-serve: username for bservice_on_login_finish (default wxid_capx)")
	rootDir := flag.String("root-dir", "", "with -mode broker-launch/broker-serve: isolated wmpf_root_dir path")
	flag.Parse()
	if err := run(*runtimeDir, *mode, *config, *arg3, *arg4, *thisObj, *appID, *entryPath, *login, *remote, *slots, *thenLaunch, *seedMojo, *ownSequence, *asJSON, *pipeName, *ownPipe, *parentSeconds, *replyHex, *echoReply, uint32(*hostPID), *productID, *loginUin, *loginUser, *rootDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
