package wxshim

// The browsing service carries a "ready" dword at +0x10, and it is the second gate of the
// status query the applet path depends on:
//
//	0x118C30  status query: (rcx = service object, rdx = out struct)
//	0x118C69  cmp qword [svc+0x28],0 / je out      no runtime proxy -> not ready
//	0x118CDB  cmp dword [svc+0x10],1 / je 0x118D5E the ready enum; 1 is the only ready value
//	0x118D4C  mov dword [rdi+4],0x14               the refusal it reports otherwise
//	0x118D5E  cmp byte [svc+0x92],0 / jne 0x118D7A the cached applet-v3 bit
//	0x118D7A  mov byte [svc+0x92],1                set once, only past the ready gate
//
// Across the whole image exactly one instruction ever writes 1 into that field:
//
//	0x1B477B  mov byte ptr [r15+0x10],1            inside 0x1B4710
//
// 0x1B4710 is the service initializer. It takes (rcx = service, rdx = config fbstring) and, in
// order: parses the config block (0x1B47D0), copies/locates the "product-id" key (0x1B4832 loads
// the key bytes from 0x4EEF02, 0x1B4848 passes r8d=0x3e8 as the default), calls the product setter
// (0x1B4851 -> 0x180960, which clamps into [1000,3000]), and only then flips the ready byte at
// 0x1B477B. Its only two callers are 0x1B2C4A and the caretaking wrapper 0x1B8F50, which turns a
// C string into the folly::fbstring the initializer wants.
//
// None of that sits on the task-body path this repository replays, which is why the shipped client
// measures +0x10=0x1 and a host that only calls the task body measures +0x10=0x0. That difference
// is not cosmetic: with the gate shut the status query returns the 0x14 refusal and the applet
// half of the pipeline never starts, silently, with no error to look at.
//
// Calling the wrapper with the reference host's own JSON is what makes the byte honest -- the
// initializer derives it from the config it actually parsed, instead of a host poking memory.
const ServiceReadyNote = "svc+0x10 is the browsing service ready enum and it is the second gate " +
	"of 0x118C30, the status query the applet path depends on. The query checks svc+0x28 (the " +
	"runtime proxy) is non-null, then cmp dword [svc+0x10],1 and jumps to the ready arm at " +
	"0x118D5E only on an exact match; otherwise it reports 0x14 as svc refusal code and stops " +
	"before the applet-v3 byte at svc+0x92 is ever considered. Exactly one instruction in the " +
	"whole image writes that 1: 0x1B477B inside 0x1B4710, the service initializer, and it does so " +
	"after parsing the config, looking up the product-id key at 0x4EEF02 with 1000 as default, " +
	"and pushing the value through the clamping setter at 0x180960. The initializer's only callers " +
	"are 0x1B2C4A and the C-string wrapper 0x1B8F50, and neither is reached by the task body we " +
	"replay -- so the shipped client reads +0x10=1 while a task-body-only host reads +0x10=0, the " +
	"gate stays shut, and the applet half never starts without emitting any error. Calling the " +
	"wrapper with the reference host's JSON is what makes the byte come from the real " +
	"initializer; measured, it takes svc+0x10 from 0x0 to 0x1 and leaves the product gate at 3000."

const (
	// ServiceVTableOffset is the browsing service vtable; both constructors write it
	// (0x1B17DD and 0x1B1DCF are the only two `lea reg,[rip+disp]` sites that resolve here).
	ServiceVTableOffset = 0x4E0010

	// ServiceInitOffset is the initializer that owns the only ready-byte store.
	ServiceInitOffset = 0x1B4710

	// ServiceInitWrapperOffset turns a C string into the fbstring the initializer wants and is
	// the safer entry point: it allocates the fbstring itself instead of trusting a caller-built
	// one.
	ServiceInitWrapperOffset = 0x1B8F50

	// ServiceReadyField is the dword the status query compares against ServiceReadyValue.
	ServiceReadyField = 0x010

	// ServiceReadyValue is the single accepted value of that field.
	ServiceReadyValue = 1

	// ServiceReadyStoreOffset is the one instruction that writes it.
	ServiceReadyStoreOffset = 0x1B477B

	// ServiceReadyCompareOffset is where the status query tests it.
	ServiceReadyCompareOffset = 0x118CDB

	// ServiceReadyRefusalOffset is the branch that publishes the 0x14 refusal instead.
	ServiceReadyRefusalOffset = 0x118D4C

	// ServiceRefusalCode is what the query reports when the gate is shut.
	ServiceRefusalCode = 0x14

	// ServiceStatusQueryOffset is the query itself.
	ServiceStatusQueryOffset = 0x118C30

	// ServiceProxyField is the field the query demands non-null before it even looks at the
	// ready enum.
	ServiceProxyField = 0x028

	// ServiceEnabledByte is set by the query from the remote result, never by the host.
	ServiceEnabledByte = 0x091

	// ServiceV3Byte is the cached applet-v3 bit, only reachable past the ready gate.
	ServiceV3Byte = 0x092

	// ServiceProductKeyOffset is the "product-id" key the initializer looks up.
	ServiceProductKeyOffset = 0x4EEF02

	// ServiceProductDefault is the default it passes when the key is absent.
	ServiceProductDefault = 1000
)
