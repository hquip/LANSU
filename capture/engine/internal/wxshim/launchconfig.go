package wxshim

import "fmt"

// LaunchConfigNote explains what the byte string handed to LaunchApplet actually is,
// because treating it as a JSON document, a C string, or an opaque blob all look
// plausible and all fail differently.
//
// It is a protobuf message with three length-delimited fields:
//
//	field 1  appid                     the applet id, ASCII
//	field 8  launch options JSON       {"require_hwnd_notify":true} in every capture
//	field 27 f27 launch envelope       iv / data / timestamp / authtag
//
// Fields 1 and 8 are local values: an applet id and a fixed options object. Field 27
// is not local. It is minted by the 应用宝 backend for one specific applet and one
// specific host_scene, and the host only forwards it. A host that builds the launch
// config itself can produce fields 1 and 8 honestly and cannot produce field 27 at
// all, so BuildLaunchConfig emits two fields and says so rather than emitting a
// well-formed envelope with invented bytes: the applet either tolerates the missing
// envelope or it does not, and that is measured as a renderer count.
//
// The length is also load-bearing in a way the caller has to know about. The callee
// copies the config into its own fbstring and chooses an inline buffer at or below
// AppletManagerCfgInlineLimit (0x16) bytes, taking the heap path above it. Both are
// correct; the threshold only matters when reasoning about which allocation the callee
// performs inside a call the caller cannot observe.
const LaunchConfigNote = "LaunchApplet 的启动配置是 protobuf，不是 JSON 也不是 C 串：" +
	"field 1 = appid，field 8 = 启动选项 JSON（抓包里恒为 {\"require_hwnd_notify\":true}），" +
	"field 27 = 应用宝服务端签发的 f27 信封（iv/data/timestamp/authtag）。前两个是本地值，" +
	"第三个不是 —— 它由服务端按单个 applet 与 host_scene 签发，宿主只负责转发。" +
	"所以 BuildLaunchConfig 只写 field 1 与 field 8，并明确说明缺 field 27；" +
	"不能为了凑一个「完整」信封而编造签名字节，那会把手里的证据变成假数据。" +
	"长度也有副作用：被调方把配置拷进自己的 fbstring，长度 ≤ 0x16 走内联缓冲，" +
	"超过则走堆分配 —— 两者都正确，只有在推断「被调方在这次调用里做了哪次分配」时才需要区分。"

// LaunchConfigOptions is the field-8 payload used by every capture of a real launch.
// It rides along with the appid and is not something the host chooses freely.
const LaunchConfigOptions = `{"require_hwnd_notify":true}`

// LaunchEnvelopeField is the protobuf field number that carries the server-issued
// launch envelope. It is named here so that a reader who wonders why the builder stops
// after two fields finds the reason at the call site instead of in a commit message.
const LaunchEnvelopeField = 27

// appendVarint appends a protobuf base-128 varint.
func appendVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

// appendBytesField appends a length-delimited protobuf field.
func appendBytesField(dst []byte, field int, payload []byte) []byte {
	dst = appendVarint(dst, uint64(field)<<3|2)
	dst = appendVarint(dst, uint64(len(payload)))
	return append(dst, payload...)
}

// BuildLaunchConfig assembles the argument LaunchApplet expects: appid in field 1 and
// the launch options in field 8. The server-issued envelope (field 27) is deliberately
// absent; see LaunchConfigNote.
func BuildLaunchConfig(appID string, options string) ([]byte, error) {
	if appID == "" {
		return nil, fmt.Errorf("wxshim: launch config needs an app id")
	}
	if options == "" {
		options = LaunchConfigOptions
	}
	out := appendBytesField(nil, 1, []byte(appID))
	out = appendBytesField(out, 8, []byte(options))
	return out, nil
}

// ParseLaunchConfig reads back the fields present in a launch config. It returns the
// appid, the options JSON, and whether an envelope was present, so a caller comparing
// two configs can tell "no envelope" from "an envelope with different bytes" - a
// distinction that is invisible if both are just reported as opaque.
func ParseLaunchConfig(raw []byte) (appID string, options string, hasEnvelope bool, err error) {
	i := 0
	for i < len(raw) {
		key, n, ok := readVarint(raw[i:])
		if !ok {
			return "", "", false, fmt.Errorf("wxshim: launch config truncated at field key")
		}
		i += n
		field := int(key >> 3)
		wire := key & 7
		switch wire {
		case 2:
			size, n2, ok := readVarint(raw[i:])
			if !ok {
				return "", "", false, fmt.Errorf("wxshim: launch config truncated at field %d length", field)
			}
			i += n2
			if i+int(size) > len(raw) {
				return "", "", false, fmt.Errorf("wxshim: launch config field %d runs past the buffer", field)
			}
			payload := string(raw[i : i+int(size)])
			i += int(size)
			switch field {
			case 1:
				appID = payload
			case 8:
				options = payload
			case LaunchEnvelopeField:
				hasEnvelope = true
			}
		case 0:
			_, n2, ok := readVarint(raw[i:])
			if !ok {
				return "", "", false, fmt.Errorf("wxshim: launch config truncated at field %d varint", field)
			}
			i += n2
		default:
			return "", "", false, fmt.Errorf("wxshim: launch config field %d has unsupported wire type %d", field, wire)
		}
	}
	return appID, options, hasEnvelope, nil
}

// readVarint decodes one base-128 varint and reports how many bytes it consumed.
func readVarint(b []byte) (uint64, int, bool) {
	var out uint64
	for i := 0; i < len(b) && i < 10; i++ {
		out |= uint64(b[i]&0x7F) << (7 * uint(i))
		if b[i] < 0x80 {
			return out, i + 1, true
		}
	}
	return 0, 0, false
}
