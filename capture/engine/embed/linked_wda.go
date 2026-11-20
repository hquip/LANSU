package embed

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"lansu/captureengine/internal/mobile"
	"math"
)

func (e *Embedded) ConnectLinkedIOS(binding, endpoint, session string) (any, error) {
	if !e.components.Server.ActiveAllowed() {
		return nil, errors.New("请先开启主动操作")
	}
	normalized, err := mobile.NormalizeWDAEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	e.linked.Lock()
	defer e.linked.Unlock()
	entry := e.linked.entries[binding]
	if entry == nil || entry.vpn == nil || entry.ios == nil {
		return nil, errors.New("请先启动本任务 iOS VPN")
	}
	for owner, other := range e.linked.entries {
		if owner != binding && other.iosEndpoint == normalized {
			return nil, errors.New("此 WDA 已由另一个任务持有")
		}
	}
	value, err := entry.ios.Connect(normalized, session)
	if err != nil {
		return nil, err
	}
	entry.iosEndpoint = normalized
	return value, nil
}
func toolJSON(value any) (any, error) {
	raw, err := json.Marshal(value)
	return map[string]any{"content": []map[string]any{{"type": "text", "text": string(raw)}}}, err
}
func (e *Embedded) callLinkedIOS(binding, name string, args map[string]any) (any, error) {
	e.linked.Lock()
	entry := e.linked.entries[binding]
	var controller *mobile.IOSController
	if entry != nil && entry.vpn != nil {
		controller = entry.ios
	}
	e.linked.Unlock()
	if controller == nil {
		return nil, errors.New("请先配置本任务 iOS VPN 与 WDA")
	}
	if name != "capx_mobile_status" && name != "capx_mobile_snapshot" && name != "capx_mobile_screenshot" && !e.components.Server.ActiveAllowed() {
		return nil, errors.New("请先开启主动操作")
	}
	body, _ := args["body"].(map[string]any)
	if body == nil {
		body = map[string]any{}
	}
	required := []string{}
	switch name {
	case "capx_mobile_tap":
		if _, ok := body["x"]; ok {
			required = []string{"x", "y"}
		}
	case "capx_mobile_swipe":
		required = []string{"x1", "y1", "x2", "y2"}
	}
	for _, key := range required {
		value, ok := body[key].(float64)
		if !ok || value != math.Trunc(value) || value < 0 || value > 1<<31-1 {
			return nil, errors.New("device coordinates must be non-negative integers")
		}
	}
	if value, ok := body["duration_ms"]; ok {
		number, valid := value.(float64)
		if !valid || number != math.Trunc(number) || number < 0 || number > 60000 {
			return nil, errors.New("invalid swipe duration")
		}
	}
	integer := func(key string) int { value, _ := body[key].(float64); return int(value) }
	text := func(key string) string { value, _ := body[key].(string); return value }
	var value any
	var err error
	switch name {
	case "capx_mobile_status":
		value, err = controller.Status()
	case "capx_mobile_snapshot":
		value, err = controller.SnapshotWithInfo()
	case "capx_mobile_screenshot":
		data, size, err := controller.ScreenshotWithSize()
		if err != nil {
			return nil, err
		}
		metadata, _ := json.Marshal(map[string]any{"screen": size, "coordinate_space": "points", "binding_id": binding})
		return map[string]any{"content": []map[string]any{{"type": "text", "text": string(metadata)}, {"type": "image", "mimeType": "image/png", "data": base64.StdEncoding.EncodeToString(data)}}}, nil
	case "capx_mobile_tap":
		_, hasX := body["x"]
		_, hasY := body["y"]
		if hasX != hasY {
			return nil, errors.New("x and y must be supplied together")
		}
		if hasX {
			err = controller.Tap(integer("x"), integer("y"))
		} else {
			raw, _ := json.Marshal(body)
			var locator mobile.Locator
			if err = json.Unmarshal(raw, &locator); err == nil {
				value, err = controller.Click(locator)
			}
		}
	case "capx_mobile_input":
		err = controller.Input(text("value"))
	case "capx_mobile_swipe":
		err = controller.Swipe(integer("x1"), integer("y1"), integer("x2"), integer("y2"), integer("duration_ms"))
	case "capx_mobile_key":
		err = controller.Key(text("keycode"))
	case "capx_mobile_back":
		err = controller.Back()
	case "capx_mobile_home":
		err = controller.Home()
	case "capx_mobile_launch":
		err = controller.LaunchApp(text("package"))
	default:
		return nil, errors.New("unsupported task iOS operation")
	}
	if err != nil {
		return nil, err
	}
	if value == nil {
		value = map[string]any{"ok": true}
	}
	return toolJSON(value)
}
