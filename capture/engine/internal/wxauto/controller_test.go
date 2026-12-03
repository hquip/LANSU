package wxauto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"strings"
	"testing"
	"time"
)

func TestBoundQAStepFixture(t *testing.T) {
	var pngBytes bytes.Buffer
	if err := png.Encode(&pngBytes, image.NewRGBA(image.Rect(0, 0, 80, 120))); err != nil {
		t.Fatal(err)
	}
	clicks := 0
	c := NewController(func(method string, params any, _ time.Duration) (json.RawMessage, error) {
		switch method {
		case "Runtime.evaluate":
			p := params.(map[string]any)
			if p["userGesture"] != false || !strings.HasSuffix(p["expression"].(string), "(true)") {
				t.Fatal("observation must be non-mutating")
			}
			return runtimeResponse(Snapshot{Route: fmt.Sprint(clicks), Viewport: Viewport{Width: 40, Height: 60}, Elements: []Element{{ID: "qa-1", X: 5, Y: 5, Width: 10, Height: 10}}}), nil
		case "Page.captureScreenshot":
			return json.RawMessage(fmt.Sprintf(`{"result":{"data":%q}}`, base64.StdEncoding.EncodeToString(pngBytes.Bytes()))), nil
		case "Input.dispatchMouseEvent":
			p := params.(map[string]any)
			if p["x"] != float64(10) || p["y"] != float64(10) {
				t.Fatalf("wrong click coordinates: %v", p)
			}
			if p["type"] == "mouseReleased" {
				clicks++
			}
			return json.RawMessage(`{"result":{}}`), nil
		default:
			t.Fatalf("unexpected method %s", method)
			return nil, nil
		}
	})
	before, err := c.RunQAStep("snapshot", QAInput{})
	if err != nil || before["width"] != 80 || before["height"] != 120 {
		t.Fatalf("snapshot = %v, error = %v", before, err)
	}
	x, y := 20, 20
	if _, err := c.RunQAStep("tap", QAInput{X: &x, Y: &y, Width: 79, Height: 120}); err == nil || clicks != 0 {
		t.Fatal("stale screenshot size reached input")
	}
	input := QAInput{ElementID: "qa-1", Observation: before["observation"].(string)}
	result, err := c.RunQAStep("click", input)
	if err != nil || clicks != 1 || result["before"].(*Snapshot).Route != "0" ||
		result["snapshot"].(*Snapshot).Route != "1" || result["screenshot_base64"] == "" {
		t.Fatalf("post-click result = %v, error = %v", result, err)
	}
	if _, err := c.RunQAStep("click", input); err == nil || clicks != 1 {
		t.Fatal("stale element snapshot reached input")
	}
}

func runtimeResponse(value any) json.RawMessage {
	data, _ := json.Marshal(value)
	return json.RawMessage(fmt.Sprintf(`{"id":1,"result":{"result":{"type":"object","value":%s}}}`, data))
}

func TestControllerSnapshotAndRiskClassification(t *testing.T) {
	controller := NewController(func(method string, params any, timeout time.Duration) (json.RawMessage, error) {
		if method != "Runtime.evaluate" {
			t.Fatalf("method = %s", method)
		}
		return runtimeResponse(map[string]any{
			"route": "pages/index", "url": "https://mini.test/", "title": "Demo",
			"viewport": map[string]any{"width": 375, "height": 667},
			"elements": []map[string]any{{"id": "wx-1", "tag": "button", "text": "立即支付", "width": 80, "height": 30}},
		}), nil
	})
	snapshot, err := controller.Snapshot(false)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Route != "pages/index" || len(snapshot.Elements) != 1 {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	if snapshot.Elements[0].Risk != "支付" {
		t.Fatalf("risk = %q", snapshot.Elements[0].Risk)
	}
}

func TestControllerClickDispatchesMouseEvents(t *testing.T) {
	methods := []string{}
	controller := NewController(func(method string, params any, timeout time.Duration) (json.RawMessage, error) {
		methods = append(methods, method)
		if method == "Runtime.evaluate" {
			return runtimeResponse(map[string]any{"found": true, "tag": "button", "text": "查询", "rect": map[string]any{"x": 10, "y": 20, "width": 100, "height": 40}}), nil
		}
		data, _ := json.Marshal(map[string]any{"id": len(methods), "result": map[string]any{}})
		return data, nil
	})
	result, err := controller.Click(Locator{ElementID: "wx-2"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Found || result.Text != "查询" {
		t.Fatalf("result = %+v", result)
	}
	want := []string{"Runtime.evaluate", "Input.dispatchMouseEvent", "Input.dispatchMouseEvent"}
	if fmt.Sprint(methods) != fmt.Sprint(want) {
		t.Fatalf("methods = %v", methods)
	}
}

func TestControllerScreenshot(t *testing.T) {
	controller := NewController(func(method string, params any, timeout time.Duration) (json.RawMessage, error) {
		return json.RawMessage(`{"id":1,"result":{"data":"iVBORw0KGgo="}}`), nil
	})
	image, err := controller.Screenshot()
	if err != nil {
		t.Fatal(err)
	}
	if image != "iVBORw0KGgo=" {
		t.Fatalf("image = %q", image)
	}
}

func TestAllowedRiskDefaults(t *testing.T) {
	snapshot := &Snapshot{Route: "pages/order", Elements: []Element{
		{ID: "pay", Tag: "button", Text: "立即支付", Risk: "支付"},
		{ID: "query", Tag: "button", Text: "查询订单"},
	}}
	visited := map[string]bool{}
	element, _, _ := chooseCandidate(snapshot, normalizeAutoConfig(AutoConfig{}), visited, 0)
	if element == nil || element.ID != "query" {
		t.Fatalf("candidate = %+v", element)
	}
}
