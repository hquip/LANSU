package wxauto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"strings"
	"time"
)

type QAInput struct {
	X           *int   `json:"x"`
	Y           *int   `json:"y"`
	Width       int    `json:"width"`
	Height      int    `json:"height"`
	ElementID   string `json:"element_id"`
	Observation string `json:"observation"`
	Value       string `json:"value"`
}

func (c *Controller) RunQAStep(action string, input QAInput) (map[string]any, error) {
	before, err := c.observe()
	if err != nil {
		return nil, err
	}
	if action == "snapshot" || action == "screenshot" {
		return before.result(), nil
	}
	switch action {
	case "tap":
		if input.X == nil || input.Y == nil || input.Width != before.width || input.Height != before.height ||
			*input.X < 0 || *input.Y < 0 || *input.X >= before.width || *input.Y >= before.height {
			return nil, errors.New("截图尺寸或点击位置已失效，请重新获取截图")
		}
		err = c.clickAt(float64(*input.X)*before.state.Viewport.Width/float64(before.width),
			float64(*input.Y)*before.state.Viewport.Height/float64(before.height))
	case "click":
		if input.Observation == "" || input.Observation != before.token {
			return nil, errors.New("元素快照已变化，请重新观测后选择元素")
		}
		var chosen *Element
		for i := range before.state.Elements {
			elem := &before.state.Elements[i]
			if elem.ID != "" && elem.ID == input.ElementID && !elem.Disabled {
				chosen = elem
				break
			}
		}
		if chosen == nil {
			return nil, errors.New("元素不可操作")
		}
		err = c.clickAt(chosen.X+chosen.Width/2, chosen.Y+chosen.Height/2, before.state.Viewport)
	case "input":
		if input.Value == "" || len([]rune(input.Value)) > 2000 || strings.ContainsAny(input.Value, "\r\n\x00") {
			return nil, errors.New("输入必须是非空单行文本（最多 2000 字符）")
		}
		err = c.qaCommand("Input.insertText", map[string]any{"text": input.Value})
	default:
		return nil, errors.New("不支持的小程序 QA 操作")
	}
	if err != nil {
		return nil, err
	}
	after, err := c.observe()
	if err != nil {
		return map[string]any{"performed": true, "before": before.state, "observation_error": "操作已发送，但未能读取新画面；请重新观测，不要重试点击"}, nil
	}
	out := after.result()
	out["performed"], out["before"] = true, before.state
	return out, nil
}

type observation struct {
	state         *Snapshot
	image         string
	token         string
	width, height int
}

func (c *Controller) observe() (observation, error) {
	var o observation
	state, err := c.snapshot(false, true)
	if err != nil {
		return o, err
	}
	if state.Viewport.Width < 1 || state.Viewport.Height < 1 || len(state.Elements) > 300 {
		return o, errors.New("无效的小程序视口")
	}
	token, err := json.Marshal([]any{state.Route, state.URL, state.Viewport, state.Elements})
	if err != nil || len(token) > 512<<10 {
		return o, errors.New("小程序快照超出限制")
	}
	image, err := c.Screenshot()
	if err != nil {
		return o, err
	}
	if len(image) > 8<<20 {
		return o, errors.New("小程序截图超出限制")
	}
	raw, err := base64.StdEncoding.DecodeString(image)
	if err != nil {
		return o, err
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(raw))
	if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 8192 || cfg.Height > 8192 {
		return o, errors.New("无效的小程序截图")
	}
	return observation{state: state, image: image, token: fmt.Sprintf("%x", sha256.Sum256(token)), width: cfg.Width, height: cfg.Height}, nil
}

func (o observation) result() map[string]any {
	return map[string]any{"snapshot": o.state, "observation": o.token, "width": o.width, "height": o.height, "coordinate_space": "screenshot_pixels", "screenshot_base64": o.image}
}

func (c *Controller) clickAt(x, y float64, viewport ...Viewport) error {
	if len(viewport) > 0 && (x < 0 || y < 0 || x >= viewport[0].Width || y >= viewport[0].Height) {
		return errors.New("元素不在当前视口中")
	}
	for _, kind := range []string{"mousePressed", "mouseReleased"} {
		if err := c.qaCommand("Input.dispatchMouseEvent", map[string]any{"type": kind, "x": x, "y": y, "button": "left", "clickCount": 1}); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) qaCommand(method string, args map[string]any) error {
	raw, err := c.call(method, args, 5*time.Second)
	if err != nil {
		return err
	}
	var result struct {
		Error *cdpError `json:"error"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return err
	}
	if result.Error != nil {
		return result.Error
	}
	return nil
}
