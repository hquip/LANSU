package capture

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func TestDeviceScreenshotIsPassedAsNativeVisionImage(t *testing.T) {
	picture := image.NewRGBA(image.Rect(0, 0, 2, 2))
	picture.Set(0, 0, color.RGBA{R: 255, A: 255})
	var data bytes.Buffer
	png.Encode(&data, picture)
	value := map[string]any{"content": []any{map[string]any{"type": "image", "mimeType": "image/png", "data": base64.StdEncoding.EncodeToString(data.Bytes())}, map[string]any{"type": "text", "text": "coordinate_space=points"}}}
	result, err := capturedToolResult(value)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Messages) != 1 || len(result.Messages[0].Images) != 1 || !bytes.Equal(result.Messages[0].Images[0].Data, data.Bytes()) {
		t.Fatal("screenshot pixels were not attached to model request")
	}
}
