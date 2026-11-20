package llm

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
)

const MaxNativeImageContextBytes = 20 << 20
const MaxNativeImageContextCount = 16

// CloneVisionImages snapshots bytes so caller or provider mutation cannot
// rewrite a saved user attachment or another request's conversation seed.
func CloneVisionImages(images []VisionImage) []VisionImage {
	if len(images) == 0 {
		return nil
	}
	out := make([]VisionImage, len(images))
	for i, image := range images {
		out[i] = VisionImage{MIME: image.MIME, Data: append([]byte(nil), image.Data...)}
	}
	return out
}
func ValidateChatImages(messages []ChatMessage) error {
	count, total := 0, 0
	for _, message := range messages {
		if len(message.Images) > 0 && message.Role != "user" {
			return errors.New("native images may be attached only to an explicit user message")
		}
		if len(message.Images) > 4 {
			return errors.New("each user message permits at most four selected images")
		}
		for _, picture := range message.Images {
			count++
			total += len(picture.Data)
			if count > MaxNativeImageContextCount || total > MaxNativeImageContextBytes {
				return errors.New("native image context exceeds 16 images or 20MiB; start a new conversation or remove attachments")
			}
			inspection, err := InspectVisionImage(picture.Data)
			if err != nil {
				return err
			}
			if picture.MIME != inspection.MIME {
				return errors.New("native image MIME does not match validated bytes")
			}
		}
	}
	return nil
}
func nativeImageDataURL(image VisionImage) string {
	return "data:" + image.MIME + ";base64," + base64.StdEncoding.EncodeToString(image.Data)
}

// NativeImageContextChars is a conservative tile-based visual-context gauge,
// not the provider's exact token count. Encoded binary is never UTF-8 trimmed.
func NativeImageContextChars(picture VisionImage) int {
	config, _, err := image.DecodeConfig(bytes.NewReader(picture.Data))
	if err != nil {
		return len(picture.Data)
	}
	tiles := (int64(config.Width) + 511) / 512 * ((int64(config.Height) + 511) / 512)
	if tiles > 1000000 {
		return 1000000
	}
	return int((85 + 170*tiles) * 4)
}
