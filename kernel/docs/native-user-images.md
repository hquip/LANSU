# Explicit native user images for embedded hosts

`embedded.Params.UserImages []embedded.VisionImage` is optional. An empty list preserves existing text-only request formats. The desktop must accept only explicitly selected, hash-verified local image assets; this field accepts immutable PNG/JPEG bytes, not a path, URL, or non-text MCP tool result.

The host snapshots and validates bytes, then passes them through `HostRuntimeOptions` and `xbai.Request` to the newest `user` message. `llm.ChatMessage.Images` is included in the persisted session, defensively cloned during checkpoints/resume and replayed with the original user turn. A new followup image belongs to the new user turn, while earlier images remain in history. Existing text/context compaction can summarize older turns but never UTF-8-trims a binary image; if retained image context cannot fit, execution fails explicitly before a model call.

Wire encoders use native image parts:

- OpenAI Chat: `image_url` with a validated data URL.
- OpenAI Responses: `input_image`.
- Anthropic Messages: base64 `image` source, alongside text/tool content blocks.
- Gemini GenerateContent: `inlineData`.

Streaming and non-streaming paths share these encoders. Images in `assistant`, `system` or `tool` roles, corrupt bytes, wrong MIME, over four images in one user turn, over sixteen images or twenty MiB in the retained image context are rejected. Each image retains the existing five MiB / sixteen million pixel bounds. Context gauges use a conservative visual tile estimate; it is not an exact provider token count or billing figure. Session writes check the actual serialized JSON against the existing thirty-two MiB limit and leave an old record intact on failure.

The mode sends pictures directly to the main configured model. It does not invoke vision preanalysis, automatically route to another model or retry an image rejection as text. A text-only model/proxy that rejects native image parts returns an explicit error. Default desktop preanalysis remains a separate option; no claim is made that arbitrary native CLI protocols or MCP audio/images have become multimodal main-model inputs.

Local protocol regressions cover all four encodings with real HTTP streaming/non-streaming fixtures, unsupported-model failure without fallback, malformed inputs, binary clone/compaction boundaries, session byte bounds, and an actual `embedded.Run` first/followup pair that sends both old and newly selected pixels from one persisted session. Tests use temporary homes, local model fixtures and dummy credentials.
