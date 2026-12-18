package traffic

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const maxTrafficRead = 8192

// ReadPage describes a byte range of the saved raw HTTP message. Complete only
// describes this stored message; CaptureTruncated warns about missing source data.
type ReadPage struct {
	Part             string `json:"part"`
	Offset           int64  `json:"offset"`
	Bytes            int    `json:"bytes"`
	Total            int64  `json:"total"`
	NextOffset       int64  `json:"next_offset"`
	Complete         bool   `json:"complete"`
	CaptureTruncated bool   `json:"capture_truncated"`
	Encoding         string `json:"encoding"`
	Content          string `json:"content"`
}

// ReadRange reads headers and body without loading a whole external blob. The
// next offset follows the bytes actually returned, including UTF-8 boundaries.
func (t *Traffic) ReadRange(id, part string, offset, length int64) (ReadPage, error) {
	page := ReadPage{Part: part, Encoding: "utf-8"}
	if part != "request" && part != "response" {
		return page, fmt.Errorf("part 必须为 request 或 response")
	}
	if offset < 0 || length < utf8.UTFMax || length > maxTrafficRead {
		return page, fmt.Errorf("offset 必须非负，length 必须在 %d..%d 字节之间", utf8.UTFMax, maxTrafficRead)
	}
	column := "req"
	if part == "response" {
		column = "resp"
	}
	var head string
	var body []byte
	var blob sql.NullString
	var expected int64
	var truncated bool
	err := t.db.QueryRow(`SELECT b.`+column+`_head,b.`+column+`_body,b.`+column+`_blob,e.`+column+`_len,e.body_truncated
FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.id=?`, id).
		Scan(&head, &body, &blob, &expected, &truncated)
	var reader io.Reader
	if errors.Is(err, sql.ErrNoRows) {
		request, response, getErr := t.Get(id)
		if getErr != nil {
			return page, getErr
		}
		raw := response
		if part == "request" {
			raw = request
		}
		if err = t.db.QueryRow(`SELECT body_truncated FROM exchanges WHERE id=?`, id).Scan(&truncated); err != nil {
			return page, err
		}
		reader, page.Total = strings.NewReader(raw), int64(len(raw))
	} else if err != nil {
		return page, err
	} else {
		var bodyReader io.Reader = bytes.NewReader(body)
		saved := int64(len(body))
		if blob.Valid && blob.String != "" {
			file, size, err := t.Blob(blob.String)
			if err != nil {
				return page, fmt.Errorf("读取已保存正文失败: %w", err)
			}
			defer file.Close()
			bodyReader, saved = file, size
		}
		truncated = truncated || saved < expected
		if part == "response" && saved > 0 && saved <= maxDecompressedTrafficBytes && parseContentEncoding(head) != "" {
			if rawBody, rerr := io.ReadAll(io.LimitReader(bodyReader, maxDecompressedTrafficBytes+1)); rerr == nil && int64(len(rawBody)) <= maxDecompressedTrafficBytes {
				if decoded, _, ok := decompressHTTPBody(head, rawBody, maxDecompressedTrafficBytes); ok {
					bodyReader = bytes.NewReader(decoded)
					saved = int64(len(decoded))
				} else {
					bodyReader = bytes.NewReader(rawBody)
				}
			} else if rerr == nil {
				// Restore unread content if size check exceeded cap.
				bodyReader = bytes.NewReader(rawBody)
			}
		}
		prefix := head + "\n"
		reader = io.MultiReader(strings.NewReader(prefix), bodyReader)
		page.Total = int64(len(prefix)) + saved
	}
	page.CaptureTruncated = truncated
	page.Offset = min(offset, page.Total)
	if _, err := io.CopyN(io.Discard, reader, page.Offset); err != nil {
		return page, err
	}
	data, err := io.ReadAll(io.LimitReader(reader, length+utf8.UTFMax-1))
	if err != nil {
		return page, err
	}
	data = []byte(truncateUTF8(data, int(length)))
	page.Bytes = len(data)
	page.NextOffset = page.Offset + int64(page.Bytes)
	page.Complete = page.NextOffset >= page.Total
	if !utf8.Valid(data) || isBinaryBody("", data) {
		page.Encoding = "base64"
		page.Content = base64.StdEncoding.EncodeToString(data)
	} else {
		page.Content = string(data)
	}
	return page, nil
}

func (t *Traffic) readToolPart(id, part string, offset, length int64) (string, error) {
	page, err := t.ReadRange(id, part, offset, length)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	err = encoder.Encode(page)
	return out.String(), err
}

func (t *Traffic) trafficPreview(id, part string, length int64) (string, error) {
	page, err := t.ReadRange(id, part, 0, length)
	if err != nil {
		return "", err
	}
	text := page.Content
	if page.Encoding == "base64" {
		text = "[base64]\n" + text
	}
	if !page.Complete {
		text += fmt.Sprintf("\n[预览未完：本次 %d / 已保存 %d 字节；继续 traffic_get(id=%q,part=%q,offset=%d,length=8192)，读取 next_offset 直到 complete=true。不要到平台文件目录寻找正文。]", page.Bytes, page.Total, id, part, page.NextOffset)
	}
	if page.CaptureTruncated {
		text += "\n[原始内容未被完整采集或保存，分段读取只能覆盖已保存部分，不得声称原始响应完整。]"
	}
	return text, nil
}
