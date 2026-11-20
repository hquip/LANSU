package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"image"
	"image/png"
	"io"
	"strings"
	"testing"
)

func TestDOCXTextImagesAndXML(t *testing.T) {
	var picture bytes.Buffer
	png.Encode(&picture, image.NewRGBA(image.Rect(0, 0, 8, 4)))
	var output bytes.Buffer
	err := WriteDOCX(&output, "中文报告 <证据>", "# 概要\nA & B\n![实际截图](proof.png)", func(path string) ([]byte, error) {
		if path != "proof.png" {
			return nil, errors.New("wrong path")
		}
		return picture.Bytes(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(output.Bytes()), int64(output.Len()))
	if err != nil {
		t.Fatal(err)
	}
	document, rels := "", ""
	images := 0
	for _, entry := range reader.File {
		file, _ := entry.Open()
		body, _ := io.ReadAll(file)
		file.Close()
		if strings.HasSuffix(entry.Name, ".xml") || strings.HasSuffix(entry.Name, ".rels") {
			decoder := xml.NewDecoder(bytes.NewReader(body))
			for {
				_, e := decoder.Token()
				if e == io.EOF {
					break
				}
				if e != nil {
					t.Fatalf("%s: %v", entry.Name, e)
				}
			}
		}
		if entry.Name == "word/document.xml" {
			document = string(body)
		}
		if strings.Contains(entry.Name, "media/") {
			images++
		}
		if entry.Name == "word/_rels/document.xml.rels" {
			rels = string(body)
		}
	}
	if images != 1 || !strings.Contains(document, "中文报告 &lt;证据&gt;") || !strings.Contains(document, "rImage1") || !strings.Contains(rels, "media/image1.png") || strings.Contains(rels, "TargetMode=") {
		t.Fatal("DOCX lost content or created external reference")
	}
}
func TestDOCXRejectsMissingOrUnsupportedImages(t *testing.T) {
	for _, loader := range []WordImageLoader{nil, func(string) ([]byte, error) { return nil, errors.New("missing evidence") }, func(string) ([]byte, error) { return []byte("not a picture"), nil }} {
		var output bytes.Buffer
		if WriteDOCX(&output, "fixture", "![proof](proof.png)", loader) == nil {
			t.Fatal("missing image silently ignored")
		}
	}
}
