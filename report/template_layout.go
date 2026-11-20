package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"lansu/research"
	"regexp"
	"strings"
	"sync"
)

type reportLayout struct {
	parts   map[string][]byte
	styles  map[string]string
	section string
}

var loadReportLayout = sync.OnceValues(func() (*reportLayout, error) {
	raw, err := research.ReportTemplateBytes()
	if err != nil {
		return nil, err
	}
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	layout := &reportLayout{parts: map[string][]byte{}, styles: map[string]string{}}
	allowed := map[string]bool{"word/styles.xml": true, "word/theme/theme1.xml": true, "word/fontTable.xml": true, "word/numbering.xml": true}
	var document []byte
	for _, file := range archive.File {
		if !allowed[file.Name] && file.Name != "word/document.xml" {
			continue
		}
		stream, err := file.Open()
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(stream, 4<<20))
		stream.Close()
		if err != nil {
			return nil, err
		}
		if file.Name == "word/document.xml" {
			document = body
		} else {
			layout.parts[file.Name] = body
		}
	}
	var styles struct {
		Items []struct {
			ID   string `xml:"styleId,attr"`
			Name struct {
				Value string `xml:"val,attr"`
			} `xml:"name"`
		} `xml:"style"`
	}
	if err = xml.Unmarshal(layout.parts["word/styles.xml"], &styles); err != nil {
		return nil, err
	}
	for _, style := range styles.Items {
		layout.styles[strings.ToLower(strings.ReplaceAll(style.Name.Value, " ", ""))] = style.ID
	}
	for _, name := range []string{"normal", "heading2", "heading3"} {
		if layout.styles[name] == "" {
			return nil, errors.New("upstream report template lacks required style")
		}
	}
	section := regexp.MustCompile(`(?s)<w:sectPr(?:\s[^>]*)?>.*?</w:sectPr>`).Find(document)
	if len(section) == 0 {
		return nil, errors.New("upstream report template lacks page setup")
	}
	layout.section = string(section)
	return layout, nil
})
