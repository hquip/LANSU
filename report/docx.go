package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"regexp"
	"strings"
)

func wordEscape(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

var markdownImage = regexp.MustCompile(`!\[([^\]]*)\]\(([^)]+)\)`)
var markdownHeading = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*#*\s*$`)

func markdownFence(line string) string {
	trim := strings.TrimSpace(line)
	if len(trim) < 3 || (trim[0] != 96 && trim[0] != '~') {
		return ""
	}
	n := 0
	for n < len(trim) && trim[n] == trim[0] {
		n++
	}
	if n < 3 {
		return ""
	}
	return trim[:n]
}
func closesMarkdownFence(line, marker string) bool {
	trim := strings.TrimSpace(line)
	candidate := markdownFence(trim)
	return candidate != "" && candidate[0] == marker[0] && len(candidate) >= len(marker) && strings.TrimSpace(trim[len(candidate):]) == ""
}

type WordImageLoader func(string) ([]byte, error)

// WriteDOCX uses the actual pinned upstream template styles and page setup.
// Only layout parts are copied; custom XML, old metadata, thumbnails and body
// text are deliberately excluded from the generated artifact.
func WriteDOCX(output io.Writer, title, markdown string, load WordImageLoader) error {
	if len(markdown) > 2<<20 || len(title) > 32768 {
		return fmt.Errorf("report exceeds DOCX budget")
	}
	layout, err := loadReportLayout()
	if err != nil {
		return err
	}
	archive := zip.NewWriter(output)
	write := func(name string, raw []byte) error {
		part, err := archive.Create(name)
		if err != nil {
			return err
		}
		_, err = part.Write(raw)
		return err
	}
	var body, relationships strings.Builder
	normal := layout.styles["normal"]
	heading2 := layout.styles["heading2"]
	heading3 := layout.styles["heading3"]
	run := func(text string, code, bold bool) {
		body.WriteString(`<w:r><w:rPr><w:color w:val="000000"/>`)
		if code {
			body.WriteString(`<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="微软雅黑"/><w:sz w:val="21"/>`)
		}
		if bold {
			body.WriteString(`<w:b/>`)
		}
		body.WriteString(`</w:rPr><w:t xml:space="preserve">` + wordEscape(text) + `</w:t></w:r>`)
	}
	paragraph := func(style, text string, code bool) {
		body.WriteString(`<w:p><w:pPr><w:pStyle w:val="` + wordEscape(style) + `"/></w:pPr>`)
		if code {
			for i, line := range strings.Split(text, "\n") {
				if i > 0 {
					body.WriteString("<w:r><w:br/></w:r>")
				}
				run(line, true, false)
			}
		} else {
			for i, part := range strings.Split(text, "**") {
				run(part, false, i%2 == 1)
			}
		}
		body.WriteString("</w:p>")
	}
	if !strings.Contains(markdown, "## 漏洞名称") && !strings.Contains(markdown, "## 漏洞报告标题") {
		paragraph(heading2, title, false)
	}
	images, imageBytes := 0, 0
	imageTypes := map[string]bool{}
	addImage := func(path, caption string) error {
		if load == nil {
			return fmt.Errorf("image loader unavailable")
		}
		raw, err := load(strings.Trim(path, "<>"))
		if err != nil {
			return err
		}
		if len(raw) > 10<<20 {
			return fmt.Errorf("image exceeds 10 MiB")
		}
		imageBytes += len(raw)
		if imageBytes > 32<<20 {
			return fmt.Errorf("total images exceed 32 MiB")
		}
		size, format, err := image.DecodeConfig(bytes.NewReader(raw))
		if err != nil || (format != "png" && format != "jpeg") || size.Width <= 0 || size.Height <= 0 {
			return fmt.Errorf("unsupported report image")
		}
		images++
		if images > 30 {
			return fmt.Errorf("too many report images")
		}
		extension := "png"
		if format == "jpeg" {
			extension = "jpg"
		}
		imageTypes[extension] = true
		name := fmt.Sprintf("media/image%d.%s", images, extension)
		if err = write("word/"+name, raw); err != nil {
			return err
		}
		relationship := fmt.Sprintf("rImage%d", images)
		relationships.WriteString(fmt.Sprintf(`<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="%s"/>`, relationship, name))
		width := int64(5486400)
		height := width * int64(size.Height) / int64(size.Width)
		if height > 8000000 {
			height = 8000000
			width = height * int64(size.Width) / int64(size.Height)
		}
		body.WriteString(fmt.Sprintf(`<w:p><w:pPr><w:keepNext/></w:pPr><w:r><w:drawing><wp:inline><wp:extent cx="%d" cy="%d"/><wp:docPr id="%d" name="Evidence %d"/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="%d" name="Evidence"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="%s"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="%d" cy="%d"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>`, width, height, images, images, images, relationship, width, height))
		if caption != "" {
			paragraph(normal, caption, false)
		}
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		fence := markdownFence(line)
		if fence != "" {
			start := i + 1
			for i = start; i < len(lines) && !closesMarkdownFence(lines[i], fence); i++ {
			}
			if i >= len(lines) {
				return fmt.Errorf("unclosed fenced request block")
			}
			paragraph(normal, strings.Join(lines[start:i], "\n"), true)
			continue
		}
		style := normal
		if match := markdownHeading.FindStringSubmatch(line); match != nil {
			style = heading2
			if len(match[1]) >= 3 {
				style = heading3
			}
			line = match[2]
		}
		if (strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "* ")) && layout.styles["listbullet"] != "" {
			style = layout.styles["listbullet"]
			line = line[2:]
		}
		matches := markdownImage.FindAllStringSubmatchIndex(line, -1)
		if len(matches) == 0 {
			paragraph(style, line, false)
			continue
		}
		cursor := 0
		for _, match := range matches {
			if text := strings.TrimSpace(line[cursor:match[0]]); text != "" {
				paragraph(style, text, false)
			}
			if err = addImage(line[match[4]:match[5]], line[match[2]:match[3]]); err != nil {
				return err
			}
			cursor = match[1]
		}
		if tail := strings.TrimSpace(line[cursor:]); tail != "" {
			paragraph(style, tail, false)
		}
	}
	document := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body>` + body.String() + layout.section + `</w:body></w:document>`
	types := `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>`
	for ext := range imageTypes {
		mime := "image/png"
		if ext == "jpg" {
			mime = "image/jpeg"
		}
		types += fmt.Sprintf(`<Default Extension="%s" ContentType="%s"/>`, ext, mime)
	}
	for _, part := range []struct{ path, suffix, contentType string }{{"word/styles.xml", "styles", "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"}, {"word/fontTable.xml", "fontTable", "application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml"}, {"word/numbering.xml", "numbering", "application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"}, {"word/theme/theme1.xml", "theme", "application/vnd.openxmlformats-officedocument.theme+xml"}} {
		raw, ok := layout.parts[part.path]
		if !ok {
			continue
		}
		if err = write(part.path, raw); err != nil {
			return err
		}
		types += fmt.Sprintf(`<Override PartName="/%s" ContentType="%s"/>`, part.path, part.contentType)
		relationships.WriteString(fmt.Sprintf(`<Relationship Id="rLayout%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/%s" Target="%s"/>`, part.suffix, part.suffix, strings.TrimPrefix(part.path, "word/")))
	}
	types += "</Types>"
	for name, text := range map[string]string{"[Content_Types].xml": types, "_rels/.rels": `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rDoc" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`, "word/document.xml": document, "word/_rels/document.xml.rels": `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` + relationships.String() + "</Relationships>"} {
		if err = write(name, []byte(text)); err != nil {
			return err
		}
	}
	return archive.Close()
}
