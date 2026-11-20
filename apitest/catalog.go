package apitest

import (
	_ "embed"
	"encoding/json"
	"xbai/mcp"
)

//go:embed catalog.json
var catalogBytes []byte

func Catalog() ([]mcp.Tool, error) {
	var tools []mcp.Tool
	err := json.Unmarshal(catalogBytes, &tools)
	return tools, err
}
