package contract

import (
	"encoding/xml"
	"errors"
	"strings"
)

const (
	wsdlNS   = "http://schemas.xmlsoap.org/wsdl/"
	soap11   = "http://schemas.xmlsoap.org/wsdl/soap/"
	soap12   = "http://schemas.xmlsoap.org/wsdl/soap12/"
	wsdlHTTP = "http://schemas.xmlsoap.org/wsdl/http/"
	xsdNS    = "http://www.w3.org/2001/XMLSchema"
)

type wsdlDocument struct {
	XMLName xml.Name
	Types   []struct {
		Elements []wsdlElement `xml:"element"`
		Complex  []struct {
			Name   string        `xml:"name,attr"`
			Fields []wsdlElement `xml:"sequence>element"`
		} `xml:"complexType"`
	} `xml:"types>schema"`
	Messages []struct {
		Name  string `xml:"name,attr"`
		Parts []struct {
			Name    string `xml:"name,attr"`
			Type    string `xml:"type,attr"`
			Element string `xml:"element,attr"`
		} `xml:"part"`
	} `xml:"message"`
	PortTypes []struct {
		Name       string `xml:"name,attr"`
		Operations []struct {
			Name  string `xml:"name,attr"`
			Input struct {
				Message string `xml:"message,attr"`
			} `xml:"input"`
		} `xml:"operation"`
	} `xml:"portType"`
	Bindings []struct {
		Name       string        `xml:"name,attr"`
		Type       string        `xml:"type,attr"`
		Binding    wsdlExtension `xml:"binding"`
		Operations []struct {
			Name      string        `xml:"name,attr"`
			Operation wsdlExtension `xml:"operation"`
		} `xml:"operation"`
	} `xml:"binding"`
	Services []struct {
		Ports []struct {
			Binding string        `xml:"binding,attr"`
			Address wsdlExtension `xml:"address"`
		} `xml:"port"`
	} `xml:"service"`
}

type wsdlExtension struct {
	XMLName  xml.Name
	Verb     string `xml:"verb,attr"`
	Location string `xml:"location,attr"`
}

type wsdlElement struct {
	XMLName xml.Name
	Name    string        `xml:"name,attr"`
	Type    string        `xml:"type,attr"`
	Min     string        `xml:"minOccurs,attr"`
	Max     string        `xml:"maxOccurs,attr"`
	Fields  []wsdlElement `xml:"complexType>sequence>element"`
}

func localName(name string) string {
	_, local, hasPrefix := strings.Cut(name, ":")
	if hasPrefix {
		return local
	}
	return name
}

func parseWSDL(input []byte) ([]Endpoint, error) {
	var doc wsdlDocument
	if xml.Unmarshal(input, &doc) != nil || doc.XMLName != (xml.Name{Space: wsdlNS, Local: "definitions"}) {
		return nil, errors.New("expected WSDL 1.1 definitions")
	}
	elements := map[string]wsdlElement{}
	complexTypes := map[string][]wsdlElement{}
	for _, schema := range doc.Types {
		for _, elem := range schema.Elements {
			if elem.XMLName.Space == xsdNS {
				elements[elem.Name] = elem
			}
		}
		for _, t := range schema.Complex {
			complexTypes[t.Name] = t.Fields
		}
	}
	messages := map[string][]Parameter{}
	for _, message := range doc.Messages {
		var params []Parameter
		for _, part := range message.Parts {
			node := elements[localName(part.Element)]
			fields := node.Fields
			if len(fields) == 0 {
				fields = complexTypes[localName(wsdlType(part.Type, node.Type))]
			}
			if len(fields) != 0 {
				for _, field := range fields {
					if field.Name != "" {
						t := wsdlType(field.Type, "unknown")
						if field.Max != "" && field.Max != "1" && field.Max != "0" {
							t = "array<" + t + ">"
						}
						params = append(params, Parameter{field.Name, "body", t, field.Min != "0"})
					}
				}
			} else if part.Name != "" {
				t := wsdlType(part.Type, wsdlType(node.Type, wsdlType(part.Element, "unknown")))
				params = append(params, Parameter{part.Name, "body", t, true})
			}
		}
		messages[message.Name] = params
	}
	operations := map[string]map[string]string{}
	for _, port := range doc.PortTypes {
		operations[port.Name] = map[string]string{}
		for _, op := range port.Operations {
			operations[port.Name][op.Name] = localName(op.Input.Message)
		}
	}
	ports := map[string][]wsdlExtension{}
	for _, service := range doc.Services {
		for _, port := range service.Ports {
			if port.Address.Location != "" {
				key := localName(port.Binding)
				ports[key] = append(ports[key], port.Address)
			}
		}
	}
	var endpoints []Endpoint
	for _, binding := range doc.Bindings {
		ns := binding.Binding.XMLName.Space
		for _, address := range ports[binding.Name] {
			if ns != address.XMLName.Space {
				continue
			}
			base, path, params := splitLocation(address.Location)
			if path == "" {
				continue
			}
			for _, op := range binding.Operations {
				parameters := messages[operations[localName(binding.Type)][op.Name]]
				switch ns {
				case soap11, soap12:
					content := "text/xml"
					if ns == soap12 {
						content = "application/soap+xml"
					}
					endpoints = append(endpoints, Endpoint{
						Base: base, Path: path, Method: "POST", Parameters: params, ContentTypes: []string{content},
						Operations: []Operation{{Name: op.Name, Kind: "soap", Parameters: parameters}},
					})
				case wsdlHTTP:
					method := strings.ToUpper(binding.Binding.Verb)
					opPath := path
					if op.Operation.Location != "" {
						opPath = strings.TrimSuffix(path, "/") + "/" + strings.TrimPrefix(op.Operation.Location, "/")
					}
					p := append([]Parameter(nil), params...)
					for _, param := range parameters {
						if method == "GET" {
							param.Location = "query"
						}
						p = append(p, param)
					}
					endpoints = append(endpoints, Endpoint{Base: base, Path: opPath, Method: method, Parameters: p})
				}
				if len(endpoints) > maxEndpoints {
					return nil, errTooManyEndpoints
				}
			}
		}
	}
	return endpoints, nil
}

func wsdlType(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return localName(value)
}
