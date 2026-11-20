// xbai-mcp-auth manages MCP public-client OAuth without printing credentials.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
	"xbai/config"
	"xbai/mcp"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return fmt.Errorf("usage: xbai-mcp-auth start|finish|status|logout --config PATH --server NAME")
	}
	action := os.Args[1]
	fs := flag.NewFlagSet("mcp-auth", flag.ContinueOnError)
	path := fs.String("config", "", "trusted configuration")
	name := fs.String("server", "", "configured MCP server name")
	if e := fs.Parse(os.Args[2:]); e != nil {
		return e
	}
	c, e := config.Load(config.Options{ConfigPath: *path})
	if e != nil {
		return e
	}
	var server *config.MCPServerConfig
	for i := range c.MCP.Servers {
		if c.MCP.Servers[i].Name == *name {
			server = &c.MCP.Servers[i]
			break
		}
	}
	if server == nil || server.OAuth == nil || server.OAuth.TokenFile == "" {
		return fmt.Errorf("server must configure oauth and a private token_file")
	}
	o := server.OAuth
	pending := o.TokenFile + ".pending"
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	switch action {
	case "start":
		flow, err := mcp.BeginOAuth(ctx, mcp.OAuthConfig{Resource: server.URL, ClientID: o.ClientID, RedirectURL: o.RedirectURL, Issuer: o.Issuer, MetadataURL: o.MetadataURL, Scopes: o.Scopes}, nil)
		if err != nil {
			return err
		}
		if err = mcp.SaveOAuthFile(pending, flow); err != nil {
			return err
		}
		fmt.Println("Open this URL to sign in, then use finish and paste the complete callback URL:")
		fmt.Println(flow.AuthorizationURL)
	case "finish":
		var flow mcp.OAuthFlow
		if e = mcp.LoadOAuthFile(pending, &flow); e != nil {
			return e
		}
		if flow.Config.Resource != server.URL || flow.Config.ClientID != o.ClientID || flow.Config.RedirectURL != o.RedirectURL {
			return fmt.Errorf("pending login configuration changed")
		}
		fmt.Fprintln(os.Stderr, "Paste the complete callback URL:")
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Buffer(make([]byte, 4096), 64<<10)
		if !scanner.Scan() {
			return fmt.Errorf("callback URL missing")
		}
		token, err := mcp.FinishOAuth(ctx, flow, strings.TrimSpace(scanner.Text()), nil)
		if err != nil {
			return err
		}
		if err = mcp.SaveOAuthFile(o.TokenFile, token); err != nil {
			return err
		}
		if err = os.Remove(pending); err != nil {
			return err
		}
		fmt.Println("MCP OAuth login saved.")
	case "status":
		var token mcp.OAuthToken
		if e = mcp.LoadOAuthFile(o.TokenFile, &token); e != nil {
			return e
		}
		fmt.Printf("resource_matches=%t client_matches=%t expired=%t refresh_available=%t\n", token.Resource == server.URL, token.ClientID == o.ClientID, time.Now().After(token.Expiry), token.RefreshToken != "")
	case "logout":
		for _, p := range []string{o.TokenFile, pending} {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		fmt.Println("MCP OAuth state removed.")
	default:
		return fmt.Errorf("unknown auth action")
	}
	return nil
}
