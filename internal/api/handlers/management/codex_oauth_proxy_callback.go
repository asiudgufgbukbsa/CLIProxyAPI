package management

import (
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

const codexOAuthProxyEnv = "CPA_CODEX_OAUTH_PROXY_URL"

func parseCodexOAuthSOCKS5(raw string) *url.URL {
	if !proxyutil.ValidRequestProxy(raw) {
		return nil
	}
	setting, err := proxyutil.Parse(raw)
	parsed := setting.URL
	if err != nil || parsed == nil || (parsed.Scheme != "socks5" && parsed.Scheme != "socks5h") ||
		parsed.Port() == "" || parsed.ForceQuery || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") {
		return nil
	}
	return parsed
}

func matchesCodexOAuthSOCKS5(configured, submitted string) bool {
	fixed, requested := parseCodexOAuthSOCKS5(configured), parseCodexOAuthSOCKS5(submitted)
	return fixed != nil && requested != nil && strings.EqualFold(fixed.Hostname(), requested.Hostname()) && fixed.Port() == requested.Port()
}

func (h *Handler) PostCodexOAuthProxyCallback(c *gin.Context) {
	var req struct {
		oauthCallbackRequest
		ProxyURL string `json:"proxy_url"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"status": "error", "error": "invalid body"})
		return
	}
	proxyURL := strings.TrimSpace(req.ProxyURL)
	if !matchesCodexOAuthSOCKS5(os.Getenv(codexOAuthProxyEnv), proxyURL) {
		c.JSON(http.StatusBadRequest, gin.H{"status": "error", "error": "SOCKS5 proxy must match the server-configured hostname and port"})
		return
	}
	req.Provider = "codex"
	h.handleOAuthCallbackWithProxy(c, req.oauthCallbackRequest, proxyURL)
}
