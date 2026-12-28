package zendesk

import (
	"html"
	"strings"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	nethtml "golang.org/x/net/html"
)

// The tags that begin a line of their own.
var blocks = map[string]bool{
	"br": true, "p": true, "div": true, "li": true, "tr": true,
	"h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true,
}

// ArticleText is the words of an article's HTML: no tags, nothing of a script or a style
// sheet, and a new line where a block begins.
//
// For HTML as a help center publishes it, this is what the Python server gives. The two
// read badly formed HTML differently, each as its own parser does. One difference is
// chosen: a script or style tag written as its own end, "<script/>", begins one here, as
// it does in a browser.
func ArticleText(body string) string {
	var (
		text   strings.Builder
		hidden int
	)
	reader := nethtml.NewTokenizer(strings.NewReader(body))
	for {
		kind := reader.Next()
		if kind == nethtml.ErrorToken {
			break
		}
		switch kind {
		case nethtml.StartTagToken, nethtml.SelfClosingTagToken:
			switch name, _ := reader.TagName(); {
			case string(name) == "script" || string(name) == "style":
				hidden++
			case blocks[string(name)]:
				text.WriteByte('\n')
			}
		case nethtml.EndTagToken:
			if name, _ := reader.TagName(); (string(name) == "script" || string(name) == "style") && hidden > 0 {
				hidden--
			}
		case nethtml.TextToken:
			if hidden == 0 {
				// As written, not as the reader gives it: it would end every line alike.
				text.WriteString(html.UnescapeString(string(reader.Raw())))
			}
		}
	}
	return domain.Strip(fewerLines(text.String()))
}

// fewerLines makes one new line of every run of blank lines: of a new line, any white
// space, and a last new line.
func fewerLines(text string) string {
	var out strings.Builder
	runes := []rune(text)
	for i := 0; i < len(runes); i++ {
		out.WriteRune(runes[i])
		if runes[i] != '\n' {
			continue
		}
		last := i
		for j := i + 1; j < len(runes) && domain.IsSpace(runes[j]); j++ {
			if runes[j] == '\n' {
				last = j
			}
		}
		i = last
	}
	return out.String()
}
