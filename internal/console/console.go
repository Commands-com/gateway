package console

import (
	_ "embed"
	"strings"

	"github.com/gofiber/fiber/v3"
)

//go:embed console.html
var consoleHTML string

//go:embed gateway-pq.js
var relayJavaScript string

var renderedConsole = strings.Replace(consoleHTML, "<!-- COMMANDS_RELAY_V2 -->", "<script>"+strings.ReplaceAll(relayJavaScript, "</script", "<\\/script")+"</script>", 1)

func Handler(c fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, "text/html; charset=utf-8")
	c.Set(fiber.HeaderCacheControl, "no-cache")
	return c.SendString(renderedConsole)
}
