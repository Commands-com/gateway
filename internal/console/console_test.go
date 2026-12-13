package console

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
)

func TestEmbeddedPostQuantumConsole(t *testing.T) {
	app := fiber.New()
	app.Get("/console", Handler)
	response, err := app.Test(httptest.NewRequest("GET", "/console", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	html := string(body)
	if response.StatusCode != 200 || !strings.Contains(response.Header.Get("Content-Type"), "text/html") {
		t.Fatal("console response changed")
	}
	for _, required := range []string{"root.CommandsRelayV2 = Object.freeze", "CommandsRelayV2.finishHandshake", "CommandsRelayV2.validateIdentity", "protocol_version: CommandsRelayV2.protocolVersion", "conversation_id: sess.conversationId"} {
		if !strings.Contains(html, required) {
			t.Fatalf("missing PQ integration: %s", required)
		}
	}
	for _, forbidden := range []string{"<!-- COMMANDS_RELAY_V2 -->", "name: 'X25519'", "body = { content: text", "commands.com/gateway/v1/e2ee"} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("legacy or unexpanded integration: %s", forbidden)
		}
	}
	if strings.Index(html, "root.CommandsRelayV2 = Object.freeze") > strings.Index(html, "const Sessions =") {
		t.Fatal("helper loaded too late")
	}
}
