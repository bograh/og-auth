package mail

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderEveryBuiltInTemplate(t *testing.T) {
	tpl := NewTemplates("")
	data := Data{AppName: "Acme", Link: "https://app.example.com/?og_action=x&og_token=TOKEN123", ExpiresIn: "24 hours", Detail: "An authenticator app was added."}
	for kind, def := range defaults {
		msg, err := tpl.Render(context.Background(), kind, "dana@example.com", data)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if msg.To != "dana@example.com" || !strings.Contains(msg.Subject, "Acme") || strings.ContainsAny(msg.Subject, "\r\n") {
			t.Errorf("%s: bad envelope %+v", kind, msg)
		}
		if strings.Contains(msg.Text, "{{") || strings.Contains(msg.HTML, "{{") || strings.Contains(msg.Text, "<no value>") {
			t.Errorf("%s: unrendered template syntax", kind)
		}
		if !strings.Contains(msg.Text, data.Link) {
			t.Errorf("%s: text part is missing the link", kind)
		}
		if def.button != "" && !strings.Contains(msg.HTML, `href="https://app.example.com/?og_action=x&amp;og_token=TOKEN123"`) {
			t.Errorf("%s: html part is missing the button link:\n%s", kind, msg.HTML)
		}
	}
	if _, err := tpl.Render(context.Background(), "nope", "a@b.c", data); err == nil {
		t.Error("unknown kind accepted")
	}
}

func TestTokenShownWhenThereIsNoLink(t *testing.T) {
	msg, err := NewTemplates("").Render(context.Background(), KindVerifyEmail, "a@b.c", Data{AppName: "Acme", Token: "TOK-42", ExpiresIn: "24 hours"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg.Text, "Your code: TOK-42") || !strings.Contains(msg.HTML, "TOK-42") || strings.Contains(msg.HTML, "<a ") {
		t.Fatalf("token fallback not rendered:\n%s\n%s", msg.Text, msg.HTML)
	}
}

func TestHTMLEscapesAndSubjectCannotInjectHeaders(t *testing.T) {
	msg, err := NewTemplates("").Render(context.Background(), KindVerifyEmail, "a@b.c", Data{
		AppName:   "Evil<script>alert(1)</script>\r\nBcc: attacker@example.com",
		Link:      "javascript:alert(1)",
		ExpiresIn: "24 hours",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(msg.HTML, "<script>") {
		t.Errorf("app name not escaped in HTML:\n%s", msg.HTML)
	}
	if strings.Contains(msg.HTML, `href="javascript:`) {
		t.Errorf("javascript: URL emitted as a link:\n%s", msg.HTML)
	}
	if strings.ContainsAny(msg.Subject, "\r\n") {
		t.Errorf("subject contains a line break: %q", msg.Subject)
	}
}

func TestOverridesFromDirectory(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("verify_email.subject.txt", "Hello from {{.AppName}}")
	write("verify_email.txt", "Custom body: {{.Link}}")
	tpl := NewTemplates(dir)

	msg, err := tpl.Render(context.Background(), KindVerifyEmail, "a@b.c", Data{AppName: "Acme", Link: "https://x.test/v"})
	if err != nil {
		t.Fatal(err)
	}
	if msg.Subject != "Hello from Acme" || msg.Text != "Custom body: https://x.test/v\n" || msg.HTML != "" {
		t.Fatalf("override not applied: %+v", msg)
	}

	write("verify_email.html", "<b>{{.AppName}}</b>")
	if msg, _ = tpl.Render(context.Background(), KindVerifyEmail, "a@b.c", Data{AppName: "A&B"}); msg.HTML != "<b>A&amp;B</b>" {
		t.Fatalf("html override = %q", msg.HTML)
	}
	// Templates without an override keep the built-in text.
	if msg, _ = tpl.Render(context.Background(), KindResetPassword, "a@b.c", Data{AppName: "Acme", ExpiresIn: "1 hour"}); !strings.Contains(msg.Subject, "Reset your Acme password") {
		t.Fatalf("built-in lost: %q", msg.Subject)
	}
	// A broken override is an error, not a silently empty email.
	write("reset_password.txt", "{{.Nope}}")
	if _, err := tpl.Render(context.Background(), KindResetPassword, "a@b.c", Data{AppName: "Acme"}); err == nil {
		t.Fatal("broken override rendered without error")
	}
}
