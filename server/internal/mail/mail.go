// Package mail renders and sends transactional email (NTF-1, NTF-2).
package mail

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"os"
	"path/filepath"
	"slices"
	"strings"
	texttemplate "text/template"

	gomail "github.com/wneessen/go-mail"

	"github.com/og-auth/og-auth/server/internal/config"
)

// Template kinds.
const (
	KindVerifyEmail     = "verify_email"
	KindResetPassword   = "reset_password"
	KindEmailChange     = "email_change"
	KindAccountExists   = "account_exists"
	KindPasswordChanged = "password_changed"
	KindMFAChanged      = "mfa_changed"
	KindMagicLink       = "magic_link"
	KindIdentityLinked  = "identity_linked"
	KindNewDevice       = "new_device"
	KindOrgInvitation   = "org_invitation"
	KindSignInCode      = "sign_in_code"
)

// Message is a rendered email.
type Message struct {
	// From overrides the configured sender (a project's own address).
	From    string
	To      string
	Subject string
	Text    string
	HTML    string
}

// Data is what templates can use. Link and Token are secrets: never log a
// Data value or a rendered Message.
type Data struct {
	AppName string `json:"app_name"`
	// Link is the action URL; empty when the app has no app_url configured.
	Link string `json:"link,omitempty"`
	// Token is shown for copy-paste when there is no Link.
	Token     string `json:"token,omitempty"`
	ExpiresIn string `json:"expires_in,omitempty"`
	// Detail is a short plain-text fact, e.g. which MFA change was made.
	Detail string `json:"detail,omitempty"`
}

// Sender delivers a message.
type Sender interface {
	Send(ctx context.Context, msg Message) error
}

type tmpl struct {
	subject, body, button string
}

// defaults are the built-in templates. body is plain text; the HTML part is
// produced from the same paragraphs by htmlLayout.
var defaults = map[string]tmpl{
	KindVerifyEmail: {
		"Confirm your email for {{.AppName}}",
		"Welcome to {{.AppName}}.\n\nConfirm your email address to finish creating your account. This link expires in {{.ExpiresIn}}.",
		"Confirm email",
	},
	KindResetPassword: {
		"Reset your {{.AppName}} password",
		"We received a request to reset your {{.AppName}} password. This link expires in {{.ExpiresIn}} and can be used once.\n\nIf you didn't ask for this, you can ignore this email; your password will not change.",
		"Reset password",
	},
	KindEmailChange: {
		"Confirm your new email for {{.AppName}}",
		"Confirm this address to use it for your {{.AppName}} account. This link expires in {{.ExpiresIn}}.\n\nIf you didn't request this change, ignore this email.",
		"Confirm new email",
	},
	KindAccountExists: {
		"You already have a {{.AppName}} account",
		"Someone tried to sign up for {{.AppName}} with this email address, but an account already exists.\n\nIf that was you, sign in instead, or reset your password if you've forgotten it. If it wasn't you, no action is needed.",
		"",
	},
	KindPasswordChanged: {
		"Your {{.AppName}} password was changed",
		"The password for your {{.AppName}} account was just changed, and your other devices were signed out.\n\nIf you didn't do this, reset your password immediately.",
		"",
	},
	KindMagicLink: {
		"Your sign-in link for {{.AppName}}",
		"Use this link to sign in to {{.AppName}}. It expires in {{.ExpiresIn}} and works once.\n\nIf you didn't ask for it, ignore this email; nobody can sign in without the link.",
		"Sign in",
	},
	KindSignInCode: {
		"Your {{.AppName}} sign-in code",
		"Your sign-in code for {{.AppName}} is {{.Detail}}. It expires in {{.ExpiresIn}}.\n\nIf you didn't ask for it, ignore this email; nobody can sign in without the code.",
		"",
	},
	KindIdentityLinked: {
		"A new sign-in method was added to your {{.AppName}} account",
		"{{.Detail}} can now be used to sign in to your {{.AppName}} account.\n\nIf you didn't do this, reset your password and remove it from your account settings.",
		"",
	},
	KindNewDevice: {
		"New sign-in to your {{.AppName}} account",
		"Your account was just signed in to from a device we haven't seen before: {{.Detail}}.\n\nIf this was you, no action is needed. If not, reset your password and sign out your other devices.",
		"",
	},
	KindOrgInvitation: {
		"You're invited to join {{.Detail}} on {{.AppName}}",
		"You've been invited to join {{.Detail}} on {{.AppName}}. This invitation expires in {{.ExpiresIn}}.\n\nIf you weren't expecting it, you can ignore this email.",
		"Accept invitation",
	},
	KindMFAChanged: {
		"Two-step verification changed on your {{.AppName}} account",
		"{{.Detail}}\n\nIf you didn't make this change, reset your password and review your account immediately.",
		"",
	},
}

const textFooter = `{{if .Link}}

{{.Link}}{{else if .Token}}

Your code: {{.Token}}{{end}}
`

var htmlLayout = htmltemplate.Must(htmltemplate.New("layout").Parse(`<!doctype html>
<html><body style="font-family:system-ui,-apple-system,Segoe UI,sans-serif;color:#0f172a;line-height:1.5;max-width:520px;margin:0 auto;padding:24px">
{{range .Paragraphs}}<p>{{.}}</p>
{{end}}{{if and .Link .Button}}<p><a href="{{.Link}}" style="display:inline-block;background:#0f172a;color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none">{{.Button}}</a></p>
<p style="color:#64748b;font-size:13px">Or paste this link into your browser:<br>{{.Link}}</p>
{{else if .Token}}<p>Your code: <strong>{{.Token}}</strong></p>
{{end}}</body></html>
`))

// Override is an operator's replacement for parts of a template. Nil parts
// keep the next layer (file override, then built-in).
type Override struct {
	Subject, Text, HTML *string
}

// Store provides overrides edited in the dashboard.
type Store interface {
	EmailTemplate(ctx context.Context, kind string) (*Override, error)
}

// Templates renders messages, using operator overrides when present:
// first the dashboard store, then files in dir, then the built-in text.
type Templates struct {
	dir   string
	store Store
}

// WithStore adds dashboard-edited overrides.
func (t *Templates) WithStore(s Store) *Templates { t.store = s; return t }

// Kinds lists every template kind.
func Kinds() []string {
	out := make([]string, 0, len(defaults))
	for k := range defaults {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Default returns the built-in subject, text and HTML-layout body of kind.
func Default(kind string) (subject, text string, ok bool) {
	d, ok := defaults[kind]
	return d.subject, d.body, ok
}

// NewTemplates returns the template set. dir may be empty; otherwise files
// named <kind>.subject.txt, <kind>.txt and <kind>.html in it override the
// built-in subject, text body and HTML body respectively.
func NewTemplates(dir string) *Templates { return &Templates{dir: dir} }

func (t *Templates) override(ctx context.Context, kind, suffix string) (string, bool) {
	if t.store != nil {
		if o, err := t.store.EmailTemplate(ctx, kind); err == nil && o != nil {
			part := map[string]*string{".subject.txt": o.Subject, ".txt": o.Text, ".html": o.HTML}[suffix]
			if part != nil {
				return *part, true
			}
		}
	}
	if t.dir == "" {
		return "", false
	}
	raw, err := os.ReadFile(filepath.Join(t.dir, kind+suffix)) //nolint:gosec // kind is one of the constants above
	if err != nil {
		return "", false
	}
	return string(raw), true
}

// RenderWith renders kind with o layered on top of the usual overrides,
// for previews and for validating an edit before it is saved.
func (t *Templates) RenderWith(ctx context.Context, kind, to string, data Data, o Override) (Message, error) {
	preview := &Templates{dir: t.dir, store: fixedStore{o: o, next: t.store}}
	return preview.Render(ctx, kind, to, data)
}

type fixedStore struct {
	o    Override
	next Store
}

func (f fixedStore) EmailTemplate(ctx context.Context, kind string) (*Override, error) {
	merged := f.o
	if f.next != nil {
		if base, err := f.next.EmailTemplate(ctx, kind); err == nil && base != nil {
			if merged.Subject == nil {
				merged.Subject = base.Subject
			}
			if merged.Text == nil {
				merged.Text = base.Text
			}
			if merged.HTML == nil {
				merged.HTML = base.HTML
			}
		}
	}
	return &merged, nil
}

// Render produces the message of the given kind for the recipient.
func (t *Templates) Render(ctx context.Context, kind, to string, data Data) (Message, error) {
	def, ok := defaults[kind]
	if !ok {
		return Message{}, fmt.Errorf("mail: unknown template %q", kind)
	}
	subjectSrc, bodySrc := def.subject, def.body+textFooter
	if s, ok := t.override(ctx, kind, ".subject.txt"); ok {
		subjectSrc = s
	}
	customText := false
	if s, ok := t.override(ctx, kind, ".txt"); ok {
		bodySrc, customText = s, true
	}

	subject, err := execText(subjectSrc, data)
	if err != nil {
		return Message{}, err
	}
	text, err := execText(bodySrc, data)
	if err != nil {
		return Message{}, err
	}
	msg := Message{
		To: to,
		// A subject is a single header line; never let template data add more.
		Subject: strings.Join(strings.Fields(subject), " "),
		Text:    strings.TrimSpace(text) + "\n",
	}

	if src, ok := t.override(ctx, kind, ".html"); ok {
		ht, err := htmltemplate.New(kind).Parse(src)
		if err != nil {
			return Message{}, fmt.Errorf("mail: parse %s.html: %w", kind, err)
		}
		var buf bytes.Buffer
		if err := ht.Execute(&buf, data); err != nil {
			return Message{}, fmt.Errorf("mail: render %s.html: %w", kind, err)
		}
		msg.HTML = buf.String()
		return msg, nil
	}
	if customText {
		return msg, nil // a custom text body without custom HTML is sent as text only
	}
	body, err := execText(def.body, data)
	if err != nil {
		return Message{}, err
	}
	var buf bytes.Buffer
	if err := htmlLayout.Execute(&buf, struct {
		Paragraphs []string
		Link       string
		Button     string
		Token      string
	}{strings.Split(body, "\n\n"), data.Link, def.button, data.Token}); err != nil {
		return Message{}, fmt.Errorf("mail: render html: %w", err)
	}
	msg.HTML = buf.String()
	return msg, nil
}

func execText(src string, data Data) (string, error) {
	tt, err := texttemplate.New("t").Option("missingkey=error").Parse(src)
	if err != nil {
		return "", fmt.Errorf("mail: parse template: %w", err)
	}
	var buf bytes.Buffer
	if err := tt.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("mail: render template: %w", err)
	}
	return buf.String(), nil
}

// ErrNotConfigured is returned by the sender used when no SMTP host is set.
var ErrNotConfigured = errors.New("mail: no email provider configured (set email.provider)")

// Discard is the Sender used when email is not configured.
type Discard struct{}

// Send implements Sender.
func (Discard) Send(context.Context, Message) error { return ErrNotConfigured }

// SMTP sends mail through an SMTP server.
type SMTP struct {
	cfg config.Email
}

// NewSMTP returns an SMTP sender for cfg.
func NewSMTP(cfg config.Email) *SMTP { return &SMTP{cfg: cfg} }

// Send implements Sender. Errors never include the message body.
func (s *SMTP) Send(ctx context.Context, msg Message) error {
	m := gomail.NewMsg()
	from := s.cfg.From
	if msg.From != "" {
		from = msg.From
	}
	if err := m.From(from); err != nil {
		return fmt.Errorf("mail: invalid from address: %w", err)
	}
	if err := m.To(msg.To); err != nil {
		return errors.New("mail: invalid recipient address")
	}
	m.Subject(msg.Subject)
	m.SetBodyString(gomail.TypeTextPlain, msg.Text)
	if msg.HTML != "" {
		m.AddAlternativeString(gomail.TypeTextHTML, msg.HTML)
	}

	opts := []gomail.Option{gomail.WithPort(s.cfg.SMTP.Port)}
	switch s.cfg.SMTP.TLS {
	case "tls":
		opts = append(opts, gomail.WithSSLPort(false))
	case "starttls":
		opts = append(opts, gomail.WithTLSPortPolicy(gomail.TLSMandatory))
	default:
		opts = append(opts, gomail.WithTLSPortPolicy(gomail.NoTLS))
	}
	opts = append(opts, gomail.WithPort(s.cfg.SMTP.Port))
	if s.cfg.SMTP.Username != "" {
		opts = append(opts, gomail.WithSMTPAuth(gomail.SMTPAuthAutoDiscover),
			gomail.WithUsername(s.cfg.SMTP.Username), gomail.WithPassword(s.cfg.SMTP.Password.Reveal()))
	}
	client, err := gomail.NewClient(s.cfg.SMTP.Host, opts...)
	if err != nil {
		return fmt.Errorf("mail: smtp client: %w", err)
	}
	if err := client.DialAndSendWithContext(ctx, m); err != nil {
		return fmt.Errorf("mail: smtp send to %s:%d failed: %w", s.cfg.SMTP.Host, s.cfg.SMTP.Port, err)
	}
	return nil
}
