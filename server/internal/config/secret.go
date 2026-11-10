package config

import "log/slog"

// redacted is what a Secret renders as everywhere except Reveal.
const redacted = "[REDACTED]"

// Secret holds a sensitive configuration value (database URL, master key,
// SMTP password). Every formatting, logging and marshalling path yields
// "[REDACTED]"; the real value is only reachable through Reveal, which keeps
// accidental leaks greppable.
type Secret string

// Reveal returns the underlying secret value. Never log the result.
func (s Secret) Reveal() string { return string(s) }

// IsZero reports whether the secret is unset.
func (s Secret) IsZero() bool { return s == "" }

// String implements fmt.Stringer.
func (s Secret) String() string { return s.mask() }

// GoString implements fmt.GoStringer, covering the %#v verb.
func (s Secret) GoString() string { return s.mask() }

// LogValue implements slog.LogValuer.
func (s Secret) LogValue() slog.Value { return slog.StringValue(s.mask()) }

// MarshalText covers encoding/json and any other text-based encoder.
func (s Secret) MarshalText() ([]byte, error) { return []byte(s.mask()), nil }

// MarshalYAML keeps secrets out of config dumps.
func (s Secret) MarshalYAML() (any, error) { return s.mask(), nil }

func (s Secret) mask() string {
	if s == "" {
		return ""
	}
	return redacted
}
