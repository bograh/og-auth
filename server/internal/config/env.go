package config

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
)

type lookupFunc func(string) (string, bool)

var (
	durationType = reflect.TypeFor[time.Duration]()
	secretType   = reflect.TypeFor[Secret]()
)

// envName maps a YAML path such as "database.max_conns" to its override
// variable, OGAUTH_DATABASE_MAX_CONNS.
func envName(path string) string {
	return EnvPrefix + "_" + strings.ToUpper(strings.ReplaceAll(path, ".", "_"))
}

// applyEnv walks cfg and overrides every leaf field whose environment
// variable is set. Variables that are set but empty are ignored so that
// `OGAUTH_X=` in a compose file does not clobber a file value.
func applyEnv(cfg *Config, lookup lookupFunc) error {
	return walk(reflect.ValueOf(cfg).Elem(), "", lookup)
}

func walk(v reflect.Value, prefix string, lookup lookupFunc) error {
	t := v.Type()
	for i := range t.NumField() {
		field := t.Field(i)
		name := strings.Split(field.Tag.Get("yaml"), ",")[0]
		if name == "" || name == "-" {
			continue
		}
		path := name
		if prefix != "" {
			path = prefix + "." + name
		}
		fv := v.Field(i)
		if fv.Kind() == reflect.Struct {
			if err := walk(fv, path, lookup); err != nil {
				return err
			}
			continue
		}
		raw, ok := lookup(envName(path))
		if !ok || raw == "" {
			continue
		}
		if err := setField(fv, raw); err != nil {
			// Deliberately omit raw: the variable may hold a secret.
			return fmt.Errorf("config: %s: %w", envName(path), err)
		}
	}
	return nil
}

func setField(fv reflect.Value, raw string) error {
	switch {
	case fv.Type() == durationType:
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("must be a duration such as 10m or 720h")
		}
		fv.SetInt(int64(d))
	case fv.Type() == secretType, fv.Kind() == reflect.String:
		fv.SetString(raw)
	case fv.Kind() == reflect.Int:
		n, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("must be an integer")
		}
		fv.SetInt(int64(n))
	case fv.Kind() == reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("must be true or false")
		}
		fv.SetBool(b)
	default:
		return fmt.Errorf("unsupported config field type %s", fv.Type())
	}
	return nil
}
