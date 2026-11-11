package service

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// SCIM filters (RFC 7644 §3.4.2.2): comparison operators eq, ne, co, sw,
// ew, gt, ge, lt, le and pr, combined with and, or, not and parentheses.
// Parsed once into a tree; users are filtered in SQL, groups in memory.

// SCIMFilter is a parsed filter. A nil filter matches everything.
type SCIMFilter interface{ isFilter() }

type scimCmp struct {
	Attr string // lower case, e.g. "username", "meta.created"
	Op   string // lower case
	Val  any    // string, bool, float64 or nil
}

type scimAnd struct{ L, R SCIMFilter }
type scimOr struct{ L, R SCIMFilter }
type scimNot struct{ X SCIMFilter }

func (scimCmp) isFilter() {}
func (scimAnd) isFilter() {}
func (scimOr) isFilter()  {}
func (scimNot) isFilter() {}

func errInvalidFilter(detail string) *SCIMError {
	return scimErr(http.StatusBadRequest, "invalidFilter", detail)
}

type filterToken struct {
	kind string // "word", "str", "(", ")"
	text string
}

func tokenizeFilter(s string) ([]filterToken, error) {
	var out []filterToken
	r := []rune(s)
	for i := 0; i < len(r); {
		c := r[i]
		switch {
		case unicode.IsSpace(c):
			i++
		case c == '(' || c == ')':
			out = append(out, filterToken{kind: string(c)})
			i++
		case c == '"':
			var b strings.Builder
			i++
			for ; i < len(r) && r[i] != '"'; i++ {
				if r[i] == '\\' && i+1 < len(r) {
					i++
				}
				b.WriteRune(r[i])
			}
			if i >= len(r) {
				return nil, errInvalidFilter("A string in the filter isn't closed.")
			}
			i++
			out = append(out, filterToken{kind: "str", text: b.String()})
		default:
			start := i
			depth := 0
			for i < len(r) && (depth > 0 || (!unicode.IsSpace(r[i]) && r[i] != '(' && r[i] != ')')) {
				// emails[type eq "work"].value: keep the bracket with the path.
				switch r[i] {
				case '[':
					depth++
				case ']':
					depth--
				}
				i++
			}
			out = append(out, filterToken{kind: "word", text: string(r[start:i])})
		}
	}
	return out, nil
}

type filterParser struct {
	toks []filterToken
	pos  int
}

func (p *filterParser) peekWord(w string) bool {
	return p.pos < len(p.toks) && p.toks[p.pos].kind == "word" && strings.EqualFold(p.toks[p.pos].text, w)
}

// ParseSCIMFilter parses a filter expression; "" is nil (no filter).
func ParseSCIMFilter(s string) (SCIMFilter, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	if len(s) > 2048 {
		return nil, errInvalidFilter("The filter is too long.")
	}
	toks, err := tokenizeFilter(s)
	if err != nil {
		return nil, err
	}
	p := &filterParser{toks: toks}
	f, err := p.or(0)
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, errInvalidFilter("Unexpected text at the end of the filter.")
	}
	return f, nil
}

const maxFilterDepth = 20

func (p *filterParser) or(depth int) (SCIMFilter, error) {
	l, err := p.and(depth)
	if err != nil {
		return nil, err
	}
	for p.peekWord("or") {
		p.pos++
		r, err := p.and(depth)
		if err != nil {
			return nil, err
		}
		l = scimOr{l, r}
	}
	return l, nil
}

func (p *filterParser) and(depth int) (SCIMFilter, error) {
	l, err := p.unary(depth)
	if err != nil {
		return nil, err
	}
	for p.peekWord("and") {
		p.pos++
		r, err := p.unary(depth)
		if err != nil {
			return nil, err
		}
		l = scimAnd{l, r}
	}
	return l, nil
}

func (p *filterParser) unary(depth int) (SCIMFilter, error) {
	if depth > maxFilterDepth {
		return nil, errInvalidFilter("The filter is nested too deeply.")
	}
	if p.peekWord("not") {
		p.pos++
		x, err := p.unary(depth + 1)
		if err != nil {
			return nil, err
		}
		return scimNot{x}, nil
	}
	if p.pos < len(p.toks) && p.toks[p.pos].kind == "(" {
		p.pos++
		f, err := p.or(depth + 1)
		if err != nil {
			return nil, err
		}
		if p.pos >= len(p.toks) || p.toks[p.pos].kind != ")" {
			return nil, errInvalidFilter("A parenthesis in the filter isn't closed.")
		}
		p.pos++
		return f, nil
	}
	return p.comparison()
}

var filterOps = map[string]bool{"eq": true, "ne": true, "co": true, "sw": true, "ew": true, "gt": true, "ge": true, "lt": true, "le": true, "pr": true}

func (p *filterParser) comparison() (SCIMFilter, error) {
	if p.pos+1 >= len(p.toks) || p.toks[p.pos].kind != "word" || p.toks[p.pos+1].kind != "word" {
		return nil, errInvalidFilter("Expected an attribute and an operator, such as userName eq \"…\".")
	}
	attr := normalizeFilterAttr(p.toks[p.pos].text)
	op := strings.ToLower(p.toks[p.pos+1].text)
	if !filterOps[op] {
		return nil, errInvalidFilter(fmt.Sprintf("Unknown operator %q.", truncate(op, 16)))
	}
	p.pos += 2
	if op == "pr" {
		return scimCmp{Attr: attr, Op: op}, nil
	}
	if p.pos >= len(p.toks) {
		return nil, errInvalidFilter("The comparison has no value.")
	}
	t := p.toks[p.pos]
	p.pos++
	switch {
	case t.kind == "str":
		return scimCmp{Attr: attr, Op: op, Val: t.text}, nil
	case t.kind == "word" && strings.EqualFold(t.text, "true"):
		return scimCmp{Attr: attr, Op: op, Val: true}, nil
	case t.kind == "word" && strings.EqualFold(t.text, "false"):
		return scimCmp{Attr: attr, Op: op, Val: false}, nil
	case t.kind == "word" && strings.EqualFold(t.text, "null"):
		return scimCmp{Attr: attr, Op: op, Val: nil}, nil
	case t.kind == "word":
		if n, err := strconv.ParseFloat(t.text, 64); err == nil {
			return scimCmp{Attr: attr, Op: op, Val: n}, nil
		}
	}
	return nil, errInvalidFilter("A comparison value must be a quoted string, true, false, null or a number.")
}

// normalizeFilterAttr lower-cases a path, drops a schema URN prefix and a
// value filter: emails[type eq "work"].value is emails.value.
func normalizeFilterAttr(a string) string {
	a = strings.ToLower(a)
	if i := strings.LastIndex(a, ":"); i >= 0 && strings.HasPrefix(a, "urn:") {
		a = a[i+1:]
	}
	if i := strings.Index(a, "["); i >= 0 {
		if j := strings.Index(a[i:], "]"); j >= 0 {
			a = a[:i] + a[i+j+1:]
		}
	}
	return a
}

// --- users, in SQL -----------------------------------------------------------

// userFilterSQL translates a filter into a WHERE fragment over users u,
// adding its values to args. Only known attributes are allowed.
func userFilterSQL(f SCIMFilter, provider string, args *[]any) (string, error) {
	arg := func(v any) string {
		*args = append(*args, v)
		return "$" + strconv.Itoa(len(*args))
	}
	switch f := f.(type) {
	case nil:
		return "TRUE", nil
	case scimAnd:
		l, err := userFilterSQL(f.L, provider, args)
		if err != nil {
			return "", err
		}
		r, err := userFilterSQL(f.R, provider, args)
		return "(" + l + " AND " + r + ")", err
	case scimOr:
		l, err := userFilterSQL(f.L, provider, args)
		if err != nil {
			return "", err
		}
		r, err := userFilterSQL(f.R, provider, args)
		return "(" + l + " OR " + r + ")", err
	case scimNot:
		x, err := userFilterSQL(f.X, provider, args)
		return "(NOT COALESCE(" + x + ", FALSE))", err
	case scimCmp:
		switch f.Attr {
		case "username", "emails", "emails.value":
			return textCmpSQL("u.email::text", f, arg)
		case "displayname", "name.formatted":
			return textCmpSQL("u.display_name", f, arg)
		case "id":
			return textCmpSQL("u.id::text", f, arg)
		case "active":
			b, ok := f.Val.(bool)
			if f.Op == "pr" {
				return "TRUE", nil
			}
			if !ok || (f.Op != "eq" && f.Op != "ne") {
				return "", errInvalidFilter("active compares with eq or ne and true or false.")
			}
			cond := "u.status IN ('active', 'unverified')"
			if b == (f.Op == "ne") {
				cond = "NOT (" + cond + ")"
			}
			return cond, nil
		case "meta.created":
			return timeCmpSQL("u.created_at", f, arg)
		case "meta.lastmodified":
			return timeCmpSQL("u.updated_at", f, arg)
		case "externalid", "name.givenname", "name.familyname":
			col := map[string]string{"externalid": "i.provider_subject", "name.givenname": "i.raw_profile->>'givenName'", "name.familyname": "i.raw_profile->>'familyName'"}[f.Attr]
			inner, err := textCmpSQL(col, f, arg)
			if err != nil {
				return "", err
			}
			return "EXISTS (SELECT 1 FROM identities i WHERE i.user_id = u.id AND i.provider = " + arg(provider) + " AND " + inner + ")", nil
		}
		return "", errInvalidFilter(fmt.Sprintf("Can't filter on %q.", truncate(f.Attr, 64)))
	}
	return "", errInvalidFilter("Unsupported filter.")
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// textCmpSQL compares a text column case-insensitively, as SCIM says
// userName and emails do (caseExact false).
func textCmpSQL(col string, f scimCmp, arg func(any) string) (string, error) {
	if f.Op == "pr" {
		return "(" + col + " IS NOT NULL AND " + col + " <> '')", nil
	}
	v, ok := f.Val.(string)
	if !ok {
		return "", errInvalidFilter(fmt.Sprintf("%s compares with a quoted string.", f.Attr))
	}
	switch f.Op {
	case "eq":
		return "lower(" + col + ") = lower(" + arg(v) + ")", nil
	case "ne":
		return "lower(" + col + ") IS DISTINCT FROM lower(" + arg(v) + ")", nil
	case "co":
		return col + " ILIKE " + arg("%"+likeEscape(v)+"%"), nil
	case "sw":
		return col + " ILIKE " + arg(likeEscape(v)+"%"), nil
	case "ew":
		return col + " ILIKE " + arg("%"+likeEscape(v)), nil
	case "gt", "ge", "lt", "le":
		sym := map[string]string{"gt": ">", "ge": ">=", "lt": "<", "le": "<="}[f.Op]
		return "lower(" + col + ") " + sym + " lower(" + arg(v) + ")", nil
	}
	return "", errInvalidFilter("Unsupported operator.")
}

func timeCmpSQL(col string, f scimCmp, arg func(any) string) (string, error) {
	if f.Op == "pr" {
		return "TRUE", nil
	}
	s, ok := f.Val.(string)
	t, err := time.Parse(time.RFC3339, s)
	if !ok || err != nil {
		return "", errInvalidFilter(fmt.Sprintf("%s compares with an RFC 3339 time, such as \"2026-01-01T00:00:00Z\".", f.Attr))
	}
	sym, ok := map[string]string{"eq": "=", "ne": "<>", "gt": ">", "ge": ">=", "lt": "<", "le": "<="}[f.Op]
	if !ok {
		return "", errInvalidFilter(fmt.Sprintf("%s compares with eq, ne, gt, ge, lt or le.", f.Attr))
	}
	return col + " " + sym + " " + arg(t), nil
}

// --- groups, in memory -------------------------------------------------------

func matchGroup(f SCIMFilter, g SCIMGroup) (bool, error) {
	switch f := f.(type) {
	case nil:
		return true, nil
	case scimAnd:
		l, err := matchGroup(f.L, g)
		if err != nil || !l {
			return false, err
		}
		return matchGroup(f.R, g)
	case scimOr:
		l, err := matchGroup(f.L, g)
		if err != nil || l {
			return l, err
		}
		return matchGroup(f.R, g)
	case scimNot:
		x, err := matchGroup(f.X, g)
		return !x, err
	case scimCmp:
		switch f.Attr {
		case "displayname":
			return matchText(g.DisplayName, f)
		case "externalid":
			return matchText(g.ExternalID, f)
		case "id":
			return matchText(g.ID.String(), f)
		case "members", "members.value":
			for _, m := range g.Members {
				if ok, err := matchText(m.ID.String(), f); err != nil || ok {
					return ok, err
				}
			}
			return f.Op == "ne" || (f.Op == "pr" && len(g.Members) > 0), nil
		case "meta.created":
			return matchTime(g.Created, f)
		case "meta.lastmodified":
			return matchTime(g.LastModified, f)
		}
		return false, errInvalidFilter(fmt.Sprintf("Can't filter groups on %q.", truncate(f.Attr, 64)))
	}
	return false, errInvalidFilter("Unsupported filter.")
}

func matchText(have string, f scimCmp) (bool, error) {
	if f.Op == "pr" {
		return have != "", nil
	}
	want, ok := f.Val.(string)
	if !ok {
		return false, errInvalidFilter(fmt.Sprintf("%s compares with a quoted string.", f.Attr))
	}
	h, w := strings.ToLower(have), strings.ToLower(want)
	switch f.Op {
	case "eq":
		return h == w, nil
	case "ne":
		return h != w, nil
	case "co":
		return strings.Contains(h, w), nil
	case "sw":
		return strings.HasPrefix(h, w), nil
	case "ew":
		return strings.HasSuffix(h, w), nil
	case "gt":
		return h > w, nil
	case "ge":
		return h >= w, nil
	case "lt":
		return h < w, nil
	case "le":
		return h <= w, nil
	}
	return false, errInvalidFilter("Unsupported operator.")
}

func matchTime(have time.Time, f scimCmp) (bool, error) {
	if f.Op == "pr" {
		return true, nil
	}
	s, _ := f.Val.(string)
	want, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return false, errInvalidFilter(fmt.Sprintf("%s compares with an RFC 3339 time.", f.Attr))
	}
	switch f.Op {
	case "eq":
		return have.Equal(want), nil
	case "ne":
		return !have.Equal(want), nil
	case "gt":
		return have.After(want), nil
	case "ge":
		return !have.Before(want), nil
	case "lt":
		return have.Before(want), nil
	case "le":
		return !have.After(want), nil
	}
	return false, errInvalidFilter(fmt.Sprintf("%s compares with eq, ne, gt, ge, lt or le.", f.Attr))
}
