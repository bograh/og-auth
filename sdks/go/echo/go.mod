module github.com/og-auth/og-auth-go/echo

go 1.26.0

require (
	github.com/labstack/echo/v5 v5.4.4
	github.com/og-auth/og-auth-go v0.0.0
)

require (
	github.com/stretchr/testify v1.12.1 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/net v0.62.0 // indirect
)

replace github.com/og-auth/og-auth-go => ../
