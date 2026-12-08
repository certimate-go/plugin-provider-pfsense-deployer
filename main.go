package main

import (
	"context"
	"embed"

	"github.com/certimate-go/certimate/pkg/plugin"
	githubplugin "github.com/hashicorp/go-plugin"
)

//go:embed schema
var schemaFS embed.FS

type deployer struct{ plugin.NoopFinalizer }

func main() {
	githubplugin.Serve(plugin.ServeConfig(&deployer{}))
}

func (*deployer) GetMetadata(context.Context) (*plugin.Metadata, error) {
	return &plugin.Metadata{
		ProviderType: "pfsense", AccessProviderType: "pfsense", Category: "other",
		Capability: plugin.CapabilityDeploy, ProtocolVersion: plugin.ProtocolVersion,
		DisplayNameKey: "plugin.pfsense.name", AccessDisplayNameKey: "plugin.pfsense.name",
	}, nil
}

func (*deployer) GetConfigSchema(context.Context) (*plugin.ConfigSchema, error) {
	access, err := plugin.LoadAccessSchema(schemaFS)
	if err != nil {
		return nil, err
	}
	config, err := plugin.LoadProviderSchema(schemaFS)
	if err != nil {
		return nil, err
	}
	i18n, err := plugin.LoadI18n(schemaFS)
	if err != nil {
		return nil, err
	}
	return &plugin.ConfigSchema{AccessSchemaJSON: access, ProviderSchemaJSON: config, I18n: i18n}, nil
}
