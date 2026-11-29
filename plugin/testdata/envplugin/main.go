// Command envplugin is a minimal SDK-based plugin used by the plugin package's
// environment test. Its "scan" tool reports the NAME of every environment
// variable it was started with, one finding each, so the test can assert what
// the host passed and what it withheld. It never reports a value.
package main

import (
	"context"
	"os"
	"strings"

	pluginv1 "github.com/nox-hq/nox/gen/nox/plugin/v1"
	"github.com/nox-hq/nox/sdk"
)

func main() {
	manifest := sdk.NewManifest("nox/envtest", "1.0.0").
		Capability("scan", "env test capability").
		Tool("scan", "reports the names of its environment variables", true).
		Done().
		Build()

	srv := sdk.NewPluginServer(manifest).
		HandleTool("scan", func(_ context.Context, _ sdk.ToolRequest) (*pluginv1.InvokeToolResponse, error) {
			resp := sdk.NewResponse()
			for _, kv := range os.Environ() {
				name, _, _ := strings.Cut(kv, "=")
				resp.Finding("ENV-NAME", pluginv1.Severity_SEVERITY_INFO, pluginv1.Confidence_CONFIDENCE_HIGH, name).Done()
			}
			return resp.Build(), nil
		})

	if err := srv.Serve(context.Background()); err != nil {
		os.Exit(1)
	}
}
