// Command terraform-provider-holdfast manages Holdfast agents, schedules, tripwires, connectors and notifiers.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/Karthik-099/holdfast/terraform-provider-holdfast/internal/provider"
)

var version = "dev" // set by -ldflags at release

func main() {
	debug := flag.Bool("debug", false, "run with support for debuggers like delve")
	flag.Parse()
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/karthik-099/holdfast",
		Debug:   *debug,
	})
	if err != nil {
		log.Fatal(err.Error())
	}
}
