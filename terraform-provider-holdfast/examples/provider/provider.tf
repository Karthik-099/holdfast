terraform {
  required_providers {
    holdfast = {
      source = "karthik-099/holdfast"
    }
  }
}

# server_url and token default to $HOLDFAST_URL and $HOLDFAST_TOKEN.
provider "holdfast" {
  server_url = "https://holdfast.example.com"
}
