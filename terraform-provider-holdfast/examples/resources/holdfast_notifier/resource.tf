resource "holdfast_notifier" "soc" {
  name          = "soc-webhook"
  url           = "https://hooks.example.com/holdfast"
  format        = "generic"
  only_breaches = true
}
