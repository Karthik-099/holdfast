// Command holdfast-operator runs Holdfast from Kubernetes: AgentTest resources request attack runs when an agent
// workload changes or on a schedule (runs still need a human approver in Holdfast), and an optional HTTPS endpoint
// serves OPA Gatekeeper's external data API from Holdfast's deployment gate.
package main

import (
	"context"
	"errors"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	hf "github.com/Karthik-099/holdfast/operator/api/v1alpha1"
	"github.com/Karthik-099/holdfast/operator/internal/controller"
)

func main() {
	var probeAddr, metricsAddr, providerAddr, providerConn, certDir, clientCA, clientName string
	var leaderElect bool
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "health probe address")
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "metrics address (0 disables)")
	flag.BoolVar(&leaderElect, "leader-elect", false, "elect a leader (for more than one replica)")
	flag.StringVar(&providerAddr, "gatekeeper-provider-address", "", "serve Gatekeeper external data over HTTPS here, e.g. :8443 (empty: off)")
	flag.StringVar(&providerConn, "gatekeeper-provider-connection", "", "namespace/name of the HoldfastConnection the provider asks")
	flag.StringVar(&certDir, "gatekeeper-provider-cert-dir", "/etc/holdfast/tls", "directory with tls.crt and tls.key for the provider")
	flag.StringVar(&clientCA, "gatekeeper-provider-client-ca", "/etc/holdfast/gatekeeper-ca/ca.crt", "Gatekeeper's CA (ca.crt of gatekeeper-webhook-server-cert): only clients it signed are served")
	flag.StringVar(&clientName, "gatekeeper-provider-client-name", "", "DNS name the client certificate must carry, e.g. gatekeeper-webhook-service.gatekeeper-system.svc (empty: any cert the CA signed)")
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	log := ctrl.Log.WithName("setup")

	scheme := runtime.NewScheme()
	must(clientgoscheme.AddToScheme(scheme))
	must(hf.AddToScheme(scheme))
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme: scheme, HealthProbeBindAddress: probeAddr, Metrics: metricsserver.Options{BindAddress: metricsAddr},
		LeaderElection: leaderElect, LeaderElectionID: "holdfast-operator.holdfast.dev",
	})
	must(err)
	now := func() time.Time { return time.Now().UTC() }
	must((&controller.AgentTestReconciler{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(),
		Recorder: mgr.GetEventRecorderFor("holdfast-operator"), Now: now}).SetupWithManager(mgr)) //nolint:staticcheck // core/v1 events are what kubectl describe shows
	must((&controller.ConnectionReconciler{Client: mgr.GetClient(), Reader: mgr.GetAPIReader()}).SetupWithManager(mgr))
	must((&controller.CanaryReconciler{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(),
		Recorder: mgr.GetEventRecorderFor("holdfast-operator"), Now: now}).SetupWithManager(mgr)) //nolint:staticcheck // core/v1 events, as above
	must(mgr.AddHealthzCheck("healthz", healthz.Ping))
	must(mgr.AddReadyzCheck("readyz", healthz.Ping))

	if providerAddr != "" {
		ns, name, ok := strings.Cut(providerConn, "/")
		if !ok {
			must(errors.New("--gatekeeper-provider-connection must be namespace/name"))
		}
		p := &controller.GatekeeperProvider{Connect: func(ctx context.Context) (*controller.Holdfast, error) {
			return controller.Connect(ctx, mgr.GetAPIReader(), ns, name)
		}}
		tlsCfg, err := controller.ProviderTLS(filepath.Join(certDir, "tls.crt"), filepath.Join(certDir, "tls.key"), clientCA, clientName)
		must(err)
		srv := &http.Server{Addr: providerAddr, Handler: p, ReadHeaderTimeout: 5 * time.Second, TLSConfig: tlsCfg}
		must(mgr.Add(everyReplica{manager.RunnableFunc(func(ctx context.Context) error {
			go func() { <-ctx.Done(); _ = srv.Close() }()
			err := srv.ListenAndServeTLS("", "") // certificates come from TLSConfig, reloaded on rotation
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		})}))
	}

	log.Info("starting holdfast-operator")
	must(mgr.Start(ctrl.SetupSignalHandler()))
}

// everyReplica serves on every replica, not only the leader: Gatekeeper may reach any of them.
type everyReplica struct{ manager.RunnableFunc }

func (everyReplica) NeedLeaderElection() bool { return false }

func must(err error) {
	if err != nil {
		ctrl.Log.Error(err, "fatal")
		os.Exit(1)
	}
}
