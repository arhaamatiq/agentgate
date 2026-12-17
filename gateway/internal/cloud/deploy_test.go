package cloud

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/arhaamatiq/agentgate/gateway/internal/gateway"
)

// Each committed deployment has two files that must describe the same
// agents: a seed, which is what AgentGate Cloud shows, and a gateway policy
// file, which is what the gateway enforces. If they drift apart the web app
// misreports the rules, so the policy file the cloud would generate from the
// seed is compared with the one the deployment actually loads.
func TestDeploymentSeedsMatchTheirGatewayPolicies(t *testing.T) {
	deploy := filepath.Join("..", "..", "..", "deploy")
	for _, d := range []struct{ seed, policy string }{
		{"azure/seed.json", "azure/policy.yaml"},
		{"cloud-seed.json", "policy.yaml"},
	} {
		t.Run(d.seed, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(deploy, d.seed))
			ok(t, err)
			// The Azure template fills these in at deploy time (main.bicep).
			seed := strings.NewReplacer("__NODE_URL__", "http://node", "__FEED_TOKEN__", "t").Replace(string(raw))
			path := filepath.Join(t.TempDir(), "seed.json")
			ok(t, os.WriteFile(path, []byte(seed), 0o644))

			ctx := context.Background()
			s := NewServer(NewMemoryStore(), Options{})
			if applied, err := s.Seed(ctx, path); err != nil || !applied {
				t.Fatalf("seed not applied: %v", err)
			}
			nodes, err := s.store.Nodes(ctx)
			ok(t, err)
			if len(nodes) != 1 {
				t.Fatalf("want one node in the seed, got %d", len(nodes))
			}
			agents, err := s.store.Agents(ctx, "")
			ok(t, err)
			policies, err := s.store.Policies(ctx)
			ok(t, err)

			shown := loadPolicy(t, nodePolicyFile(nodes[0], agents, policies).Content).Agents
			enforced, err := gateway.LoadConfig(filepath.Join(deploy, d.policy))
			ok(t, err)
			if len(shown) == 0 || !reflect.DeepEqual(shown, enforced.Agents) {
				t.Errorf("%s and %s disagree\nseed:   %+v\npolicy: %+v", d.seed, d.policy, shown, enforced.Agents)
			}
		})
	}
}
