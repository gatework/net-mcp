package observe

import (
	"os"
	"path/filepath"
	"testing"
)

func managedHome(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	t.Setenv("GATEWORK_DEPLOY_ENV_FILE", "")
	t.Setenv("NET_MCP_CONFIG", "")
	put(t, filepath.Join(root, "gatework.yml"), "layout_version: 3\n")
	dir := filepath.Join(root, "environments", "lab")
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "config", "environment.yml"), "inventory: inventory.yml\n")
	put(t, filepath.Join(dir, "config", "inventory.yml"), testInventory)
	return dir
}

func TestManagedObservationPaths(t *testing.T) {
	dir := managedHome(t)
	const manifest = "version: 1\nnetdisco: ../secrets/providers/nd.yml\nzabbix: ../secrets/providers/z.yml\nbindings: bindings.yml\n"
	put(t, filepath.Join(dir, "config", "net-mcp.yml"), manifest)
	cfg, err := Load("")
	if err != nil || !cfg.Summary()["netdisco"].(bool) {
		t.Fatalf("manifest inspection required secrets: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "secrets", "providers"), 0700); err != nil {
		t.Fatal(err)
	}
	put(t, cfg.Bindings, testBindings)
	const provider = "environment: lab\nscope: ['site=west']\ninventory: ../../config/inventory.yml\nread_token: fixture\nurl: https://example.test"
	put(t, cfg.Netdisco, provider+"\n")
	put(t, cfg.Zabbix, provider+"/api_jsonrpc.php\nversion: '7.4'\n")
	r, err := Personal(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.root != filepath.Join(dir, "data", "observations", "net-mcp") || r.path != filepath.Join(dir, "config", "inventory.yml") {
		t.Fatalf("observation path = %s, inventory = %s", r.root, r.path)
	}
	if _, err := os.Lstat(filepath.Join(dir, "data")); !os.IsNotExist(err) {
		t.Fatal("read initialized observation store")
	}
	for _, body := range []string{
		"version: 1\nnetdisco: nd.yml\n",
		"version: 1\nnetdisco: ../../other/secrets/nd.yml\n",
		"version: 1\npolicy: ../secrets/policy.yml\n",
	} {
		put(t, filepath.Join(dir, "config", "net-mcp.yml"), body)
		if _, err := Load(""); err == nil {
			t.Errorf("accepted out-of-scope provider references")
		}
	}
	other := put(t, filepath.Join(t.TempDir(), "net-mcp.yml"), manifest)
	if _, err := Load(other); err == nil {
		t.Fatal("loaded foreign provider manifest")
	}
}

func TestPersonalLayoutIsolation(t *testing.T) {
	for _, rel := range []string{"data/security/net-mcp/security.sqlite", "secrets/deploy.env", "config/net-mcp/policy.yml"} {
		t.Run(rel, func(t *testing.T) {
			dir := managedHome(t)
			if err := CheckPersonalEnvironment(); err != nil {
				t.Fatal(err)
			}
			foreign := filepath.Join(filepath.Dir(dir), "other", rel)
			if err := os.MkdirAll(filepath.Dir(foreign), 0700); err != nil {
				t.Fatal(err)
			}
			put(t, foreign, "")
			if err := CheckPersonalEnvironment(); err == nil {
				t.Fatal("stdio accepted a deployment in another environment")
			}
		})
	}
}

func TestPersonalManifestIsolation(t *testing.T) {
	dir := managedHome(t)
	conf := filepath.Join(dir, "config")
	put(t, filepath.Join(conf, "net-mcp.yml"), "version: 1\nnetdisco: ../secrets/providers/absent.yml\n")
	if err := CheckPersonalEnvironment(); err != nil {
		t.Fatal(err)
	}
	path := put(t, filepath.Join(conf, "alternate.yml"), "version: 1\npolicy: not-yet-mounted.yml\n")
	t.Setenv("NET_MCP_CONFIG", path)
	if err := CheckPersonalEnvironment(); err == nil {
		t.Fatal("accepted explicit deployment manifest")
	}
	t.Setenv("NET_MCP_CONFIG", "")
	other := filepath.Join(filepath.Dir(dir), "other", "config")
	if err := os.MkdirAll(other, 0700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(other, "net-mcp.yml"), "version: 1\npolicy: not-yet-mounted.yml\n")
	if err := CheckPersonalEnvironment(); err == nil {
		t.Fatal("accepted another environment's uninitialized deployment")
	}
}
