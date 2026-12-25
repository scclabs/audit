// Copyright 2026 The scclabs Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package boundary

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPkgZeroExternalAndInternalImports(t *testing.T) {
	root := filepath.Join("..", "..", "pkg")
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		f, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(p, "github.com/scclabs/audit/internal") ||
				strings.Contains(p, "github.com/scclabs/audit/cmd") ||
				strings.HasPrefix(p, "k8s.io/") {
				t.Errorf("AGENTS.md violation: %s imports forbidden package %q", path, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk pkg: %v", err)
	}
}

func TestGatewayAndIngestorZeroSecretRBAC(t *testing.T) {
	rbacPath := filepath.Join("..", "..", "charts", "audit", "templates", "rbac.yaml")
	raw, err := os.ReadFile(rbacPath)
	if err != nil {
		t.Fatalf("read rbac.yaml: %v", err)
	}
	docs := strings.Split(string(raw), "\n---")
	for _, doc := range docs {
		if !strings.Contains(doc, "kind: ClusterRole\n") {
			continue
		}
		if strings.Contains(doc, "name: audit-gateway") || strings.Contains(doc, "name: audit-ingestor") {
			if strings.Contains(doc, `"secrets"`) || strings.Contains(doc, "- secrets") {
				t.Errorf("AGENTS.md violation: audit-gateway or audit-ingestor ClusterRole must NEVER include secrets")
			}
		}
	}
}
