package secrets

import "testing"

// SEC-240 is Gitleaks' hashicorp-tf-password, which Gitleaks applies only to
// Terraform files. Imported without that path, its pattern is just "a quoted
// value after the word password", so it called a Java constant, a Vue form
// default and a Go rule-ID string "a HashiCorp Terraform password field": 75
// false positives and 1 true positive on the RealVuln dev split, none of them
// in a .tf file. A quoted password outside Terraform is SEC-080's to report.
func TestSEC240IsATerraformRule(t *testing.T) {
	value := "q7v" + "k2m9x4p1"
	for _, path := range []string{"main.tf", "prod.tfvars", "db.hcl"} {
		if !reports(t, path, "administrator_login_password = \""+value+"\"\n", "SEC-240") {
			t.Errorf("%s: a Terraform password field is not reported", path)
		}
	}
	for _, path := range []string{"Config.java", "app.ts", "rules.go", "settings.py", "values.yaml"} {
		if reports(t, path, "password = \""+value+"\"\n", "SEC-240") {
			t.Errorf("%s: a non-Terraform file is reported as a Terraform password field", path)
		}
	}
}
