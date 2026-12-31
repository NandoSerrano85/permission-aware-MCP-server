package domain

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// own is a tenant's settings behind its prefix, besides the two that each must have.
func own(prefix string, more map[string]string) map[string]string {
	made := map[string]string{prefix + "TICKET_MCP_SCOPES": "a.toml", prefix + "TICKET_MCP_BACKEND": "fake"}
	for name, value := range more {
		made[prefix+name] = value
	}
	return made
}

func TestATenantSeesOnlyItsOwnSettings(t *testing.T) {
	environ := own("TENANT_ACME_CO__", map[string]string{"SERVICENOW_USER": "of acme-co"})
	maps.Copy(environ, own("TENANT_ACME__", map[string]string{"TICKET_MCP_SCOPES": "b.toml"}))
	environ["PATH"] = "/usr/bin"
	got, err := TenantEnvironment(environ, "acme")
	if want := map[string]string{"TICKET_MCP_SCOPES": "b.toml", "TICKET_MCP_BACKEND": "fake"}; err != nil || !maps.Equal(got, want) {
		t.Errorf("acme: %v, %v", got, err)
	}
	if got, err = TenantEnvironment(environ, "acme-co"); err != nil || got["SERVICENOW_USER"] != "of acme-co" || len(got) != 3 {
		t.Errorf("acme-co: %v, %v", got, err)
	}
}

func TestASettingLeftUnprefixedIsRefusedNotShared(t *testing.T) {
	for _, name := range PerTenant {
		environ := own("TENANT_ACME__", nil)
		environ[name] = "x"
		_, err := TenantEnvironment(environ, "acme")
		if name == readOnlySetting {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "set "+name+" for each tenant, as in TENANT_ACME__"+name+",") {
			t.Errorf("%s: %v", name, err)
		}
		environ[name] = "" // as an installer may pass one that nobody filled in
		if _, err := TenantEnvironment(environ, "acme"); err != nil {
			t.Errorf("%s, empty: %v", name, err)
		}
	}
	if len(PerTenant) < 38 || !slices.IsSorted(PerTenant) {
		t.Errorf("%d settings, or not in order", len(PerTenant))
	}
}

func TestATenantNeedsItsRulesAndBackendAndKnowsNoOtherSettings(t *testing.T) {
	const prefix = "TENANT_ACME__"
	for want, environ := range map[string]map[string]string{
		"tenant 'acme' needs TENANT_ACME__TICKET_MCP_SCOPES":                                  {prefix + "TICKET_MCP_BACKEND": "fake"},
		"tenant 'acme' needs TENANT_ACME__TICKET_MCP_BACKEND":                                 {prefix + "TICKET_MCP_SCOPES": "a.toml", prefix + "TICKET_MCP_BACKEND": ""},
		"tenant 'acme' needs TENANT_ACME__TICKET_MCP_SCOPES, TENANT_ACME__TICKET_MCP_BACKEND": {},
		"TENANT_ACME__SERVICENOW_PASWORD is not a setting a tenant has":                       {prefix + "SERVICENOW_PASWORD": "x", prefix + "ZZZ": "x"},
		"TENANT_ACME__TICKET_MCP_STATE_URL is not a setting a tenant has":                     own(prefix, map[string]string{"TICKET_MCP_STATE_URL": "x"}),
	} {
		if _, err := TenantEnvironment(environ, "acme"); err == nil || err.Error() != want {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}

func TestReadOnlyForTheWholeServerAppliesToEveryTenant(t *testing.T) {
	for whole, want := range map[string]string{"": "0", "0": "0", " No ": "0", "FALSE": "0", "1": "1", "maybe": "maybe"} {
		environ := own("TENANT_ACME__", map[string]string{readOnlySetting: "0"})
		environ[readOnlySetting] = whole
		if got, err := TenantEnvironment(environ, "acme"); err != nil || got[readOnlySetting] != want {
			t.Errorf("%q: %v, %v", whole, got, err)
		}
	}
	// It only narrows: a tenant that is read-only stays so.
	environ := own("TENANT_ACME__", map[string]string{readOnlySetting: "1"})
	environ[readOnlySetting] = "0"
	if got, err := TenantEnvironment(environ, "acme"); err != nil || got[readOnlySetting] != "1" {
		t.Errorf("%v, %v", got, err)
	}
}

func TestTenantNamesAreChecked(t *testing.T) {
	for _, listed := range []string{"", " , ", "Acme", "a_b", "a--b", "a-", "-a", "1a", "a,a", "a\n", "a\n,b", "é", "a/b",
		"acme'; --", strings.Repeat("x", 32)} {
		names, err := TenantNames(listed)
		if listed == "a\n" || listed == "a\n,b" { // as Python, which strips each name
			if err != nil || names[0] != "a" {
				t.Errorf("%q: %v, %v", listed, names, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%q was accepted as %v", listed, names)
		}
	}
	if CheckTenantName("a\n") == nil {
		t.Error("a line's end was accepted in a name")
	}
	longest := strings.Repeat("x", 31)
	if names, err := TenantNames(" acme ,, globex-2,default," + longest); err != nil ||
		!slices.Equal(names, []string{"acme", "globex-2", "default", longest}) {
		t.Errorf("%v, %v", names, err)
	}
	if _, err := TenantEnvironment(nil, "Acme"); err == nil {
		t.Error("the settings of a tenant that cannot be were given")
	}
}
