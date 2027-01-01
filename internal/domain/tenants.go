package domain

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Tenants: their names, and each one's own settings.
//
// A server for several tenants is configured by environment variables alone, like any
// other. TICKET_MCP_TENANTS names the tenants, and each one's settings are the usual
// variables behind its own prefix, such as TENANT_ACME__TICKET_MCP_SCOPES. A tenant sees
// only its own. A setting left unprefixed is refused rather than shared, so that no tenant
// can fall back to another's credentials, identity provider or rules.

// DefaultTenant is the tenant a server for one is, and the one older state belongs to.
const DefaultTenant = "default"

const (
	tenantNameLength = 31
	// Set for the whole server, it turns writes off for every tenant: it only narrows.
	readOnlySetting = "TICKET_MCP_READ_ONLY"
)

// Also used in URL paths and, in capitals with "_" for "-", in variable names. No leading,
// trailing or doubled hyphen, so that no two names give prefixes that overlap.
var tenantName = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// PerTenant names the settings that each tenant has of its own.
var PerTenant = []string{
	"JIRA_API_TOKEN", "JIRA_CLOUD_ID", "JIRA_EMAIL", "JIRA_SITE_URL", "JIRA_TRANSITIONS",
	"SERVICENOW_AUTH", "SERVICENOW_CLIENT_ID", "SERVICENOW_CLIENT_SECRET", "SERVICENOW_INSTANCE_URL",
	"SERVICENOW_JWT_KEY_FILE", "SERVICENOW_JWT_KEY_ID", "SERVICENOW_PASSWORD", "SERVICENOW_USER",
	"SLACK_BOT_TOKEN", "SLACK_SIGNING_SECRET",
	"TICKET_MCP_ALGORITHMS", "TICKET_MCP_ALLOWED_ORIGINS", "TICKET_MCP_APPROVAL_CLIENT_ID",
	"TICKET_MCP_APPROVAL_CONNECT_ORIGINS", "TICKET_MCP_AUDIT_LOG_NAME", "TICKET_MCP_BACKEND",
	"TICKET_MCP_CEDAR_POLICIES", "TICKET_MCP_CIBA_CLIENT_ID", "TICKET_MCP_CIBA_CLIENT_SECRET",
	"TICKET_MCP_CIBA_SHOWS_DETAILS", "TICKET_MCP_ISSUER", "TICKET_MCP_JWKS_URL", "TICKET_MCP_POLICY_ENGINE",
	"TICKET_MCP_PUBLIC_URL", readOnlySetting, "TICKET_MCP_SCOPES", "TICKET_MCP_SLACK_CHANNEL",
	"TICKET_MCP_SLACK_TEAM_ID", "TICKET_MCP_TOOLS",
	"ZENDESK_CLIENT_ID", "ZENDESK_CLIENT_SECRET", "ZENDESK_OAUTH_TOKEN", "ZENDESK_URL",
}

// Without these a tenant would quietly get the sample rules or the sample tickets.
var requiredOfTenants = []string{"TICKET_MCP_SCOPES", "TICKET_MCP_BACKEND"}

// CheckTenantName refuses a name that could not stand in a path or a variable's name.
func CheckTenantName(name string) error {
	if len(name) > tenantNameLength || !tenantName.MatchString(name) {
		return fmt.Errorf("a tenant name is up to %d lower-case letters, digits and single hyphens, "+
			"starting with a letter: not %s", tenantNameLength, Repr(Truncate(name, 40)))
	}
	return nil
}

// TenantNames are the names in TICKET_MCP_TENANTS, which has commas between them.
func TenantNames(listed string) ([]string, error) {
	var names []string
	twice := false
	for _, name := range strings.Split(listed, ",") {
		if name = Strip(name); name == "" {
			continue
		}
		if err := CheckTenantName(name); err != nil {
			return nil, err
		}
		twice = twice || slices.Contains(names, name)
		names = append(names, name)
	}
	if names == nil {
		return nil, errors.New("TICKET_MCP_TENANTS names no tenant")
	}
	if twice {
		return nil, errors.New("TICKET_MCP_TENANTS names a tenant twice")
	}
	return names, nil
}

// TenantPrefix is what the names of a tenant's own settings begin with.
func TenantPrefix(name string) string {
	return "TENANT_" + strings.ReplaceAll(strings.ToUpper(name), "-", "_") + "__"
}

// TenantEnvironment is one tenant's settings, under the names that a server for one tenant
// uses. environ is the process's.
func TenantEnvironment(environ map[string]string, name string) (map[string]string, error) {
	if err := CheckTenantName(name); err != nil {
		return nil, err
	}
	prefix := TenantPrefix(name)
	var shared []string
	for _, setting := range PerTenant {
		if setting != readOnlySetting && environ[setting] != "" {
			shared = append(shared, setting)
		}
	}
	if shared != nil {
		slices.Sort(shared)
		return nil, fmt.Errorf("with tenants, set %s for each tenant, as in %s%s, so that no tenant uses another's",
			strings.Join(shared, ", "), prefix, shared[0])
	}
	values := map[string]string{}
	var unknown []string
	for key, value := range environ {
		setting, own := strings.CutPrefix(key, prefix)
		if !own {
			continue
		}
		values[setting] = value
		if !slices.Contains(PerTenant, setting) {
			unknown = append(unknown, setting)
		}
	}
	if unknown != nil {
		return nil, fmt.Errorf("%s%s is not a setting a tenant has", prefix, slices.Min(unknown))
	}
	var missing []string
	for _, setting := range requiredOfTenants {
		if values[setting] == "" {
			missing = append(missing, prefix+setting)
		}
	}
	if missing != nil {
		return nil, fmt.Errorf("tenant '%s' needs %s", name, strings.Join(missing, ", "))
	}
	if whole := environ[readOnlySetting]; !slices.Contains([]string{"", "0", "false", "no"}, Lower(Strip(whole))) {
		values[readOnlySetting] = whole
	}
	return values, nil
}
