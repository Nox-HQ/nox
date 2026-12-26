package secrets

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/rules"
)

// secretRule is a compact representation used to define built-in rules in a
// table. Each entry is converted to a rules.Rule by builtinSecretRules().
type secretRule struct {
	id          string
	severity    findings.Severity
	confidence  findings.Confidence
	pattern     string
	description string
	cwe         string
	keywords    []string
	remediation string
	references  []string
	// secretShape, when true, instructs the regex matcher to apply a
	// secret-shape post-filter (entropy + charset + identifier rejection)
	// to matches. Used for vendor-name rules whose loose patterns would
	// otherwise fire on identifier substrings.
	secretShape bool
	// minEntropy overrides the default 3.0 minimum Shannon entropy when
	// secretShape is enabled. Higher values reject more candidates.
	minEntropy float64
	// retires lists rule IDs this rule absorbed, with the pattern each used.
	// See rules.RetiredRule: deleting a duplicate ID outright would un-waive
	// every finding an operator accepted under it, because baselines hash the
	// rule ID and VEX statements and nox:ignore comments name it directly.
	retires []rules.RetiredRule
	// validate, when set, vetoes individual matches after the pattern has
	// accepted them (see rules.Rule.ValidateMatch). It carries the part of a
	// rule's meaning a regex cannot express in one pass, such as "the
	// password component is not a template placeholder".
	validate func(string) bool
	// optIn: see rules.Rule.OptIn.
	optIn bool
	// shapeGroup names the capture group the secret-shape filter scores, so
	// a keyword-bound rule is judged on its value rather than its key.
	shapeGroup string
	// reportAnchor is a pattern naming the part of the match the finding is
	// reported on (see rules.ReportAnchorKey). For a rule whose pattern has to
	// consume context to reach the credential, this is the credential.
	reportAnchor string
	// genericFallback ranks the rule below every other on a shared span (see
	// classifyRuleSpecificity), so it only reports what nothing else does.
	genericFallback bool
	// filePatterns restricts the rule to files matching these globs (see
	// rules.Rule.FilePatterns). For a rule whose format is only meaningful in
	// one kind of file, such as a Terraform attribute name.
	filePatterns []string
}

// sec371Pattern is SEC-371's JWT pattern, defined once. SEC-371 leaves every
// Supabase project key to SEC-100 and SEC-105, which is only safe while they
// match at least what SEC-371 matches: a key reached by SEC-371's pattern
// alone would be excluded there and claimed by nothing. So both take this
// definition rather than a copy, and TestSupabaseRulesCoverEverythingSEC371Matches
// holds the invariant on the built rule set.
const sec371Pattern = `eyJ[A-Za-z0-9_-]{11,}\.eyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]+`

// sec371Keywords returns SEC-371's keyword pre-filter. A function, not a
// shared slice, so a rule that appends to its copy cannot change another's.
func sec371Keywords() []string { return []string{"eyj"} }

// builtinSecretRules returns all built-in secret detection rules.
func builtinSecretRules() []*rules.Rule {
	defs := []secretRule{
		// -----------------------------------------------------------------
		// Cloud Providers (SEC-001 to SEC-015)
		// -----------------------------------------------------------------
		{
			id: "SEC-001", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b`,
			description: "AWS Access Key ID detected",
			cwe:         "CWE-798", keywords: []string{"akia", "asia", "abia", "acca", "a3t"},
			remediation: "Use environment variables or AWS IAM roles instead of hard-coded keys. Rotate the exposed key immediately via the AWS console.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html", "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"},
		},
		{
			id: "SEC-002", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     `(?i)aws_secret_access_key\s*[=:]\s*["']?[A-Za-z0-9/+=]{40}`,
			description: "AWS Secret Access Key detected",
			cwe:         "CWE-798", keywords: []string{"aws_secret"},
			remediation: "Use environment variables or AWS Secrets Manager. Remove the key from source and rotate it immediately via the AWS console.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html", "https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html"},
		},
		{
			id: "SEC-006", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`,
			description: "AWS MWS Key detected",
			cwe:         "CWE-798", keywords: []string{"amzn.mws"},
			remediation: "Store MWS keys in a secrets manager. Rotate the key in Amazon Seller Central.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-007", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `AIza[0-9A-Za-z\-_]{35}`,
			description: "GCP API Key detected",
			cwe:         "CWE-798", keywords: []string{"aiza"},
			remediation: "Restrict the API key in the GCP Console and use application default credentials instead.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html", "https://cloud.google.com/docs/authentication/api-keys"},
			// SEC-569 ("Detected Gemini API Key") is retired here. A Gemini key
			// IS a Google API key -- the same `AIza` + 35 format this rule
			// already matches -- so the coverage it was named for was never
			// missing. What SEC-569 actually held was `\b[a-zA-Z0-9]{24}\b`
			// keyed on the word "gemini", which cannot match an AIza key (39
			// characters, and the prefix is not in the class) and instead
			// matched any 24-character run near the word. Measured on the
			// pinned corpus: 1,097 findings, 78.9% of all remaining class-C
			// volume, every one of them in Google API response fixtures where
			// "gemini" is the MODEL NAME -- request ids, not credentials.
			//
			// Narrowing it to the real format would have made a fourth rule
			// matching what SEC-007, SEC-415 and SEC-806 already match, so it
			// is retired rather than redesigned.
			retires: []rules.RetiredRule{
				{ID: "SEC-569", Pattern: `\b[a-zA-Z0-9]{24}\b`},
				// SEC-115 ("Gemini / GCP API key") and SEC-415 ("Detected GCP
				// API Key") carried this rule's exact pattern. dedup.go already
				// named SEC-007 the sole canonical owner of the `AIza` prefix,
				// so both were being dropped at runtime on every span this rule
				// matched; retiring them makes the rule set say what the
				// scanner already did.
				{ID: "SEC-115", Pattern: `AIza[0-9A-Za-z\-_]{35}`},
				{ID: "SEC-415", Pattern: `AIza[0-9A-Za-z\-_]{35}`},
			},
		},
		{
			id: "SEC-008", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     `(?i)"type"\s*:\s*"service_account"`,
			description: "GCP Service Account JSON detected",
			cwe:         "CWE-798", keywords: []string{"service_account"},
			remediation: "Use workload identity federation instead of service account key files. Delete and rotate the key in GCP IAM.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html", "https://cloud.google.com/iam/docs/workload-identity-federation"},
		},
		{
			id: "SEC-009", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(client_secret|client-secret)\s*[=:]\s*['"][0-9a-zA-Z~._\-]{34,}['"]`,
			description: "Azure AD Client Secret detected",
			cwe:         "CWE-798", keywords: []string{"client_secret", "client-secret"},
			remediation: "Use managed identities or certificate-based authentication. Rotate the secret in Azure AD.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-010", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `dop_v1_[a-f0-9]{64}`,
			description: "DigitalOcean Personal Access Token detected",
			cwe:         "CWE-798", keywords: []string{"dop_v1_"},
			remediation: "Revoke the token in the DigitalOcean control panel and use environment variables.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-011", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `doo_v1_[a-f0-9]{64}`,
			description: "DigitalOcean OAuth Token detected",
			cwe:         "CWE-798", keywords: []string{"doo_v1_"},
			remediation: "Revoke the token in the DigitalOcean control panel and use environment variables.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-012", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)heroku[a-z0-9_ .\-]*[=:]\s*["']?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`,
			description: "Heroku API Key detected",
			cwe:         "CWE-798", keywords: []string{"heroku"},
			remediation: "Regenerate the API key via 'heroku authorizations:create' and store in environment variables.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-013", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `\bLTAI[A-Za-z0-9]{12,20}\b`,
			description: "Alibaba Cloud Access Key detected",
			cwe:         "CWE-798", keywords: []string{"ltai"},
			remediation: "Rotate the key in the Alibaba Cloud console and use RAM roles instead.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-014", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `(?i)ibm[a-z0-9_ .\-]*[=:]\s*["']?[A-Za-z0-9_\-]{44}`,
			description: "IBM Cloud API Key detected",
			cwe:         "CWE-798", keywords: []string{"ibm"},
			remediation: "Rotate the API key in IBM Cloud IAM and use environment variables.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			// SEC-533 was a bare 44-character pattern gated on the word "ibm" -- the
			// same shape this rule already required, minus the binding. It matched
			// `iBm` occurring inside a PEM certificate's base64. Retired only after
			// this rule was taught to accept a QUOTED value, which it could not
			// before, and while it could not SEC-533 was the sole cover for the
			// normal spelling.
			retires: []rules.RetiredRule{
				{ID: "SEC-533", Pattern: `\b[a-zA-Z0-9_-]{44}\b`},
			},
		},
		{
			id: "SEC-015", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `dapi[a-f0-9]{32}`,
			description: "Databricks API Token detected",
			cwe:         "CWE-798", keywords: []string{"dapi"},
			remediation: "Revoke the token in Databricks settings and generate a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Source Control (SEC-003, SEC-016 to SEC-022)
		// -----------------------------------------------------------------
		{
			id: "SEC-003", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			// \b on the left — same seam as SEC-147: `TestProcessHigh|s_Lows…`
			// supplies `ghs_` followed by 36+ identifier characters.
			pattern:     `\bgh[pso]_[A-Za-z0-9_]{36,}`,
			description: "GitHub Personal Access Token detected",
			cwe:         "CWE-798", keywords: []string{"ghp_", "ghs_", "gho_"},
			remediation: "Revoke the token at github.com/settings/tokens and generate a new one. Use GITHUB_TOKEN environment variable or GitHub Actions secrets.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html", "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens"},
		},
		{
			id: "SEC-016", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `github_pat_[A-Za-z0-9_]{82}`,
			description: "GitHub Fine-Grained Personal Access Token detected",
			cwe:         "CWE-798", keywords: []string{"github_pat_"},
			remediation: "Revoke the token at github.com/settings/tokens and generate a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-017", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `ghu_[A-Za-z0-9_]{36,}`,
			description: "GitHub App User-to-Server Token detected",
			cwe:         "CWE-798", keywords: []string{"ghu_"},
			remediation: "Revoke the GitHub App installation and regenerate tokens.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-018", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `glpat-[A-Za-z0-9\-_]{20,}`,
			description: "GitLab Personal Access Token detected",
			cwe:         "CWE-798", keywords: []string{"glpat-"},
			remediation: "Revoke the token in GitLab user settings and use CI/CD variables.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-019", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `glptt-[A-Za-z0-9\-_]{20,}`,
			description: "GitLab Pipeline Trigger Token detected",
			cwe:         "CWE-798", keywords: []string{"glptt-"},
			remediation: "Revoke the trigger token in GitLab CI/CD settings and rotate.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-020", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `glrt-[A-Za-z0-9\-_]{20,}`,
			description: "GitLab Runner Registration Token detected",
			cwe:         "CWE-798", keywords: []string{"glrt-"},
			remediation: "Reset the runner registration token in GitLab admin settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-021", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)bitbucket[a-z0-9_ .\-]*secret\s*[=:]\s*['"][A-Za-z0-9]{32,}['"]`,
			description: "Bitbucket Client Secret detected",
			cwe:         "CWE-798", keywords: []string{"bitbucket"},
			remediation: "Regenerate the OAuth consumer secret in Bitbucket workspace settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-022", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `bbdc-[A-Za-z0-9]{32,}`,
			description: "Bitbucket HTTP Access Token detected",
			cwe:         "CWE-798", keywords: []string{"bbdc-"},
			remediation: "Revoke the HTTP access token in Bitbucket repository settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Communication Platforms (SEC-023 to SEC-029)
		// -----------------------------------------------------------------
		{
			id: "SEC-023", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,}`,
			description: "Slack Bot Token detected",
			cwe:         "CWE-798", keywords: []string{"xoxb"},
			remediation: "Regenerate the bot token in Slack app settings and store in environment variables.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html", "https://api.slack.com/authentication/token-types"},
		},
		{
			id: "SEC-024", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     `xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}`,
			description: "Slack User Token detected",
			cwe:         "CWE-798", keywords: []string{"xoxp"},
			remediation: "Regenerate the user token and use bot tokens where possible.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-025", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24,}`,
			description: "Slack Webhook URL detected",
			cwe:         "CWE-798", keywords: []string{"hooks.slack.com"},
			remediation: "Regenerate the webhook URL in Slack app settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-026", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(discord[a-z0-9_ .\-]*token)\s*[=:]\s*['"]?[A-Za-z0-9._\-]{59,}['"]?`,
			description: "Discord Bot Token detected",
			cwe:         "CWE-798", keywords: []string{"discord"},
			remediation: "Regenerate the bot token in the Discord developer portal.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-027", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+`,
			description: "Discord Webhook URL detected",
			cwe:         "CWE-798", keywords: []string{"discord.com/api/webhooks", "discordapp.com/api/webhooks"},
			remediation: "Delete and recreate the webhook in Discord channel settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-028", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `[0-9]{8,10}:[A-Za-z0-9_-]{35}`,
			description: "Telegram Bot Token detected",
			cwe:         "CWE-798", keywords: []string{"telegram", "bot"},
			remediation: "Revoke the bot token via BotFather on Telegram and generate a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-029", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[0-9a-f\-]+`,
			description: "Microsoft Teams Webhook URL detected",
			cwe:         "CWE-798", keywords: []string{"webhook.office.com"},
			remediation: "Delete and recreate the Teams webhook connector.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Payment Processors (SEC-030 to SEC-038)
		// -----------------------------------------------------------------
		{
			id: "SEC-030", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     `(?:sk_(?:test|live)|rk_(?:test|live))_[A-Za-z0-9]{20,}`,
			description: "Stripe API Key detected",
			cwe:         "CWE-798", keywords: []string{"sk_test", "sk_live", "rk_test", "rk_live"},
			remediation: "Roll the API key in the Stripe dashboard and use environment variables.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html", "https://stripe.com/docs/keys"},
			// SEC-548, SEC-551 and SEC-554 all carried `sk_live_[a-zA-Z0-9]{24}`
			// -- a prefix that belongs to Stripe alone. SEC-548 was a second
			// Stripe rule; the other two claimed it for vendors that do not use
			// it. Square's real access tokens are `EAAA` (production, 64 chars)
			// or `sq0atp-` (sandbox), which SEC-336 already matches; PayPal
			// issues a client id and secret exchanged for a bearer token and has
			// no such prefix at all.
			//
			// So neither had any correct output: on the only input they could
			// match they named the wrong vendor, which is worse than silence --
			// it sends an operator to rotate a credential that does not exist
			// while the Stripe key that does goes unnamed. dedup.go already made
			// SEC-030 the sole owner of this prefix, so all three were being
			// dropped at runtime; this makes the rule set say so.
			retires: []rules.RetiredRule{
				{ID: "SEC-548", Pattern: `sk_live_[a-zA-Z0-9]{24}`},
				{ID: "SEC-551", Pattern: `sk_live_[a-zA-Z0-9]{24}`},
				{ID: "SEC-554", Pattern: `sk_live_[a-zA-Z0-9]{24}`},
			},
		},
		{
			id: "SEC-031", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `whsec_[A-Za-z0-9+/=]{32,}`,
			description: "Stripe Webhook Secret detected",
			cwe:         "CWE-798", keywords: []string{"whsec_"},
			remediation: "Roll the webhook signing secret in the Stripe dashboard.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-032", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `sq0atp-[A-Za-z0-9\-_]{22,}`,
			description: "Square Access Token detected",
			cwe:         "CWE-798", keywords: []string{"sq0atp-"},
			remediation: "Rotate the token in the Square Developer Dashboard.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-033", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `sq0csp-[A-Za-z0-9\-_]{43,}`,
			description: "Square OAuth Secret detected",
			cwe:         "CWE-798", keywords: []string{"sq0csp-"},
			remediation: "Rotate the OAuth secret in the Square Developer Dashboard.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-034", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `shpss_[a-fA-F0-9]{32}`,
			description: "Shopify Shared Secret detected",
			cwe:         "CWE-798", keywords: []string{"shpss_"},
			remediation: "Rotate the shared secret in Shopify app settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			retires: []rules.RetiredRule{
				{ID: "SEC-321", Pattern: `shpss_[a-fA-F0-9]{32}`},
			},
		},
		{
			id: "SEC-035", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `shpat_[a-fA-F0-9]{32}`,
			description: "Shopify Access Token detected",
			cwe:         "CWE-798", keywords: []string{"shpat_"},
			remediation: "Revoke the access token in Shopify admin and generate a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			retires: []rules.RetiredRule{
				{ID: "SEC-318", Pattern: `shpat_[a-fA-F0-9]{32}`},
			},
		},
		{
			id: "SEC-036", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `shpca_[a-fA-F0-9]{32}`,
			description: "Shopify Custom App Token detected",
			cwe:         "CWE-798", keywords: []string{"shpca_"},
			remediation: "Revoke and regenerate the custom app token in Shopify admin.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			retires: []rules.RetiredRule{
				{ID: "SEC-319", Pattern: `shpca_[a-fA-F0-9]{32}`},
			},
		},
		{
			id: "SEC-037", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `shppa_[a-fA-F0-9]{32}`,
			description: "Shopify Private App Token detected",
			cwe:         "CWE-798", keywords: []string{"shppa_"},
			remediation: "Revoke and regenerate the private app token in Shopify admin.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			retires: []rules.RetiredRule{
				{ID: "SEC-320", Pattern: `shppa_[a-fA-F0-9]{32}`},
			},
		},
		{
			id: "SEC-038", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     `access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32}`,
			description: "PayPal Braintree Access Token detected",
			cwe:         "CWE-798", keywords: []string{"access_token$production$"},
			remediation: "Revoke the access token in the Braintree control panel.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			retires: []rules.RetiredRule{
				{ID: "SEC-142", Pattern: `access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32}`},
			},
		},

		// -----------------------------------------------------------------
		// AI/ML Providers (SEC-039 to SEC-044)
		// -----------------------------------------------------------------
		{
			id: "SEC-039", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}`,
			description: "OpenAI API Key detected",
			cwe:         "CWE-798", keywords: []string{"sk-", "t3blbkfj"},
			remediation: "Revoke the key at platform.openai.com/api-keys and generate a new one. Use environment variables.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-040", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `sk-proj-[A-Za-z0-9\-_]{80,}`,
			description: "OpenAI Project API Key detected",
			cwe:         "CWE-798", keywords: []string{"sk-proj-"},
			remediation: "Revoke the key at platform.openai.com/api-keys and generate a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-041", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `sk-ant-api[a-zA-Z0-9\-_]{80,}`,
			description: "Anthropic API Key detected",
			cwe:         "CWE-798", keywords: []string{"sk-ant-api"},
			remediation: "Revoke the key in the Anthropic Console and generate a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-042", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `hf_[A-Za-z0-9]{34,}`,
			description: "HuggingFace Token detected",
			cwe:         "CWE-798", keywords: []string{"hf_"},
			remediation: "Revoke the token in HuggingFace account settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-043", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `r8_[A-Za-z0-9]{38,}`,
			description: "Replicate API Token detected",
			cwe:         "CWE-798", keywords: []string{"r8_"},
			remediation: "Regenerate the token in Replicate account settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-044", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)cohere[a-z0-9_ .\-]*[=:]\s*['"]?[A-Za-z0-9]{40}['"]?`,
			description: "Cohere API Key detected",
			cwe:         "CWE-798", keywords: []string{"cohere"},
			remediation: "Regenerate the API key in the Cohere dashboard.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// DevOps & CI/CD (SEC-045 to SEC-056)
		// -----------------------------------------------------------------
		{
			id: "SEC-045", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `npm_[A-Za-z0-9]{36,}`,
			description: "NPM Access Token detected",
			cwe:         "CWE-798", keywords: []string{"npm_"},
			remediation: "Revoke the token on npmjs.com and generate a new one. Use npm automation tokens in CI.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-046", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			// A PyPI token is a base64url macaroon whose first caveat is the
			// registry location, so every real one starts with the encoding
			// of "pypi.org" or "test.pypi.org". `pypi-` plus sixteen
			// characters matched the job name `pypi-build-and-release`.
			pattern:     `pypi-(?:AgEIcHlwaS5vcmc|AgENdGVzdC5weXBpLm9yZw)[A-Za-z0-9\-_]{50,}`,
			description: "PyPI Upload Token detected",
			cwe:         "CWE-798", keywords: []string{"pypi-"},
			remediation: "Revoke the token on pypi.org and generate a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-047", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `rubygems_[a-f0-9]{48}`,
			description: "RubyGems API Token detected",
			cwe:         "CWE-798", keywords: []string{"rubygems_"},
			remediation: "Revoke the token on rubygems.org and generate a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-048", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\boy2[A-Za-z0-9]{43}\b`,
			description: "NuGet API Key detected",
			cwe:         "CWE-798", keywords: []string{"oy2"},
			remediation: "Regenerate the API key on nuget.org.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-049", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `dckr_pat_[A-Za-z0-9\-_]{27,}`,
			description: "Docker Hub Personal Access Token detected",
			cwe:         "CWE-798", keywords: []string{"dckr_pat_"},
			remediation: "Revoke the token in Docker Hub security settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-050", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `[a-zA-Z0-9]{14}\.atlasv1\.[a-zA-Z0-9\-_]{60,}`,
			description: "Terraform Cloud/Enterprise API Token detected",
			cwe:         "CWE-798", keywords: []string{"atlasv1"},
			remediation: "Regenerate the token in Terraform Cloud settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-051", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     `hvs\.[A-Za-z0-9]{24,}`,
			description: "HashiCorp Vault Service Token detected",
			cwe:         "CWE-798", keywords: []string{"hvs."},
			remediation: "Revoke the token using 'vault token revoke' and issue a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-052", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     `hvb\.[A-Za-z0-9]{24,}`,
			description: "HashiCorp Vault Batch Token detected",
			cwe:         "CWE-798", keywords: []string{"hvb."},
			remediation: "Revoke the batch token and issue a new one from Vault.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-053", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)fastly[a-z0-9_ .\-]*[=:]\s*['"]?[A-Za-z0-9\-_]{32}['"]?`,
			description: "Fastly API Key detected",
			cwe:         "CWE-798", keywords: []string{"fastly"},
			remediation: "Regenerate the API token in Fastly account settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			// SEC-536 and SEC-476 were bare 32-character patterns gated on the word
			// "fastly". This rule binds the key name to the value.
			retires: []rules.RetiredRule{
				{ID: "SEC-536", Pattern: `[a-zA-Z0-9]{32}`},
				{ID: "SEC-476", Pattern: `[a-zA-Z0-9_-]{32}`},
			},
		},
		{
			id: "SEC-054", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `dp\.pt\.[A-Za-z0-9]{43,}`,
			description: "Doppler API Token detected",
			cwe:         "CWE-798", keywords: []string{"dp.pt."},
			remediation: "Revoke the token in Doppler and generate a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-055", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			// crates.io: "cio" + exactly 32 alphanumerics (crates_io_database
			// utils/token.rs). `{36,}` matched no real token, only base64 runs.
			pattern:     `\bcio[a-zA-Z0-9]{32}\b`,
			description: "Cargo Registry Token detected",
			cwe:         "CWE-798", keywords: []string{"cio"},
			remediation: "Revoke the token on crates.io and generate a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-056", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `glc_[A-Za-z0-9+/=]{32,}`,
			description: "Grafana Cloud Token detected",
			cwe:         "CWE-798", keywords: []string{"glc_"},
			remediation: "Regenerate the token in Grafana Cloud settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// SaaS & APIs (SEC-057 to SEC-072)
		// -----------------------------------------------------------------
		{
			id: "SEC-057", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `SK[0-9a-fA-F]{32}`,
			description: "Twilio API Key detected",
			cwe:         "CWE-798", keywords: []string{"twilio", "sk"},
			remediation: "Delete and regenerate the API key in the Twilio console.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-058", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}`,
			description: "SendGrid API Key detected",
			cwe:         "CWE-798", keywords: []string{"sg."},
			remediation: "Delete and recreate the API key in SendGrid settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-059", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `[a-f0-9]{32}-us[0-9]{1,2}`,
			description: "Mailchimp API Key detected",
			cwe:         "CWE-798", keywords: []string{"mailchimp", "-us"},
			remediation: "Regenerate the API key in Mailchimp account settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			retires: []rules.RetiredRule{
				{ID: "SEC-378", Pattern: `[a-f0-9]{32}-us[0-9]{1,2}`},
			},
		},
		{
			id: "SEC-060", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(mailgun[a-z0-9_ .\-]*key)\s*[=:]\s*['"]?key-[a-f0-9]{32}['"]?`,
			description: "Mailgun API Key detected",
			cwe:         "CWE-798", keywords: []string{"mailgun"},
			remediation: "Rotate the API key in Mailgun domain settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-061", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(datadog[a-z0-9_ .\-]*key)\s*[=:]\s*['"]?[a-f0-9]{32,40}['"]?`,
			description: "Datadog API Key detected",
			cwe:         "CWE-798", keywords: []string{"datadog"},
			remediation: "Rotate the API key in Datadog organization settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-062", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `NRAK-[A-Z0-9]{27}`,
			description: "New Relic API Key detected",
			cwe:         "CWE-798", keywords: []string{"nrak-"},
			remediation: "Delete and regenerate the key in New Relic API key management.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-063", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(pagerduty[a-z0-9_ .\-]*key)\s*[=:]\s*['"]?[A-Za-z0-9+/]{20,}['"]?`,
			description: "PagerDuty API Key detected",
			cwe:         "CWE-798", keywords: []string{"pagerduty"},
			remediation: "Regenerate the API key in PagerDuty account settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-064", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(airtable[a-z0-9_ .\-]*key)\s*[=:]\s*['"]?key[A-Za-z0-9]{14}['"]?`,
			description: "Airtable API Key detected",
			cwe:         "CWE-798", keywords: []string{"airtable"},
			remediation: "Regenerate the API key in Airtable account settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-065", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(algolia[a-z0-9_ .\-]*key)\s*[=:]\s*['"]?[a-f0-9]{32}['"]?`,
			description: "Algolia API Key detected",
			cwe:         "CWE-798", keywords: []string{"algolia"},
			remediation: "Rotate the API key in Algolia dashboard.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-066", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `lin_api_[A-Za-z0-9]{40,}`,
			description: "Linear API Key detected",
			cwe:         "CWE-798", keywords: []string{"lin_api_"},
			remediation: "Revoke the API key in Linear settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-067", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `PMAK-[A-Za-z0-9]{24}-[A-Za-z0-9]{34}`,
			description: "Postman API Key detected",
			cwe:         "CWE-798", keywords: []string{"pmak-"},
			remediation: "Regenerate the API key in Postman account settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-068", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(okta[a-z0-9_ .\-]*token)\s*[=:]\s*['"]?[A-Za-z0-9\-_]{42}['"]?`,
			description: "Okta API Token detected",
			cwe:         "CWE-798", keywords: []string{"okta"},
			remediation: "Revoke the token in Okta admin console and create a new one.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-069", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(contentful[a-z0-9_ .\-]*token)\s*[=:]\s*['"]?[A-Za-z0-9\-_]{43,}['"]?`,
			description: "Contentful Delivery Token detected",
			cwe:         "CWE-798", keywords: []string{"contentful"},
			remediation: "Rotate the token in Contentful space settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-070", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?:live|test)_[a-f0-9]{32,}`,
			description: "Lob API Key detected",
			cwe:         "CWE-798", keywords: []string{"live_", "test_", "lob"},
			remediation: "Rotate the API key in Lob dashboard settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-071", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `sbp_[a-f0-9]{40}`,
			description: "Supabase API Key detected",
			cwe:         "CWE-798", keywords: []string{"sbp_"},
			remediation: "Rotate the key in Supabase project settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-072", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(confluent[a-z0-9_ .\-]*key)\s*[=:]\s*['"]?[A-Za-z0-9]{16,}['"]?`,
			description: "Confluent API Key/Secret detected",
			cwe:         "CWE-798", keywords: []string{"confluent"},
			remediation: "Rotate the API key in Confluent Cloud settings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Database & Infrastructure (SEC-073 to SEC-076)
		// -----------------------------------------------------------------
		{
			id: "SEC-073", severity: findings.SeverityCritical, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(mysql|postgres(?:ql)?|mssql|sqlserver|oracle|mariadb)://[^:\n]+:[^@\n]+@[^\s'"]+`,
			validate:    isURLCredentialLiteral,
			description: "Database Connection String with credentials detected",
			cwe:         "CWE-798", keywords: []string{"://"},
			remediation: "Use environment variables or a secrets manager for database connection strings.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-074", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     `mongodb\+srv://[^:\n]+:[^@\n]+@[^\s'"]+`,
			validate:    isURLCredentialLiteral,
			description: "MongoDB SRV Connection String with credentials detected",
			cwe:         "CWE-798", keywords: []string{"mongodb+srv://"},
			remediation: "Use environment variables for MongoDB connection strings. Rotate the database password.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-075", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(firebase[a-z0-9_ .\-]*key)\s*[=:]\s*['"]?AIza[0-9A-Za-z\-_]{35}['"]?`,
			description: "Firebase API Key detected",
			cwe:         "CWE-798", keywords: []string{"firebase"},
			remediation: "Restrict the API key in Firebase console. Use App Check for additional security.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-076", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     `rediss?://[^:\n]+:[^@\n]+@[^\s'"]+`,
			validate:    isURLCredentialLiteral,
			description: "Redis URL with password detected",
			cwe:         "CWE-798", keywords: []string{"redis://", "rediss://"},
			remediation: "Use environment variables for Redis connection strings. Rotate the password.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Crypto & Keys (SEC-004, SEC-077 to SEC-079)
		// -----------------------------------------------------------------
		{
			id: "SEC-004", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     `-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY-----[ \t]*(?:\r?\n|(?:\\r)?\\n)(?:[A-Za-z][A-Za-z-]*: [^\r\n\\]*(?:\r?\n|(?:\\r)?\\n))*(?:\r?\n|(?:\\r)?\\n)?[A-Za-z0-9+/=]{40,}`,
			description: "Private key header detected",
			cwe:         "CWE-321", keywords: []string{"-----begin"},
			remediation: "Remove the private key from source control. Store keys in a secrets manager or use encrypted key storage. Regenerate the key pair if it was committed.",
			references:  []string{"https://cwe.mitre.org/data/definitions/321.html"},
		},
		{
			id: "SEC-077", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			// The C2SP age spec defines two identities, both Bech32 over a
			// 32-byte payload (58 data characters with the checksum): X25519
			// with HRP AGE-SECRET-KEY- and the ML-KEM768-X25519 hybrid with
			// AGE-SECRET-KEY-PQ-. This rule predates the hybrid and matched
			// only the first, so the spec's own PQ example went unreported in
			// an age-keygen file (concrete-witness research, #814).
			//
			// Bech32 is single-case in EITHER case (BIP-173), so a lowercase
			// identity is an identity; nothing known writes one, and covering
			// it costs no precision behind a prefix this specific. Mixed case
			// is not Bech32 and is not matched. The checksum is verified as
			// evidence, not as a gate: see verifyAgeIdentity.
			pattern:     `AGE-SECRET-KEY-(?:PQ-)?1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}|age-secret-key-(?:pq-)?1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}`,
			description: "Age secret key detected",
			cwe:         "CWE-321", keywords: []string{"age-secret-key"},
			remediation: "Remove the secret key from source and regenerate with 'age-keygen'.",
			references:  []string{"https://cwe.mitre.org/data/definitions/321.html"},
		},
		{
			id: "SEC-078", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			// nox:ignore SEC-078 -- rule definition, not a real finding
			pattern:     `(?i)-----BEGIN PGP PRIVATE KEY BLOCK-----[ \t]*(?:\r?\n|(?:\\r)?\\n)(?:[A-Za-z][A-Za-z-]*: [^\r\n\\]*(?:\r?\n|(?:\\r)?\\n))*(?:\r?\n|(?:\\r)?\\n)?[A-Za-z0-9+/=]{40,}`,
			description: "PGP Private Key Block detected",
			cwe:         "CWE-321", keywords: []string{"pgp private key"},
			remediation: "Remove the PGP private key from source control. Revoke and regenerate the key pair.",
			references:  []string{"https://cwe.mitre.org/data/definitions/321.html"},
		},
		{
			id: "SEC-079", severity: findings.SeverityMedium, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(password|passphrase|pass)\s*[=:]\s*['"][^'"\n]{4,}['"][ \t]*.*\.(p12|pfx)`,
			description: "PKCS12/PFX file password reference detected",
			cwe:         "CWE-321", keywords: []string{".p12", ".pfx"},
			remediation: "Store PKCS12/PFX passwords in a secrets manager, not in source code.",
			references:  []string{"https://cwe.mitre.org/data/definitions/321.html"},
		},

		// -----------------------------------------------------------------
		// Generic Patterns (SEC-005, SEC-080 to SEC-086)
		// -----------------------------------------------------------------
		{
			id: "SEC-005", severity: findings.SeverityMedium, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(api[_-]?key|apikey|api[_-]?secret)\s*[=:]\s*['"][A-Za-z0-9]{16,}['"]`,
			description: "Generic API key assignment detected",
			cwe:         "CWE-798", keywords: []string{"api_key", "apikey", "api-key", "api_secret", "api-secret"},
			// SEC-696 ("Detected Timber API Key") is retired here.
			//
			// It was one of 69 rules imported from Gitleaks with the shape
			// `[a-zA-Z0-9]{32}` plus a single vendor keyword, and the only one
			// of the 69 whose keyword is an ordinary English word AND which
			// carries no secret-shape post-filter. (SEC-692 "elk" and SEC-697
			// "literal" have the same problem with the keyword; both set
			// secretShape with a minimum entropy.) So its entire discriminating
			// signal was the word "timber" appearing near a 32-character run.
			//
			// Measured, and the measurement is what decides it. On the shape
			// the rule exists for —
			//
			//	timber_api_key = "<32 alphanumerics>"
			//
			// SEC-696 does not reach the output at all: this rule wins the
			// dedup contest and reports it. On the shape it gets wrong —
			//
			//	see timber docs: <32 alphanumerics>
			//
			// SEC-696 is the ONLY rule that fires. It was suppressed exactly
			// where it was right and was the sole reporter exactly where it was
			// wrong, which is not a threshold that needs tuning but a rule with
			// no unique correct output. In reitit it produced 421 findings from
			// one fake street address ("2114 timber wolf trail") in generated
			// JSON, and after #633 and #638 it produces none anywhere in the
			// corpus.
			//
			// The alias keeps waivers resolving on the api_key form. A Timber
			// key written some other way is reported by SEC-161 instead, which
			// does not carry the alias — a retired ID may have only one host
			// (rules_dedup_test.go), and this is the host that covers the form
			// the rule was named for.
			// SEC-692 ("ELK Stack") and SEC-697 ("Literal") are retired here too,
			// measured the same way and with the same result. Both carry a
			// secret-shape post-filter that SEC-696 lacked, and it does not
			// save them: that filter rejects identifiers and dictionary words,
			// not the random 32-character runs these rules are looking at.
			//
			//	elk_api_key = "<32 alphanumerics>"        -> SEC-005 reports it,
			//	                                            the vendor rule does not
			//	see elk migration docs: <32 alnum>       -> the vendor rule is
			//	                                            the ONLY reporter
			//	the literal build hash is <32 alnum>     -> likewise
			//
			// These three are the only rules of the 69 whose single keyword is
			// an ordinary English word, which is what makes the prose case
			// reachable at all. `datadog`, `adyen`, `sentry` and the rest do not
			// appear beside a 32-character run by accident.
			retires: []rules.RetiredRule{
				{ID: "SEC-696", Pattern: `[a-zA-Z0-9]{32}`},
				{ID: "SEC-692", Pattern: `\b[a-zA-Z0-9]{32}\b`},
				{ID: "SEC-697", Pattern: `\b[a-zA-Z0-9]{32}\b`},
			},
			remediation: "Move API keys to environment variables or a secrets manager. Avoid committing credentials to version control.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-080", severity: findings.SeverityMedium, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(password|passwd|pwd)\s*[=:]\s*['"][^'"\n]{8,}['"]`,
			description: "Generic password assignment detected",
			cwe:         "CWE-798", keywords: []string{"password", "passwd", "pwd"},
			validate:    isQuotedPasswordValue,
			remediation: "Use environment variables or a secrets manager for passwords.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-081", severity: findings.SeverityMedium, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(secret|credential)[_-]?\s*[=:]\s*['"][A-Za-z0-9+/=]{16,}['"]`,
			description: "Generic secret assignment detected",
			cwe:         "CWE-798", keywords: []string{"secret", "credential"},
			remediation: "Use environment variables or a secrets manager for secrets and credentials.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		// The `(?:[-\[]\s*)?` is a YAML sequence indicator — block form `- x`
		// and flow form `[x]` — and it is the difference between reading an HTTP
		// header map and not.
		//
		// Go's `\s` matches a newline, so `authorization:\n  Bearer x` already
		// worked. What did not is the form every recorded HTTP exchange and most
		// header maps actually use, because a header may repeat and so is a
		// LIST:
		//
		//	    headers:
		//	      authorization:
		//	      - Bearer sk-proj-…
		//
		// `\s*` cannot cross the `-`. Measured: a credential written inline was
		// reported and the identical credential written as a one-element YAML
		// sequence was not — which is the shape a vcrpy cassette records when
		// `filter_headers` was never configured, the single most valuable thing
		// there is to find in one.
		{
			id: "SEC-082", severity: findings.SeverityMedium, confidence: findings.ConfidenceMedium,
			// The key may be quoted: `"Authorization": "Bearer ..."` is how a
			// header is written in JSON, a dict or a fetch() options object, and
			// requiring [=:] straight after the key meant none of those was
			// ever seen. The value must be a token: every one of this rule's
			// 107 findings on the pinned corpus was a placeholder (alice-token,
			// token123, null), and `BEDROCK_AUTH=bearer python` reported
			// "python". isBearerTokenValue asks what SEC-951 asks of a value.
			pattern:     `(?i)(authorization|auth)["']?\s*[=:]\s*(?:[-\[]\s*)?['"]?Bearer\s+[A-Za-z0-9\-_.~+/]+=*['"]?`,
			validate:    isBearerTokenValue,
			description: "Bearer token detected",
			cwe:         "CWE-798", keywords: []string{"bearer"},
			remediation: "Do not hard-code bearer tokens. Use environment variables or a token refresh mechanism.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-083", severity: findings.SeverityMedium, confidence: findings.ConfidenceLow,
			pattern:     `(?i)(authorization|auth)\s*[=:]\s*(?:[-\[]\s*)?['"]?Basic\s+[A-Za-z0-9+/=]{10,}['"]?`,
			description: "Basic auth header detected",
			cwe:         "CWE-798", keywords: []string{"basic"},
			remediation: "Do not hard-code Basic auth credentials. Use environment variables or a credentials provider.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-084", severity: findings.SeverityMedium, confidence: findings.ConfidenceMedium,
			pattern:     `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`,
			description: "JWT token detected",
			cwe:         "CWE-798", keywords: []string{"eyj"},
			remediation: "Do not hard-code JWT tokens. Use a proper authentication flow.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-085", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			// Require an RFC-3986 userinfo component: user:pass@host where
			// neither user nor pass may contain `/`, whitespace, `@`, or `:`
			// (except the single separating colon). Bare URLs without
			// userinfo (e.g. https://opensource.org/licenses/MIT) must not
			// match — see issue #60.
			//
			// The scheme covers the message-broker and mail URLs too. The
			// identifier rules for AMQP and SMTP URLs (SEC-461/462) say "not a
			// credential" and defer embedded credentials to this rule, which
			// only held for http(s) -- `amqp://guest:guest@localhost` went
			// unreported as a credential once their claim was corrected.
			pattern:     `(?:https?|amqps?|smtps?)://[^/\s:@'"<>]+:[^/\s@'"<>]+@[^\s'"<>]+`,
			validate:    isURLCredentialLiteral,
			description: "URL with embedded password detected",
			cwe:         "CWE-798", keywords: []string{"://"},
			remediation: "Remove credentials from URLs. Use environment variables or a credentials provider.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-086", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(db_pass(?:word)?|database_password)\s*[=:]\s*['"][^'"\n]{4,}['"]`,
			description: "Hardcoded database password detected",
			cwe:         "CWE-798", keywords: []string{"db_pass", "database_password"},
			remediation: "Use environment variables or a secrets manager for database passwords.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Cloud/Infra (SEC-087 to SEC-100)
		// -----------------------------------------------------------------
		{
			id: "SEC-087", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)cloudflare[_-]?api[_-]?token\s*[=:]\s*['"]?[A-Za-z0-9_-]{40}`,
			description: "Cloudflare API Token detected",
			cwe:         "CWE-798", keywords: []string{"cloudflare_api_token", "cloudflare-api-token"},
			// SEC-542 claimed the same credential with the pattern
			// `[a-zA-Z0-9]{32,}` and the file-level keyword "cloudflare",
			// which means "this file mentions cloudflare somewhere and
			// contains 32 alphanumeric characters somewhere". On a fixture
			// with a SHA-256 digest five lines below a comment about
			// Cloudflare, it fired; on a real token it fired a second time
			// alongside this rule. Absorbed rather than deleted so waivers
			// written against SEC-542 keep working.
			retires:     []rules.RetiredRule{{ID: "SEC-542", Pattern: `[a-zA-Z0-9]{32,}`}},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-088", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(x-auth-key|cloudflare[_-]?api[_-]?key)\s*[=:]\s*['"]?[a-f0-9]{37}['"]?`,
			description: "Cloudflare API Key detected",
			cwe:         "CWE-798", keywords: []string{"x-auth-key", "cloudflare_api_key", "cloudflare-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-089", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `fo1_[A-Za-z0-9_-]{40,}`,
			description: "Fly.io Access Token detected",
			cwe:         "CWE-798", keywords: []string{"fo1_"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-090", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(vercel[_-]?token|VERCEL_TOKEN)\s*[=:]\s*['"]?[A-Za-z0-9]{24,}['"]?`,
			description: "Vercel Token detected",
			cwe:         "CWE-798", keywords: []string{"vercel_token", "vercel-token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-091", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(netlify[_-]?token|NETLIFY_AUTH_TOKEN)\s*[=:]\s*['"]?[A-Za-z0-9_-]{40,}['"]?`,
			description: "Netlify Personal Access Token detected",
			cwe:         "CWE-798", keywords: []string{"netlify_token", "netlify-token", "netlify_auth_token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-092", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `pscale_tkn_[A-Za-z0-9_-]{32,}`,
			description: "PlanetScale Token detected",
			cwe:         "CWE-798", keywords: []string{"pscale_tkn_"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-093", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `pscale_oauth_[A-Za-z0-9_-]{32,}`,
			description: "PlanetScale OAuth Token detected",
			cwe:         "CWE-798", keywords: []string{"pscale_oauth_"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-094", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `pul-[a-f0-9]{40}`,
			description: "Pulumi Access Token detected",
			cwe:         "CWE-798", keywords: []string{"pul-"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-095", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(snowflake[_-]?password|sf[_-]?password)\s*[=:]\s*['"][^'"\n]{6,}['"]`,
			description: "Snowflake Key Pair password detected",
			cwe:         "CWE-798", keywords: []string{"snowflake_password", "snowflake-password", "sf_password", "sf-password"},
			remediation: "Rotate the exposed password immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-096", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(mongodb[_-]?api[_-]?key|MONGO_API_KEY)\s*[=:]\s*['"]?[a-f0-9]{32}['"]?`,
			description: "MongoDB Atlas API Key detected",
			cwe:         "CWE-798", keywords: []string{"mongodb_api_key", "mongodb-api-key", "mongo_api_key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-097", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(aiven[_-]?token|AIVEN_TOKEN)\s*[=:]\s*['"]?[A-Za-z0-9]{48,}['"]?`,
			description: "Aiven Token detected",
			cwe:         "CWE-798", keywords: []string{"aiven_token", "aiven-token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-098", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `rnd_[A-Za-z0-9]{32,}`,
			description: "Render API Key detected",
			cwe:         "CWE-798", keywords: []string{"rnd_"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-099", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(railway[_-]?token|RAILWAY_TOKEN)\s*[=:]\s*['"]?[a-f0-9-]{36,}['"]?`,
			description: "Railway Token detected",
			cwe:         "CWE-798", keywords: []string{"railway_token", "railway-token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			// A Supabase service_role key, identified by its decoded payload
			// (supabase.go), not by the variable it is assigned to. It
			// "bypasses every Row Level Security policy", so it is reported
			// at critical wherever it is written -- including in the anon
			// slot, where a name-bound rule would have read it as public.
			// The pattern is SEC-371's JWT shape; SEC-371 leaves these to
			// this rule (isNotSupabaseProjectKey).
			id: "SEC-100", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     sec371Pattern,
			description: "Supabase service_role key detected (bypasses Row Level Security)",
			cwe:         "CWE-798", keywords: sec371Keywords(),
			validate:    isSupabaseServiceRoleKey,
			remediation: "Rotate the key in the Supabase dashboard now: it bypasses every Row Level Security policy and gives full access to the project's data. Keep it server-side only (never in a browser, a shipped app or source control); load it from a secrets manager or environment, and prefer an sb_secret_ key.",
			references:  []string{"https://supabase.com/docs/guides/getting-started/api-keys", "https://supabase.com/docs/guides/auth/jwt-fields", "https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Identity/Auth (SEC-101 to SEC-106)
		// -----------------------------------------------------------------
		{
			id: "SEC-101", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(auth0[_-]?management[_-]?token|AUTH0_TOKEN)\s*[=:]\s*['"]?eyJ[A-Za-z0-9_-]{50,}['"]?`,
			description: "Auth0 Management API Token detected",
			cwe:         "CWE-798", keywords: []string{"auth0_management_token", "auth0-management-token", "auth0_token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-102", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(okta[_-]?api[_-]?token|OKTA_TOKEN)\s*[=:]\s*['"]?00[A-Za-z0-9_-]{40,}['"]?`,
			description: "Okta API Token detected",
			cwe:         "CWE-798", keywords: []string{"okta_api_token", "okta-api-token", "okta_token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-103", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `sk_(live|test)_[A-Za-z0-9]{24,}`,
			description: "Clerk Secret Key detected",
			cwe:         "CWE-798", keywords: []string{"sk_live_", "sk_test_"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-104", severity: findings.SeverityCritical, confidence: findings.ConfidenceHigh,
			pattern:     `(?i)"type"\s*:\s*"service_account"[^}]*"project_id"\s*:\s*"[^"]*firebase`,
			description: "Firebase Service Account detected",
			cwe:         "CWE-798", keywords: []string{"service_account", "firebase"},
			remediation: "Remove the service account JSON from source control. Use workload identity or environment variables.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			// A Supabase anon key, identified by its decoded payload
			// (supabase.go). Supabase documents it as public by design --
			// "Safe to expose online ... source code" -- reaching only what
			// Row Level Security allows. Reporting it as a leaked credential
			// claimed something false and told users to rotate a key that is
			// meant to ship in their client. What is worth knowing is that
			// it is there and that RLS is what protects the data, so it is
			// reported at low severity under the access-control CWE, with
			// nothing to rotate.
			id: "SEC-105", severity: findings.SeverityLow, confidence: findings.ConfidenceHigh,
			// The second branch is the anon key's successor, the publishable
			// key, claimed by its documented prefix.
			pattern:     `(?:` + sec371Pattern + `)|\bsb_publishable_[A-Za-z0-9_-]{16,}`,
			description: "Supabase anon key (public by design; access is governed by Row Level Security)",
			cwe:         "CWE-284", keywords: append(sec371Keywords(), supabasePublishablePrefix),
			validate:    isSupabaseAnonKey,
			remediation: "Not a secret: Supabase documents the anon (publishable) key as safe to expose in client code, so there is nothing to rotate. Anyone holding it reaches exactly what Row Level Security allows: confirm RLS is enabled, with policies for the anon role, on every table and storage bucket it can query.",
			references:  []string{"https://supabase.com/docs/guides/getting-started/api-keys", "https://supabase.com/docs/guides/auth/jwt-fields", "https://cwe.mitre.org/data/definitions/284.html"},
		},
		{
			id: "SEC-106", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(keycloak[_-]?client[_-]?secret|KEYCLOAK_SECRET)\s*[=:]\s*['"]?[a-f0-9-]{36}['"]?`,
			description: "Keycloak Client Secret detected",
			cwe:         "CWE-798", keywords: []string{"keycloak_client_secret", "keycloak-client-secret", "keycloak_secret"},
			remediation: "Rotate the exposed secret immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Observability (SEC-107 to SEC-112)
		// -----------------------------------------------------------------
		{
			id: "SEC-107", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(datadog[_-]?api[_-]?key|DD_API_KEY)\s*[=:]\s*['"]?[a-f0-9]{32}['"]?`,
			description: "Datadog API Key detected",
			cwe:         "CWE-798", keywords: []string{"datadog_api_key", "datadog-api-key", "dd_api_key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-108", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(datadog[_-]?app[_-]?key|DD_APP_KEY)\s*[=:]\s*['"]?[a-f0-9]{40}['"]?`,
			description: "Datadog App Key detected",
			cwe:         "CWE-798", keywords: []string{"datadog_app_key", "datadog-app-key", "dd_app_key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-109", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `https?://[a-f0-9]{32}@[a-z0-9.]+\.ingest\.sentry\.io/[0-9]+`,
			description: "Sentry DSN detected",
			cwe:         "CWE-798", keywords: []string{"sentry.io", "ingest.sentry"},
			remediation: "Rotate the exposed DSN immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			// SEC-546 was "Detected Sentry DSN (alternate)" with a bare 32-character
			// pattern. A DSN is a URL and this rule matches it; the 32 hex
			// characters SEC-546 looked for are the key INSIDE that URL, so it
			// reported the same credential with none of the structure.
			retires: []rules.RetiredRule{
				{ID: "SEC-546", Pattern: `[a-zA-Z0-9]{32}`},
			},
		},
		{
			id: "SEC-110", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(elastic[_-]?api[_-]?key|ELASTIC_API_KEY)\s*[=:]\s*['"]?[A-Za-z0-9_-]{40,}['"]?`,
			description: "Elastic API Key detected",
			cwe:         "CWE-798", keywords: []string{"elastic_api_key", "elastic-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-111", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(splunk[_-]?hec[_-]?token|SPLUNK_TOKEN)\s*[=:]\s*['"]?[a-f0-9-]{36}['"]?`,
			description: "Splunk HEC Token detected",
			cwe:         "CWE-798", keywords: []string{"splunk_hec_token", "splunk-hec-token", "splunk_token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-112", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(grafana[_-]?api[_-]?key|GF_API_KEY)\s*[=:]\s*['"]?eyJ[A-Za-z0-9_-]{30,}['"]?`,
			description: "Grafana API Key detected",
			cwe:         "CWE-798", keywords: []string{"grafana_api_key", "grafana-api-key", "gf_api_key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// AI/ML (SEC-113 to SEC-122)
		// -----------------------------------------------------------------
		{
			id: "SEC-113", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(pinecone[_-]?api[_-]?key|PINECONE_API_KEY)\s*[=:]\s*['"]?[a-f0-9-]{36}['"]?`,
			description: "Pinecone API Key detected",
			cwe:         "CWE-798", keywords: []string{"pinecone_api_key", "pinecone-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-114", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(weaviate[_-]?api[_-]?key|WEAVIATE_API_KEY)\s*[=:]\s*['"]?[A-Za-z0-9]{32,}['"]?`,
			description: "Weaviate API Key detected",
			cwe:         "CWE-798", keywords: []string{"weaviate_api_key", "weaviate-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-116", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(mistral[_-]?api[_-]?key|MISTRAL_API_KEY)\s*[=:]\s*['"]?[A-Za-z0-9]{32,}['"]?`,
			description: "Mistral API Key detected",
			cwe:         "CWE-798", keywords: []string{"mistral_api_key", "mistral-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-117", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `gsk_[A-Za-z0-9]{48,}`,
			description: "Groq API Key detected",
			cwe:         "CWE-798", keywords: []string{"gsk_"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-118", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(together[_-]?api[_-]?key|TOGETHER_API_KEY)\s*[=:]\s*['"]?[a-f0-9]{64}['"]?`,
			description: "Together AI API Key detected",
			cwe:         "CWE-798", keywords: []string{"together_api_key", "together-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-119", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `pplx-[a-f0-9]{48}`,
			description: "Perplexity API Key detected",
			cwe:         "CWE-798", keywords: []string{"pplx-"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-120", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(voyage[_-]?api[_-]?key|VOYAGE_API_KEY)\s*[=:]\s*['"]?pa-[A-Za-z0-9_-]{40,}['"]?`,
			description: "Voyage AI API Key detected",
			cwe:         "CWE-798", keywords: []string{"voyage_api_key", "voyage-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-121", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(anyscale[_-]?api[_-]?key|ANYSCALE_API_KEY)\s*[=:]\s*['"]?[A-Za-z0-9_-]{40,}['"]?`,
			description: "Anyscale API Key detected",
			cwe:         "CWE-798", keywords: []string{"anyscale_api_key", "anyscale-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-122", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(cohere[_-]?api[_-]?key|CO_API_KEY|COHERE_API_KEY)\s*[=:]\s*['"]?[A-Za-z0-9]{40}['"]?`,
			description: "Cohere API Key detected",
			cwe:         "CWE-798", keywords: []string{"cohere_api_key", "cohere-api-key", "co_api_key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Productivity/SaaS (SEC-123 to SEC-135)
		// -----------------------------------------------------------------
		{
			id: "SEC-123", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `(secret_|ntn_)[A-Za-z0-9]{43}`,
			description: "Notion Internal Integration Token detected",
			cwe:         "CWE-798", keywords: []string{"secret_", "ntn_"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-124", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `figd_[A-Za-z0-9_-]{40,}`,
			description: "Figma Personal Access Token detected",
			cwe:         "CWE-798", keywords: []string{"figd_"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-125", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(atlassian[_-]?api[_-]?token|ATLASSIAN_TOKEN)\s*[=:]\s*['"]?[A-Za-z0-9]{24}['"]?`,
			description: "Atlassian API Token detected",
			cwe:         "CWE-798", keywords: []string{"atlassian_api_token", "atlassian-api-token", "atlassian_token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-126", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)circle[_-]?token\s*[=:]\s*['"]?[a-f0-9]{40}['"]?`,
			description: "CircleCI Personal API Token detected",
			cwe:         "CWE-798", keywords: []string{"circle_token", "circle-token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-127", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `lin_api_[A-Za-z0-9]{40}`,
			description: "Linear API Key detected",
			cwe:         "CWE-798", keywords: []string{"lin_api_"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-128", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(buildkite[_-]?agent[_-]?token|BUILDKITE_AGENT_TOKEN)\s*[=:]\s*['"]?[a-f0-9]{40,}['"]?`,
			description: "Buildkite Agent Token detected",
			cwe:         "CWE-798", keywords: []string{"buildkite_agent_token", "buildkite-agent-token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-129", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(asana[_-]?token|ASANA_PAT)\s*[=:]\s*['"]?[0-9]/[0-9]{16}/[A-Za-z0-9:_-]{30,}['"]?`,
			description: "Asana Personal Access Token detected",
			cwe:         "CWE-798", keywords: []string{"asana_token", "asana-token", "asana_pat"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-130", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(airtable[_-]?api[_-]?key|AIRTABLE_API_KEY)\s*[=:]\s*['"]?key[A-Za-z0-9]{14}['"]?`,
			description: "Airtable API Key detected",
			cwe:         "CWE-798", keywords: []string{"airtable_api_key", "airtable-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-131", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(confluence[_-]?token|CONFLUENCE_API_TOKEN)\s*[=:]\s*['"]?[A-Za-z0-9]{24}['"]?`,
			description: "Confluence API Token detected",
			cwe:         "CWE-798", keywords: []string{"confluence_token", "confluence-token", "confluence_api_token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-132", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `glpat-[A-Za-z0-9_-]{20}|gldt-[A-Za-z0-9_-]{20}`,
			description: "GitLab Personal/Deploy Token detected",
			cwe:         "CWE-798", keywords: []string{"glpat-", "gldt-"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-133", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(bitbucket[_-]?app[_-]?password|BITBUCKET_PASSWORD)\s*[=:]\s*['"]?[A-Za-z0-9]{18,}['"]?`,
			description: "Bitbucket App Password detected",
			cwe:         "CWE-798", keywords: []string{"bitbucket_app_password", "bitbucket-app-password", "bitbucket_password"},
			remediation: "Rotate the exposed password immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-134", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(travis[_-]?token|TRAVIS_TOKEN)\s*[=:]\s*['"]?[A-Za-z0-9_-]{22}['"]?`,
			description: "Travis CI Token detected",
			cwe:         "CWE-798", keywords: []string{"travis_token", "travis-token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-135", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(snyk[_-]?token|SNYK_TOKEN)\s*[=:]\s*['"]?[a-f0-9-]{36}['"]?`,
			description: "Snyk Token detected",
			cwe:         "CWE-798", keywords: []string{"snyk_token", "snyk-token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Financial/Crypto (SEC-136 to SEC-145)
		// -----------------------------------------------------------------
		{
			id: "SEC-136", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(plaid[_-]?secret|PLAID_SECRET)\s*[=:]\s*['"]?[a-f0-9]{30}['"]?`,
			description: "Plaid Client Secret detected",
			cwe:         "CWE-798", keywords: []string{"plaid_secret", "plaid-secret"},
			remediation: "Rotate the exposed secret immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-137", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(coinbase[_-]?api[_-]?key|COINBASE_API_KEY)\s*[=:]\s*['"]?[A-Za-z0-9]{16,}['"]?`,
			description: "Coinbase API Key detected",
			cwe:         "CWE-798", keywords: []string{"coinbase_api_key", "coinbase-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-138", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(binance[_-]?api[_-]?key|BINANCE_API_KEY)\s*[=:]\s*['"]?[A-Za-z0-9]{64}['"]?`,
			description: "Binance API Key detected",
			cwe:         "CWE-798", keywords: []string{"binance_api_key", "binance-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-139", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(paypal[_-]?client[_-]?secret|PAYPAL_SECRET)\s*[=:]\s*['"]?[A-Za-z0-9_-]{40,}['"]?`,
			description: "PayPal Client Secret detected",
			cwe:         "CWE-798", keywords: []string{"paypal_client_secret", "paypal-client-secret", "paypal_secret"},
			remediation: "Rotate the exposed secret immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-140", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(adyen[_-]?api[_-]?key|ADYEN_API_KEY)\s*[=:]\s*['"]?AQE[a-z0-9]{5,}\.[A-Za-z0-9_-]{30,}['"]?`,
			description: "Adyen API Key detected",
			cwe:         "CWE-798", keywords: []string{"adyen_api_key", "adyen-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-141", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(recurly[_-]?api[_-]?key|RECURLY_API_KEY)\s*[=:]\s*['"]?[a-f0-9]{32}['"]?`,
			description: "Recurly API Key detected",
			cwe:         "CWE-798", keywords: []string{"recurly_api_key", "recurly-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-143", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `sq0atp-[A-Za-z0-9_-]{22}|sq0csp-[A-Za-z0-9_-]{43}|EAAAE[A-Za-z0-9_-]{50,}`,
			description: "Square Access Token detected",
			cwe:         "CWE-798", keywords: []string{"sq0atp-", "sq0csp-", "eaaae"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-144", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(etherscan[_-]?api[_-]?key|ETHERSCAN_API_KEY)\s*[=:]\s*['"]?[A-Z0-9]{34}['"]?`,
			description: "Etherscan API Key detected",
			cwe:         "CWE-798", keywords: []string{"etherscan_api_key", "etherscan-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-145", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(alchemy[_-]?api[_-]?key|ALCHEMY_API_KEY)\s*[=:]\s*['"]?[A-Za-z0-9_-]{32}['"]?`,
			description: "Alchemy API Key detected",
			cwe:         "CWE-798", keywords: []string{"alchemy_api_key", "alchemy-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Messaging/Email (SEC-146 to SEC-155)
		// -----------------------------------------------------------------
		{
			id: "SEC-146", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(postmark[_-]?server[_-]?token|POSTMARK_TOKEN)\s*[=:]\s*['"]?[a-f0-9-]{36}['"]?`,
			description: "Postmark Server Token detected",
			cwe:         "CWE-798", keywords: []string{"postmark_server_token", "postmark-server-token", "postmark_token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-147", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			// \b on the left: without it the prefix matches at the seam of an
			// ordinary identifier — `TestSessionSto|re_Loads…` supplies `re_`
			// plus 38 alphanumerics. An issued key never continues a preceding
			// word; it follows a quote, an `=` or whitespace.
			pattern:     `\bre_[A-Za-z0-9]{32,}`,
			description: "Resend API Key detected",
			cwe:         "CWE-798", keywords: []string{"re_"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-148", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(pusher[_-]?secret|PUSHER_SECRET)\s*[=:]\s*['"]?[a-f0-9]{20}['"]?`,
			description: "Pusher Secret detected",
			cwe:         "CWE-798", keywords: []string{"pusher_secret", "pusher-secret"},
			remediation: "Rotate the exposed secret immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-149", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}:[A-Za-z0-9_-]{20,}`,
			description: "Ably API Key detected",
			cwe:         "CWE-798", keywords: []string{"ably"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-150", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(messagebird[_-]?api[_-]?key|MESSAGEBIRD_KEY)\s*[=:]\s*['"]?[A-Za-z0-9]{25}['"]?`,
			description: "MessageBird API Key detected",
			cwe:         "CWE-798", keywords: []string{"messagebird_api_key", "messagebird-api-key", "messagebird_key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-151", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(nexmo[_-]?api[_-]?secret|VONAGE_SECRET)\s*[=:]\s*['"]?[a-f0-9]{16}['"]?`,
			description: "Vonage/Nexmo API Secret detected",
			cwe:         "CWE-798", keywords: []string{"nexmo_api_secret", "nexmo-api-secret", "vonage_secret"},
			remediation: "Rotate the exposed secret immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-153", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`,
			description: "SendGrid API key (legacy pattern) detected",
			cwe:         "CWE-798", keywords: []string{"sg."},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			retires: []rules.RetiredRule{
				{ID: "SEC-376", Pattern: `SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`},
			},
		},
		{
			id: "SEC-154", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(twilio[_-]?auth[_-]?token|TWILIO_AUTH_TOKEN)\s*[=:]\s*['"]?[a-f0-9]{32}['"]?`,
			description: "Twilio Auth Token detected",
			cwe:         "CWE-798", keywords: []string{"twilio_auth_token", "twilio-auth-token"},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-155", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(courier[_-]?api[_-]?key|COURIER_AUTH_TOKEN)\s*[=:]\s*['"]?pk_(live|test)_[A-Za-z0-9]{20,}['"]?`,
			description: "Courier API Key detected",
			cwe:         "CWE-798", keywords: []string{"courier_api_key", "courier-api-key", "courier_auth_token"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Misc (SEC-156 to SEC-160)
		// -----------------------------------------------------------------
		{
			id: "SEC-156", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `(pk|sk)\.[A-Za-z0-9]{60,}`,
			description: "Mapbox Access Token detected",
			cwe:         "CWE-798", keywords: []string{"mapbox", "pk.", "sk."},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-157", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `sdk-[a-f0-9-]{36}`,
			description: "LaunchDarkly SDK Key detected",
			cwe:         "CWE-798", keywords: []string{"sdk-", "launchdarkly"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			id: "SEC-158", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(segment[_-]?write[_-]?key|SEGMENT_WRITE_KEY)\s*[=:]\s*['"]?[A-Za-z0-9]{32}['"]?`,
			description: "Segment Write Key detected",
			cwe:         "CWE-798", keywords: []string{"segment_write_key", "segment-write-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			// SEC-455 was "Detected Segment API Key" with a bare 32-character
			// pattern gated on the word "segment". This rule binds the write key
			// to its value.
			retires: []rules.RetiredRule{
				{ID: "SEC-455", Pattern: `\b[a-z0-9]{32}\b`},
			},
		},
		{
			id: "SEC-159", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(amplitude[_-]?api[_-]?key|AMPLITUDE_API_KEY)\s*[=:]\s*['"]?[a-f0-9]{32}['"]?`,
			description: "Amplitude API Key detected",
			cwe:         "CWE-798", keywords: []string{"amplitude_api_key", "amplitude-api-key"},
			remediation: "Rotate the exposed key immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			// SEC-454 and SEC-662 were both "Detected Amplitude API Key" with a bare
			// 32-character pattern -- two rules for one vendor, neither carrying
			// anything of Amplitude's format. This rule binds the key name to the
			// value, which is the evidence they lacked.
			retires: []rules.RetiredRule{
				{ID: "SEC-454", Pattern: `[a-z0-9]{32}`},
				{ID: "SEC-662", Pattern: `[a-zA-Z0-9]{32}`},
			},
		},
		{
			id: "SEC-160", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh,
			pattern:     `dp\.st\.[a-zA-Z0-9_-]{2,}\.[A-Za-z0-9]{40,}`,
			description: "Doppler Token detected",
			cwe:         "CWE-798", keywords: []string{"dp.st."},
			remediation: "Rotate the exposed token immediately. Use environment variables or a secrets manager.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Gitleaks Import (SEC-164 to SEC-355) - 191 rules
		// -----------------------------------------------------------------

		{
			id: "SEC-164", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(pat[[:alnum:]]{14}\.[a-f0-9]{64})\b`,
			description: "Uncovered a possible Airtable Personal AccessToken, potentially compromising database access and leading to data leakage or alteration.",
			cwe:         "CWE-798", keywords: []string{"airtable"},
			// Pattern imported from Gitleaks: airtable-personnal-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-165", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:algolia)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified an Algolia API Key, which could result in unauthorized search operations and data exposure on Algolia-managed platforms.",
			cwe:         "CWE-798", keywords: []string{"algolia"},
			// Pattern imported from Gitleaks: algolia-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-166", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(sk-ant-admin01-[a-zA-Z0-9_\-]{93}AA)(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected an Anthropic Admin API Key, risking unauthorized access to administrative functions and sensitive AI model configurations.",
			cwe:         "CWE-798", keywords: []string{"sk-ant-admin01"},
			// Pattern imported from Gitleaks: anthropic-admin-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-167", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\bcmVmd[A-Za-z0-9]{59}\b`,
			description: "Detected an Artifactory reference token, posing a risk of impersonation and unauthorized access to the central repository.",
			cwe:         "CWE-798", keywords: []string{"cmvmd"},
			// Pattern imported from Gitleaks: artifactory-reference-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-168", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b((?:sc|ext|scauth|authress)_(?i)[a-z0-9]{5,30}\.[a-z0-9]{4,6}\.(?-i:acc)[_-][a-z0-9-]{10,32}\.[a-z0-9+/_=-]{30,120})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a possible Authress Service Client Access Key, which may compromise access control services and sensitive data.",
			cwe:         "CWE-798", keywords: []string{"sc_", "ext_", "scauth_", "authress_"},
			// Pattern imported from Gitleaks: authress-service-client-access-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-169", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(ABSK[A-Za-z0-9+/]{109,269}={0,2})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a pattern that may indicate long-lived Amazon Bedrock API keys, risking unauthorized Amazon Bedrock usage",
			cwe:         "CWE-798", keywords: []string{"absk"},
			// Pattern imported from Gitleaks: aws-amazon-bedrock-api-key-long-lived.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-170", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9+/=]{20,}`,
			description: "Identified a pattern that may indicate short-lived Amazon Bedrock API keys, risking unauthorized Amazon Bedrock usage",
			cwe:         "CWE-798", keywords: []string{"bedrock-api-key-"},
			// Pattern imported from Gitleaks: aws-amazon-bedrock-api-key-short-lived.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-171", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:beamer)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(b_[a-z0-9=_\-]{44})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Beamer API token, potentially compromising content management and exposing sensitive notifications and updates.",
			cwe:         "CWE-798", keywords: []string{"beamer"},
			// Pattern imported from Gitleaks: beamer-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-172", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:bitbucket)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a potential Bitbucket Client Secret, posing a risk of compromised code repositories and unauthorized access.",
			cwe:         "CWE-798", keywords: []string{"bitbucket"},
			// Pattern imported from Gitleaks: bitbucket-client-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-173", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:bittrex)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Bittrex Access Key, which could lead to unauthorized access to cryptocurrency trading accounts and financial loss.",
			cwe:         "CWE-798", keywords: []string{"bittrex"},
			// Pattern imported from Gitleaks: bittrex-access-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			retires: []rules.RetiredRule{
				{ID: "SEC-174", Pattern: `(?i)[\w.-]{0,50}?(?:bittrex)(?:[ \t\w.-]{0,20})[\s'\"]{0,3}(?:=|>|:{1,3}=|\|\||:|<=|=>|:=)[\s'\"]{0,3}[\w.=-]{8,}`},
			},
		},

		{
			id: "SEC-175", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:(?-i:[Mm]eraki|MERAKI))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Cisco Meraki is a cloud-managed IT solution that provides networking, security, and device management through an easy-to-use interface.",
			cwe:         "CWE-798", keywords: []string{"meraki"},
			// Pattern imported from Gitleaks: cisco-meraki-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-176", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(4b1d[A-Za-z0-9]{38})\b`,
			description: "Identified a pattern that may indicate clickhouse cloud API secret key, risking unauthorized clickhouse cloud api access and data breaches on ClickHouse Cloud platforms.",
			cwe:         "CWE-798", keywords: []string{"4b1d"},
			// Pattern imported from Gitleaks: clickhouse-cloud-api-secret-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-177", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)CLOJARS_[a-z0-9]{60}`,
			description: "Uncovered a possible Clojars API token, risking unauthorized access to Clojure libraries and potential code manipulation.",
			cwe:         "CWE-798", keywords: []string{"clojars_"},
			// Pattern imported from Gitleaks: clojars-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-178", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:cloudflare)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{37})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Cloudflare Global API Key, potentially compromising cloud application deployments and operational security.",
			cwe:         "CWE-798", keywords: []string{"cloudflare"},
			// Pattern imported from Gitleaks: cloudflare-global-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-179", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(v1\.0-[a-f0-9]{24}-[a-f0-9]{146})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Cloudflare Origin CA Key, potentially compromising cloud application deployments and operational security.",
			cwe:         "CWE-798", keywords: []string{"cloudflare", "v1.0-"},
			// Pattern imported from Gitleaks: cloudflare-origin-ca-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-180", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:coinbase)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9_-]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Coinbase Access Token, posing a risk of unauthorized access to cryptocurrency accounts and financial transactions.",
			cwe:         "CWE-798", keywords: []string{"coinbase"},
			// Pattern imported from Gitleaks: coinbase-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-181", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:confluent)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Confluent Secret Key, potentially risking unauthorized operations and data access within Confluent services.",
			cwe:         "CWE-798", keywords: []string{"confluent"},
			// Pattern imported from Gitleaks: confluent-secret-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-182", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:contentful)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{43})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Contentful delivery API token, posing a risk to content management systems and data integrity.",
			cwe:         "CWE-798", keywords: []string{"contentful"},
			// Pattern imported from Gitleaks: contentful-delivery-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-183", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			// The pattern starts at the word `curl` and may walk up to five lines
			// forward to reach the header that carries the token. Reporting the
			// match start therefore pointed at an earlier `curl` in the same
			// block that sends no header at all — in a shell script that waits
			// for a server with a headerless `curl` and then authenticates, the
			// finding landed on the wait loop. The anchor reports the flag that
			// introduces the credential instead, on the line it is written.
			reportAnchor: `(?:-H|--header)(?:=|[ \t]{0,5})["']`,
			pattern:      `\bcurl\b(?:.*?|.*?(?:[\r\n]{1,2}.*?){1,5})[ \t\n\r](?:-H|--header)(?:=|[ \t]{0,5})(?:"(?i)(?:Authorization:[ \t]{0,5}(?:Basic[ \t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \t]([\w=~@.+/-]{8,})|([\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \t]{0,5}([\w=~@.+/-]{8,}))"|'(?i)(?:Authorization:[ \t]{0,5}(?:Basic[ \t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \t]([\w=~@.+/-]{8,})|([\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \t]{0,5}([\w=~@.+/-]{8,}))')(?:\B|\s|\z)`,
			description: "Discovered a potential authorization token provided in a curl command header, which could compromise the curl accessed resource.",
			cwe:         "CWE-798", keywords: []string{"curl"},
			// Pattern imported from Gitleaks: curl-auth-header.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-184", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\bcurl\b(?:.*|.*(?:[\r\n]{1,2}.*){1,5})[ \t\n\r](?:-u|--user)(?:=|[ \t]{0,5})("(:[^"]{3,}|[^:"]{3,}:|[^:"]{3,}:[^"]{3,})"|'([^:']{3,}:[^']{3,})'|((?:"[^"]{3,}"|'[^']{3,}'|[\w$@.-]+):(?:"[^"]{3,}"|'[^']{3,}'|[\w${}@.-]+)))(?:\s|\z)`,
			description: "Discovered a potential basic authorization token provided in a curl command, which could compromise the curl accessed resource.",
			cwe:         "CWE-798", keywords: []string{"curl"},
			// Pattern imported from Gitleaks: curl-auth-user.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-185", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:dnkey)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(dnkey-[a-z0-9=_\-]{26}-[a-z0-9=_\-]{52})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Defined Networking API token, which could lead to unauthorized network operations and data breaches.",
			cwe:         "CWE-798", keywords: []string{"dnkey"},
			// Pattern imported from Gitleaks: defined-networking-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-186", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(dop_v1_[a-f0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a DigitalOcean Personal Access Token, posing a threat to cloud infrastructure security and data privacy.",
			cwe:         "CWE-798", keywords: []string{"dop_v1_"},
			// Pattern imported from Gitleaks: digitalocean-pat.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-187", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)\b(dor_v1_[a-f0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a DigitalOcean OAuth Refresh Token, which could allow prolonged unauthorized access and resource manipulation.",
			cwe:         "CWE-798", keywords: []string{"dor_v1_"},
			// Pattern imported from Gitleaks: digitalocean-refresh-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-188", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:discord)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a potential Discord client secret, risking compromised Discord bot integrations and data leaks.",
			cwe:         "CWE-798", keywords: []string{"discord"},
			// Pattern imported from Gitleaks: discord-client-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-189", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `dp\.pt\.(?i)[a-z0-9]{43}`,
			description: "Discovered a Doppler API token, posing a risk to environment and secrets management security.",
			cwe:         "CWE-798", keywords: []string{"dp.pt."},
			// Pattern imported from Gitleaks: doppler-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-190", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:droneci)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Droneci Access Token, potentially compromising continuous integration and deployment workflows.",
			cwe:         "CWE-798", keywords: []string{"droneci"},
			// Pattern imported from Gitleaks: droneci-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-191", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:dropbox)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{11}(AAAAAAAAAA)[a-z0-9\-_=]{43})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Dropbox long-lived API token, risking prolonged unauthorized access to cloud storage and sensitive data.",
			cwe:         "CWE-798", keywords: []string{"dropbox"},
			// Pattern imported from Gitleaks: dropbox-long-lived-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-192", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:dropbox)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(sl\.[a-z0-9\-=_]{135})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Dropbox short-lived API token, posing a risk of temporary but potentially harmful data access and manipulation.",
			cwe:         "CWE-798", keywords: []string{"dropbox"},
			// Pattern imported from Gitleaks: dropbox-short-lived-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-193", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `duffel_(?:test|live)_(?i)[a-z0-9_\-=]{43}`,
			description: "Uncovered a Duffel API token, which may compromise travel platform integrations and sensitive customer data.",
			cwe:         "CWE-798", keywords: []string{"duffel_"},
			// Pattern imported from Gitleaks: duffel-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-194", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `dt0c01\.(?i)[a-z0-9]{24}\.[a-z0-9]{64}`,
			description: "Detected a Dynatrace API token, potentially risking application performance monitoring and data exposure.",
			cwe:         "CWE-798", keywords: []string{"dt0c01."},
			// Pattern imported from Gitleaks: dynatrace-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-195", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\bEZAK(?i)[a-z0-9]{54}\b`,
			description: "Identified an EasyPost API token, which could lead to unauthorized postal and shipment service access and data exposure.",
			cwe:         "CWE-798", keywords: []string{"ezak"},
			// Pattern imported from Gitleaks: easypost-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-196", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\bEZTK(?i)[a-z0-9]{54}\b`,
			description: "Detected an EasyPost test API token, risking exposure of test environments and potentially sensitive shipment data.",
			cwe:         "CWE-798", keywords: []string{"eztk"},
			// Pattern imported from Gitleaks: easypost-test-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-197", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:(?-i:ETSY|[Ee]tsy))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{24})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found an Etsy Access Token, potentially compromising Etsy shop management and customer data.",
			cwe:         "CWE-798", keywords: []string{"etsy"},
			// Pattern imported from Gitleaks: etsy-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-198", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)\b(\d{15,16}(\||%)[0-9a-z\-_]{27,40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Facebook Access Token, posing a risk of unauthorized access to Facebook accounts and personal data exposure.",
			cwe:         "CWE-798", keywords: []string{"facebook"},
			// Pattern imported from Gitleaks: facebook-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-199", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(EAA[MC](?i)[a-z0-9]{100,})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Facebook Page Access Token, posing a risk of unauthorized access to Facebook accounts and personal data exposure.",
			cwe:         "CWE-798", keywords: []string{"eaam", "eaac"},
			// Pattern imported from Gitleaks: facebook-page-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-200", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:facebook)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Facebook Application secret, posing a risk of unauthorized access to Facebook accounts and personal data exposure.",
			cwe:         "CWE-798", keywords: []string{"facebook"},
			// Pattern imported from Gitleaks: facebook-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-201", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:fastly)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Fastly API key, which may compromise CDN and edge cloud services, leading to content delivery and security issues.",
			cwe:         "CWE-798", keywords: []string{"fastly"},
			// Pattern imported from Gitleaks: fastly-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-202", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:finicity)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Finicity API token, potentially risking financial data access and unauthorized financial operations.",
			cwe:         "CWE-798", keywords: []string{"finicity"},
			// Pattern imported from Gitleaks: finicity-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-203", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:finicity)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{20})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Finicity Client Secret, which could lead to compromised financial service integrations and data breaches.",
			cwe:         "CWE-798", keywords: []string{"finicity"},
			// Pattern imported from Gitleaks: finicity-client-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-204", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:finnhub)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{20})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Finnhub Access Token, risking unauthorized access to financial market data and analytics.",
			cwe:         "CWE-798", keywords: []string{"finnhub"},
			// Pattern imported from Gitleaks: finnhub-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-205", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:flickr)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Flickr Access Token, posing a risk of unauthorized photo management and potential data leakage.",
			cwe:         "CWE-798", keywords: []string{"flickr"},
			// Pattern imported from Gitleaks: flickr-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-206", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `FLWSECK_TEST-(?i)[a-h0-9]{12}`,
			description: "Uncovered a Flutterwave Encryption Key, which may compromise payment processing and sensitive financial information.",
			cwe:         "CWE-798", keywords: []string{"flwseck_test"},
			// Pattern imported from Gitleaks: flutterwave-encryption-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-207", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `FLWPUBK_TEST-(?i)[a-h0-9]{32}-X`,
			description: "Detected a Finicity Public Key, potentially exposing public cryptographic operations and integrations.",
			cwe:         "CWE-798", keywords: []string{"flwpubk_test"},
			// Pattern imported from Gitleaks: flutterwave-public-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-208", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `FLWSECK_TEST-(?i)[a-h0-9]{32}-X`,
			description: "Identified a Flutterwave Secret Key, risking unauthorized financial transactions and data breaches.",
			cwe:         "CWE-798", keywords: []string{"flwseck_test"},
			// Pattern imported from Gitleaks: flutterwave-secret-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-209", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b((?:fo1_[\w-]{43}|fm1[ar]_[a-zA-Z0-9+\/]{100,}={0,3}|fm2_[a-zA-Z0-9+\/]{100,}={0,3}))(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Fly.io API key",
			cwe:         "CWE-798", keywords: []string{"fo1_", "fm1", "fm2_"},
			// Pattern imported from Gitleaks: flyio-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-210", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `fio-u-(?i)[a-z0-9\-_=]{64}`,
			description: "Found a Frame.io API token, potentially compromising video collaboration and project management.",
			cwe:         "CWE-798", keywords: []string{"fio-u-"},
			// Pattern imported from Gitleaks: frameio-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-211", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)["']secret_key["']\s*=>\s*["'](sk_[\S]{29})["']`,
			description: "Detected a Freemius secret key, potentially exposing sensitive information.",
			cwe:         "CWE-798", keywords: []string{"secret_key"},
			// Pattern imported from Gitleaks: freemius-secret-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-212", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:freshbooks)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Freshbooks Access Token, posing a risk to accounting software access and sensitive financial data exposure.",
			cwe:         "CWE-798", keywords: []string{"freshbooks"},
			// Pattern imported from Gitleaks: freshbooks-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-213", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(?:ghu|ghs)_[0-9a-zA-Z]{36}`,
			description: "Identified a GitHub App Token, which may compromise GitHub application integrations and source code security.",
			cwe:         "CWE-798", keywords: []string{"ghu_", "ghs_"},
			// Pattern imported from Gitleaks: github-app-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-214", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `github_pat_\w{82}`,
			description: "Found a GitHub Fine-Grained Personal Access Token, risking unauthorized repository access and code manipulation.",
			cwe:         "CWE-798", keywords: []string{"github_pat_"},
			// Pattern imported from Gitleaks: github-fine-grained-pat.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-215", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `gho_[0-9a-zA-Z]{36}`,
			description: "Discovered a GitHub OAuth Access Token, posing a risk of compromised GitHub account integrations and data leaks.",
			cwe:         "CWE-798", keywords: []string{"gho_"},
			// Pattern imported from Gitleaks: github-oauth.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-216", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `ghp_[0-9a-zA-Z]{36}`,
			description: "Uncovered a GitHub Personal Access Token, potentially leading to unauthorized repository access and sensitive content exposure.",
			cwe:         "CWE-798", keywords: []string{"ghp_"},
			// Pattern imported from Gitleaks: github-pat.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-217", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `ghr_[0-9a-zA-Z]{36}`,
			description: "Detected a GitHub Refresh Token, which could allow prolonged unauthorized access to GitHub services.",
			cwe:         "CWE-798", keywords: []string{"ghr_"},
			// Pattern imported from Gitleaks: github-refresh-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-218", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}`,
			description: "Identified a GitLab CI/CD Job Token, potential access to projects and some APIs on behalf of a user while the CI job is running.",
			cwe:         "CWE-798", keywords: []string{"glcbt-"},
			// Pattern imported from Gitleaks: gitlab-cicd-job-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-219", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `gldt-[0-9a-zA-Z_\-]{20}`,
			description: "Identified a GitLab Deploy Token, risking access to repositories, packages and containers with write access.",
			cwe:         "CWE-798", keywords: []string{"gldt-"},
			// Pattern imported from Gitleaks: gitlab-deploy-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-220", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `glffct-[0-9a-zA-Z_\-]{20}`,
			description: "Identified a GitLab feature flag client token, risks exposing user lists and features flags used by an application.",
			cwe:         "CWE-798", keywords: []string{"glffct-"},
			// Pattern imported from Gitleaks: gitlab-feature-flag-client-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-221", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `glft-[0-9a-zA-Z_\-]{20}`,
			description: "Identified a GitLab feed token, risking exposure of user data.",
			cwe:         "CWE-798", keywords: []string{"glft-"},
			// Pattern imported from Gitleaks: gitlab-feed-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-222", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `glimt-[0-9a-zA-Z_\-]{25}`,
			description: "Identified a GitLab incoming mail token, risking manipulation of data sent by mail.",
			cwe:         "CWE-798", keywords: []string{"glimt-"},
			// Pattern imported from Gitleaks: gitlab-incoming-mail-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-223", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `glagent-[0-9a-zA-Z_\-]{50}`,
			description: "Identified a GitLab Kubernetes Agent token, risking access to repos and registry of projects connected via agent.",
			cwe:         "CWE-798", keywords: []string{"glagent-"},
			// Pattern imported from Gitleaks: gitlab-kubernetes-agent-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-224", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `gloas-[0-9a-zA-Z_\-]{64}`,
			description: "Identified a GitLab OIDC Application Secret, risking access to apps using GitLab as authentication provider.",
			cwe:         "CWE-798", keywords: []string{"gloas-"},
			// Pattern imported from Gitleaks: gitlab-oauth-app-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-225", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `glpat-[\w-]{20}`,
			description: "Identified a GitLab Personal Access Token, risking unauthorized access to GitLab repositories and codebase exposure.",
			cwe:         "CWE-798", keywords: []string{"glpat-"},
			// Pattern imported from Gitleaks: gitlab-pat.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-226", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\bglpat-[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b`,
			description: "Identified a GitLab Personal Access Token (routable), risking unauthorized access to GitLab repositories and codebase exposure.",
			cwe:         "CWE-798", keywords: []string{"glpat-"},
			// Pattern imported from Gitleaks: gitlab-pat-routable.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-227", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `glptt-[0-9a-f]{40}`,
			description: "Found a GitLab Pipeline Trigger Token, potentially compromising continuous integration workflows and project security.",
			cwe:         "CWE-798", keywords: []string{"glptt-"},
			// Pattern imported from Gitleaks: gitlab-ptt.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-228", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `GR1348941[\w-]{20}`,
			description: "Discovered a GitLab Runner Registration Token, posing a risk to CI/CD pipeline integrity and unauthorized access.",
			cwe:         "CWE-798", keywords: []string{"gr1348941"},
			// Pattern imported from Gitleaks: gitlab-rrt.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-229", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `glrt-[0-9a-zA-Z_\-]{20}`,
			description: "Discovered a GitLab Runner Authentication Token, posing a risk to CI/CD pipeline integrity and unauthorized access.",
			cwe:         "CWE-798", keywords: []string{"glrt-"},
			// Pattern imported from Gitleaks: gitlab-runner-authentication-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-230", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\bglrt-t\d_[0-9a-zA-Z_\-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b`,
			description: "Discovered a GitLab Runner Authentication Token (Routable), posing a risk to CI/CD pipeline integrity and unauthorized access.",
			cwe:         "CWE-798", keywords: []string{"glrt-"},
			// Pattern imported from Gitleaks: gitlab-runner-authentication-token-routable.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-231", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `glsoat-[0-9a-zA-Z_\-]{20}`,
			description: "Discovered a GitLab SCIM Token, posing a risk to unauthorized access for a organization or instance.",
			cwe:         "CWE-798", keywords: []string{"glsoat-"},
			// Pattern imported from Gitleaks: gitlab-scim-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-232", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `_gitlab_session=[0-9a-z]{32}`,
			description: "Discovered a GitLab Session Cookie, posing a risk to unauthorized access to a user account.",
			cwe:         "CWE-798", keywords: []string{"_gitlab_session="},
			// Pattern imported from Gitleaks: gitlab-session-cookie.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-233", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:gitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9_-]{40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Gitter Access Token, which may lead to unauthorized access to chat and communication services.",
			cwe:         "CWE-798", keywords: []string{"gitter"},
			// Pattern imported from Gitleaks: gitter-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-234", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:gocardless)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(live_(?i)[a-z0-9\-_=]{40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a GoCardless API token, potentially risking unauthorized direct debit payment operations and financial data exposure.",
			cwe:         "CWE-798", keywords: []string{"live_", "gocardless"},
			// Pattern imported from Gitleaks: gocardless-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-235", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)\b(eyJrIjoi[A-Za-z0-9]{70,400}={0,3})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Grafana API key, which could compromise monitoring dashboards and sensitive data analytics.",
			cwe:         "CWE-798", keywords: []string{"eyjrijoi"},
			// Pattern imported from Gitleaks: grafana-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-236", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)\b(glc_[A-Za-z0-9+/]{32,400}={0,3})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Grafana cloud API token, risking unauthorized access to cloud-based monitoring services and data exposure.",
			cwe:         "CWE-798", keywords: []string{"glc_"},
			// Pattern imported from Gitleaks: grafana-cloud-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-237", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Grafana service account token, posing a risk of compromised monitoring services and data integrity.",
			cwe:         "CWE-798", keywords: []string{"glsa_"},
			// Pattern imported from Gitleaks: grafana-service-account-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-238", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?:pat|sat)\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9]{24}\.[a-zA-Z0-9]{20}`,
			description: "Identified a Harness Access Token (PAT or SAT), risking unauthorized access to a Harness account.",
			cwe:         "CWE-798", keywords: []string{"pat.", "sat."},
			// Pattern imported from Gitleaks: harness-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-239", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[a-z0-9]{14}\.(?-i:atlasv1)\.[a-z0-9\-_=]{60,70}`,
			description: "Uncovered a HashiCorp Terraform user/org API token, which may lead to unauthorized infrastructure management and security breaches.",
			cwe:         "CWE-798", keywords: []string{"atlasv1"},
			// Pattern imported from Gitleaks: hashicorp-tf-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-240", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:administrator_login_password|password)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}("[a-z0-9=_\-]{8,20}")(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a HashiCorp Terraform password field, risking unauthorized infrastructure configuration and security breaches.",
			cwe:         "CWE-798", keywords: []string{"administrator_login_password", "password"},
			// Pattern imported from Gitleaks: hashicorp-tf-password, whose path
			// is (?i)\.(?:tf|hcl)$. The pattern alone is any quoted value after
			// "password", so without the path it named Java and Go constants
			// Terraform fields; outside Terraform that is SEC-080's to report.
			filePatterns: []string{"*.tf", "*.tfvars", "*.hcl"},
			remediation:  "Rotate the exposed credential immediately",
			references:   []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-241", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:heroku)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Heroku API Key, potentially compromising cloud application deployments and operational security.",
			cwe:         "CWE-798", keywords: []string{"heroku"},
			// Pattern imported from Gitleaks: heroku-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-242", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b((HRKU-AA[0-9a-zA-Z_-]{58}))(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Heroku API Key, potentially compromising cloud application deployments and operational security.",
			cwe:         "CWE-798", keywords: []string{"hrku-aa"},
			// Pattern imported from Gitleaks: heroku-api-key-v2.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-243", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:hubspot)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a HubSpot API Token, posing a risk to CRM data integrity and unauthorized marketing operations.",
			cwe:         "CWE-798", keywords: []string{"hubspot"},
			// Pattern imported from Gitleaks: hubspot-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-244", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(hf_(?i:[a-z]{34}))(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Hugging Face Access token, which could lead to unauthorized access to AI models and sensitive data.",
			cwe:         "CWE-798", keywords: []string{"hf_"},
			// Pattern imported from Gitleaks: huggingface-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-245", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(api_org_(?i:[a-z]{34}))(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Hugging Face Organization API token, potentially compromising AI organization accounts and associated data.",
			cwe:         "CWE-798", keywords: []string{"api_org_"},
			// Pattern imported from Gitleaks: huggingface-organization-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-246", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(ico-[a-zA-Z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected an Infracost API Token, risking unauthorized access to cloud cost estimation tools and financial data.",
			cwe:         "CWE-798", keywords: []string{"ico-"},
			// Pattern imported from Gitleaks: infracost-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-247", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:intercom)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{60})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified an Intercom API Token, which could compromise customer communication channels and data privacy.",
			cwe:         "CWE-798", keywords: []string{"intercom"},
			// Pattern imported from Gitleaks: intercom-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-248", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(s-s4t2(?:ud|af)-(?i)[abcdef0123456789]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Intra42 client secret, which could lead to unauthorized access to the 42School API and sensitive data.",
			cwe:         "CWE-798", keywords: []string{"intra", "s-s4t2ud-", "s-s4t2af-"},
			// Pattern imported from Gitleaks: intra42-client-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-249", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:jfrog|artifactory|bintray|xray)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{73})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a JFrog API Key, posing a risk of unauthorized access to software artifact repositories and build pipelines.",
			cwe:         "CWE-798", keywords: []string{"jfrog", "artifactory", "bintray", "xray"},
			// Pattern imported from Gitleaks: jfrog-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-250", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:jfrog|artifactory|bintray|xray)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a JFrog Identity Token, potentially compromising access to JFrog services and sensitive software artifacts.",
			cwe:         "CWE-798", keywords: []string{"jfrog", "artifactory", "bintray", "xray"},
			// Pattern imported from Gitleaks: jfrog-identity-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-251", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			// The signature segment is required. The gitleaks original made it
			// optional, so it reported an Unsecured JWT (RFC 7519 §6: alg
			// "none", empty signature) and a signed token cut off at its last
			// dot, at high, as a credential. Neither is one: anyone can mint
			// the first and nothing accepts the second. Whether a service
			// ACCEPTS alg "none" is a question about the verifier, not about a
			// token. Every signed token matches exactly as before
			// (TestSEC251MatchesSignedJWTsExactlyAsBefore), so existing
			// fingerprints do not move.
			pattern:     `\b(ey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9\/\\_-]{17,}\.[a-zA-Z0-9\/\\_-]{10,}={0,2})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a JSON Web Token, which may lead to unauthorized access to web applications and sensitive user data.",
			cwe:         "CWE-798", keywords: []string{"ey"},
			// Pattern imported from Gitleaks: jwt.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-252", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\bZXlK(?:(?P<alg>aGJHY2lPaU)|(?P<apu>aGNIVWlPaU)|(?P<apv>aGNIWWlPaU)|(?P<aud>aGRXUWlPaU)|(?P<b64>aU5qUWlP)|(?P<crit>amNtbDBJanBi)|(?P<cty>amRIa2lPaU)|(?P<epk>bGNHc2lPbn)|(?P<enc>bGJtTWlPaU)|(?P<jku>cWEzVWlPaU)|(?P<jwk>cWQyc2lPb)|(?P<iss>cGMzTWlPaU)|(?P<iv>cGRpSTZJ)|(?P<kid>cmFXUWlP)|(?P<key_ops>clpYbGZiM0J6SWpwY)|(?P<kty>cmRIa2lPaUp)|(?P<nonce>dWIyNWpaU0k2)|(?P<p2c>d01tTWlP)|(?P<p2s>d01uTWlPaU)|(?P<ppt>d2NIUWlPaU)|(?P<sub>emRXSWlPaU)|(?P<svt>emRuUWlP)|(?P<tag>MFlXY2lPaU)|(?P<typ>MGVYQWlPaUp)|(?P<url>MWNtd2l)|(?P<use>MWMyVWlPaUp)|(?P<ver>MlpYSWlPaU)|(?P<version>MlpYSnphVzl1SWpv)|(?P<x>NElqb2)|(?P<x5c>NE5XTWlP)|(?P<x5t>NE5YUWlPaU)|(?P<x5ts256>NE5YUWpVekkxTmlJNkl)|(?P<x5u>NE5YVWlPaU)|(?P<zip>NmFYQWlPaU))[a-zA-Z0-9\/\\_+\-\r\n]{40,}={0,2}`,
			description: "Detected a Base64-encoded JSON Web Token, posing a risk of exposing encoded authentication and data exchange information.",
			cwe:         "CWE-798", keywords: []string{"zxlk"},
			// Pattern imported from Gitleaks: jwt-base64.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-253", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:kraken)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9\/=_\+\-]{80,90})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Kraken Access Token, potentially compromising cryptocurrency trading accounts and financial security.",
			cwe:         "CWE-798", keywords: []string{"kraken"},
			// Pattern imported from Gitleaks: kraken-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-254", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)(?:\bkind:[ \t]*["']?\bsecret\b["']?(?s:.){0,200}?\bdata:(?s:.){0,100}?\s+([\w.-]+:(?:[ \t]*(?:\||>[-+]?)\s+)?[ \t]*(?:["']?[a-z0-9+/]{10,}={0,3}["']?|\{\{[ \t\w"|$:=,.-]+}}|""|''))|\bdata:(?s:.){0,100}?\s+([\w.-]+:(?:[ \t]*(?:\||>[-+]?)\s+)?[ \t]*(?:["']?[a-z0-9+/]{10,}={0,3}["']?|\{\{[ \t\w"|$:=,.-]+}}|""|''))(?s:.){0,200}?\bkind:[ \t]*["']?\bsecret\b["']?)`,
			description: "Possible Kubernetes Secret detected, posing a risk of leaking credentials/tokens from your deployments",
			cwe:         "CWE-798", keywords: []string{"secret"},
			// Pattern imported from Gitleaks: kubernetes-secret-yaml.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-255", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:kucoin)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{24})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Kucoin Access Token, risking unauthorized access to cryptocurrency exchange services and transactions.",
			cwe:         "CWE-798", keywords: []string{"kucoin"},
			// Pattern imported from Gitleaks: kucoin-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-256", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:kucoin)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Kucoin Secret Key, which could lead to compromised cryptocurrency operations and financial data breaches.",
			cwe:         "CWE-798", keywords: []string{"kucoin"},
			// Pattern imported from Gitleaks: kucoin-secret-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-257", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:launchdarkly)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Launchdarkly Access Token, potentially compromising feature flag management and application functionality.",
			cwe:         "CWE-798", keywords: []string{"launchdarkly"},
			// Pattern imported from Gitleaks: launchdarkly-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-258", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `lin_api_(?i)[a-z0-9]{40}`,
			description: "Detected a Linear API Token, posing a risk to project management tools and sensitive task data.",
			cwe:         "CWE-798", keywords: []string{"lin_api_"},
			// Pattern imported from Gitleaks: linear-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-259", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:linear)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Linear Client Secret, which may compromise secure integrations and sensitive project management data.",
			cwe:         "CWE-798", keywords: []string{"linear"},
			// Pattern imported from Gitleaks: linear-client-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-260", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:linked[_-]?in)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{14})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "LinkedIn Client ID (application identifier, not a credential)",
			cwe:         "CWE-547", keywords: []string{"linkedin", "linked_in", "linked-in"},
			// Pattern imported from Gitleaks: linkedin-client-id.
			remediation: "Not a credential: nothing to rotate. A client ID names an application and is sent in the clear when a user signs in; it authenticates nothing without its client secret, which is reported separately when present. Move it to configuration if it differs between environments.",
			references:  []string{"https://cwe.mitre.org/data/definitions/547.html"},
		},

		{
			id: "SEC-261", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:linked[_-]?in)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a LinkedIn Client secret, potentially compromising LinkedIn application integrations and user data.",
			cwe:         "CWE-798", keywords: []string{"linkedin", "linked_in", "linked-in"},
			// Pattern imported from Gitleaks: linkedin-client-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-262", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:lob)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}((live|test)_[a-f0-9]{35})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Lob API Key, which could lead to unauthorized access to mailing and address verification services.",
			cwe:         "CWE-798", keywords: []string{"test_", "live_"},
			// Pattern imported from Gitleaks: lob-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-263", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:lob)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}((test|live)_pub_[a-f0-9]{31})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Lob Publishable API Key, posing a risk of exposing mail and print service integrations.",
			cwe:         "CWE-798", keywords: []string{"test_pub", "live_pub", "_pub"},
			// Pattern imported from Gitleaks: lob-pub-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-264", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:looker)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{20})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Looker Client ID (API identifier, not a credential)",
			cwe:         "CWE-547", keywords: []string{"looker"},
			// Pattern imported from Gitleaks: looker-client-id.
			remediation: "Not a credential: nothing to rotate. A Looker API client ID names the API key; it authenticates nothing without its client secret, which is reported separately when present.",
			references:  []string{"https://cwe.mitre.org/data/definitions/547.html"},
		},

		{
			id: "SEC-265", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:looker)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{24})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Looker Client Secret, risking unauthorized access to a Looker account and exposing sensitive data.",
			cwe:         "CWE-798", keywords: []string{"looker"},
			// Pattern imported from Gitleaks: looker-client-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-266", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:MailchimpSDK.initialize|mailchimp)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{32}-us\d\d)(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Mailchimp API key, potentially compromising email marketing campaigns and subscriber data.",
			cwe:         "CWE-798", keywords: []string{"mailchimp"},
			// Pattern imported from Gitleaks: mailchimp-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-267", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:mailgun)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(key-[a-f0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Mailgun private API token, risking unauthorized email service operations and data breaches.",
			cwe:         "CWE-798", keywords: []string{"mailgun"},
			// Pattern imported from Gitleaks: mailgun-private-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-268", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:mailgun)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(pubkey-[a-f0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Mailgun public validation key, which could expose email verification processes and associated data.",
			cwe:         "CWE-798", keywords: []string{"mailgun"},
			// Pattern imported from Gitleaks: mailgun-pub-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-269", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:mailgun)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-h0-9]{32}-[a-h0-9]{8}-[a-h0-9]{8})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Mailgun webhook signing key, potentially compromising email automation and data integrity.",
			cwe:         "CWE-798", keywords: []string{"mailgun"},
			// Pattern imported from Gitleaks: mailgun-signing-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-270", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:mapbox)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(pk\.[a-z0-9]{60}\.[a-z0-9]{22})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a MapBox API token, posing a risk to geospatial services and sensitive location data exposure.",
			cwe:         "CWE-798", keywords: []string{"mapbox"},
			// Pattern imported from Gitleaks: mapbox-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-271", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:mattermost)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{26})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Mattermost Access Token, which may compromise team communication channels and data privacy.",
			cwe:         "CWE-798", keywords: []string{"mattermost"},
			// Pattern imported from Gitleaks: mattermost-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-272", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b([A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk)(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a potential MaxMind license key.",
			cwe:         "CWE-798", keywords: []string{"_mmk"},
			// Pattern imported from Gitleaks: maxmind-license-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-273", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:message[_-]?bird)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{25})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a MessageBird API token, risking unauthorized access to communication platforms and message data.",
			cwe:         "CWE-798", keywords: []string{"messagebird", "message-bird", "message_bird"},
			// Pattern imported from Gitleaks: messagebird-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-274", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:message[_-]?bird)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "MessageBird client ID (identifier, not a credential)",
			cwe:         "CWE-547", keywords: []string{"messagebird", "message-bird", "message_bird"},
			// Pattern imported from Gitleaks: messagebird-client-id.
			remediation: "Not a credential: nothing to rotate. A client ID names the integration; it authenticates nothing without the access key that goes with it, which is reported separately when present.",
			references:  []string{"https://cwe.mitre.org/data/definitions/547.html"},
		},

		{
			id: "SEC-275", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}`,
			description: "Uncovered a Microsoft Teams Webhook, which could lead to unauthorized access to team collaboration tools and data leaks.",
			cwe:         "CWE-798", keywords: []string{"webhook.office.com", "webhookb2", "incomingwebhook"},
			// Pattern imported from Gitleaks: microsoft-teams-webhook.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-276", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:netlify)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{40,46})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Netlify Access Token, potentially compromising web hosting services and site management.",
			cwe:         "CWE-798", keywords: []string{"netlify"},
			// Pattern imported from Gitleaks: netlify-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-277", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(NRJS-[a-f0-9]{19})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a New Relic ingest browser API token, risking unauthorized access to application performance data and analytics.",
			cwe:         "CWE-798", keywords: []string{"nrjs-"},
			// Pattern imported from Gitleaks: new-relic-browser-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-278", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(NRII-[a-z0-9-]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a New Relic insight insert key, compromising data injection into the platform.",
			cwe:         "CWE-798", keywords: []string{"nrii-"},
			// Pattern imported from Gitleaks: new-relic-insert-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-279", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a New Relic user API ID, posing a risk to application monitoring services and data integrity.",
			cwe:         "CWE-798", keywords: []string{"new-relic", "newrelic", "new_relic"},
			// Pattern imported from Gitleaks: new-relic-user-api-id.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-280", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(NRAK-[a-z0-9]{27})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a New Relic user API Key, which could lead to compromised application insights and performance monitoring.",
			cwe:         "CWE-798", keywords: []string{"nrak"},
			// Pattern imported from Gitleaks: new-relic-user-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-281", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(ntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Notion API token",
			cwe:         "CWE-798", keywords: []string{"ntn_"},
			// Pattern imported from Gitleaks: notion-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-282", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)\b(npm_[a-z0-9]{36})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered an npm access token, potentially compromising package management and code repository access.",
			cwe:         "CWE-798", keywords: []string{"npm_"},
			// Pattern imported from Gitleaks: npm-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-283", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)<add key=\"(?:(?:ClearText)?Password)\"\s*value=\"(.{8,})\"\s*/>`,
			description: "Identified a password within a Nuget config file, potentially compromising package management access.",
			cwe:         "CWE-798", keywords: []string{"<add key="},
			// Pattern imported from Gitleaks: nuget-config-password.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-284", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:nytimes|new-york-times,|newyorktimes)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Nytimes Access Token, risking unauthorized access to New York Times APIs and content services.",
			cwe:         "CWE-798", keywords: []string{"nytimes", "new-york-times", "newyorktimes"},
			// Pattern imported from Gitleaks: nytimes-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-285", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(API-[A-Z0-9]{26})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a potential Octopus Deploy API key, risking application deployments and operational security.",
			cwe:         "CWE-798", keywords: []string{"api-"},
			// Pattern imported from Gitleaks: octopus-deploy-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-286", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:(?-i:[Oo]kta|OKTA))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(00[\w=\-]{40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified an Okta Access Token, which may compromise identity management services and user authentication data.",
			cwe:         "CWE-798", keywords: []string{"okta"},
			// Pattern imported from Gitleaks: okta-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-287", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})\b|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found an OpenAI API Key, posing a risk of unauthorized access to AI services and data manipulation.",
			cwe:         "CWE-798", keywords: []string{"t3blbkfj"},
			// Pattern imported from Gitleaks: openai-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-288", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(sha256~[\w-]{43})(?:[^\w-]|\z)`,
			description: "Found an OpenShift user token, potentially compromising an OpenShift/Kubernetes cluster.",
			cwe:         "CWE-798", keywords: []string{"sha256~"},
			// Pattern imported from Gitleaks: openshift-user-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-289", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(pplx-[a-zA-Z0-9]{48})(?:[\x60'"\s;]|\\[nr]|$|\b)`,
			description: "Detected a Perplexity API key, which could lead to unauthorized access to Perplexity AI services and data exposure.",
			cwe:         "CWE-798", keywords: []string{"pplx-"},
			// Pattern imported from Gitleaks: perplexity-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-291", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:plaid)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(access-(?:sandbox|development|production)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Plaid API Token, potentially compromising financial data aggregation and banking services.",
			cwe:         "CWE-798", keywords: []string{"plaid"},
			// Pattern imported from Gitleaks: plaid-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-292", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:plaid)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{24})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Plaid Client ID (application identifier, not a credential)",
			cwe:         "CWE-547", keywords: []string{"plaid"},
			// Pattern imported from Gitleaks: plaid-client-id.
			remediation: "Not a credential: nothing to rotate. A Plaid client ID names your team's application; it authenticates nothing without its secret, which is reported separately when present.",
			references:  []string{"https://cwe.mitre.org/data/definitions/547.html"},
		},

		{
			id: "SEC-293", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:plaid)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{30})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Plaid Secret key, risking unauthorized access to financial accounts and sensitive transaction data.",
			cwe:         "CWE-798", keywords: []string{"plaid"},
			// Pattern imported from Gitleaks: plaid-secret-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-294", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(pscale_tkn_(?i)[\w=\.-]{32,64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a PlanetScale API token, potentially compromising database management and operations.",
			cwe:         "CWE-798", keywords: []string{"pscale_tkn_"},
			// Pattern imported from Gitleaks: planetscale-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-295", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(pscale_oauth_[\w=\.-]{32,64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a PlanetScale OAuth token, posing a risk to database access control and sensitive data integrity.",
			cwe:         "CWE-798", keywords: []string{"pscale_oauth_"},
			// Pattern imported from Gitleaks: planetscale-oauth-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-296", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)\b(pscale_pw_(?i)[\w=\.-]{32,64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a PlanetScale password, which could lead to unauthorized database operations and data breaches.",
			cwe:         "CWE-798", keywords: []string{"pscale_pw_"},
			// Pattern imported from Gitleaks: planetscale-password.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-297", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(PMAK-(?i)[a-f0-9]{24}\-[a-f0-9]{34})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Postman API token, potentially compromising API testing and development workflows.",
			cwe:         "CWE-798", keywords: []string{"pmak-"},
			// Pattern imported from Gitleaks: postman-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-298", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(pnu_[a-zA-Z0-9]{36})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Prefect API token, risking unauthorized access to workflow management and automation services.",
			cwe:         "CWE-798", keywords: []string{"pnu_"},
			// Pattern imported from Gitleaks: prefect-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-299", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[\s\S-]{64,}?KEY(?: BLOCK)?-----`,
			description: "Identified a Private Key, which may compromise cryptographic security and sensitive data encryption.",
			cwe:         "CWE-798", keywords: []string{"-----begin"},
			// Pattern imported from Gitleaks: private-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-300", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:private[_-]?ai)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a PrivateAI Token, posing a risk of unauthorized access to AI services and data manipulation.",
			cwe:         "CWE-798", keywords: []string{"privateai", "private_ai", "private-ai"},
			// Pattern imported from Gitleaks: privateai-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-301", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(pul-[a-f0-9]{40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Pulumi API token, posing a risk to infrastructure as code services and cloud resource management.",
			cwe:         "CWE-798", keywords: []string{"pul-"},
			// Pattern imported from Gitleaks: pulumi-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-302", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `pypi-AgEIcHlwaS5vcmc[\w-]{50,1000}`,
			description: "Discovered a PyPI upload token, potentially compromising Python package distribution and repository integrity.",
			cwe:         "CWE-798", keywords: []string{"pypi-ageichlwas5vcmc"},
			// Pattern imported from Gitleaks: pypi-upload-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-303", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:rapidapi)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9_-]{50})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a RapidAPI Access Token, which could lead to unauthorized access to various APIs and data services.",
			cwe:         "CWE-798", keywords: []string{"rapidapi"},
			// Pattern imported from Gitleaks: rapidapi-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-304", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(rdme_[a-z0-9]{70})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Readme API token, risking unauthorized documentation management and content exposure.",
			cwe:         "CWE-798", keywords: []string{"rdme_"},
			// Pattern imported from Gitleaks: readme-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-305", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(rubygems_[a-f0-9]{48})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Rubygem API token, potentially compromising Ruby library distribution and package management.",
			cwe:         "CWE-798", keywords: []string{"rubygems_"},
			// Pattern imported from Gitleaks: rubygems-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-306", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(tk-us-[\w-]{48})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Scalingo API token, posing a risk to cloud platform services and application deployment security.",
			cwe:         "CWE-798", keywords: []string{"tk-us-"},
			// Pattern imported from Gitleaks: scalingo-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-307", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:sendbird)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Sendbird Access ID, which could compromise chat and messaging platform integrations.",
			cwe:         "CWE-798", keywords: []string{"sendbird"},
			// Pattern imported from Gitleaks: sendbird-access-id.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-308", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:sendbird)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Sendbird Access Token, potentially risking unauthorized access to communication services and user data.",
			cwe:         "CWE-798", keywords: []string{"sendbird"},
			// Pattern imported from Gitleaks: sendbird-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-309", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(SG\.(?i)[a-z0-9=_\-\.]{66})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a SendGrid API token, posing a risk of unauthorized email service operations and data exposure.",
			cwe:         "CWE-798", keywords: []string{"sg."},
			// Pattern imported from Gitleaks: sendgrid-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-310", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(xkeysib-[a-f0-9]{64}\-(?i)[a-z0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Sendinblue API token, which may compromise email marketing services and subscriber data privacy.",
			cwe:         "CWE-798", keywords: []string{"xkeysib-"},
			// Pattern imported from Gitleaks: sendinblue-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-311", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:sentry)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Sentry.io Access Token (old format), risking unauthorized access to error tracking services and sensitive application data.",
			cwe:         "CWE-798", keywords: []string{"sentry"},
			// Pattern imported from Gitleaks: sentry-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-312", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\bsntrys_eyJpYXQiO[a-zA-Z0-9+/]{10,200}(?:LCJyZWdpb25fdXJs|InJlZ2lvbl91cmwi|cmVnaW9uX3VybCI6)[a-zA-Z0-9+/]{10,200}={0,2}_[a-zA-Z0-9+/]{43}(?:[^a-zA-Z0-9+/]|\z)`,
			description: "Found a Sentry.io Organization Token, risking unauthorized access to error tracking services and sensitive application data.",
			cwe:         "CWE-798", keywords: []string{"sntrys_eyjpyxqio"},
			// Pattern imported from Gitleaks: sentry-org-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-313", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(sntryu_[a-f0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Sentry.io User Token, risking unauthorized access to error tracking services and sensitive application data.",
			cwe:         "CWE-798", keywords: []string{"sntryu_"},
			// Pattern imported from Gitleaks: sentry-user-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-314", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(sm_aat_[a-zA-Z0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Settlemint Application Access Token.",
			cwe:         "CWE-798", keywords: []string{"sm_aat"},
			// Pattern imported from Gitleaks: settlemint-application-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-315", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(sm_pat_[a-zA-Z0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Settlemint Personal Access Token.",
			cwe:         "CWE-798", keywords: []string{"sm_pat"},
			// Pattern imported from Gitleaks: settlemint-personal-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-316", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(sm_sat_[a-zA-Z0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Settlemint Service Access Token.",
			cwe:         "CWE-798", keywords: []string{"sm_sat"},
			// Pattern imported from Gitleaks: settlemint-service-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-317", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(shippo_(?:live|test)_[a-fA-F0-9]{40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Shippo API token, potentially compromising shipping services and customer order data.",
			cwe:         "CWE-798", keywords: []string{"shippo_"},
			// Pattern imported from Gitleaks: shippo-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-322", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:BUNDLE_ENTERPRISE__CONTRIBSYS__COM|BUNDLE_GEMS__CONTRIBSYS__COM)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{8}:[a-f0-9]{8})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Sidekiq Secret, which could lead to compromised background job processing and application data breaches.",
			cwe:         "CWE-798", keywords: []string{"bundle_enterprise__contribsys__com", "bundle_gems__contribsys__com"},
			// Pattern imported from Gitleaks: sidekiq-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-323", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)\bhttps?://([a-f0-9]{8}:[a-f0-9]{8})@(?:gems.contribsys.com|enterprise.contribsys.com)(?:[\/|\#|\?|:]|$)`,
			description: "Uncovered a Sidekiq Sensitive URL, potentially exposing internal job queues and sensitive operation details.",
			cwe:         "CWE-798", keywords: []string{"gems.contribsys.com", "enterprise.contribsys.com"},
			// Pattern imported from Gitleaks: sidekiq-sensitive-url.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-324", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+`,
			description: "Detected a Slack App-level token, risking unauthorized access to Slack applications and workspace data.",
			cwe:         "CWE-798", keywords: []string{"xapp"},
			// Pattern imported from Gitleaks: slack-app-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-325", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*`,
			description: "Identified a Slack Bot token, which may compromise bot integrations and communication channel security.",
			cwe:         "CWE-798", keywords: []string{"xoxb"},
			// Pattern imported from Gitleaks: slack-bot-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-326", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)xoxe.xox[bp]-\d-[A-Z0-9]{163,166}`,
			description: "Found a Slack Configuration access token, posing a risk to workspace configuration and sensitive data access.",
			cwe:         "CWE-798", keywords: []string{"xoxe.xoxb-", "xoxe.xoxp-"},
			// Pattern imported from Gitleaks: slack-config-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-327", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)xoxe-\d-[A-Z0-9]{146}`,
			description: "Discovered a Slack Configuration refresh token, potentially allowing prolonged unauthorized access to configuration settings.",
			cwe:         "CWE-798", keywords: []string{"xoxe-"},
			// Pattern imported from Gitleaks: slack-config-refresh-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-328", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `xoxb-[0-9]{8,14}-[a-zA-Z0-9]{18,26}`,
			description: "Uncovered a Slack Legacy bot token, which could lead to compromised legacy bot operations and data exposure.",
			cwe:         "CWE-798", keywords: []string{"xoxb"},
			// Pattern imported from Gitleaks: slack-legacy-bot-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-329", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `xox[os]-\d+-\d+-\d+-[a-fA-F\d]+`,
			description: "Detected a Slack Legacy token, risking unauthorized access to older Slack integrations and user data.",
			cwe:         "CWE-798", keywords: []string{"xoxo", "xoxs"},
			// Pattern imported from Gitleaks: slack-legacy-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-330", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `xox[ar]-(?:\d-)?[0-9a-zA-Z]{8,48}`,
			description: "Identified a Slack Legacy Workspace token, potentially compromising access to workspace data and legacy features.",
			cwe:         "CWE-798", keywords: []string{"xoxa", "xoxr"},
			// Pattern imported from Gitleaks: slack-legacy-workspace-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-331", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `xox[pe](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34}`,
			description: "Found a Slack User token, posing a risk of unauthorized user impersonation and data access within Slack workspaces.",
			cwe:         "CWE-798", keywords: []string{"xoxp-", "xoxe-"},
			// Pattern imported from Gitleaks: slack-user-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-332", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?:https?://)?hooks.slack.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}`,
			description: "Discovered a Slack Webhook, which could lead to unauthorized message posting and data leakage in Slack channels.",
			cwe:         "CWE-798", keywords: []string{"hooks.slack.com"},
			// Pattern imported from Gitleaks: slack-webhook-url.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-333", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:snyk[_.-]?(?:(?:api|oauth)[_.-]?)?(?:key|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Snyk API token, potentially compromising software vulnerability scanning and code security.",
			cwe:         "CWE-798", keywords: []string{"snyk"},
			// Pattern imported from Gitleaks: snyk-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-334", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:sonar[_.-]?(login|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}((?:squ_|sqp_|sqa_)?[a-z0-9=_\-]{40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Sonar API token, potentially compromising software vulnerability scanning and code security.",
			cwe:         "CWE-798", keywords: []string{"sonar"},
			// Pattern imported from Gitleaks: sonar-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-335", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			// Sourcegraph generates an access token as 20 random bytes, hex
			// encoded (internal/accesstoken GeneratePersonalAccessToken), and
			// since 5.1.0 writes it as sgp_[<instance id>_]<40 hex>. Tokens
			// issued before that carry no prefix and "will continue to work
			// as-is" (CHANGELOG 5.1.0), so the legacy form is a real
			// credential and stays covered.
			//
			// It is covered BOUND, not bare. The gitleaks import accepted any
			// [a-f0-9]{40} in a file mentioning sourcegraph, and forty hex
			// digits is also a git object name and a SHA-1 ETag: a README that
			// pinned a commit beside the word Sourcegraph, a SHA-pinned
			// `uses:` line, and an ETag under a CSP naming sourcegraph.com
			// were all high-severity credentials. That is the pre-v1.36
			// CSP/ETag construction, which the v1.36 binding pass did not
			// reach here because this pattern is not anchorless (concrete-
			// witness research, #814). A bare legacy token is
			// byte-indistinguishable from a commit SHA, so the evidence for
			// one has to be the slot it is written into. See
			// sourcegraphLegacyBinding for the slots.
			//
			// The sgp_ alternatives match exactly what they did before, so
			// prefixed findings keep their match text and fingerprints. A
			// legacy finding's match now starts at its binding, so its
			// fingerprint changes: a baseline or waiver written against one
			// re-fires once.
			pattern: `(?i)` + sourcegraphLegacyBinding + `([a-fA-F0-9]{40})(?:[\x60'"\s;,}\]]|\\[nr]|$)` +
				`|\b(\b(sgp_(?:[a-fA-F0-9]{16}|local)_[a-fA-F0-9]{40}|sgp_[a-fA-F0-9]{40})\b)(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Sourcegraph access token detected",
			// src_access_token is a keyword so a file that only exports
			// src-cli's variable is scanned at all.
			//
			// The binding is evidence for the name, not the value, so the
			// value is still judged on its own: see isSourcegraphLegacyValue.
			// The secret-shape filter cannot do that here -- it rejects every
			// 40-hex string as a commit SHA (rules/entropy.go), which is all a
			// legacy token is -- so this rule keeps the provider tier it had.
			cwe: "CWE-798", keywords: []string{"sgp_", "sourcegraph", "src_access_token"}, validate: isSourcegraphLegacyValue,
			// Pattern imported from Gitleaks: sourcegraph-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-336", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b((?:EAAA|sq0atp-)[\w-]{22,60})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Square Access Token, risking unauthorized payment processing and financial transaction exposure.",
			cwe:         "CWE-798", keywords: []string{"sq0atp-", "eaaa"},
			// Pattern imported from Gitleaks: square-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-337", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:squarespace)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Squarespace Access Token, which may compromise website management and content control on Squarespace.",
			cwe:         "CWE-798", keywords: []string{"squarespace"},
			// Pattern imported from Gitleaks: squarespace-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-338", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b((?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Stripe Access Token, posing a risk to payment processing services and sensitive financial data.",
			cwe:         "CWE-798", keywords: []string{"sk_test", "sk_live", "sk_prod", "rk_test", "rk_live", "rk_prod"},
			// Pattern imported from Gitleaks: stripe-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-339", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:(?-i:[Ss]umo|SUMO))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(su[a-zA-Z0-9]{12})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a SumoLogic Access ID, potentially compromising log management services and data analytics integrity.",
			cwe:         "CWE-798", keywords: []string{"sumo"},
			// Pattern imported from Gitleaks: sumologic-access-id.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-340", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:(?-i:[Ss]umo|SUMO))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a SumoLogic Access Token, which could lead to unauthorized access to log data and analytics insights.",
			cwe:         "CWE-798", keywords: []string{"sumo"},
			// Pattern imported from Gitleaks: sumologic-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-341", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:telegr)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9]{5,16}:(?-i:A)[a-z0-9_\-]{34})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Telegram Bot API Token, risking unauthorized bot operations and message interception on Telegram.",
			cwe:         "CWE-798", keywords: []string{"telegr"},
			// Pattern imported from Gitleaks: telegram-bot-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-342", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:travis)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{22})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Travis CI Access Token, potentially compromising continuous integration services and codebase security.",
			cwe:         "CWE-798", keywords: []string{"travis"},
			// Pattern imported from Gitleaks: travisci-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-343", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:twitch)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{30})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Twitch API token, which could compromise streaming services and account integrations.",
			cwe:         "CWE-798", keywords: []string{"twitch"},
			// Pattern imported from Gitleaks: twitch-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-344", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{45})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Twitter Access Secret, potentially risking unauthorized Twitter integrations and data breaches.",
			cwe:         "CWE-798", keywords: []string{"twitter"},
			// Pattern imported from Gitleaks: twitter-access-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-345", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9]{15,25}-[a-zA-Z0-9]{20,40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Twitter Access Token, posing a risk of unauthorized account operations and social media data exposure.",
			cwe:         "CWE-798", keywords: []string{"twitter"},
			// Pattern imported from Gitleaks: twitter-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-346", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{25})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Twitter API Key, which may compromise Twitter application integrations and user data security.",
			cwe:         "CWE-798", keywords: []string{"twitter"},
			// Pattern imported from Gitleaks: twitter-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-347", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{50})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Twitter API Secret, risking the security of Twitter app integrations and sensitive data access.",
			cwe:         "CWE-798", keywords: []string{"twitter"},
			// Pattern imported from Gitleaks: twitter-api-secret.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-348", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(A{22}[a-zA-Z0-9%]{80,100})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Twitter Bearer Token, potentially compromising API access and data retrieval from Twitter.",
			cwe:         "CWE-798", keywords: []string{"twitter"},
			// Pattern imported from Gitleaks: twitter-bearer-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-349", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:typeform)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(tfp_[a-z0-9\-_\.=]{59})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Typeform API token, which could lead to unauthorized survey management and data collection.",
			cwe:         "CWE-798", keywords: []string{"tfp_"},
			// Pattern imported from Gitleaks: typeform-api-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-350", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b(hvb\.[\w-]{138,300})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Vault Batch Token, risking unauthorized access to secret management services and sensitive data.",
			cwe:         "CWE-798", keywords: []string{"hvb."},
			// Pattern imported from Gitleaks: vault-batch-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-351", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `\b((?:hvs\.[\w-]{90,120}|s\.(?i:[a-z0-9]{24})))(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Identified a Vault Service Token, potentially compromising infrastructure security and access to sensitive credentials.",
			cwe:         "CWE-798", keywords: []string{"hvs.", "s."},
			// Pattern imported from Gitleaks: vault-service-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-352", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:yandex)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(t1\.[A-Z0-9a-z_-]+[=]{0,2}\.[A-Z0-9a-z_-]{86}[=]{0,2})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Found a Yandex Access Token, posing a risk to Yandex service integrations and user data privacy.",
			cwe:         "CWE-798", keywords: []string{"yandex"},
			// Pattern imported from Gitleaks: yandex-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-353", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:yandex)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(AQVN[A-Za-z0-9_\-]{35,38})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Discovered a Yandex API Key, which could lead to unauthorized access to Yandex services and data manipulation.",
			cwe:         "CWE-798", keywords: []string{"yandex"},
			// Pattern imported from Gitleaks: yandex-api-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-354", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:yandex)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(YC[a-zA-Z0-9_\-]{38})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Uncovered a Yandex AWS Access Token, potentially compromising cloud resource access and data security on Yandex Cloud.",
			cwe:         "CWE-798", keywords: []string{"yandex"},
			// Pattern imported from Gitleaks: yandex-aws-access-token.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		{
			id: "SEC-355", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     `(?i)[\w.-]{0,50}?(?:zendesk)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{40})(?:[\x60'"\s;]|\\[nr]|$)`,
			description: "Detected a Zendesk Secret Key, risking unauthorized access to customer support services and sensitive ticketing data.",
			cwe:         "CWE-798", keywords: []string{"zendesk"},
			// Pattern imported from Gitleaks: zendesk-secret-key.
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},

		// -----------------------------------------------------------------
		// Additional custom rules (SEC-356 to SEC-410) - Database, JWT, Cloud
		// -----------------------------------------------------------------
		// SEC-371 is the canonical owner of the eyJ prefix in dedup's owner
		// table, so it must run wherever a JWT is. Its keyword was "jwt", the
		// vendor-name key this batch gave every rule, and a JWT does not
		// contain that word: the owner ran only when an identifier nearby
		// happened to, and the same token was SEC-371 high, SEC-084 medium or
		// SEC-161 medium depending on its variable's name. "eyj" is the
		// prefix every JWT carries, and SEC-084's keyword.
		//
		// Running it everywhere exposed that the owner dedup calls the
		// "tightest pattern" had `+` segments, so eyJ-.eyJ-.- was a high JWT.
		// The minimums are what a JWT must contain: a JOSE header names "alg"
		// (RFC 7515 §4.1.1), so the shortest is {"alg":""}, 11 characters
		// after eyJ; the shortest claims object that encodes as eyJ is
		// {"a":0}, 7. The signature stays open: a truncated one still leaks
		// the claims. A real JWT clears both, so its match and fingerprint
		// are unchanged.
		{id: "SEC-371", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: sec371Pattern, description: "Detected JWT token", cwe: "CWE-798", keywords: sec371Keywords(), validate: isNotSupabaseProjectKey, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-372", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `s3\.amazonaws\.com/[^\s]+`, description: "AWS S3 object URL (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"s3"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-373", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `s3://[^\s]+`, description: "S3 bucket URL (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"s3_bucket"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-374", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `storage\.googleapis\.com/[^\s]+`, description: "Google Cloud Storage URL (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"gcs"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-375", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `blob\.core\.windows\.net/[^\s]+`, description: "Azure Blob Storage URL (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"azure_blob"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-377", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `key-[A-Za-z0-9]{32}`, description: "Detected Mailgun API key", cwe: "CWE-798", keywords: []string{"mailgun"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-379", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `AC[a-z0-9]{32}`, description: "Twilio Account SID (account identifier, not a credential)", cwe: "CWE-547", keywords: []string{"twilio_sid"}, remediation: "Not a credential: nothing to rotate. An Account SID names the account and is the username half of Twilio's basic auth; the Auth Token or API key secret that goes with it is what must stay secret, and is reported separately when present.", references: []string{"https://cwe.mitre.org/data/definitions/547.html"}},
		{id: "SEC-380", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{16}`, description: "Detected Nexmo API key", cwe: "CWE-798", keywords: []string{"nexmo"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-381", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `plaid[_-]?key[_-]?[^\s]{20,40}`, description: "Detected Plaid API key", cwe: "CWE-798", keywords: []string{"plaid"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-382", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `sq0csp-[A-Za-z0-9_-]{43}`, description: "Detected Square API key", cwe: "CWE-798", keywords: []string{"square"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-383", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `shpat_[a-f0-9]{32}`, description: "Detected Shopify API key", cwe: "CWE-798", keywords: []string{"shopify"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-384", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected Braintree API key", cwe: "CWE-798", keywords: []string{"braintree"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-385", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `api[_-]?secret\s*[=:]\s*['\"][A-Za-z0-9_-]{20,}['\"]`, description: "Detected Generic API Secret", cwe: "CWE-798", keywords: []string{"api_secret"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-386", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `access[_-]?token\s*[=:]\s*['\"][A-Za-z0-9_-]{20,}['\"]`, description: "Detected Generic Access Token", cwe: "CWE-798", keywords: []string{"access_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-387", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `refresh[_-]?token\s*[=:]\s*['\"][A-Za-z0-9_-]{20,}['\"]`, description: "Detected Generic Refresh Token", cwe: "CWE-798", keywords: []string{"refresh_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-388", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `bearer\s+[A-Za-z0-9_-]{20,}`, description: "Detected Bearer Token", cwe: "CWE-798", keywords: []string{"bearer_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-389", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `authorization\s*:\s*[A-Za-z0-9_-]{20,}`, description: "Detected Authorization Header", cwe: "CWE-798", keywords: []string{"authorization"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-390", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[ \t]*(?:\r?\n|(?:\\r)?\\n)(?:[A-Za-z][A-Za-z-]*: [^\r\n\\]*(?:\r?\n|(?:\\r)?\\n))*(?:\r?\n|(?:\\r)?\\n)?[A-Za-z0-9+/=]{40,}`, description: "Detected Private Key", cwe: "CWE-798", keywords: []string{"private_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-391", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `-----BEGIN OPENSSH PRIVATE KEY-----[ \t]*(?:\r?\n|(?:\\r)?\\n)(?:[A-Za-z][A-Za-z-]*: [^\r\n\\]*(?:\r?\n|(?:\\r)?\\n))*(?:\r?\n|(?:\\r)?\\n)?[A-Za-z0-9+/=]{40,}`, description: "Detected OpenSSH Private Key", cwe: "CWE-798", keywords: []string{"openssh_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}, retires: []rules.RetiredRule{{ID: "SEC-428", Pattern: `-----BEGIN OPENSSH PRIVATE KEY-----`}}},
		{id: "SEC-392", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `-----BEGIN PGP PRIVATE KEY BLOCK-----[ \t]*(?:\r?\n|(?:\\r)?\\n)(?:[A-Za-z][A-Za-z-]*: [^\r\n\\]*(?:\r?\n|(?:\\r)?\\n))*(?:\r?\n|(?:\\r)?\\n)?[A-Za-z0-9+/=]{40,}`, description: "Detected PGP Private Key", cwe: "CWE-798", keywords: []string{"pgp_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}, retires: []rules.RetiredRule{{ID: "SEC-429", Pattern: `-----BEGIN PGP PRIVATE KEY BLOCK-----`}}},
		{id: "SEC-393", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `dd_api_key=[a-z0-9]{32}`, description: "Detected Datadog API Key", cwe: "CWE-798", keywords: []string{"datadog"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-394", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `dd_app_key=[a-z0-9]{40}`, description: "Detected Datadog App Key", cwe: "CWE-798", keywords: []string{"datadog_app"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-395", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-f0-9]{40}`, description: "Detected New Relic API Key", cwe: "CWE-798", keywords: []string{"newrelic"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-396", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `https://[a-z0-9]{32}@sentry\.io/[0-9]+`, description: "Detected Sentry DSN", cwe: "CWE-798", keywords: []string{"sentry"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-397", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected Honeybadger API Key", cwe: "CWE-798", keywords: []string{"honeybadger"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-398", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected Rollbar Access Token", cwe: "CWE-798", keywords: []string{"rollbar"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-399", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bbugsnag[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[a-f0-9]{32}`, description: "Detected Bugsnag API Key", cwe: "CWE-798", keywords: []string{"bugsnag"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-400", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `circleci[_-]?token[_-]?[^\s]{20,}`, description: "Detected CircleCI API Token", cwe: "CWE-798", keywords: []string{"circleci"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-401", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `travis[_-]?token[_-]?[^\s]{20,}`, description: "Detected Travis CI API Token", cwe: "CWE-798", keywords: []string{"travis"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-402", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bheroku[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}`, description: "Detected Heroku API Key", cwe: "CWE-798", keywords: []string{"heroku"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-403", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `grafana[_-]?api[_-]?key[^\s]{20,}`, description: "Detected Grafana API Key", cwe: "CWE-798", keywords: []string{"grafana"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-404", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `prometheus[_-]?api[_-]?key[^\s]{20,}`, description: "Detected Prometheus API Key", cwe: "CWE-798", keywords: []string{"prometheus"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-405", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `kibana[_-]?password[^\s]{20,}`, description: "Detected Kibana Password", cwe: "CWE-798", keywords: []string{"kibana"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-406", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `jupyter[_-]?token[^\s]{20,}`, description: "Detected Jupyter Token", cwe: "CWE-798", keywords: []string{"jupyter"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-407", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `kubernetes[_-]?token[^\s]{40,}`, description: "Detected Kubernetes Service Account Token", cwe: "CWE-798", keywords: []string{"kubernetes_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-408", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `npm_[A-Za-z0-9]{36}`, description: "Detected NPM Access Token", cwe: "CWE-798", keywords: []string{"npm_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-409", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `pypi-AgEI[a-zA-Z0-9_-]{50,}`, description: "Detected PyPI API Token", cwe: "CWE-798", keywords: []string{"pypi_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-410", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `-u\s*_json_key\s+(?:-p|--password)[ =]\s*[\'"]?\{`, description: "Google Container Registry JSON key passed inline to docker login", cwe: "CWE-798", keywords: []string{"_json_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},

		// -----------------------------------------------------------------
		// Extended rules (SEC-411 to SEC-441) - AWS, GCP, Azure, OAuth, Keys
		// -----------------------------------------------------------------
		{id: "SEC-412", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `aws.{0,20}?["'][0-9a-zA-Z\/+]{40}["']`, description: "Detected AWS Secret", cwe: "CWE-798", keywords: []string{"aws_secret"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-413", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `s3\.amazonaws`, description: "AWS S3 hostname (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"aws_s3"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-414", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: regionalARN("rds", ""), validate: issuedAccount(isRDSARN), description: "AWS RDS ARN (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{":rds:"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-416", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `\b[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com\b`, description: "GCP service account email (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"gserviceaccount.com"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-417", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `gs://[a-z0-9][a-z0-9._-]{2,62}`, description: "GCS bucket URI (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"gcp_bucket"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-418", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/(?:locations|zones)/[a-z0-9-]+/clusters/[a-z0-9][a-z0-9-]*`, description: "GKE cluster resource name (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"gke"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-419", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `/subscriptions/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`, description: "Azure subscription ID in a resource path (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"azure_sub"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-420", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `/tenants/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`, description: "Azure tenant ID in a resource path (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"azure_tenant"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-421", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`, description: "Azure Client ID (application identifier, not a credential)", cwe: "CWE-547", keywords: []string{"azure_client"}, remediation: "Not a credential: nothing to rotate. A client ID names an application and is sent in the clear when a user signs in; it authenticates nothing without its client secret, which is reported separately when present. Move it to configuration if it differs between environments.", references: []string{"https://cwe.mitre.org/data/definitions/547.html"}},
		{id: "SEC-422", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `vault\.azure\.net`, description: "Azure Key Vault URL (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"azure_keyvault"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-423", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `ya29\.[0-9A-Za-z_-]{20,}`, description: "Detected Google OAuth access token", cwe: "CWE-798", keywords: []string{"ya29."}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-424", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `EAACEdEose0cBA[0-9A-Za-z]{20,}`, description: "Detected Facebook access token", cwe: "CWE-798", keywords: []string{"eaacedeose0cba"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-425", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `login\.microsoftonline`, description: "Microsoft identity platform endpoint (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"ms_oauth"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-426", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `-----BEGIN RSA PRIVATE KEY-----[ \t]*(?:\r?\n|(?:\\r)?\\n)(?:[A-Za-z][A-Za-z-]*: [^\r\n\\]*(?:\r?\n|(?:\\r)?\\n))*(?:\r?\n|(?:\\r)?\\n)?[A-Za-z0-9+/=]{40,}`, description: "Detected RSA Private Key", cwe: "CWE-798", keywords: []string{"rsa_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-427", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `-----BEGIN EC PRIVATE KEY-----[ \t]*(?:\r?\n|(?:\\r)?\\n)(?:[A-Za-z][A-Za-z-]*: [^\r\n\\]*(?:\r?\n|(?:\\r)?\\n))*(?:\r?\n|(?:\\r)?\\n)?[A-Za-z0-9+/=]{40,}`, description: "Detected EC Private Key", cwe: "CWE-798", keywords: []string{"ec_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-434", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `bootstrap\.servers`, description: "Kafka bootstrap servers setting (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"kafka"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// The pattern carried a single body character (`gh[pousr]_[A-Za-z0-9_]`),
		// so any five-character run beginning `ghs_` was a high-severity GitHub
		// token — including `"ghs_fake_install_token"`, a shape GitHub does not
		// issue. GitHub tokens are the prefix plus 36 alphanumerics, and every
		// well-formed one is already covered by SEC-003/SEC-213/SEC-215/SEC-216/
		// SEC-217, so requiring the issued shape here costs no detection.
		{id: "SEC-435", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `\bgh[pousr]_[A-Za-z0-9]{36}`, description: "Detected GitHub Token", cwe: "CWE-798", keywords: []string{"github"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-436", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `glpat-[A-Za-z0-9_-]{20,}`, description: "Detected GitLab Personal Access Token", cwe: "CWE-798", keywords: []string{"glpat-"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-437", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `xox[baprs]-[A-Za-z0-9-]{20,}`, description: "Detected Slack Token", cwe: "CWE-798", keywords: []string{"slack"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}, secretShape: true, minEntropy: 3.0},
		{id: "SEC-438", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `sk_live_[0-9a-zA-Z]{10,99}`, description: "Detected Stripe Key", cwe: "CWE-798", keywords: []string{"sk_live_"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-439", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`, description: "Detected SendGrid Key", cwe: "CWE-798", keywords: []string{"sg."}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-440", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `key-[0-9a-zA-Z]{32}`, description: "Detected Mailgun Key", cwe: "CWE-798", keywords: []string{"mailgun"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},

		// -----------------------------------------------------------------
		// More service rules (SEC-442 to SEC-492) - SaaS, DevTools, Infrastructure
		// -----------------------------------------------------------------
		{id: "SEC-442", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `secret_[a-zA-Z0-9]{43}`, description: "Detected Notion API Key", cwe: "CWE-798", keywords: []string{"notion"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-443", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `lin_api_[a-zA-Z0-9]{43}`, description: "Detected Linear API Key", cwe: "CWE-798", keywords: []string{"linear"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-444", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `vercel_[a-zA-Z0-9]{24,}`, description: "Detected Vercel API Key", cwe: "CWE-798", keywords: []string{"vercel"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-445", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `nf-[a-zA-Z0-9]{22,43}`, description: "Detected Netlify API Key", cwe: "CWE-798", keywords: []string{"netlify"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// Cloudflare is the case where "no distinctive prefix" turned out to be
		// false, and checking beat assuming.
		//
		// This rule held `[a-zA-Z0-9_-]{37,43}` gated on the word "cloudflare".
		// Recorded HTTP cassettes carry a `server: cloudflare` header, so the
		// keyword is legitimately present in every such file -- whole-token
		// matching does not help -- and every 37-43 character run in the
		// response then inherits it. Measured on the pinned corpus: 228
		// findings, 201 of them `__cf_bm` / `_cfuvid` bot-management cookies,
		// the rest NEL report endpoints and CHANGELOG package names such as
		// `llama-index-embeddings-cloudflare-workersai`. Zero were credentials.
		//
		// Cloudflare's documented formats give two real discriminators:
		//
		//	cfk_  + 40 + checksum   Global API Key
		//	cfut_ + 40 + checksum   User API Token
		//	cfat_ + 40 + checksum   Account API Token
		//	legacy Global API Key   37-45 LOWERCASE HEX (no prefix)
		//	legacy API tokens       40 alphanumeric (no prefix) -- SEC-087
		//
		// The prefixed forms were introduced for secret scanning and identify
		// themselves. The legacy global key has no prefix, so it is bound
		// through context instead: a Cloudflare-specific key name and an
		// assignment, which is the shape SEC-087 already uses for the legacy
		// token. Hex is a real constraint here -- a bot cookie is base64url and
		// contains uppercase, `.` and `-`, so it cannot satisfy it.
		//
		// SEC-087 keeps the legacy `cloudflare_api_token = <40 alphanumeric>`
		// form; the two do not overlap, which is checked in cloudflare_test.go.
		{id: "SEC-446", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh, pattern: `(?i)\b(?:cf(?:k|ut|at)_[A-Za-z0-9]{40,}|cloudflare[_-]?(?:global[_-]?)?api[_-]?key["']?\s*[=:]\s*["']?[0-9a-f]{37,45})`, description: "Detected Cloudflare API credential", cwe: "CWE-798", keywords: []string{"cfk_", "cfut_", "cfat_", "cloudflare"}, remediation: "Rotate the exposed credential immediately in the Cloudflare dashboard.", references: []string{"https://cwe.mitre.org/data/definitions/798.html", "https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/"}},
		{id: "SEC-447", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `DD[a-zA-Z]{20,}`, description: "Detected Datadog API Key", cwe: "CWE-798", keywords: []string{"datadog"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-448", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `https://[a-z0-9]{32}@`, description: "Detected Sentry DSN", cwe: "CWE-798", keywords: []string{"sentry"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-449", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `eu01xx[a-f0-9]{32}`, description: "Detected New Relic License Key", cwe: "CWE-798", keywords: []string{"newrelic"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-450", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `1/[a-z0-9]{32}`, description: "Detected LogRocket API Key", cwe: "CWE-798", keywords: []string{"logrocket"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-453", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected Mixpanel API Key", cwe: "CWE-798", keywords: []string{"mixpanel"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-456", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected Braze API Key", cwe: "CWE-798", keywords: []string{"braze"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-457", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected Iterable API Key", cwe: "CWE-798", keywords: []string{"iterable"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-458", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `pk_[a-z0-9]{32}`, description: "Detected Klaviyo API Key", cwe: "CWE-798", keywords: []string{"klaviyo"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-459", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `xkeys-[a-z0-9-]{32,}`, description: "Detected Sendinblue API Key", cwe: "CWE-798", keywords: []string{"sendinblue"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-460", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected CleverReach API Key", cwe: "CWE-798", keywords: []string{"cleverreach"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-461", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `amqps?://[^\s\'"/@]+(?:/[^\s\'"@]*)?(?:[\s\'"]|$)`, description: "AMQP broker URL (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"amqp"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-462", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `smtps?://[^\s\'"/@]+(?:/[^\s\'"@]*)?(?:[\s\'"]|$)`, description: "SMTP server URL (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"smtp"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-463", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `ssh-rsa AAAA`, description: "SSH public key (public by design, not a credential)", cwe: "", keywords: []string{"ssh"}, remediation: "Public keys are meant to be shared: nothing to rotate. Confirm the key should be trusted wherever it is installed.", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-464", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `-----BEGIN PGP PUBLIC KEY BLOCK-----[ \t]*(?:\r?\n|(?:\\r)?\\n)(?:[A-Za-z][A-Za-z-]*: [^\r\n\\]*(?:\r?\n|(?:\\r)?\\n))*(?:\r?\n|(?:\\r)?\\n)?[A-Za-z0-9+/=]{40,}`, description: "PGP public key block (public by design, not a credential)", cwe: "", keywords: []string{"gpg"}, remediation: "Public keys are meant to be shared: nothing to rotate. Confirm the key should be trusted wherever it is installed.", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-465", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `\b` + arnPartition + `:iam::(?:[0-9]{12}|aws):` + arnResource, validate: issuedAccount(isIAMARN), description: "AWS IAM ARN (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{":iam::"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-466", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: regionalARN("secretsmanager", "secret:"), validate: issuedAccount(isSecretsManagerARN), description: "AWS Secrets Manager ARN (where a secret is stored, not the secret)", cwe: "CWE-1051", keywords: []string{":secretsmanager:"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-467", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `projects/[a-z0-9-]+/serviceAccounts/`, description: "Detected GCP Service Account", cwe: "CWE-798", keywords: []string{"gcp_iam"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-468", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `kubectl\s+create\s+secret\s+generic\s+\S+[^\n]*?--from-literal=[^=\s]+=["\']?([^\s"\'$]{6,})`, description: "Kubernetes secret value given inline to kubectl create secret", cwe: "CWE-798", keywords: []string{"kubectl create secret"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}, secretShape: true, shapeGroup: "1"},
		{id: "SEC-469", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `\b[A-Z0-9_]*(?:TOKEN|API_KEY|SECRET)=["\']?([A-Za-z0-9_\-./+]{12,})`, description: "Detected Environment Variable Secret", cwe: "CWE-798", keywords: []string{"token=", "api_key=", "secret="}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}, secretShape: true, shapeGroup: "1", validate: isEnvSecretValue},
		{id: "SEC-471", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{64}`, description: "Detected DigitalOcean Token", cwe: "CWE-798", keywords: []string{"digitalocean_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-472", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\blinode[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[A-Za-z0-9_-]{64}`, description: "Detected Linode Token", cwe: "CWE-798", keywords: []string{"linode"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-473", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[A-Za-z0-9_-]{36}`, description: "Detected Vultr API Token", cwe: "CWE-798", keywords: []string{"vultr_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-474", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `0042[a-z0-9]{14}`, description: "Detected Backblaze Key ID", cwe: "CWE-798", keywords: []string{"backblaze_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-475", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{60}`, description: "Detected Backblaze Secret Key", cwe: "CWE-798", keywords: []string{"backblaze_secret"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-477", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9_-]{50,}`, description: "Detected Akamai API Token", cwe: "CWE-798", keywords: []string{"akamai_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-478", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bauth0[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[a-zA-Z0-9_-]{32,}`, description: "Detected Auth0 Token", cwe: "CWE-798", keywords: []string{"auth0"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-479", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9_-]{42}`, description: "Detected Okta API Token", cwe: "CWE-798", keywords: []string{"okta_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-480", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{20}`, description: "Detected PagerDuty API Key", cwe: "CWE-798", keywords: []string{"pagerduty_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-481", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Typeform API Key", cwe: "CWE-798", keywords: []string{"typeform_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-482", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bwebflow[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[a-zA-Z0-9_-]{32,}`, description: "Detected Webflow API Key", cwe: "CWE-798", keywords: []string{"webflow"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-483", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `sk[a-zA-Z0-9]{32,}`, description: "Detected Sanity API Token", cwe: "CWE-798", keywords: []string{"sanity_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-484", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-f0-9]{24}`, description: "Detected Ghost Admin API Key", cwe: "CWE-798", keywords: []string{"ghost_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},

		// -----------------------------------------------------------------
		// CI/CD, Package Managers, Cloud Providers (SEC-493 to SEC-549)
		// -----------------------------------------------------------------
		{id: "SEC-493", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `ccb_[a-zA-Z0-9]{32,}`, description: "Detected CircleCI API Token", cwe: "CWE-798", keywords: []string{"circleci"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-494", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Travis CI API Token", cwe: "CWE-798", keywords: []string{"travisci"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-495", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `gho_[a-zA-Z0-9]{36}`, description: "Detected GitHub OAuth Token", cwe: "CWE-798", keywords: []string{"github"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-496", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `ghp_[a-zA-Z0-9]{36}`, description: "Detected GitHub Personal Access Token", cwe: "CWE-798", keywords: []string{"github"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-497", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `ghr_[a-zA-Z0-9]{36}`, description: "Detected GitHub Refresh Token", cwe: "CWE-798", keywords: []string{"github"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-498", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `xoxb-[a-zA-Z0-9-]{24,}`, description: "Detected Slack Bot Token", cwe: "CWE-798", keywords: []string{"slack"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-499", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `xoxp-[a-zA-Z0-9-]{24,}`, description: "Detected Slack User Token", cwe: "CWE-798", keywords: []string{"slack"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-500", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `bitbucket_token[a-zA-Z0-9_-]{32,}`, description: "Detected Bitbucket Token", cwe: "CWE-798", keywords: []string{"bitbucket"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-501", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `ATBB[a-zA-Z0-9]{32,}`, description: "Detected Bitbucket App Password", cwe: "CWE-798", keywords: []string{"bitbucket"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-502", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `npm_[a-zA-Z0-9]{36}`, description: "Detected NPM Access Token", cwe: "CWE-798", keywords: []string{"npm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-503", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `pypi-AgEIcHlwaS5vcmc[A-Za-z0-9-_]{50,}`, description: "Detected PyPI API Token", cwe: "CWE-798", keywords: []string{"pypi"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-504", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `rubygems_[a-zA-Z0-9]{48}`, description: "Detected RubyGems API Token", cwe: "CWE-798", keywords: []string{"rubygems"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-505", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{36}`, description: "Detected Maven Repository Token", cwe: "CWE-798", keywords: []string{"maven"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-506", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected NuGet API Key", cwe: "CWE-798", keywords: []string{"nuget"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// SEC-507 removed: pattern too generic (matched comment separators)
		{id: "SEC-508", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `AKIA[0-9A-Z]{16}`, description: "Detected AWS Access Key ID (alternate)", cwe: "CWE-798", keywords: []string{"aws"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}, retires: []rules.RetiredRule{{ID: "SEC-411", Pattern: `AKIA[0-9A-Z]{16}`}}},
		{id: "SEC-509", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `ASIA[0-9A-Z]{16}`, description: "Detected AWS Temporary Access Key ID", cwe: "CWE-798", keywords: []string{"aws"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-510", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[0-9a-zA-Z/+]{40}`, description: "Detected AWS Secret Access Key (alternate)", cwe: "CWE-798", keywords: []string{"aws_secret"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-511", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: regionalARN("ecs", "task-definition/"), validate: issuedAccount(isECSTaskDefinitionARN), description: "AWS ECS task definition ARN (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{":ecs:"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-512", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: regionalARN("lambda", "function:"), validate: issuedAccount(isLambdaFunctionARN), description: "AWS Lambda function ARN (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{":lambda:"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-513", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `\b` + arnPartition + `:s3:::` + arnResource, validate: issuedAccount(isS3BucketARN), description: "AWS S3 bucket ARN (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{":s3:::"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-514", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: regionalARN("rds", "db:"), validate: issuedAccount(isRDSInstanceARN), description: "AWS RDS instance ARN (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{":rds:"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-515", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: regionalARN("ec2", "instance/"), validate: issuedAccount(isEC2InstanceARN), description: "AWS EC2 instance ARN (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{":ec2:"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-516", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `\b` + arnPartition + `:iam::[0-9]{12}:role/` + arnResource, validate: issuedAccount(isIAMRoleARN), description: "AWS IAM role ARN (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{":iam::"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-517", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: regionalARN("dynamodb", "table/"), validate: issuedAccount(isDynamoDBTableARN), description: "AWS DynamoDB table ARN (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{":dynamodb:"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-518", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: regionalARN("sqs", ""), validate: issuedAccount(isSQSQueueARN), description: "AWS SQS queue ARN (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{":sqs:"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// SEC-519 matched one partition's literal prefix behind a Terraform
		// resource-stem keyword that no ARN contains, so it missed two of the
		// three documented partitions and every ARN outside Terraform, and
		// reported a bare prefix in prose. It now matches the ARN and keys on
		// the service segment every SNS ARN carries. See arn.go and
		// sns_arn_test.go.
		{id: "SEC-519", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: snsTopicARNPattern, validate: issuedAccount(isSNSTopicARN), description: "AWS SNS topic ARN (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{":sns:"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-520", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `projects/[a-z0-9-]+/locations/`, description: "GCP resource location path (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"gcp"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-521", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `https://container.googleapis.com/v1/projects/`, description: "GKE API URL (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"gcp_gke"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-522", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `https://storage.googleapis.com/`, description: "GCS API URL (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"gcp_storage"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-523", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `/subscriptions/[a-z0-9-]+/resourceGroups/`, description: "Azure resource ID (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"azure"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// SEC-524 ("Azure Subscription ID") was removed rather than retired.
		// A subscription ID is not a credential: it appears in ARM templates,
		// az CLI output, portal URLs and Microsoft's own samples, and no
		// survivor should inherit it, so there is nothing to retire it INTO.
		// The rule was also incapable of detecting what it named — a
		// subscription ID is a UUID, and `[a-zA-Z0-9]{32,}` does not match one
		// because the hyphens break the class. Wrong target and wrong pattern,
		// advising "rotate the exposed credential immediately" for an
		// identifier that cannot be rotated.
		//
		// Deleting is safe here in the way retiring exists to protect against:
		// the finding does not come back under another ID, so a waiver naming
		// SEC-524 simply has nothing left to match.
		{id: "SEC-525", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected DigitalOcean API Key (alternate)", cwe: "CWE-798", keywords: []string{"digitalocean"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-526", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `do_[a-z0-9]{32}`, description: "Detected DigitalOcean OAuth Token", cwe: "CWE-798", keywords: []string{"digitalocean_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-527", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bscaleway[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[A-Za-z0-9_-]{64}`, description: "Detected Scaleway API Token", cwe: "CWE-798", keywords: []string{"scaleway"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-528", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected OVH API Key", cwe: "CWE-798", keywords: []string{"ovh"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-529", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Aliyun Access Key ID", cwe: "CWE-798", keywords: []string{"aliyun"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-530", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bhuawei[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[a-zA-Z0-9]{30}`, description: "Detected Huawei Cloud Access Key", cwe: "CWE-798", keywords: []string{"huawei"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-531", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `AKTP[a-zA-Z0-9_-]{34}`, description: "Detected Tencent Cloud Secret ID", cwe: "CWE-798", keywords: []string{"tencent"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-532", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `oraclecloud.com/`, description: "Oracle Cloud resource URL (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"oracle"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-534", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `https://bj-core\.baiducloud\.com`, description: "Baidu Cloud endpoint (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"baidu"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-535", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `https://\w+\.jdcloud.com`, description: "JD Cloud endpoint (resource identifier, not a credential)", cwe: "CWE-1051", keywords: []string{"jd"}, remediation: "Not a credential: nothing to rotate. A hard-coded resource identifier ties this code to one environment; move it to configuration if it should vary. A credential embedded in a URL is reported separately (SEC-085).", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-537", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32}`, description: "Detected KeyCDN API Key", cwe: "CWE-798", keywords: []string{"keycdn"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-538", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `bunny_[a-zA-Z0-9-]{32,}`, description: "Detected Bunny.net API Key", cwe: "CWE-798", keywords: []string{"bunny"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-539", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected DNSimple API Token", cwe: "CWE-798", keywords: []string{"dnsimple"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-540", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bnamecheap[a-z0-9_ .\-]*["']?[ \t]*[=:][ \t]*["']?[a-zA-Z0-9]{32}`, description: "Detected Namecheap API Key", cwe: "CWE-798", keywords: []string{"namecheap"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-541", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9@#$%^&*]{16,}`, description: "Detected GoDaddy API Key", cwe: "CWE-798", keywords: []string{"godaddy"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-543", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Datadog API Key (alternate)", cwe: "CWE-798", keywords: []string{"datadog"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-544", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bnew[_-]?relic[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[a-f0-9]{32}`, description: "Detected New Relic License Key (alternate)", cwe: "CWE-798", keywords: []string{"new_relic", "newrelic", "new-relic"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-545", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `\b[a-zA-Z0-9]{20}\b`, description: "Detected PagerDuty API Key (alternate)", cwe: "CWE-798", keywords: []string{"pagerduty"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}, secretShape: true, minEntropy: 3.5},
		{id: "SEC-547", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `sk_test_[a-zA-Z0-9]{24}`, description: "Detected Stripe Test API Key", cwe: "CWE-798", keywords: []string{"stripe_test"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-549", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `rk_live_[a-zA-Z0-9]{24}`, description: "Detected Stripe Restricted Key", cwe: "CWE-798", keywords: []string{"stripe_restricted"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},

		// -----------------------------------------------------------------
		// More payment, financial, and crypto services (SEC-550 to SEC-600)
		// -----------------------------------------------------------------
		{id: "SEC-550", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `sq0atp-[A-Za-z0-9_-]{22}`, description: "Detected Square OAuth Secret", cwe: "CWE-798", keywords: []string{"square_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-552", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `rz_live_[a-zA-Z0-9]{24}`, description: "Detected Razorpay API Key", cwe: "CWE-798", keywords: []string{"razorpay"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-553", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{20,32}`, description: "Detected Paystack API Key", cwe: "CWE-798", keywords: []string{"paystack"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-555", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[A-Z0-9]{16,32}`, description: "Detected Braintree Merchant ID", cwe: "CWE-798", keywords: []string{"braintree_merchant"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-556", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)mobicents[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Mobicents secret", cwe: "CWE-798", keywords: []string{"mobicents"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-557", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `(?i)twilio[_-]?account[_-]?sid[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Twilio Account SID (account identifier, not a credential)", cwe: "CWE-547", keywords: []string{"twilio"}, remediation: "Not a credential: nothing to rotate. An Account SID names the account and is the username half of Twilio's basic auth; the Auth Token or API key secret that goes with it is what must stay secret, and is reported separately when present.", references: []string{"https://cwe.mitre.org/data/definitions/547.html"}},
		{id: "SEC-559", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Plaid Client ID (application identifier, not a credential)", cwe: "CWE-547", keywords: []string{"plaid_client"}, remediation: "Not a credential: nothing to rotate. A Plaid client ID names your team's application; it authenticates nothing without its secret, which is reported separately when present.", references: []string{"https://cwe.mitre.org/data/definitions/547.html"}},
		{id: "SEC-560", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{24}`, description: "Detected Plaid Secret", cwe: "CWE-798", keywords: []string{"plaid_secret"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-561", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected ClearBank API Key", cwe: "CWE-798", keywords: []string{"clearbank"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// SEC-562 matched `live_` + 32 characters and was named for Checkout.com.
		// Checkout.com does not issue a credential beginning `live_`. Its secret
		// keys are `sk_` for production and `sk_sbox_` for sandbox, the tail being
		// a lowercase base32-style run -- the documented example is `sk_sbox_`
		// followed by 27 such characters. So the rule matched no Checkout.com key,
		// and what it did match was any `live_` token near the word "checkout", a
		// word that appears in e-commerce code constantly.
		//
		// Keyed on the real prefixes. The underscore is what separates this from
		// Stripe, which owns `sk_live_` and `sk_test_` (SEC-030): `[a-z0-9]{26,}`
		// cannot cross the underscore in `sk_live_`, so the two namespaces do not
		// overlap and neither rule needs to know about the other.
		//
		// pk_ is deliberately absent. Checkout.com publishes the public key for
		// client-side use, and reporting a credential the vendor documents as
		// publishable trains people to ignore the rule -- the same reason SEC-661
		// omits PostHog's phc_.
		{id: "SEC-562", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh, pattern: `\bsk_(?:sbox_)?[a-z0-9]{26,}\b`, description: "Detected Checkout.com secret API key", cwe: "CWE-798", keywords: []string{"sk_"}, remediation: "Rotate the exposed credential immediately. Checkout.com secret keys authenticate server-to-server calls against most of the API; the public pk_ key does not and is not reported.", references: []string{"https://cwe.mitre.org/data/definitions/798.html", "https://www.checkout.com/docs/developer-resources/api/manage-api-keys/api-keys"}},
		{id: "SEC-563", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Adyen API Key", cwe: "CWE-798", keywords: []string{"adyen"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-564", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `stripe[_-]?whsec_[a-zA-Z0-9]{32}`, description: "Detected Stripe Webhook Secret", cwe: "CWE-798", keywords: []string{"stripe_webhook"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-565", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bcoinbase[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}`, description: "Detected Coinbase API Key", cwe: "CWE-798", keywords: []string{"coinbase"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-566", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32,64}`, description: "Detected Kraken API Key", cwe: "CWE-798", keywords: []string{"kraken"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-567", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{40}`, description: "Detected Binance API Key", cwe: "CWE-798", keywords: []string{"binance"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-568", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bbitfinex[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[a-f0-9]{32}`, description: "Detected Bitfinex API Key", cwe: "CWE-798", keywords: []string{"bitfinex"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-570", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `pub-[a-z0-9]{34}`, description: "Detected CoinGecko API Key", cwe: "CWE-798", keywords: []string{"coingecko"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-571", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{36,}`, description: "Detected CoinMarketCap API Key", cwe: "CWE-798", keywords: []string{"coinmarketcap"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// SEC-572 "Payoneer API Token" was the other half of the `live_` collision:
		// the same pattern as SEC-562, so one token near either vendor name
		// produced a finding named for the other. Unlike Checkout.com there is
		// nothing to redesign it onto -- Payoneer authenticates with OAuth2
		// client_id/client_secret and publishes no token prefix, length or charset.
		// A rule cannot encode a format the vendor does not have.
		//
		// Removed rather than retired: no surviving rule reports "a Payoneer
		// token", because nothing distinguishes one from any other OAuth client
		// secret. A hardcoded client secret is still reported by the generic
		// credential rules, which is the correct strength of claim for it.
		{id: "SEC-573", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `\b[a-z0-9]{20}\b`, description: "Detected TransferWise API Key", cwe: "CWE-798", keywords: []string{"transferwise"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}, secretShape: true, minEntropy: 3.5},
		{id: "SEC-574", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `\b[a-zA-Z0-9]{32}\b`, description: "Detected Wise API Key", cwe: "CWE-798", keywords: []string{"wise"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}, secretShape: true, minEntropy: 3.5},
		{id: "SEC-575", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bsquare[_-]?pos[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[a-zA-Z0-9]{24}`, description: "Detected Square POS API Key", cwe: "CWE-798", keywords: []string{"square_pos"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-576", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Bambora API Key", cwe: "CWE-798", keywords: []string{"bambora"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-577", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)spreedly[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Spreedly Token", cwe: "CWE-798", keywords: []string{"spreedly"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-578", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected BlueSnap API Key", cwe: "CWE-798", keywords: []string{"bluesnap"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-579", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)affiliate[_-]?wp[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Affiliate wp secret", cwe: "CWE-798", keywords: []string{"affiliate_wp"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-580", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Moesif API Key", cwe: "CWE-798", keywords: []string{"moesif"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-581", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Recurly API Key", cwe: "CWE-798", keywords: []string{"recurly"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-582", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Chargebee API Key", cwe: "CWE-798", keywords: []string{"chargebee"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-583", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{20}`, description: "Detected Zuora API Key", cwe: "CWE-798", keywords: []string{"zuora"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-584", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Paddle API Key", cwe: "CWE-798", keywords: []string{"paddle"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-585", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)billwerk[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Billwerk api key", cwe: "CWE-798", keywords: []string{"billwerk"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-586", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)sage[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Sage api key", cwe: "CWE-798", keywords: []string{"sage"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-587", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)xero[_-]?consumer[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Xero consumer key", cwe: "CWE-798", keywords: []string{"xero"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-588", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)quickbooks[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Quickbooks client secret", cwe: "CWE-798", keywords: []string{"quickbooks"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-589", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)freshbooks[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Freshbooks api key", cwe: "CWE-798", keywords: []string{"freshbooks"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-590", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bwave[a-z0-9_ .\-]*["']?[ \t]*[=:][ \t]*["']?[a-zA-Z0-9]{32}`, description: "Detected Wave API Key", cwe: "CWE-798", keywords: []string{"wave"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-591", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)freeagent[_-]?api[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Freeagent api token", cwe: "CWE-798", keywords: []string{"freeagent"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-592", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)cint[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Cint api key", cwe: "CWE-798", keywords: []string{"cint"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-593", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)typenetwork[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Typenetwork api key", cwe: "CWE-798", keywords: []string{"typenetwork"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-594", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)pin[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Pin api key", cwe: "CWE-798", keywords: []string{"pin"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-595", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)stripe[_-]?connect[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Stripe connect client secret", cwe: "CWE-798", keywords: []string{"stripe_connect"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-596", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)planview[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Planview api key", cwe: "CWE-798", keywords: []string{"planview"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-597", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)nexon[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Nexon api key", cwe: "CWE-798", keywords: []string{"nexon"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-598", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)riot[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Riot api key", cwe: "CWE-798", keywords: []string{"riot"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-599", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)steampowered[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Steampowered api key", cwe: "CWE-798", keywords: []string{"steam"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-600", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)battle\.net[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Battle.net api key", cwe: "CWE-798", keywords: []string{"battlenet"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},

		// -----------------------------------------------------------------
		// Messaging, communication, and notification services (SEC-601 to SEC-650)
		// -----------------------------------------------------------------
		{id: "SEC-601", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)discord[_-]?webhook[_-]?url[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Discord webhook url", cwe: "CWE-798", keywords: []string{"discord"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-602", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)Minecraft[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Minecraft api key", cwe: "CWE-798", keywords: []string{"minecraft"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-603", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected Rocket.Chat API Key", cwe: "CWE-798", keywords: []string{"rocket_chat"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-604", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Mattermost API Key", cwe: "CWE-798", keywords: []string{"mattermost"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-605", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected HipChat API Token", cwe: "CWE-798", keywords: []string{"hipchat"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-606", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{20}`, description: "Detected Gitter API Token", cwe: "CWE-798", keywords: []string{"gitter"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-607", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)telegram[_-]?bot[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Telegram bot token", cwe: "CWE-798", keywords: []string{"telegram"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-608", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9:-]{50,}`, description: "Detected Discord Bot Token", cwe: "CWE-798", keywords: []string{"discord_bot"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-609", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32,}`, description: "Detected Discord Client Secret", cwe: "CWE-798", keywords: []string{"discord_client"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-610", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Discord Developer Portal Key", cwe: "CWE-798", keywords: []string{"discord_dev"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-611", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)matrix[_-]? homeserver[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Matrix Homeserver", cwe: "CWE-798", keywords: []string{"matrix"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-612", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)Zulip API[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Zulip API", cwe: "CWE-798", keywords: []string{"zulip"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-613", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{20}`, description: "Detected Pushover API Token", cwe: "CWE-798", keywords: []string{"pushover"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-614", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bonesignal[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[a-zA-Z0-9]{30}`, description: "Detected OneSignal API Key", cwe: "CWE-798", keywords: []string{"onesignal"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-615", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected Airship API Key", cwe: "CWE-798", keywords: []string{"airship"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-616", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bfcm[a-z0-9_ .\-]*["']?[ \t]*[=:][ \t]*["']?[a-zA-Z0-9]{32}`, description: "Detected Firebase Cloud Messaging Key", cwe: "CWE-798", keywords: []string{"fcm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-617", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{40}`, description: "Detected Urban Airship API Key", cwe: "CWE-798", keywords: []string{"urban_airship"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-618", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)sendpulse[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Sendpulse api key", cwe: "CWE-798", keywords: []string{"sendpulse"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-619", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)mailjet[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Mailjet api key", cwe: "CWE-798", keywords: []string{"mailjet"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-620", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)postmark[_-]?server[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Postmark server token", cwe: "CWE-798", keywords: []string{"postmark"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-621", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected SendGrid API Key", cwe: "CWE-798", keywords: []string{"sendgrid"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-622", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Mailgun API Key", cwe: "CWE-798", keywords: []string{"mailgun"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-623", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)mandrill[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Mandrill api key", cwe: "CWE-798", keywords: []string{"mandrill"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-624", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected SparkPost API Key", cwe: "CWE-798", keywords: []string{"sparkpost"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-625", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Sendinblue API Key", cwe: "CWE-798", keywords: []string{"sendinblue"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-626", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)amazonses[_-]?access[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Amazonses access key", cwe: "CWE-798", keywords: []string{"ses"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-627", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Mailtrap API Key", cwe: "CWE-798", keywords: []string{"mailtrap"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-628", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)devise[_-]?secret[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Devise secret key", cwe: "CWE-798", keywords: []string{"devise"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-629", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\blob[a-z0-9_ .\-]*["']?[ \t]*[=:][ \t]*["']?[a-zA-Z0-9]{32}`, description: "Detected LOB API Key", cwe: "CWE-798", keywords: []string{"lob"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-630", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)cloudsponge[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Cloudsponge api key", cwe: "CWE-798", keywords: []string{"cloudsponge"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-631", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)pipedrive[_-]?api[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Pipedrive api token", cwe: "CWE-798", keywords: []string{"pipedrive"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-632", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Copper API Key", cwe: "CWE-798", keywords: []string{"copper"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-633", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)close[_-]?io[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Close io api key", cwe: "CWE-798", keywords: []string{"closeio"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-634", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)hubspot[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Hubspot api key", cwe: "CWE-798", keywords: []string{"hubspot"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-635", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bsalesforce[a-z0-9_ .\-]*["']?[ \t]*[=:][ \t]*["']?[a-z0-9]{32}`, description: "Detected Salesforce API Key", cwe: "CWE-798", keywords: []string{"salesforce"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-636", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)zendesk[_-]?api[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Zendesk api token", cwe: "CWE-798", keywords: []string{"zendesk"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-637", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Freshdesk API Key", cwe: "CWE-798", keywords: []string{"freshdesk"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-638", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)intercom[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Intercom api key", cwe: "CWE-798", keywords: []string{"intercom"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-639", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)drift[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Drift api key", cwe: "CWE-798", keywords: []string{"drift"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-640", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)livechat[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Livechat api key", cwe: "CWE-798", keywords: []string{"livechat"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-641", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Olark API Key", cwe: "CWE-798", keywords: []string{"olark"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-642", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)tawk[_-]?to[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Tawk to api key", cwe: "CWE-798", keywords: []string{"tawkto"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-643", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)zopim[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Zopim api key", cwe: "CWE-798", keywords: []string{"zopim"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-644", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)clickatell[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Clickatell api key", cwe: "CWE-798", keywords: []string{"clickatell"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-645", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)infobip[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Infobip api key", cwe: "CWE-798", keywords: []string{"infobip"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-646", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)vonage[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Vonage api key", cwe: "CWE-798", keywords: []string{"vonage"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-647", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)bandwidth[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Bandwidth api key", cwe: "CWE-798", keywords: []string{"bandwidth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-648", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)plivo[_-]?auth[_-]?id[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Plivo auth id", cwe: "CWE-798", keywords: []string{"plivo"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-649", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)messagebird[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Messagebird api key", cwe: "CWE-798", keywords: []string{"messagebird"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-650", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)telnyx[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Telnyx api key", cwe: "CWE-798", keywords: []string{"telnyx"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},

		// -----------------------------------------------------------------
		// Dev tools, CI/CD, and developer platforms (SEC-651 to SEC-700)
		// -----------------------------------------------------------------
		{id: "SEC-651", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)gitlab[_-]?runner[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Gitlab runner token", cwe: "CWE-798", keywords: []string{"gitlab_runner"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-652", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bjenkins[a-z0-9_ .\-]*["']?[ \t]*[=:][ \t]*["']?[a-zA-Z0-9]{20}`, description: "Detected Jenkins API Token", cwe: "CWE-798", keywords: []string{"jenkins"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-653", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)hudson[_-]?api[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Hudson api token", cwe: "CWE-798", keywords: []string{"hudson"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-654", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)bamboo[_-]?api[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Bamboo api token", cwe: "CWE-798", keywords: []string{"bamboo"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-655", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)teamcity[_-]?api[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Teamcity api token", cwe: "CWE-798", keywords: []string{"teamcity"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-656", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)atlassian[_-]?api[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Atlassian api token", cwe: "CWE-798", keywords: []string{"atlassian"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-657", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)bitbucket[_-]?app[_-]?password[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Bitbucket app password", cwe: "CWE-798", keywords: []string{"bitbucket_app"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-658", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\blaunchdarkly[a-z0-9_ .\-]*[=:][ \t]*["\x27]?[a-zA-Z0-9]{24}`, description: "Detected LaunchDarkly API Key", cwe: "CWE-798", keywords: []string{"launchdarkly"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-659", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bsplit[a-z0-9_ .\-]*["']?[ \t]*[=:][ \t]*["']?[a-zA-Z0-9]{32}`, description: "Detected Split API Key", cwe: "CWE-798", keywords: []string{"split"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-660", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-z0-9]{32}`, description: "Detected Statsig API Key", cwe: "CWE-798", keywords: []string{"statsig"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// PostHog issues five prefixed key types, and only one of them is a
		// secret to report:
		//
		//	phc_  project API key     PUBLIC -- write-only, documented as safe
		//	                          to ship in client-side code
		//	phx_  personal API key    secret; GitHub secret scanning rolls it
		//	phs_  project secret key  secret
		//	pha_  OAuth access token  secret
		//	phr_  OAuth refresh token secret
		//
		// This rule used to be `\b[a-zA-Z0-9]{32}\b` keyed on the word
		// "posthog", which matched none of them: every PostHog key is prefixed
		// and longer than 32 characters, so no key is a bare 32-character run.
		// What it did match was any 32-character token near the word -- 22,543
		// findings on the 2026-Q2 benchmark, none of them a PostHog key.
		//
		// A vendor-named rule that encodes nothing of the vendor's format is a
		// generic token matcher wearing the vendor's name, and the name is what
		// makes its findings look credible. Keyed on the prefixes themselves,
		// the way the GitHub and Anthropic rules are.
		//
		// phc_ is deliberately absent: reporting a key the vendor documents as
		// publishable trains people to ignore the rule.
		{id: "SEC-661", severity: findings.SeverityHigh, confidence: findings.ConfidenceHigh, pattern: `\bph[xsar]_[A-Za-z0-9]{32,}\b`, description: "Detected PostHog secret key (personal, project-secret or OAuth token)", cwe: "CWE-798", keywords: []string{"phx_", "phs_", "pha_", "phr_"}, remediation: "Rotate the exposed credential immediately. PostHog personal and project-secret keys grant API access; the public phc_ project key does not and is not reported.", references: []string{"https://cwe.mitre.org/data/definitions/798.html", "https://posthog.com/docs/api"}},
		{id: "SEC-663", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{20}`, description: "Detected Mixpanel API Key", cwe: "CWE-798", keywords: []string{"mixpanel"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-664", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bheap[a-z0-9_ .\-]*["']?[ \t]*[=:][ \t]*["']?[a-zA-Z0-9]{32}`, description: "Detected Heap API Key", cwe: "CWE-798", keywords: []string{"heap"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-665", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)\bfullstory[a-z0-9_ .\-]*["']?[ \t]*[=:][ \t]*["']?[a-zA-Z0-9]{20}`, description: "Detected FullStory API Key", cwe: "CWE-798", keywords: []string{"fullstory"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-666", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{20}`, description: "Detected Hotjar API Key", cwe: "CWE-798", keywords: []string{"hotjar"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-667", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected CrazyEgg API Key", cwe: "CWE-798", keywords: []string{"crazyegg"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-668", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Mouseflow API Key", cwe: "CWE-798", keywords: []string{"mouseflow"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-669", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Inspectlet API Key", cwe: "CWE-798", keywords: []string{"inspectlet"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-670", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Lucky Orange API Key", cwe: "CWE-798", keywords: []string{"lucky_orange"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-671", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Smartlook API Key", cwe: "CWE-798", keywords: []string{"smartlook"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-672", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)sentry[_-]?org[_-]?slug[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Sentry org slug", cwe: "CWE-798", keywords: []string{"sentry"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-674", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Rollbar API Key", cwe: "CWE-798", keywords: []string{"rollbar"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-675", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Raygun API Key", cwe: "CWE-798", keywords: []string{"raygun"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-676", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Retrace API Key", cwe: "CWE-798", keywords: []string{"retrace"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-677", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected New Relic API Key", cwe: "CWE-798", keywords: []string{"newrelic"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-678", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Datadog API Key", cwe: "CWE-798", keywords: []string{"datadog"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-679", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Grafana API Key", cwe: "CWE-798", keywords: []string{"grafana"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-680", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Prometheus API Key", cwe: "CWE-798", keywords: []string{"prometheus"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-681", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Wavefront API Key", cwe: "CWE-798", keywords: []string{"wavefront"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-682", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Circonus API Key", cwe: "CWE-798", keywords: []string{"circonus"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-683", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected AppDynamics API Key", cwe: "CWE-798", keywords: []string{"appdynamics"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-684", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Dynatrace API Key", cwe: "CWE-798", keywords: []string{"dynatrace"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-685", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Instana API Key", cwe: "CWE-798", keywords: []string{"instana"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-686", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected SignalFX API Key", cwe: "CWE-798", keywords: []string{"signalfx"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-687", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Humio API Key", cwe: "CWE-798", keywords: []string{"humio"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-688", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Scalyr API Key", cwe: "CWE-798", keywords: []string{"scalyr"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-689", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected LogDNA API Key", cwe: "CWE-798", keywords: []string{"logdna"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-690", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Papertrail API Key", cwe: "CWE-798", keywords: []string{"papertrail"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-691", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Sumo Logic API Key", cwe: "CWE-798", keywords: []string{"sumologic"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// SEC-692 ("Detected ELK Stack API Key") is retired into SEC-005, for the
		// reason SEC-696 was. See the `retires` there.
		{id: "SEC-693", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Splunk API Key", cwe: "CWE-798", keywords: []string{"splunk"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-694", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected CloudWatch Logs API Key", cwe: "CWE-798", keywords: []string{"cloudwatch"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-695", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Stackify API Key", cwe: "CWE-798", keywords: []string{"stackify"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// SEC-696 ("Detected Timber API Key") is retired into SEC-005. See the
		// `retires` there for the measurement.
		// SEC-697 ("Detected Literal API Key") is retired into SEC-005, for the
		// reason SEC-696 was. See the `retires` there.
		{id: "SEC-698", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Honeybadger API Key", cwe: "CWE-798", keywords: []string{"honeybadger"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-699", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected TrackJS API Key", cwe: "CWE-798", keywords: []string{"trackjs"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-700", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected Airbrake API Key", cwe: "CWE-798", keywords: []string{"airbrake"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},

		// -----------------------------------------------------------------
		// Database, storage, and backend services (SEC-701 to SEC-750)
		// -----------------------------------------------------------------
		{id: "SEC-701", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)mongodb[_-]?srv[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Mongodb srv connection", cwe: "CWE-798", keywords: []string{"mongodb"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-702", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)postgres[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Postgres connection", cwe: "CWE-798", keywords: []string{"postgres"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-703", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)mysql[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Mysql connection", cwe: "CWE-798", keywords: []string{"mysql"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-704", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)redis[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Redis connection", cwe: "CWE-798", keywords: []string{"redis"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-705", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)dynamodb[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Dynamodb connection", cwe: "CWE-798", keywords: []string{"dynamodb"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-706", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)fauna[_-]?db[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Fauna db key", cwe: "CWE-798", keywords: []string{"fauna"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-707", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)rethinkdb[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Rethinkdb connection", cwe: "CWE-798", keywords: []string{"rethinkdb"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-708", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)couchbase[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Couchbase connection", cwe: "CWE-798", keywords: []string{"couchbase"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-709", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)aerospike[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Aerospike connection", cwe: "CWE-798", keywords: []string{"aerospike"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-710", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)crate[_-]?db[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Crate db connection", cwe: "CWE-798", keywords: []string{"cratedb"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-711", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)timescaledb[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Timescaledb connection", cwe: "CWE-798", keywords: []string{"timescaledb"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-712", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)influxdb[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Influxdb token", cwe: "CWE-798", keywords: []string{"influxdb"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-713", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)questdb[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Questdb connection", cwe: "CWE-798", keywords: []string{"questdb"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-714", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)clickhouse[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Clickhouse connection", cwe: "CWE-798", keywords: []string{"clickhouse"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-715", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)singlestore[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Singlestore connection", cwe: "CWE-798", keywords: []string{"singlestore"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-716", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)planetscale[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Planetscale connection", cwe: "CWE-798", keywords: []string{"planetscale"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-717", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)supabase[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Supabase connection", cwe: "CWE-798", keywords: []string{"supabase"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-718", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)neon[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Neon connection", cwe: "CWE-798", keywords: []string{"neon"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-719", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)cockroachdb[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Cockroachdb connection", cwe: "CWE-798", keywords: []string{"cockroachdb"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-720", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)yugabyte[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Yugabyte connection", cwe: "CWE-798", keywords: []string{"yugabyte"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-721", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected CrunchyBridge API Key", cwe: "CWE-798", keywords: []string{"crunchybridge"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-722", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)heroku[_-]?postgres[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Heroku postgres connection", cwe: "CWE-798", keywords: []string{"heroku_postgres"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-723", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)railway[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Railway connection", cwe: "CWE-798", keywords: []string{"railway"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-724", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)render[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Render connection", cwe: "CWE-798", keywords: []string{"render"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-725", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)flyio[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Flyio connection", cwe: "CWE-798", keywords: []string{"flyio"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-726", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)digitalocean[_-]?managed[_-]?db[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Digitalocean managed db", cwe: "CWE-798", keywords: []string{"do_managed_db"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-727", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)upstash[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Upstash connection", cwe: "CWE-798", keywords: []string{"upstash"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-728", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)redislabs[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Redislabs connection", cwe: "CWE-798", keywords: []string{"redislabs"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-729", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)mongodbatlas[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Mongodbatlas connection", cwe: "CWE-798", keywords: []string{"mongodb_atlas"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-730", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)cloud.mongodb[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Cloud.mongodb connection", cwe: "CWE-798", keywords: []string{"mongodb_cloud"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-731", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)graphql[_-]?endpoint[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Graphql endpoint", cwe: "CWE-798", keywords: []string{"graphql"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-732", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)hasura[_-]?admin[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Hasura admin secret", cwe: "CWE-798", keywords: []string{"hasura"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-733", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)prisma[_-]?connection[_-]?string[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Prisma connection string", cwe: "CWE-798", keywords: []string{"prisma"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-734", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)typeorm[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Typeorm connection", cwe: "CWE-798", keywords: []string{"typeorm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-735", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)sequelize[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Sequelize connection", cwe: "CWE-798", keywords: []string{"sequelize"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-736", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)gorm[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Gorm connection", cwe: "CWE-798", keywords: []string{"gorm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-737", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)sqlalchemy[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Sqlalchemy connection", cwe: "CWE-798", keywords: []string{"sqlalchemy"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-738", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)drizzle[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Drizzle connection", cwe: "CWE-798", keywords: []string{"drizzle"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-739", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)knex[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Knex connection", cwe: "CWE-798", keywords: []string{"knex"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-740", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)pg[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Pg connection", cwe: "CWE-798", keywords: []string{"pg"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-741", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected D1 Database Credentials", cwe: "CWE-798", keywords: []string{"cloudflare_d1"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-742", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9]{32}`, description: "Detected HyperDB Credentials", cwe: "CWE-798", keywords: []string{"hyper_db"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-743", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)tidb[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Tidb connection", cwe: "CWE-798", keywords: []string{"tidb"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-744", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)starrocks[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Starrocks connection", cwe: "CWE-798", keywords: []string{"starrocks"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-745", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)doris[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Doris connection", cwe: "CWE-798", keywords: []string{"doris"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-746", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)oceanbase[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Oceanbase connection", cwe: "CWE-798", keywords: []string{"oceanbase"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-747", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)matrixone[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Matrixone connection", cwe: "CWE-798", keywords: []string{"matrixone"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-748", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)surrealdb[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Surrealdb connection", cwe: "CWE-798", keywords: []string{"surrealdb"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-749", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)edgeDB[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Edgedb connection", cwe: "CWE-798", keywords: []string{"edge_db"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-750", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)prisma[_-]?data[_-]?proxy[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Prisma data proxy", cwe: "CWE-798", keywords: []string{"prisma_proxy"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},

		// -----------------------------------------------------------------
		// Identity, authentication, and SSO providers (SEC-751 to SEC-800)
		// -----------------------------------------------------------------
		{id: "SEC-751", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)auth0[_-]?domain[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Auth0 domain", cwe: "CWE-798", keywords: []string{"auth0"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-752", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)okta[_-]?domain[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Okta domain", cwe: "CWE-798", keywords: []string{"okta"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-753", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)pingidentity[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Pingidentity api key", cwe: "CWE-798", keywords: []string{"pingidentity"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-754", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)onelogin[_-]?api[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Onelogin api token", cwe: "CWE-798", keywords: []string{"onelogin"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-755", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)azure[_-]?ad[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Azure ad client secret", cwe: "CWE-798", keywords: []string{"azure_ad"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-756", severity: findings.SeverityInfo, confidence: findings.ConfidenceMedium, pattern: `(?i)google[_-]?oauth[_-]?client[_-]?id[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Google OAuth client ID (public identifier, not a credential)", cwe: "CWE-547", keywords: []string{"google_oauth"}, remediation: "Not a credential: nothing to rotate. A client ID names an application and is sent in the clear when a user signs in; it authenticates nothing without its client secret, which is reported separately when present. Move it to configuration if it differs between environments.", references: []string{"https://cwe.mitre.org/data/definitions/547.html"}},
		{id: "SEC-757", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)facebook[_-]?oauth[_-]?app[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Facebook oauth app secret", cwe: "CWE-798", keywords: []string{"facebook_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-758", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)twitter[_-]?oauth[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Twitter oauth client secret", cwe: "CWE-798", keywords: []string{"twitter_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-759", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)github[_-]?oauth[_-]?app[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Github oauth app secret", cwe: "CWE-798", keywords: []string{"github_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-760", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)linkedin[_-]?oauth[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Linkedin oauth client secret", cwe: "CWE-798", keywords: []string{"linkedin_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-761", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)apple[_-]?oauth[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Apple oauth client secret", cwe: "CWE-798", keywords: []string{"apple_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-762", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)slack[_-]?oauth[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Slack oauth client secret", cwe: "CWE-798", keywords: []string{"slack_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-763", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)stripe[_-]?oauth[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Stripe oauth client secret", cwe: "CWE-798", keywords: []string{"stripe_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-764", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)shopify[_-]?oauth[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Shopify oauth client secret", cwe: "CWE-798", keywords: []string{"shopify_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-765", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)dropbox[_-]?oauth[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Dropbox oauth client secret", cwe: "CWE-798", keywords: []string{"dropbox_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-766", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)box[_-]?oauth[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Box oauth client secret", cwe: "CWE-798", keywords: []string{"box_oauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-767", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)keycloak[_-]?admin[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Keycloak admin secret", cwe: "CWE-798", keywords: []string{"keycloak"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-768", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)fusionauth[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Fusionauth api key", cwe: "CWE-798", keywords: []string{"fusionauth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-769", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)casdoor[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Casdoor api key", cwe: "CWE-798", keywords: []string{"casdoor"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-770", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)oauth[_-]?proxy[_-]?client[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Oauth proxy client secret", cwe: "CWE-798", keywords: []string{"oauth_proxy"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-771", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)clerk[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Clerk api key", cwe: "CWE-798", keywords: []string{"clerk"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-772", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)stytch[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Stytch api key", cwe: "CWE-798", keywords: []string{"stytch"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-773", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)kinde[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Kinde api key", cwe: "CWE-798", keywords: []string{"kinde"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-774", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)logto[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Logto api key", cwe: "CWE-798", keywords: []string{"logto"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// SEC-775 reads the anon slot by its NAME, and a name is not evidence
		// of what the slot holds: an sb_secret_ key or an opaque value there
		// keeps the credential claim. Only a value public on its face -- the
		// documented sb_publishable_ prefix -- is vetoed, and SEC-105 claims
		// it at low severity. A JWT in the slot is decoded instead: SEC-105 or
		// SEC-100 owns that span (dedup.go).
		{id: "SEC-775", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)supabase[_-]?anon[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Supabase anon key", cwe: "CWE-798", keywords: []string{"supabase"}, validate: isNotEvidentlyPublicValue, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-776", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)supabase[_-]?service[_-]?role[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Supabase service role key", cwe: "CWE-798", keywords: []string{"supabase_service"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-777", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)nhost[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Nhost api key", cwe: "CWE-798", keywords: []string{"nhost"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-778", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)appwrite[_-]?project[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Appwrite project secret", cwe: "CWE-798", keywords: []string{"appwrite"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-779", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)warden[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Warden api key", cwe: "CWE-798", keywords: []string{"warden"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-780", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)magic[_-]?link[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Magic link secret", cwe: "CWE-798", keywords: []string{"magic_link"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-781", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)aws[_-]?cognito[_-]?user[_-]?pool[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Aws cognito user pool", cwe: "CWE-798", keywords: []string{"cognito"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-782", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)aws[_-]?cognito[_-]?identity[_-]?pool[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Aws cognito identity pool", cwe: "CWE-798", keywords: []string{"cognito_identity"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-783", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)firebase[_-]?auth[_-]?admin[_-]?sdk[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Firebase auth admin sdk", cwe: "CWE-798", keywords: []string{"firebase_auth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-784", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)supertokens[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Supertokens api key", cwe: "CWE-798", keywords: []string{"supertokens"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-785", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)lucia[_-]?adapter[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Lucia adapter secret", cwe: "CWE-798", keywords: []string{"lucia"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-786", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)better[_-]?auth[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Better auth secret", cwe: "CWE-798", keywords: []string{"better_auth"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-787", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)passport[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Passport secret", cwe: "CWE-798", keywords: []string{"passport"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-788", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)jwt[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Jwt secret", cwe: "CWE-798", keywords: []string{"jwt_secret"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-789", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)jose[_-]?jwk[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Jose jwk secret", cwe: "CWE-798", keywords: []string{"jose_jwk"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-790", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)paseto[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Paseto secret", cwe: "CWE-798", keywords: []string{"paseto"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-791", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)csrf[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Csrf secret", cwe: "CWE-798", keywords: []string{"csrf"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-792", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)session[_-]?secret[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Session secret", cwe: "CWE-798", keywords: []string{"session_secret"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-793", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)encryption[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Encryption key", cwe: "CWE-798", keywords: []string{"encryption_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		// SEC-794 removed: pattern too generic (matched documentation)
		{id: "SEC-795", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)private[_-]?key[_-]?passphrase[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Private key passphrase", cwe: "CWE-798", keywords: []string{"private_key_pass"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-796", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)saml[_-]?idp[_-]?cert[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Saml idp cert", cwe: "CWE-798", keywords: []string{"saml_idp"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-797", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)saml[_-]?sp[_-]?private[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Saml sp private key", cwe: "CWE-798", keywords: []string{"saml_sp"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-798", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)ldap[_-]?bind[_-]?password[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Ldap bind password", cwe: "CWE-798", keywords: []string{"ldap"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-799", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)kerberos[_-]?keytab[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Kerberos keytab", cwe: "CWE-798", keywords: []string{"kerberos"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-800", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)ntlm[_-]?hash[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Ntlm hash", cwe: "CWE-798", keywords: []string{"ntlm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},

		// -----------------------------------------------------------------
		// AI/ML services and more (SEC-801 to SEC-900)
		// -----------------------------------------------------------------
		{id: "SEC-801", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)openai[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Openai api key", cwe: "CWE-798", keywords: []string{"openai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-802", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `sk-[a-zA-Z0-9]{48}`, description: "Detected OpenAI API Key", cwe: "CWE-798", keywords: []string{"openai_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-803", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)anthropic[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Anthropic api key", cwe: "CWE-798", keywords: []string{"anthropic"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-804", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `sk-ant-[a-zA-Z0-9-]{48,}`, description: "Detected Anthropic API Key", cwe: "CWE-798", keywords: []string{"anthropic_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-805", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)google[_-]?ai[_-]?studio[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Google ai studio key", cwe: "CWE-798", keywords: []string{"google_ai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-806", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `AIza[_-]?[a-zA-Z0-9-]{35}`, description: "Detected Google AI API Key", cwe: "CWE-798", keywords: []string{"google_ai_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-807", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)azure[_-]?openai[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Azure openai key", cwe: "CWE-798", keywords: []string{"azure_openai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-808", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)huggingface[_-]?hf[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Huggingface hf token", cwe: "CWE-798", keywords: []string{"huggingface"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-809", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `hf_[a-zA-Z0-9]{34}`, description: "Detected HuggingFace Token", cwe: "CWE-798", keywords: []string{"huggingface_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-810", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)cohere[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Cohere api key", cwe: "CWE-798", keywords: []string{"cohere"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-811", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{40,}`, description: "Detected Cohere API Key", cwe: "CWE-798", keywords: []string{"cohere_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-812", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)ai21[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Ai21 api key", cwe: "CWE-798", keywords: []string{"ai21"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-813", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected AI21 API Key", cwe: "CWE-798", keywords: []string{"ai21_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-814", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)ai[_-]?labs[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Ai labs api key", cwe: "CWE-798", keywords: []string{"ai_labs"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-815", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected AiLabs API Key", cwe: "CWE-798", keywords: []string{"ai_labs_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-816", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)replicate[_-]?api[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Replicate api token", cwe: "CWE-798", keywords: []string{"replicate"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-817", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `r8_[a-zA-Z0-9]{32,}`, description: "Detected Replicate API Token", cwe: "CWE-798", keywords: []string{"replicate_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-818", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)modal[_-]?api[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Modal api token", cwe: "CWE-798", keywords: []string{"modal"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-819", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{20,}`, description: "Detected Modal API Token", cwe: "CWE-798", keywords: []string{"modal_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-820", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)runpod[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Runpod api key", cwe: "CWE-798", keywords: []string{"runpod"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-821", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected RunPod API Key", cwe: "CWE-798", keywords: []string{"runpod_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-822", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)togetherai[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Togetherai api key", cwe: "CWE-798", keywords: []string{"togetherai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-823", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected TogetherAI API Key", cwe: "CWE-798", keywords: []string{"togetherai_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-824", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)anyscale[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Anyscale api key", cwe: "CWE-798", keywords: []string{"anyscale"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-825", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Anyscale API Key", cwe: "CWE-798", keywords: []string{"anyscale_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-826", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)perplexity[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Perplexity api key", cwe: "CWE-798", keywords: []string{"perplexity"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-827", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Perplexity API Key", cwe: "CWE-798", keywords: []string{"perplexity_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-828", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)deepinfra[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Deepinfra api key", cwe: "CWE-798", keywords: []string{"deepinfra"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-829", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected DeepInfra API Key", cwe: "CWE-798", keywords: []string{"deepinfra_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-830", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)fireworks[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Fireworks api key", cwe: "CWE-798", keywords: []string{"fireworks"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-831", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Fireworks AI API Key", cwe: "CWE-798", keywords: []string{"fireworks_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-832", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)leonardo[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Leonardo api key", cwe: "CWE-798", keywords: []string{"leonardo"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-833", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Leonardo AI API Key", cwe: "CWE-798", keywords: []string{"leonardo_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-834", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)stability[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Stability api key", cwe: "CWE-798", keywords: []string{"stability"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-835", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Stability AI API Key", cwe: "CWE-798", keywords: []string{"stability_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-836", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)replicate[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Replicate token", cwe: "CWE-798", keywords: []string{"replicate"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-837", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)wandb[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Wandb api key", cwe: "CWE-798", keywords: []string{"wandb"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-838", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Weights & Biases API Key", cwe: "CWE-798", keywords: []string{"wandb_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-839", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)comet[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Comet api key", cwe: "CWE-798", keywords: []string{"comet"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-840", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Comet API Key", cwe: "CWE-798", keywords: []string{"comet_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-841", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)mlflow[_-]?tracking[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Mlflow tracking token", cwe: "CWE-798", keywords: []string{"mlflow"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-842", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected MLflow Tracking Token", cwe: "CWE-798", keywords: []string{"mlflow_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-843", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)neptune[_-]?api[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Neptune api token", cwe: "CWE-798", keywords: []string{"neptune"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-844", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Neptune.ai API Token", cwe: "CWE-798", keywords: []string{"neptune_token"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-845", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)aim[_-]?hub[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Aim hub api key", cwe: "CWE-798", keywords: []string{"aimhub"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-846", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)tensorboard[_-]?credentials[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Tensorboard credentials", cwe: "CWE-798", keywords: []string{"tensorboard"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-847", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)sagemaker[_-]?execution[_-]?role[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Sagemaker execution role", cwe: "CWE-798", keywords: []string{"sagemaker"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-848", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)bedrock[_-]?model[_-]?access[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Bedrock model access", cwe: "CWE-798", keywords: []string{"bedrock"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-849", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)vertex[_-]?ai[_-]?credentials[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Vertex ai credentials", cwe: "CWE-798", keywords: []string{"vertex_ai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-850", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)palm[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Palm api key", cwe: "CWE-798", keywords: []string{"palm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-851", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)meta[_-]?llm[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Meta llm api key", cwe: "CWE-798", keywords: []string{"meta_llm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-852", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)mistral[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Mistral api key", cwe: "CWE-798", keywords: []string{"mistral"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-853", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Mistral API Key", cwe: "CWE-798", keywords: []string{"mistral_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-854", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)groq[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Groq api key", cwe: "CWE-798", keywords: []string{"groq"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-855", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Groq API Key", cwe: "CWE-798", keywords: []string{"groq_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-856", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)workers[_-]?ai[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Workers ai api key", cwe: "CWE-798", keywords: []string{"cloudflare_ai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-857", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Cloudflare Workers AI Key", cwe: "CWE-798", keywords: []string{"cloudflare_ai_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-858", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)inflection[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Inflection api key", cwe: "CWE-798", keywords: []string{"inflection"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-859", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)xai[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Xai api key", cwe: "CWE-798", keywords: []string{"xai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-860", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected xAI API Key", cwe: "CWE-798", keywords: []string{"xai_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-861", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)voyage[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Voyage api key", cwe: "CWE-798", keywords: []string{"voyage"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-862", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Voyage AI API Key", cwe: "CWE-798", keywords: []string{"voyage_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-863", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)jina[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Jina api key", cwe: "CWE-798", keywords: []string{"jina"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-864", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Jina AI API Key", cwe: "CWE-798", keywords: []string{"jina_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-865", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)octane[_-]?ai[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Octane ai api key", cwe: "CWE-798", keywords: []string{"octane_ai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-866", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)assemblyai[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Assemblyai api key", cwe: "CWE-798", keywords: []string{"assemblyai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-867", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected AssemblyAI API Key", cwe: "CWE-798", keywords: []string{"assemblyai_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-868", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)elevenlabs[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Elevenlabs api key", cwe: "CWE-798", keywords: []string{"elevenlabs"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-869", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected ElevenLabs API Key", cwe: "CWE-798", keywords: []string{"elevenlabs_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-870", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)coqui[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Coqui api key", cwe: "CWE-798", keywords: []string{"coqui"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-871", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)playht[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Playht api key", cwe: "CWE-798", keywords: []string{"playht"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-872", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)tts[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Tts api key", cwe: "CWE-798", keywords: []string{"tts_api"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-873", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)whisper[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Whisper api key", cwe: "CWE-798", keywords: []string{"whisper"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-874", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)azure[_-]?speech[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Azure speech key", cwe: "CWE-798", keywords: []string{"azure_speech"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-875", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)google[_-]?cloud[_-]?speech[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Google cloud speech", cwe: "CWE-798", keywords: []string{"google_speech"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-876", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)aws[_-]?transcribe[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Aws transcribe", cwe: "CWE-798", keywords: []string{"aws_transcribe"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-877", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)assembly[_-]?ai[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Assembly ai", cwe: "CWE-798", keywords: []string{"assembly_ai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-878", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)deepgram[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Deepgram api key", cwe: "CWE-798", keywords: []string{"deepgram"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-879", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected Deepgram API Key", cwe: "CWE-798", keywords: []string{"deepgram_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-880", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)AssemblyAI[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Assemblyai", cwe: "CWE-798", keywords: []string{"assembly_ai_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-881", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)rev[_-]?ai[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Rev ai api key", cwe: "CWE-798", keywords: []string{"rev_ai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-882", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)symbl[_-]?ai[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Symbl ai api key", cwe: "CWE-798", keywords: []string{"symbl_ai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-883", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)gladia[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Gladia api key", cwe: "CWE-798", keywords: []string{"gladia"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-884", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)faster[_-]?whisper[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Faster whisper", cwe: "CWE-798", keywords: []string{"faster_whisper"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-885", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)openrouter[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Openrouter api key", cwe: "CWE-798", keywords: []string{"openrouter"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-886", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `[a-zA-Z0-9-]{32,}`, description: "Detected OpenRouter API Key", cwe: "CWE-798", keywords: []string{"openrouter_key"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-887", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)litellm[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Litellm api key", cwe: "CWE-798", keywords: []string{"litellm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-888", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)ollama[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Ollama api key", cwe: "CWE-798", keywords: []string{"ollama"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-889", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)lmstudio[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Lmstudio api", cwe: "CWE-798", keywords: []string{"lmstudio"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-890", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)koboldcpp[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Koboldcpp api", cwe: "CWE-798", keywords: []string{"koboldcpp"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-891", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)text[_-]?generation[_-]?webui[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Text generation webui", cwe: "CWE-798", keywords: []string{"text_gen_webui"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-892", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)vllm[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Vllm api", cwe: "CWE-798", keywords: []string{"vllm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-893", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)tensorrt[_-]?llm[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Tensorrt llm", cwe: "CWE-798", keywords: []string{"tensorrt_llm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-894", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)tgi[_-]?endpoint[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Tgi endpoint", cwe: "CWE-798", keywords: []string{"tgi"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-895", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)triton[_-]?server[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Triton server", cwe: "CWE-798", keywords: []string{"triton"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-896", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)openai[_-]?compatible[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Openai compatible", cwe: "CWE-798", keywords: []string{"openai_compatible"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-897", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)lmsys[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Lmsys api", cwe: "CWE-798", keywords: []string{"lmsys"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-898", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)anyscale[_-]?endpoint[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Anyscale endpoint", cwe: "CWE-798", keywords: []string{"anyscale_endpoint"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-899", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)togethear[_-]?inference[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Togethear inference", cwe: "CWE-798", keywords: []string{"togethear"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-900", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)cloudflare[_-]? Workers AI[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Cloudflare Workers AI", cwe: "CWE-798", keywords: []string{"cloudflare_workers_ai"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-901", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)anyscale[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Anyscale Connection", cwe: "CWE-798", keywords: []string{"anyscale"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-902", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)modal[_-]?connection[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Modal Connection", cwe: "CWE-798", keywords: []string{"modal"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-903", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)baseten[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Baseten API Key", cwe: "CWE-798", keywords: []string{"baseten"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-904", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)predibase[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Predibase API Key", cwe: "CWE-798", keywords: []string{"predibase"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-905", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)gradient[_-]?ai[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Gradient AI Key", cwe: "CWE-798", keywords: []string{"gradient"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-906", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)beam[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Beam API Key", cwe: "CWE-798", keywords: []string{"beam"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-907", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)falcosecurity[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Falco Security Key", cwe: "CWE-798", keywords: []string{"falco"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-908", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)sysdig[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Sysdig API Key", cwe: "CWE-798", keywords: []string{"sysdig"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-909", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)aqua[_-]?security[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Aqua Security Key", cwe: "CWE-798", keywords: []string{"aqua"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-910", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)twistlock[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Twistlock API Key", cwe: "CWE-798", keywords: []string{"twistlock"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-911", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)snyk[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Snyk API Key", cwe: "CWE-798", keywords: []string{"snyk"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-912", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)checkmarx[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Checkmarx API Key", cwe: "CWE-798", keywords: []string{"checkmarx"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-913", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)sonarqube[_-]?token[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected SonarQube Token", cwe: "CWE-798", keywords: []string{"sonarqube"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-914", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)coverity[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Coverity API Key", cwe: "CWE-798", keywords: []string{"coverity"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-915", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)whitesource[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected WhiteSource API Key", cwe: "CWE-798", keywords: []string{"whitesource"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-916", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)blackduck[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Black Duck API Key", cwe: "CWE-798", keywords: []string{"blackduck"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-917", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)veracode[_-]?api[_-]?id[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Veracode API ID", cwe: "CWE-798", keywords: []string{"veracode"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-918", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)contrast[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Contrast Security API Key", cwe: "CWE-798", keywords: []string{"contrast"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-919", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)spectral[_-]?api[_-]?key[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Spectral API Key", cwe: "CWE-798", keywords: []string{"spectral"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-920", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)gitsecrets[_-]?webhook[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected GitSecrets Webhook", cwe: "CWE-798", keywords: []string{"gitsecrets"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-921", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)detect_secrets[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Detect Secrets API Key", cwe: "CWE-798", keywords: []string{"detect_secrets"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-922", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)trufflehog[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected TruffleHog API Key", cwe: "CWE-798", keywords: []string{"trufflehog"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-923", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)gitleaks[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Gitleaks API Key", cwe: "CWE-798", keywords: []string{"gitleaks"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-924", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)semgrep[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Semgrep API Key", cwe: "CWE-798", keywords: []string{"semgrep"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-925", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)bandit[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Bandit API Key", cwe: "CWE-798", keywords: []string{"bandit"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-926", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)pmd[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected PMD API Key", cwe: "CWE-798", keywords: []string{"pmd"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-927", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)findbugs[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected FindBugs API Key", cwe: "CWE-798", keywords: []string{"findbugs"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-928", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)checkstyle[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Checkstyle API Key", cwe: "CWE-798", keywords: []string{"checkstyle"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-929", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)eslint[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected ESLint API Key", cwe: "CWE-798", keywords: []string{"eslint"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-930", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)pylint[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Pylint API Key", cwe: "CWE-798", keywords: []string{"pylint"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-931", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)rubocop[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected RuboCop API Key", cwe: "CWE-798", keywords: []string{"rubocop"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-932", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)golint[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected GoLint API Key", cwe: "CWE-798", keywords: []string{"golint"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-933", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)hadolint[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Hadolint API Key", cwe: "CWE-798", keywords: []string{"hadolint"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-934", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)shellcheck[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected ShellCheck API Key", cwe: "CWE-798", keywords: []string{"shellcheck"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-935", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)detekt[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Detekt API Key", cwe: "CWE-798", keywords: []string{"detekt"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-936", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)errorprone[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Error Prone API Key", cwe: "CWE-798", keywords: []string{"errorprone"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-937", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)infer[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected Infer API Key", cwe: "CWE-798", keywords: []string{"infer"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-938", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)oclint[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected OCLint API Key", cwe: "CWE-798", keywords: []string{"oclint"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-939", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)phpmd[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected PHPMD API Key", cwe: "CWE-798", keywords: []string{"phpmd"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-940", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)phpcs[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected PHPCS API Key", cwe: "CWE-798", keywords: []string{"phpcs"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-941", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)phplint[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected PHPLint API Key", cwe: "CWE-798", keywords: []string{"phplint"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-942", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)tslint[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected TSLint API Key", cwe: "CWE-798", keywords: []string{"tslint"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-943", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)sonarlint[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected SonarLint API Key", cwe: "CWE-798", keywords: []string{"sonarlint"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-944", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)resharper[_-]?api[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected ReSharper API Key", cwe: "CWE-798", keywords: []string{"resharper"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-945", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)resharper[_-]?license[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected ReSharper License Key", cwe: "CWE-798", keywords: []string{"resharper_license"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-946", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)jetbrains[_-]?license[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected JetBrains License Key", cwe: "CWE-798", keywords: []string{"jetbrains"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-947", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)intellij[_-]?license[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected IntelliJ License Key", cwe: "CWE-798", keywords: []string{"intellij"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-948", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)webstorm[_-]?license[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected WebStorm License Key", cwe: "CWE-798", keywords: []string{"webstorm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-949", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)pycharm[_-]?license[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected PyCharm License Key", cwe: "CWE-798", keywords: []string{"pycharm"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{id: "SEC-950", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium, pattern: `(?i)goland[_-]?license[ \t]*[=:][ \t]*["']?[A-Za-z0-9_\-]{16,}`, description: "Detected GoLand License Key", cwe: "CWE-798", keywords: []string{"goland"}, remediation: "Rotate the exposed credential immediately", references: []string{"https://cwe.mitre.org/data/definitions/798.html"}},
		{
			// A credential-named key bound to a quoted, random-looking value
			// that no vendor format describes: a GigaChat key (base64 of
			// client_id:secret), a MonsterAPI key (a UUID). The 2026-09-27
			// head-to-head found both only through gitleaks' generic-api-key,
			// which reported them among 169 findings. It shipped opt-in at 27%
			// precision on the benchmark; the published-key, example and
			// sequential-digit filters in isRandomLookingValue took it to 6 of
			// 10, and it is on by default at medium severity and low
			// confidence, below the usual fail_on: high. Turn it off with
			// scan.rules.disable: [SEC-951]. The shape filter scores the
			// captured value, and the placeholder, reference and data-blob
			// refiners apply as to every secret rule.
			id: "SEC-951", severity: findings.SeverityMedium, confidence: findings.ConfidenceLow,
			pattern:     `(?i)(?:api[_-]?key|apikey|api[_-]?secret|secret[_-]?key|client[_-]?secret|access[_-]?key|auth[_-]?key|auth[_-]?token|access[_-]?token|credentials?|secret|token)["']?[ \t]*[=:][ \t]*["']([A-Za-z0-9+/_\-]{16,200}={0,2})["']`,
			description: "Credential-named key with a random-looking value (generic)",
			cwe:         "CWE-798", keywords: []string{"key", "secret", "token", "credential"},
			remediation: "If this is a live credential, rotate it and move it to a secrets manager or environment variable.",
			references:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
			secretShape: true, minEntropy: 3.5, shapeGroup: "1", genericFallback: true,
			validate: isRandomLookingValue,
		},
		{
			// A JWT whose header or claims JSON is not compact: pretty-printed,
			// spaced, empty, or led by a non-letter key. RFC 7515 §3 and RFC
			// 7519 §7.1 allow that whitespace with "no canonicalization", but
			// such JSON does not encode as eyJ, so no JWT rule saw it. A rule
			// of its own rather than a wider SEC-371: the widened leads are
			// three-character base64 runs any text can contain, and a false
			// start there must cost only this rule, never a compact token.
			// Every match must decode as a signed JWT (isSignedJWT). Supabase
			// keys are not excluded: Supabase issues them compact, so one in
			// this layout is reported as a JWT rather than reclassified.
			// The limit: a non-compact JWT glued directly after a lead-shaped
			// run starts the match early, fails the decode, and is missed.
			id: "SEC-952", severity: findings.SeverityHigh, confidence: findings.ConfidenceMedium,
			pattern:     nonCompactJWTPattern,
			description: "JWT in a non-compact JSON layout",
			cwe:         "CWE-798", keywords: nonCompactJWTKeywords(),
			validate:    isSignedJWT,
			remediation: "Rotate the exposed credential immediately",
			references:  []string{"https://www.rfc-editor.org/rfc/rfc7519#section-7.1", "https://cwe.mitre.org/data/definitions/798.html"},
		},
	}

	out := make([]*rules.Rule, 0, len(defs)+len(builtinEntropyRules()))
	for i := range defs {
		d := &defs[i]
		md := map[string]string{"cwe": d.cwe}
		if d.secretShape {
			md["secret_shape"] = "true"
			if d.minEntropy > 0 {
				md["min_entropy"] = strconv.FormatFloat(d.minEntropy, 'f', -1, 64)
			}
		}

		// A pattern that is nothing but a character class and a length carries
		// no anchor of its own, so it matches any run of characters of that
		// length. Keywords gate at file level only — a cheap pre-filter — which
		// means one mention of the vendor anywhere in a file turns every
		// identifier, comment word and JSON value of the right length into a
		// high-severity credential finding. Measured on nox's own source, that
		// produced 34 such findings from a single rule and blocked this
		// repository's PR gate twice.
		//
		// Requiring the vendor name NEAR the match reflects how credentials
		// are actually written (`jenkins_api_token = "..."`) and costs no
		// recall, unlike an entropy cutoff: real tokens and code identifiers
		// occupy the same entropy range, so no threshold separates them.
		var requireContext []string
		if isAnchorlessPattern(d.pattern) {
			if len(d.keywords) > 0 {
				// Widen the keyword set to the vendor stem BEFORE it is used as
				// a prefilter. Keywords gate at file level, so a rule keyed on
				// the literal `runpod_key` never runs at all on a file that
				// spells it `runpod_token` -- the pattern could have matched and
				// never got the chance. Found by measuring the spelling matrix
				// after the pattern alone was widened and the gap did not move.
				d.keywords = withCredentialStems(d.keywords)
				requireContext = d.keywords
				// Proximity was not enough, and the corpus proved it rather
				// than argued it. On crewAI's recorded cassettes a single
				// Content-Security-Policy header listing CDN domains vouched
				// for an HTTP ETag three lines below it, and FIVE vendor rules
				// reported the same ETag as their vendor's credential. Against
				// a generated corpus of adversarial HTTP traffic -- ETags,
				// request and trace ids, cache keys, base64 bodies -- 116 of
				// the 151 rules in this family fired on something that is not
				// a credential and never was.
				//
				// So the vendor name now has to BIND the value, not sit near
				// it: `<vendor>… = "<shape>"`. That is the idiom SEC-053,
				// SEC-158 and SEC-159 already use, and the one every rule from
				// SEC-936 down was written with.
				shape := d.pattern
				d.pattern = bindVendorKeyword(d.keywords, shape)
				// The binding IS the evidence now, so the secret-shape
				// post-filter is not merely redundant, it is wrong: it scores
				// the WHOLE match, and the whole match has just grown a
				// `nexmo = "` prefix. Measured: with the filter still applied,
				// 54 of these rules stopped reporting their own vendor's
				// bound credential -- the binding fixed precision and the
				// stale filter ate the recall.
				//
				// `vendor_bound` replaces it so dedup still ranks these below
				// an anchored provider regex (see classifyRuleSpecificity).
				// Dropping the key entirely would promote 149 loose rules
				// above the anchored ones on a shared span.
				md["vendor_bound"] = "true"
				// The shape filter still runs -- placeholders like
				// "0000000000000000" and "ExampleConfigurationValue123" are
				// exactly what it exists to drop -- but scoped to the captured
				// credential rather than the whole `nexmo = "…"` match.
				md["secret_shape"] = "true"
				md["shape_group"] = "1"
				// The value shape, before the binding prefix was prepended.
				// Kept because anything generating a token for this rule --
				// the family recall test does exactly that -- has to draw from
				// the alphabet the CREDENTIAL permits, not from the binding
				// prefix's `[a-z0-9_ .\-]*`, which contains every letter and
				// would silently produce tokens the rule cannot match.
				md["bound_shape"] = shape
			} else {
				// No keywords to bind with, so shape is all there is.
				md["secret_shape"] = "true"
			}
		}
		if d.shapeGroup != "" {
			md["shape_group"] = d.shapeGroup
		}
		if d.reportAnchor != "" {
			md[rules.ReportAnchorKey] = d.reportAnchor
		}
		if d.genericFallback {
			md["generic_fallback"] = "true"
		}
		tags := []string{"secrets"}
		if d.optIn {
			tags = append(tags, "opt-in")
		}

		out = append(out, &rules.Rule{
			ID:                     d.id,
			Version:                "1.0",
			Description:            d.description,
			Severity:               d.severity,
			Confidence:             d.confidence,
			MatcherType:            "regex",
			Pattern:                d.pattern,
			Keywords:               d.keywords,
			Retires:                d.retires,
			RequireContextKeywords: requireContext,
			ValidateMatch:          d.validate,
			OptIn:                  d.optIn,
			FilePatterns:           d.filePatterns,
			Tags:                   tags,
			Metadata:               md,
			Remediation:            d.remediation,
			References:             d.references,
		})
	}
	out = append(out, builtinEntropyRules()...)
	return out
}

// anchorlessPattern matches a regex that is only a character class plus a
// length quantifier, optionally word-bounded — `[a-zA-Z0-9]{32}`,
// `\b[a-f0-9]{40}\b`. Such a pattern contains no literal text tying it to the
// credential format it claims to detect, so it needs the vendor name nearby to
// mean anything.
//
// The upper bound is optional — `(,\d*)?`, not `(,\d+)?` — and that single
// character is the whole point. `{32,}` is the MOST anchorless form a pattern
// can take: unbounded above, so it matches any run of characters at least that
// long. Requiring a digit after the comma excluded exactly those, so the
// protection applied to `{32}` and `{32,64}` and skipped `{32,}`, `{50,}` and
// `{20,}` — the ones that needed it most.
//
// Measured when this was found: 36 vendor rules used an unbounded quantifier,
// all at high severity, none of them receiving either the proximity
// requirement or the secret-shape filter. SEC-542 ("Cloudflare API Token")
// meant, in practice, "this file mentions cloudflare somewhere and contains 32
// alphanumeric characters somewhere".
var anchorlessPattern = regexp.MustCompile(`^(\\b)?\[[^\]]+\]\{\d+(,\d*)?\}(\\b)?$`)

// isAnchorlessPattern reports whether a rule pattern relies entirely on shape
// and length, with no literal anchor of its own.
// withCredentialStems appends the vendor stem of each keyword, so a rule named
// for one spelling of a credential variable is not blind to the others.
func withCredentialStems(keywords []string) []string {
	out := make([]string, 0, len(keywords)*2)
	seen := map[string]bool{}
	for _, k := range keywords {
		for _, cand := range []string{k, credentialStem(k)} {
			if cand == "" || seen[cand] {
				continue
			}
			seen[cand] = true
			out = append(out, cand)
		}
	}
	return out
}

// credentialSuffixes are the words a variable holding a credential ends with.
// Stripping one leaves the vendor stem, which is what the rule is really named
// for.
var credentialSuffixes = []string{
	"_api_key", "_api_token", "_apikey", "_api_secret",
	"_access_token", "_access_key", "_secret_key", "_client_secret",
	"_key", "_token", "_secret", "_password", "_pat", "_dsn",
}

// credentialStem strips a trailing credential word from a keyword, returning ""
// when there is nothing to strip or nothing useful would be left. The 3-rune
// floor keeps a stem like "s" or "ai" out of the alternation: a two-letter stem
// bound to an assignment still matches far too much.
func credentialStem(k string) string {
	lower := strings.ToLower(k)
	for _, suf := range credentialSuffixes {
		if strings.HasSuffix(lower, suf) {
			stem := lower[:len(lower)-len(suf)]
			if len(stem) >= 3 {
				return stem
			}
			return ""
		}
	}
	return ""
}

// bindVendorKeyword rewrites an anchorless pattern so the vendor's own name has
// to bind the value through an assignment, rather than merely appear near it.
//
// The separator is `[ \t]*`, never `\s*`: Go's `\s` matches a newline, and a
// YAML or HTTP header (`x-vendor-trace-id:`) would then vouch for whatever
// value sat on the following line -- which is most of the defect this exists to
// close. The optional quote before the separator admits the JSON spelling
// (`"vendor_api_key": "…"`), which a bound rule otherwise misses; that was
// already found once, in 874ce7a.
func bindVendorKeyword(keywords []string, shape string) string {
	alts := make([]string, 0, len(keywords))
	seen := map[string]bool{}
	for _, k := range keywords {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		// Bind on the vendor STEM, not on the one spelling the keyword happens
		// to use. SEC-821's keyword is `runpod_key`, so it bound that literal
		// and nothing else: measured across seven vendors, `<vendor>_key` was
		// reported and `<vendor>_token` and `<vendor>_api_token` were reported
		// by NOTHING -- not by the vendor rule, not by the generic ones. A
		// credential does not become undetectable because its variable was
		// named `token` instead of `key`.
		//
		// Widening stops at the binding: `[=:]` still has to follow on the
		// SAME line, so `x-runpod-trace-id:` with a value on the next line is
		// no more a match than it was before.
		for _, cand := range []string{k, credentialStem(k)} {
			if cand == "" || seen[cand] {
				continue
			}
			seen[cand] = true
			alts = append(alts, regexp.QuoteMeta(cand))
		}
	}
	if len(alts) == 0 {
		return shape
	}
	return `(?i)\b(?:` + strings.Join(alts, "|") + `)[a-z0-9_ .\-]*["']?[ \t]*[=:][ \t]*["']?(` + shape + `)`
}

// sourcegraphCredentialName is a name whose meaning is "a Sourcegraph
// credential": sourcegraph, at most one qualifier, then a credential noun,
// anywhere in an identifier (APP_SOURCEGRAPH_TOKEN), or src-cli's
// SRC_ACCESS_TOKEN. It is deliberately narrower than bindVendorKeyword's
// `<vendor>[a-z0-9_ .\-]*`, under which sourcegraph_commit and
// sourcegraph_cache_key are credential names and a commit SHA a credential --
// the false positive this binding exists to remove.
const sourcegraphCredentialName = `(?:[a-z0-9]+[_.\-])*(?:sourcegraph[_.\-]?(?:(?:access|api|auth|personal|user)[_.\-]?)?(?:token|key|secret|password|pat)|src[_.\-]?access[_.\-]?token)`

// sourcegraphLegacyBinding is the set of slots in which an unprefixed 40-hex
// value is a Sourcegraph token rather than a digest. Each ends where the value
// begins, so the value is the next capture group.
//
//   - an assignment to a credential name: `=`, `:`, `:=`, Ruby's `=>`, with the
//     name optionally quoted or closing a subscript (`config[:name] =>`);
//   - nested YAML: a `token` key inside a `sourcegraph:` block (the block is
//     indented lines, so a dedented sibling ends it);
//   - a Kubernetes env entry: `name: <credential name>` with `value:` on the
//     next line;
//   - src-cli's config file, whose struct reads `json:"accessToken"`
//     (sourcegraph/src-cli cmd/src/main.go, configFromFile). This one is bound
//     by the key alone, inside a file the keyword gate already established
//     mentions Sourcegraph; it is case-sensitive so `access_token` in an
//     unrelated block of the same file is not taken for it. A 40-hex token of
//     another vendor written there would be attributed to Sourcegraph -- still
//     a credential, under the wrong name.
const sourcegraphLegacyBinding = `(?:` +
	`\b` + sourcegraphCredentialName + `[\]"']{0,2}[ \t]*(?:=>|:=|[=:])[ \t]*["']?` +
	`|\bsourcegraph[ \t]*:[ \t]*\r?\n(?:[ \t]+[^\r\n]*\r?\n){0,8}?[ \t]+(?:access[_.\-]?)?token[ \t]*:[ \t]*["']?` +
	`|\bname[ \t]*:[ \t]*["']?` + sourcegraphCredentialName + `["']?[ \t]*\r?\n[ \t]*-?[ \t]*value[ \t]*:[ \t]*["']?` +
	`|"(?-i:accessToken)"[ \t]*:[ \t]*"` +
	`)`

var sourcegraphHexRun = regexp.MustCompile(`[a-fA-F0-9]{40}`)

// isSourcegraphLegacyValue keeps a bound legacy match only when its 40-hex
// value is not a placeholder or a documentation example. The placeholder
// refiner reads the whole match, which for a bound rule now starts at the
// variable name, so on its own it no longer recognises
// `sourcegraph_token: 0000…` -- the value has to be asked directly. An sgp_
// match passes through: its handling is unchanged.
func isSourcegraphLegacyValue(match string) bool {
	if strings.Contains(strings.ToLower(match), "sgp_") {
		return true
	}
	runs := sourcegraphHexRun.FindAllString(match, -1)
	if len(runs) == 0 {
		return true
	}
	v := runs[len(runs)-1]
	return !placeholderCandidate(v) && !isPublishedOrExampleValue(v)
}

func isAnchorlessPattern(pattern string) bool {
	return anchorlessPattern.MatchString(pattern)
}

// entropySourceFilePatterns restricts entropy rules to source-like files,
// excluding lockfiles, checksums, and generated files that produce massive
// numbers of false positives.
var entropySourceFilePatterns = []string{
	"*.go", "*.py", "*.js", "*.ts", "*.jsx", "*.tsx",
	"*.java", "*.kt", "*.rb", "*.php", "*.rs", "*.c", "*.cpp", "*.h",
	"*.cs", "*.swift", "*.sh", "*.bash", "*.zsh",
	"*.yaml", "*.yml", "*.json", "*.toml", "*.ini", "*.cfg", "*.conf",
	"*.env", "*.env.*", ".env", ".env.*",
	"*.xml", "*.properties", "*.gradle",
	"Dockerfile", "docker-compose.yml", "docker-compose.yaml",
	"Makefile", "*.mk",
}

// generatedFileIgnorePatterns explicitly excludes well-known files whose
// content is structurally high-entropy (module checksums, lock files,
// content-addressed IDs, agent / IDE state dirs). Matches gitleaks /
// trufflehog / detect-secrets default behaviour and extends with
// modern-AI-tool state directories that pile up content-addressed IDs
// outside of source control. Operators can override via config if they
// want to scan these.
//
// This set gates the WHOLE secrets analyzer (see secrets.go: ScanArtifacts),
// not just the entropy rules — base64 integrity hashes in a package-lock.json
// match provider-key regexes (e.g. "Firebase / ELK / IBM API key") just as
// readily as they trip the entropy rules, so a lockfile would otherwise
// produce thousands of false-positive secret findings.
var generatedFileIgnorePatterns = []string{
	// Go module checksums.
	"go.sum",
	// Lock files (dependency / build).
	"package-lock.json",
	"yarn.lock",
	"pnpm-lock.yaml",
	"npm-shrinkwrap.json",
	"Cargo.lock",
	"composer.lock",
	"Gemfile.lock",
	"Pipfile.lock",
	"poetry.lock",
	"uv.lock",
	"flake.lock",
	"deno.lock",
	"bun.lockb",
	"mix.lock",
	"*.lock",
	"*.lockfile",
	// Generic content-hash files.
	"*.sum",
	// SBOM / lock-style state files.
	"*.lock.json",
	"spec.lock.json",
	// goreleaser / build template files (ldflags variables produce hex-like
	// strings that look high-entropy).
	".goreleaser.yaml",
	".goreleaser.yml",
	"goreleaser.yaml",
	"goreleaser.yml",
	// Common minified / bundled output, under each bundler's spelling
	// (swagger-ui-bundle.js, raphael-min.js, redoc.standalone.js,
	// browser.umd.js).
	"*.min.js",
	"*.min.css",
	"*.bundle.js",
	"*-bundle.js",
	"*-min.js",
	"*.standalone.js",
	"*.umd.js",
	"*.map",
	// Test fixtures and snapshots that frequently contain seeded values.
	"*.snap",
	"*.golden",
	"testdata/*",
	// Modern AI / agent tooling state directories. These contain
	// content-addressed IDs, settings tokens, and roundtrip blobs that
	// register as high-entropy. Operators don't write code in them.
	".claude/*",
	".roady/*",
	".nox/*",
	".cursor/*",
	".aider*",
	".continue/*",
	// VEX / SARIF / SBOM produced by nox itself — running nox on its own
	// outputs causes self-referential noise.
	"vex.json",
	".vex/*",
	"results.sarif",
	"results.full.sarif",
	"sbom.cdx.json",
	"sbom.spdx.json",
	"findings.json",
	"ai.inventory.json",
}

// builtinEntropyRules returns entropy-based secret detection rules. These
// use the "entropy" matcher type and do not require a regex pattern.
// Instead, they rely on Shannon entropy analysis with context-aware
// thresholds to detect high-randomness strings that look like secrets.
func builtinEntropyRules() []*rules.Rule {
	return []*rules.Rule{
		{
			ID:                 "SEC-161",
			Version:            "1.2",
			Description:        "High-entropy string in assignment (possible secret)",
			Severity:           findings.SeverityMedium,
			Confidence:         findings.ConfidenceMedium,
			MatcherType:        "entropy",
			Keywords:           []string{"=", ":", "password", "secret", "key", "token", "credential", "api_key", "private"},
			FilePatterns:       entropySourceFilePatterns,
			IgnoreFilePatterns: generatedFileIgnorePatterns,
			Tags:               []string{"secrets", "entropy"},
			// SEC-163 ("High-entropy hex string detected") is folded in here as
			// the `hex` kind, with the threshold and context requirement it
			// carried. It could not simply be deleted into this rule's 5.0,
			// because a threshold is only meaningful against its alphabet:
			// Shannon entropy cannot exceed log2(16) = 4.0 bits over hex, so
			// 5.0 rejects every hex string that exists — which is exactly the
			// defect #467 fixed when the rule shipped at 4.5 and could never
			// match the thing it was named for.
			//
			// The reason it is folded in rather than kept is that its entropy
			// test decided nothing. At 3.5 with require_context also granting
			// the -0.5 discount it ran at 3.0 against a 4.0 maximum, and the
			// 122 real candidates measured across the rule-diff corpus spanned
			// 3.33 to 3.89 — digests, gist ids and one real token in the same
			// band. What separates them is the label, which is the analyzer's
			// job (see hexlabel.go), not a bit count. So "a hex run, where the
			// line names something a secret, that the document does not call a
			// digest" is a CONTEXT rule, and this is the contextual rule.
			// Why `assignment` and `quoted` require NO context, while `hex`
			// does. The asymmetry looks like an oversight and is not.
			//
			// Requiring a secret-suggestive word on the line was measured
			// across anthropic-sdk-python, certbot and ansible-for-devops: 65
			// of 81 entropy findings have one, 16 rest on entropy alone. Those
			// 16 are 8 `"encrypted_content"` payloads in a recorded snapshot,
			// one test assertion -- and SEVEN hits on certbot's
			// private_key.json:
			//
			//	{"e": "AQAB", "d": "W410Wny96RO4qJ207KGQ3RSn0KAwqb93JBMHWU1yS9H3…"}
			//
			// `d` is an RSA private exponent. The line names nothing: "private
			// key" is the FILE name, not text the matcher sees. A context
			// requirement here would trade a real private key for some noise,
			// which is the wrong direction for a rule whose whole job is to
			// find the key.
			//
			// So the cost is accepted knowingly: `banana = "<32 random>"` is a
			// finding, and that is the price of the JWK above. The hex kind is
			// different because entropy cannot arbitrate there at all -- 4.0
			// bits is the ceiling over 16 symbols and digests sit in the same
			// band as tokens -- so for hex the context IS the evidence.
			Metadata: map[string]string{"cwe": "CWE-798", "entropy_threshold": "5.0",
				"candidate_kinds":       "assignment,quoted,hex",
				"entropy_threshold_hex": "3.5",
				"require_context_hex":   "true"},
			Retires: []rules.RetiredRule{
				{ID: "SEC-163", Pattern: `[0-9a-fA-F]{32,}`},
			},
			Remediation: "Move high-entropy values to environment variables or a secrets manager. Never hard-code secrets in source files.",
			References:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		{
			ID:                 "SEC-162",
			Version:            "1.2",
			Description:        "High-entropy base64 blob detected (possible encoded secret)",
			Severity:           findings.SeverityMedium,
			Confidence:         findings.ConfidenceLow,
			MatcherType:        "entropy",
			Keywords:           []string{"password", "secret", "key", "token", "credential", "api_key", "private", "auth"},
			FilePatterns:       entropySourceFilePatterns,
			IgnoreFilePatterns: generatedFileIgnorePatterns,
			Tags:               []string{"secrets", "entropy"},
			Metadata: map[string]string{"cwe": "CWE-798", "entropy_threshold": "5.2",
				"require_context": "true", "candidate_kinds": "base64"},
			Remediation: "Inspect this base64-encoded value. If it contains a secret, move it to a secrets manager.",
			References:  []string{"https://cwe.mitre.org/data/definitions/798.html"},
		},
		// SEC-163 ("High-entropy hex string detected (possible secret key)") is
		// retired into SEC-161, which now reports the hex kind with the threshold
		// and context requirement SEC-163 carried. See the `retires` there.
	}
}

// isRandomLookingValue is SEC-951's veto: the quoted value at the end of the
// match must not be made of words. A key that no vendor format describes is
// random; `sandbox-gateway-secret`, `my-anthropic-api-key` and
// `valid-oidc-token-12345` are test fixtures. On the seven benchmark
// repositories this removed 115 of the rule's 137 findings and none of the six
// real ones (a GigaChat key and a MonsterAPI key).
//
// Only SEC-951 uses it. A PASSWORD can be words (`correct-horse-battery-staple`),
// which is why the placeholder check every rule shares is narrower.
func isRandomLookingValue(match string) bool {
	m := strings.TrimRight(match, "\"'")
	open := strings.LastIndexAny(m, "\"'")
	if open < 0 {
		return true
	}
	return randomLookingValue(m[open+1:])
}

// isBearerTokenValue keeps a bearer match only when the token is one: long
// enough to be issued (16+), and not made of words or an example. See SEC-082.
func isBearerTokenValue(match string) bool {
	i := strings.LastIndex(strings.ToLower(match), "bearer")
	if i < 0 {
		return true
	}
	tok := strings.Trim(strings.TrimSpace(match[i+len("bearer"):]), "\"'")
	return len(tok) >= 16 && randomLookingValue(tok)
}

// isEnvSecretValue asks of SEC-469's NAME=value what SEC-951 asks of a
// credential-named key: is the value random-looking, rather than words, an
// example or a keyboard placeholder (dapi1234567890abcdef).
func isEnvSecretValue(match string) bool {
	i := strings.Index(match, "=")
	if i < 0 {
		return true
	}
	return randomLookingValue(strings.Trim(match[i+1:], "\"'"))
}

// randomLookingValue is the value test SEC-951 introduced, shared by every
// rule that binds a credential-NAMED key rather than a vendor format.
func randomLookingValue(value string) bool {
	if isPublishedOrExampleValue(value) {
		return false
	}
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	if len(parts) == 0 {
		return true
	}
	for _, p := range parts {
		word := isLetters(p) && len(p) <= 16
		number := isDigits(p) && len(p) <= 6
		if !word && !number {
			return true // a random-looking part
		}
	}
	return false
}

// publicKeyPrefixes are keys issued to be embedded in client code: a PostHog
// project key and a Stripe publishable key. Reporting one as a leaked secret is
// wrong on its face; eight of SEC-951's findings on the benchmark were phc_.
var publicKeyPrefixes = []string{"phc_", "pk_live_", "pk_test_"}

// isPublishedOrExampleValue reports a value that is public by design, a
// documentation example (AWS's AKIA…EXAMPLE / …EXAMPLEKEY pair), or a
// keyboard placeholder with a run of eight sequential or repeated digits
// (dapi1234567890abcdef).
func isPublishedOrExampleValue(v string) bool {
	lower := strings.ToLower(v)
	for _, p := range publicKeyPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	if strings.Contains(lower, "example") {
		return true
	}
	run, prev := 1, byte(0)
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= '0' && c <= '9' && i > 0 && prev >= '0' && prev <= '9' && (c == prev+1 || c == prev || prev == '9' && c == '0') {
			run++
			if run >= 8 {
				return true
			}
		} else {
			run = 1
		}
		prev = c
	}
	return false
}

func isLetters(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i] | 0x20; c < 'a' || c > 'z' {
			return false
		}
	}
	return s != ""
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}
