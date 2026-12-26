package authz

import (
	"slices"
	"testing"
)

// A webhook has no caller with a role: a verified request signature is its
// authorization, so AUTHZ-003 does not report the route (#1506). It is only
// the verified signature that counts: a webhook that verifies nothing, one
// that ignores the result, and one that changes data before the check all
// stay reported, and so is any other route, whatever its name.
func TestRoutePeerWebhookSignatureIsItsAuthorization(t *testing.T) {
	// The file of the report: one webhook route beside a guarded group.
	const routesFile = ginHead + "func routes(r *gin.Engine) {\n" +
		"\tr.POST(\"/api/billing/webhook\", paymentWebhook)\n" +
		"\n" +
		"\tauth := r.Group(\"\", AuthMiddleware(keys), RequireRole(\"member\"))\n" +
		"\tauth.POST(\"/api/orders\", requireUser, orders)\n" +
		"\tauth.POST(\"/api/items\", requireUser, items)\n" +
		"\tauth.POST(\"/api/notes\", requireUser, notes)\n" +
		"}\n"
	const verifiedWebhook = "func paymentWebhook(c *gin.Context) {\n" +
		"\tbody, err := io.ReadAll(c.Request.Body)\n" +
		"\tif err != nil {\n" +
		"\t\tc.Status(http.StatusBadRequest)\n" +
		"\t\treturn\n" +
		"\t}\n" +
		"\tevent, err := webhook.ConstructEvent(body, c.GetHeader(\"Stripe-Signature\"), webhookSecret)\n" +
		"\tif err != nil {\n" +
		"\t\tc.Status(http.StatusBadRequest)\n" +
		"\t\treturn\n" +
		"\t}\n" +
		"\torders.Update(event)\n" +
		"}\n"
	const webhookFinding = "cmd/server/main.go:8"

	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"go gin webhook that verifies its signature", map[string]string{"cmd/server/main.go": routesFile + verifiedWebhook}, nil},
		{"go gin webhook that verifies nothing", map[string]string{"cmd/server/main.go": routesFile +
			"func paymentWebhook(c *gin.Context) {\n" +
			"\tvar event Event\n" +
			"\t_ = c.ShouldBindJSON(&event)\n" +
			"\torders.Update(event)\n" +
			"}\n"}, []string{webhookFinding}},
		{"go gin webhook that ignores the result", map[string]string{"cmd/server/main.go": routesFile +
			"func paymentWebhook(c *gin.Context) {\n" +
			"\tbody, _ := io.ReadAll(c.Request.Body)\n" +
			"\tevent, _ := webhook.ConstructEvent(body, c.GetHeader(\"Stripe-Signature\"), webhookSecret)\n" +
			"\torders.Update(event)\n" +
			"}\n"}, []string{webhookFinding}},
		{"go gin webhook that changes data before the check", map[string]string{"cmd/server/main.go": routesFile +
			"func paymentWebhook(c *gin.Context) {\n" +
			"\tbody, _ := io.ReadAll(c.Request.Body)\n" +
			"\torders.Update(decode(body))\n" +
			"\tif _, err := webhook.ConstructEvent(body, c.GetHeader(\"Stripe-Signature\"), webhookSecret); err != nil {\n" +
			"\t\tc.Status(http.StatusBadRequest)\n" +
			"\t\treturn\n" +
			"\t}\n" +
			"}\n"}, []string{webhookFinding}},
		{"go gin write with no signature to verify", map[string]string{"cmd/server/main.go": routesFile +
			"func paymentWebhook(c *gin.Context) {\n" +
			"\tif err := checkSignature(c); err != nil {\n" +
			"\t\tc.Status(http.StatusBadRequest)\n" +
			"\t\treturn\n" +
			"\t}\n" +
			"\torders.Update(decode(c))\n" +
			"}\n"}, []string{webhookFinding}},
		{"express webhook that verifies its signature", express(
			"app.post('/api/billing/webhook', async (req, res) => {\n" +
				"  let event;\n" +
				"  try { event = stripe.webhooks.constructEvent(req.rawBody, req.headers['stripe-signature'], secret); }\n" +
				"  catch (err) { return res.status(400).end(); }\n" +
				"  await db.orders.create(event); res.json({});\n" +
				"});\n" +
				"app.put('/api/regions/:id', requireAuth, requireRole('admin'), async (req, res) => { await db.regions.create(req.body); res.json({}); });\n" +
				"app.delete('/api/regions/:id', requireAuth, requireRole('admin'), async (req, res) => { await db.regions.create(req.body); res.json({}); });\n"),
			nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, fs := scanFiles(t, tc.files)
			if got := peerLines(fs); !slices.Equal(got, tc.want) {
				t.Errorf("findings %q, want %q", got, tc.want)
			}
		})
	}
}
