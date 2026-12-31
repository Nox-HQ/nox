package authz

import "testing"

const (
	goWebhookRoutes = ginHead + "import (\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n\t\"crypto/subtle\"\n\t\"errors\"\n\t\"io\"\n\t\"log\"\n\t\"encoding/json\"\n\t\"encoding/hex\"\n\t\"encoding/base64\"\n\t\"net/http\"\n\t\"time\"\n\n\t\"github.com/stripe/stripe-go/v82/webhook\"\n)\n\nfunc routes(r *gin.Engine) {\n\tr.POST(\"/api/billing/hook\", hook)\n" +
		"\tauth := r.Group(\"\", AuthMiddleware(keys), RequireRole(\"member\"))\n" +
		"\tauth.POST(\"/api/orders\", requireUser, orders)\n\tauth.POST(\"/api/items\", requireUser, items)\n\tauth.POST(\"/api/notes\", requireUser, notes)\n}\n"
)

// The verified signature of the sender is what authorizes a webhook. Every
// handler here changes data, and the ones that let a forged request do it stay
// reported.
func TestVerifiedSignatureAuthorizesAWebhook(t *testing.T) {
	goHook := func(body string) map[string]string {
		return map[string]string{"cmd/server/main.go": goWebhookRoutes + "func hook(c *gin.Context) {\n" + body + "}\n"}
	}
	const (
		read   = "\tbody, _ := io.ReadAll(c.Request.Body)\n"
		refuse = " {\n\t\tc.Status(400)\n\t\treturn\n\t}\n"
		change = "\torders.Update(body)\n"
		mac    = "\tmac := hmac.New(sha256.New, secret)\n\tmac.Write(body)\n"
	)
	helper := func(body, own string) map[string]string {
		files := goHook(read + body)
		files["cmd/server/main.go"] += own
		return files
	}
	for name, c := range map[string]struct {
		files map[string]string
		safe  bool
	}{
		"error of ConstructEvent":            {goHook(read + "\tevent, err := webhook.ConstructEvent(body, c.GetHeader(\"Stripe-Signature\"), secret)\n\tif err != nil" + refuse + "\torders.Update(event)\n"), true},
		"header read in the call":            {goHook(read + "\tevent, err := webhook.ConstructEvent(body, c.Request.Header.Get(\"Stripe-Signature\"), secret)\n\tif err != nil" + refuse + "\torders.Update(event)\n"), true},
		"in the condition":                   {goHook(read + "\tif _, err := webhook.ConstructEvent(body, c.GetHeader(\"Stripe-Signature\"), secret); err != nil" + refuse + change), true},
		"own HMAC":                           {goHook(read + mac + "\tif !hmac.Equal(mac.Sum(nil), sig)" + refuse + change), true},
		"own HMAC kept first":                {goHook(read + mac + "\tok := hmac.Equal(mac.Sum(nil), sig)\n\tif !ok" + refuse + change), true},
		"constant time":                      {goHook(read + "\tif subtle.ConstantTimeCompare(want, got) != 1" + refuse + change), true},
		"nothing verified":                   {goHook(read + change), false},
		"result thrown away":                 {goHook(read + "\tevent, _ := webhook.ConstructEvent(body, c.GetHeader(\"Stripe-Signature\"), secret)\n\torders.Update(event)\n"), false},
		"thrown away, another branch leaves": {goHook(read + "\tevent, _ := webhook.ConstructEvent(body, c.GetHeader(\"Stripe-Signature\"), secret)\n\tif event.Type != \"paid\"" + refuse + "\torders.Update(event)\n"), false},
		"data before the check":              {goHook(read + change + "\tif _, err := webhook.ConstructEvent(body, c.GetHeader(\"Stripe-Signature\"), secret); err != nil" + refuse), false},
		"failure only logged":                {goHook(read + "\t_, err := webhook.ConstructEvent(body, c.GetHeader(\"Stripe-Signature\"), secret)\n\tif err != nil {\n\t\tlog.Print(err)\n\t}\n" + change), false},
		"leaves on success":                  {goHook(read + "\tif hmac.Equal(want, got)" + refuse + change), false},
		"only when a header is there":        {goHook(read + "\tif len(sig) > 0 && !hmac.Equal(want, sig)" + refuse + change), false},
		"no header or a wrong one":           {goHook(read + "\tif len(sig) == 0 || !hmac.Equal(want, sig)" + refuse + change), true},
		"only named so":                      {goHook(read + "\tif !verifySignature(c)" + refuse + change), false},
		"only when the header is there":      {goHook(read + "\tif sig != \"\" {\n\t\tif !hmac.Equal(want, got) {\n\t\t\treturn\n\t\t}\n\t}\n" + change), false},
		"a helper changes data first":        {goHook(read + "\tsaveOrder(body)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"call on its own":                    {goHook(read + "\twebhook.ConstructEvent(body, \"\", secret)\n" + change), false},
		"failure does not leave":             {goHook(read + "\tif !hmac.Equal(want, got) {\n\t\tif strict {\n\t\t\treturn\n\t\t}\n\t}\n" + change), false},
		"failure says return":                {goHook(read + "\tif !hmac.Equal(want, got) {\n\t\tlog.Print(\"not going to return\")\n\t}\n" + change), false},
		"data in a goroutine first":          {goHook(read + "\tgo func() { orders.Update(body) }()\n\tif !hmac.Equal(want, got)" + refuse), false},
		"store taken from the context":       {goHook(read + "\tc.Value(\"db\").Save(body)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"own function with an error":         {helper("\tif err := check(body, sig); err != nil"+refuse+change, "func check(body, sig []byte) error {\n"+mac+"\tif !hmac.Equal(mac.Sum(nil), sig) {\n\t\treturn errors.New(\"bad\")\n\t}\n\treturn nil\n}\n"), true},
		"own function with an answer":        {helper("\tif !check(body, sig)"+refuse+change, "func check(body, sig []byte) bool {\n"+mac+"\treturn hmac.Equal(mac.Sum(nil), sig)\n}\n"), true},
		"own function, no secret, no check":  {helper("\tif !check(body, sig)"+refuse+change, "func check(body, sig []byte) bool {\n\tif len(secret) == 0 {\n\t\treturn true\n\t}\n"+mac+"\treturn hmac.Equal(mac.Sum(nil), sig)\n}\n"), false},
		"own function, always right":         {helper("\tif !check(body, sig)"+refuse+change, "func check(body, sig []byte) bool {\n"+mac+"\t_ = hmac.Equal(mac.Sum(nil), sig)\n\treturn true\n}\n"), false},
		"own function, wrong way round":      {helper("\tif check(body, sig)"+refuse+change, "func check(body, sig []byte) bool {\n"+mac+"\treturn hmac.Equal(mac.Sum(nil), sig)\n}\n"), false},
		"a map is changed first":             {goHook(read + "\tpaid[c.Query(\"id\")] = true\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"a field is set first":               {goHook(read + "\tstate.last = string(body)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"a wrong one is saved too":           {goHook(read + "\tif !hmac.Equal(want, got) {\n\t\torders.Update(body)\n\t\tc.Status(400)\n\t\treturn\n\t}\n" + change), false},
		"saved in the condition":             {goHook(read + "\tif err := orders.Save(body); err != nil || !hmac.Equal(want, got)" + refuse + change), false},
		"through the context":                {goHook(read + "\tc.DB.Delete(body)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"no secret given":                    {goHook(read + "\t_, err := webhook.ConstructEvent(body, sig, \"\")\n\tif err != nil" + refuse + change), false},
		"a file is saved first":              {goHook(read + "\tc.SaveUploadedFile(file, dst)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"the next handler runs":              {goHook(read + "\tc.Next()\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"decoded into the state":             {goHook(read + "\tjson.Unmarshal(body, &h.state)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"copied into a file":                 {goHook(read + "\tio.Copy(file, c.Request.Body)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"digest fed by io.Copy":              {goHook("\tmac := hmac.New(sha256.New, secret)\n\tio.Copy(mac, c.Request.Body)\n\tif !hmac.Equal(mac.Sum(nil), sig)" + refuse + change), true},
		"own function, a way round":          {helper("\tif err := check(body, sig); err != nil"+refuse+change, "func check(body, sig []byte) error {\n"+mac+"\tif !hmac.Equal(mac.Sum(nil), sig) {\n\t\tif dev {\n\t\t\treturn nil\n\t\t}\n\t\treturn errors.New(\"bad\")\n\t}\n\treturn nil\n}\n"), false},
		"own function, stale error":          {helper("\tif err := check(body, sig); err != nil"+refuse+change, "func check(body, sig []byte) error {\n\traw, err := hex.DecodeString(string(sig))\n\tif err != nil {\n\t\treturn errors.New(\"bad\")\n\t}\n"+mac+"\tif !hmac.Equal(mac.Sum(nil), raw) {\n\t\treturn err\n\t}\n\treturn nil\n}\n"), false},
		"calls without arguments":            {goHook("\tio.Copy()\n\tfmt.Fprint()\n\tjson.Unmarshal()\n\twebhook.ConstructEvent()\n\thmac.Equal()\n" + read + change), false},
		"time and a size limit first":        {goHook("\tstart := time.Now()\n\tc.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 65536)\n" + read + "\tlog.Print(start)\n\tif !hmac.Equal(want, got)" + refuse + change), true},
		"body copied while read":             {goHook("\tbody, _ := io.ReadAll(io.TeeReader(c.Request.Body, file))\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"an empty secret given":              {goHook(read + "\t_, err := webhook.ConstructEvent(body, sig, []byte{})\n\tif err != nil" + refuse + change), false},
		"decoder into the state":             {goHook("\tjson.NewDecoder(c.Request.Body).Decode(h.last)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"bound to the state":                 {goHook("\tc.ShouldBindJSON(h.last)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"bound to a variable":                {goHook("\tvar order Order\n\tif err := c.ShouldBindJSON(&order); err != nil" + refuse + "\tif !hmac.Equal(want, got)" + refuse + change), true},
		"decoded through a pointer":          {goHook(read + "\tp := h.state\n\tjson.Unmarshal(body, &p)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"own function saves on the way":      {helper("\tif !check(body, sig)"+refuse+change, "func check(body, sig []byte) bool {\n\treturn hmac.Equal(saveAndDigest(body), sig)\n}\n"), false},
		"signature in Base64":                {goHook(read + "\tsig, _ := base64.StdEncoding.DecodeString(c.GetHeader(\"X-Signature\"))\n\tif !hmac.Equal(want, sig)" + refuse + change), true},
		"decoded into a part of the state":   {goHook(read + "\tdst := Envelope{Order: h.pending}\n\tjson.Unmarshal(body, &dst)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"decoded into a reused variable":     {goHook("\tvar order *Order\n\torder = h.current\n\tc.ShouldBindJSON(&order)\n\tif !hmac.Equal(want, got)" + refuse + change), false},
		"HMAC never compared":                {goHook(read + mac + change), false},
	} {
		t.Run(name, func(t *testing.T) {
			_, fs := scanFiles(t, c.files)
			if got := peerLines(fs); (len(got) == 0) != c.safe {
				t.Errorf("findings %q, safe %v", got, c.safe)
			}
		})
	}
}
