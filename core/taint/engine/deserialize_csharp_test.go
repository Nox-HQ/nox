package engine

import "testing"

// System.Text.Json builds the type the code names and no other, so its static
// Deserialize is safe unless the request chooses the type. Every other receiver keeps the finding.
func TestOnlyTheStaticJsonSerializerIsSafe(t *testing.T) {
	for call, want := range map[string]bool{
		"JsonSerializer.Deserialize<Order>(body)":                             false,
		"JsonSerializer.Deserialize(body, typeof(Order))":                     false,
		"System.Text.Json.JsonSerializer.Deserialize<Order>(body)":            false,
		"JsonSerializer.Deserialize<Order>(body, options)":                    false,
		"JsonSerializer.Deserialize<Order>(Request.Form[\"b\"])":              false,
		"JsonSerializer.Deserialize(text, Type.GetType(body))":                true,
		"JsonSerializer.Deserialize(text, Type.GetType(Request.Form[\"t\"]))": true,
		"formatter.Deserialize(body)":                                         true,
		"this.JsonSerializer.Deserialize<Order>(body)":                        true,
		"JavaScriptSerializer.Deserialize<Order>(body)":                       true,
		"MyJsonSerializer.Deserialize<Order>(body)":                           true,
		"new LosFormatter().Deserialize(body)":                                true,
	} {
		src := "class A : Controller {\n  public void Go() {\n    var body = Request.Form[\"b\"];\n    var o = " + call + ";\n  }\n}\n"
		got := csharpRule(t, src, "TAINT-005")
		if got != want {
			t.Errorf("%s: reported %v, want %v", call, got, want)
		}
	}
}
