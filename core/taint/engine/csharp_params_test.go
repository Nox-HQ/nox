package engine

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A controller's action gets its arguments from the request (#1532).
func TestCSharpActionParameters(t *testing.T) {
	const read = "return Ok(System.IO.File.ReadAllText(Path.Combine(\"root\", d)));"
	controller := func(member string) string {
		return "public class FilesController : ControllerBase\n{\n" + member + "\n}\n"
	}
	service := func(member string) string { return "public class Files\n{\n" + member + "\n}\n" }
	method := func(head string) string { return head + "\n{\n    " + read + "\n}" }
	for name, c := range map[string]struct {
		src  string
		want bool
	}{
		"from the query":           {controller("[HttpGet(\"x\")]\n" + method("public IActionResult X([FromQuery] string d)")), true},
		"from the route":           {controller(method("public IActionResult X([FromRoute(Name = \"d\")] string d)")), true},
		"from a header":            {controller(method("public IActionResult X([FromHeader] string d)")), true},
		"from the form":            {controller(method("public IActionResult X([FromForm, Required] string d)")), true},
		"from the body":            {controller(method("public IActionResult X([FromBody] string d)")), true},
		"two attributes":           {controller(method("public IActionResult X([Required] [FromQuery] string d)")), true},
		"with a default":           {controller(method("public IActionResult X([FromQuery] string d = \"a\")")), true},
		"may be null":              {controller(method("public IActionResult X([FromQuery] string? d)")), true},
		"second parameter":         {controller(method("public IActionResult X([FromServices] Files f, [FromQuery] string d)")), true},
		"attribute, no controller": {service(method("public string X([FromQuery] string d)")), true},
		"no attribute":             {controller("[HttpGet(\"{d}\")]\n" + method("public IActionResult X(string d)")), true},
		"attribute on the line":    {controller(method("[HttpGet(\"{d}\")] public IActionResult X(string d)")), true},
		"asynchronous":             {controller(method("public async Task<IActionResult> X(string d)")), true},
		"plain result":             {controller(method("public string X(string d)")), true},
		"brace on the line":        {controller("public IActionResult X(string d) {\n" + read + "\n}"), true},
		"by the class's name":      {"public class FilesController\n{\n" + method("public string X(string d)") + "\n}\n", true},
		"by the class's attribute": {"[ApiController]\npublic class Files\n{\n" + method("public string X(string d)") + "\n}\n", true},
		"model":                    {controller("[HttpPost]\npublic IActionResult X(FileRequest r)\n{\n    return Ok(System.IO.File.ReadAllText(r.Name));\n}"), true},
		"expression body":          {controller("public IActionResult X(string d) => Ok(System.IO.File.ReadAllText(d));"), true},
		"expression on its line":   {controller("public IActionResult X(string d)\n    => Ok(System.IO.File.ReadAllText(d));"), true},
		"primary constructor":      {"public class FilesController(Files files) : ControllerBase\n{\n" + method("public IActionResult X(string d)") + "\n}\n", true},
		"second class":             {service("") + controller(method("public IActionResult X(string d)")), true},
		"action result elsewhere":  {service(method("public ActionResult X(string d)")), true},

		"a set of it":                {controller("public IActionResult X(ISet<string> d)\n{\n    return Ok(File.ReadAllText(d.First()));\n}\n"), true},
		"behind an expression":       {controller("public Order Make(string e) => new Order {\n    A = 1\n};\n" + method("public string X(string d)")), true},
		"behind one on its line":     {controller("public string Y(string k)\n    => k switch {\n    _ => \"a\"\n};\n" + method("public string X(string d)")), true},
		"in an expression's braces":  {controller("public Order X(string d) => new Order {\n    A = File.ReadAllText(d)\n};\n"), true},
		"base on its line":           {"public class Files\n    : ControllerBase\n{\n" + method("public string X(string d)") + "\n}\n", true},
		"base on the third line":     {"public class Files\n    : IFiles,\n      ControllerBase\n{\n" + method("public string X(string d)") + "\n}\n", true},
		"another base on its line":   {"public class Files\n    : FileStore\n{\n" + method("public string X(string d)") + "\n}\n", false},
		"behind a short controller":  {"public class HomeController : ControllerBase { }\npublic class Files\n{\n" + method("public string X(string d)") + "\n}\n", false},
		"a controller in it":         {"public class Files\n{\n    private FilesController c;\n" + method("public string X(string d)") + "\n}\n", false},
		"behind a short function":    {controller("public IActionResult X(string d)\n{\n    bool Has(string s) => s.Length > 0;\n    return Ok(File.ReadAllText(d));\n}\n"), true},
		"behind a function in it":    {controller("public IActionResult X(string d)\n{\n    bool Has(string s) {\n        if (s == null) {\n            return false;\n        }\n        return true;\n    }\n    return Ok(File.ReadAllText(d));\n}\n"), true},
		"behind a guarded arm":       {controller("public IActionResult X(string d)\n{\n    var r = o switch {\n        string s when Check(s) => s,\n        _ => \"a\"\n    };\n    return Ok(File.ReadAllText(d));\n}\n"), true},
		"used by a short function":   {controller("public IActionResult X(string d)\n{\n    string Load() => File.ReadAllText(d);\n    return Ok(Load());\n}\n"), true},
		"an arrow at the line's end": {controller("public IActionResult X(string d) =>\n    Ok(File.ReadAllText(d));\n"), true},
		"a new object below":         {controller("public Order X(string d) => new Order\n{\n    A = File.ReadAllText(d)\n};\n"), true},
		"a switch below":             {controller("public Order X(string d) => d switch\n{\n    \"a\" => null,\n    _ => new Order(File.ReadAllText(d))\n};\n"), true},
		"a chain below":              {controller("public Order X(string d) => Make()\n    .With(File.ReadAllText(d));\n"), true},
		"an arrow below":             {controller("public Order X(string d)\n    => Make()\n    .With(File.ReadAllText(d));\n"), true},
		"behind a short method":      {controller("public Order Y(string d) => new Order\n{\n    A = 1\n};\npublic Order X(string e)\n{\n    return File.ReadAllText(d);\n}\n"), false},
		"behind one without a body":  {controller("public abstract string A(string e);\npublic IActionResult X(string d) => Ok(File.ReadAllText(d));\n"), true},
		"behind one on its own line": {controller("public string A(string e) { return e; }\npublic IActionResult X(string d) => Ok(File.ReadAllText(d));\n"), true},
		"a field behind a short one": {controller("public string A(string e) => e;\nprivate string f = File.ReadAllText(d);\n"), false},
		"behind two functions":       {controller("public IActionResult X(string d)\n{\n    int A(int a) {\n        int B(int b) => b;\n        return B(a);\n    }\n    return Ok(File.ReadAllText(d));\n}\n"), true},
		"a list of it":               {controller("public IActionResult X(IList<string> d)\n{\n    return Ok(File.ReadAllText(d[0]));\n}\n"), true},
		"body on the next line":      {controller("public IActionResult X(string d)\n    => Ok(File.ReadAllText(d));\n"), true},
		"a keyed service":            {controller(method("public string X([FromKeyedServices(\"a\")] Cache d)")), false},
		"a service that may be nil":  {controller(method("public string X(IFileStore? d)")), false},
		"header, no controller":      {service(method("public string X([FromHeader] string d)")), true},
		"attribute in full":          {service(method("public string X([Microsoft.AspNetCore.Mvc.FromQuery] string d)")), true},
		"attribute's long name":      {service(method("public string X([FromQueryAttribute] string d)")), true},
		"after one that is none":     {controller("[NonAction]\npublic string A()\n{\n    return null;\n}\n" + method("public string X(string d)")), true},
		"after a nested class":       {controller("public class R\n{\n    public string A;\n}\n" + method("public string X(string d)")), true},
		"by the base class":          {"public class Files : ControllerBase\n{\n" + method("public string X(string d)") + "\n}\n", true},
		"route, no controller":       {service("[HttpGet(\"{d}\")]\n" + method("public string X(string d)")), true},
		"framework's own":            {controller(method("public override string X(string d)")), false},
		"a service":                  {service(method("public string X(string d)")), false},
		"private helper":             {controller(method("private string X(string d)")), false},
		"protected helper":           {controller(method("protected IActionResult X(string d)")), false},
		"static helper":              {controller(method("public static string X(string d)")), false},
		"no action":                  {controller("[NonAction]\n" + method("public string X(string d)")), false},
		"constructor":                {controller(method("public FilesController(string d)")), false},
		"injected":                   {controller(method("public IActionResult X([FromServices] string d)")), false},
		"a number":                   {controller(method("public IActionResult X([FromQuery] int d)")), false},
		"a guid":                     {controller(method("public IActionResult X(Guid d)")), false},
		"only the file name":         {controller("public IActionResult X(string d)\n{\n    d = Path.GetFileName(d);\n    " + read + "\n}"), false},
		"service after controller":   {controller("") + service(method("public string X(string d)")), false},
		"cancellation":               {controller("public IActionResult X(CancellationToken d)\n{\n    return Ok(System.IO.File.ReadAllText(d.Name));\n}"), false},
		"interface":                  {controller("public IActionResult X(IFiles d)\n{\n    return Ok(System.IO.File.ReadAllText(d.Name));\n}"), false},
	} {
		if got := csharpRule(t, c.src, "TAINT-004"); got != c.want {
			t.Errorf("%s: reported %v, want %v", name, got, c.want)
		}
	}
}

// A number, a date or a GUID holds no path, quote or command, wherever it is written.
func TestCSharpNumberParameter(t *testing.T) {
	csharp := func(typ, body string) string {
		return "class AController : Controller {\n public IActionResult X(" + typ + " d)\n {\n  " + body + "\n }\n}\n"
	}
	for name, c := range map[string]struct {
		src, want string
	}{
		"csharp path":            {csharp("int", "return Ok(File.ReadAllText(Path.Combine(\"r\", d + \".pdf\")));"), ""},
		"csharp text of it":      {csharp("Guid", "var p = \"r/\" + d.ToString(\"N\");\n  return Ok(File.ReadAllText(p));"), ""},
		"csharp version":         {csharp("Version", "var p = \"r/\" + d;\n  return Ok(File.ReadAllText(p));"), ""},
		"csharp nullable":        {csharp("int?", "var p = \"r/\" + d;\n  return Ok(File.ReadAllText(p));"), ""},
		"csharp query, text":     {csharp("string", "var q = \"select * from t where a=\" + d;\n  new SqlCommand(q, conn).ExecuteReader();"), "TAINT-001"},
		"own type":               {"using Guid = Acme.Name;\n" + csharp("Guid", "var p = \"r/\" + d;\n  return Ok(File.ReadAllText(p));"), "TAINT-004"},
		"csharp list of numbers": {csharp("List<int>", "return Ok(File.ReadAllText(Path.Combine(\"r\", d[0] + \".pdf\")));"), "TAINT-004"},
	} {
		got := strings.Join(ruleIDs(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("t.cs", lexctx.LangCSharp, []byte(c.src)))), ",")
		if got != c.want {
			t.Errorf("%s: reported %q, want %q", name, got, c.want)
		}
	}
}

// Requests to an address the client sent (#1440).
func TestCSharpRequests(t *testing.T) {
	for call, want := range map[string]bool{
		"await _http.GetStringAsync(d)":                                           true,
		"await _httpClient.GetAsync(d)":                                           true,
		"await client.PostAsync(d, body)":                                         true,
		"await client.PostAsJsonAsync(d, new Order())":                            true,
		"await client.GetFromJsonAsync<Order>(d)":                                 true,
		"await client.GetFromJsonAsync<Dictionary<string, Order[]>>(d)":           true,
		"await client.GetFromJsonAsync<Order>(Address)":                           false,
		"await _httpClient.DeleteAsync(d)":                                        true,
		"await client.SendAsync(new HttpRequestMessage(HttpMethod.Get, d))":       true,
		"new WebClient().DownloadData(d)":                                         true,
		"WebRequest.CreateHttp(d)":                                                true,
		"await client.PostAsync(Address, new StringContent(d))":                   false,
		"await client.PostAsJsonAsync(Address, d)":                                false,
		"await _orders.DeleteAsync(d)":                                            false,
		"await client.SendAsync(new HttpRequestMessage(HttpMethod.Get, Address))": false,
	} {
		src := "class AController : Controller\n{\n    public async Task<IActionResult> X([FromQuery] string d)\n    {\n        var r = " + call + ";\n        return Ok(r);\n    }\n}\n"
		if got := csharpRule(t, src, "TAINT-006"); got != want {
			t.Errorf("%s: reported %v, want %v", call, got, want)
		}
	}
}

// A value that only picks a record is not what the record holds.
func TestCSharpSelection(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"first by name":      {"var f = files.GetFiles(dir)\n        .FirstOrDefault(i => string.Equals(i.Name, d, StringComparison.OrdinalIgnoreCase));\n    return PhysicalFile(f.FullName, \"t\");", false},
		"filter, then first": {"var f = list.Where(i => i.Name == d && i.Size > 0).First();\n    return PhysicalFile(f.FullName, \"t\");", false},
		"with a space":       {"var f = list.First( i => i.Name == d);\n    return PhysicalFile(f.FullName, \"t\");", false},
		"asynchronous":       {"var f = await db.Files.SingleOrDefaultAsync(i => i.Name == d.Trim(), token);\n    return PhysicalFile(f.FullName, \"t\");", false},
		"in the call":        {"return PhysicalFile(list.First(i => i.Name == d).FullName, \"t\");", false},
		"typed lambda":       {"var f = list.Find((Item i) => i.Name.StartsWith(d));\n    return PhysicalFile(f.FullName, \"t\");", false},
		"record by id":       {"var f = await store.GetFileById(d).ConfigureAwait(false);\n    return PhysicalFile(f.FullName, \"t\");", true}, // the name of a call proves nothing
		"record by name":     {"var f = await store.FindByNameAsync(d);\n    return PhysicalFile(f.FullName, \"t\");", true},                   // the name of a call proves nothing
		"typed record":       {"var f = store.GetItemById<Item>(d);\n    return PhysicalFile(f.FullName, \"t\");", true},                       // the name of a call proves nothing

		"made of it":         {"var f = list.Select(i => i + d).First();\n    return PhysicalFile(f, \"t\");", true},
		"or itself":          {"var f = list.FirstOrDefault(i => i == d) ?? d;\n    return PhysicalFile(f, \"t\");", true},
		"default is it":      {"var f = list.FirstOrDefault(i => i == \"a\", d);\n    return PhysicalFile(f, \"t\");", true},
		"read while picking": {"var f = list.First(i => File.ReadAllText(d) == i);\n    return Ok(f);", true},
		"list from it":       {"var f = Directory.GetFiles(d).First(i => i.Length > 0);\n    return Ok(f);", true},
		"other call":         {"var f = store.GetPath(d);\n    return PhysicalFile(f, \"t\");", true},
		"no lambda":          {"var f = list.First(d);\n    return PhysicalFile(f, \"t\");", true},
	} {
		src := "class A : Controller\n{\n    public async Task<IActionResult> X(string d)\n    {\n    " + c.body + "\n    }\n}\n"
		if got := csharpRule(t, src, "TAINT-004"); got != c.want {
			t.Errorf("%s: reported %v, want %v", name, got, c.want)
		}
	}
}

// What reads or writes the file a path names.
func TestCSharpFileSinks(t *testing.T) {
	for call, want := range map[string]bool{
		"PhysicalFile(d, \"text/plain\")":                   true,
		"new PhysicalFileResult(d, \"text/plain\")":         true,
		"System.IO.File.ReadAllTextAsync(d)":                true,
		"File.ReadAllBytesAsync(d)":                         true,
		"File.ReadAllLinesAsync(d)":                         true,
		"File.ReadLines(d)":                                 true,
		"File.ReadLinesAsync(d)":                            true,
		"File.OpenText(d)":                                  true,
		"File.OpenWrite(d)":                                 true,
		"File.Create(d)":                                    true,
		"File.WriteAllBytes(d, data)":                       true,
		"File.WriteAllBytesAsync(d, data)":                  true,
		"File.WriteAllTextAsync(d, \"a\")":                  true,
		"File.WriteAllLines(d, lines)":                      true,
		"File.AppendAllText(d, \"a\")":                      true,
		"File.Copy(d, \"b\")":                               true,
		"File.Move(d, \"b\")":                               true,
		"Directory.EnumerateFiles(d)":                       true,
		"Directory.GetDirectories(d)":                       true,
		"Directory.Delete(d, true)":                         true,
		"PhysicalFile(Path.GetFileName(d), \"text/plain\")": false,
		"File.WriteAllTextAsync(\"a\", d)":                  false,
		"File.WriteAllText(\"a\", d)":                       false,
		"File.AppendAllText(\"a\", d)":                      false,
		"PhysicalFile(\"a\", d)":                            false,
		"Directory.EnumerateFiles(\"a\")":                   false,
	} {
		src := "class A : Controller\n{\n    IActionResult X()\n    {\n        var d = Request.Query[\"d\"];\n        return Ok(" + call + ");\n    }\n}\n"
		if got := csharpRule(t, src, "TAINT-004"); got != want {
			t.Errorf("%s: reported %v, want %v", call, got, want)
		}
	}
}

func csharpRule(t *testing.T, src, rule string) bool {
	t.Helper()
	ids := ruleIDs(NewStructuralEngine(nil).AnalyzeFile(ExtractUnits("t.cs", lexctx.LangCSharp, []byte(src))))
	return strings.Contains(strings.Join(ids, ","), rule)
}

// A declaration with using is one like any other.
func TestCSharpUsingDeclaration(t *testing.T) {
	for decl, want := range map[string]bool{
		"using var cmd = new SqliteCommand(q, conn);":                   true,
		"await using var cmd = new SqliteCommand(q, conn);":             true,
		"using SqliteCommand cmd = new SqliteCommand(q, conn);":         true,
		"using var cmd = new SqliteCommand(\"SELECT a FROM t\", conn);": false,
	} {
		src := "class AController : Controller\n{\n    public IActionResult X(string d)\n    {\n        var q = \"SELECT a FROM t WHERE b = '\" + d + \"'\";\n        " + decl + "\n        using var r = cmd.ExecuteReader();\n        return Ok(q);\n    }\n}\n"
		if got := csharpRule(t, src, "TAINT-001"); got != want {
			t.Errorf("%s: reported %v, want %v", decl, got, want)
		}
	}
}

// Vee's findings on the first version.
func TestCSharpActionForms(t *testing.T) {
	for name, c := range map[string]struct {
		rule, member string
		want         bool
	}{
		"a routed override":                 {"TAINT-004", "[HttpGet]\n    public override IActionResult X(string d)\n    {\n        return PhysicalFile(d, \"t\");\n    }", true},
		"the framework's":                   {"TAINT-004", "public override string X(string d)\n    {\n        return System.IO.File.ReadAllText(d);\n    }", false},
		"a read in a lookup":                {"TAINT-004", "public IActionResult X(string d)\n    {\n        var f = store.GetFileByName(System.IO.File.ReadAllText(d));\n        return Ok();\n    }", true},
		"no action":                         {"TAINT-004", "[NonAction]\n    public string X([FromQuery] string d)\n    {\n        return System.IO.File.ReadAllText(d);\n    }", false},
		"in another order":                  {"TAINT-004", "public async Task<IActionResult> X(string d)\n    {\n        await System.IO.File.WriteAllTextAsync(contents: \"a\", path: d);\n        return Ok();\n    }", true},
		"a type, in another order":          {"TAINT-005", "public IActionResult X(string d)\n    {\n        return Ok(JsonSerializer.Deserialize(returnType: Type.GetType(d), json: text));\n    }", true},
		"a fixed type, by name":             {"TAINT-005", "public IActionResult X(string d)\n    {\n        return Ok(JsonSerializer.Deserialize(json: d, returnType: typeof(Order)));\n    }", false},
		"a fixed path, by name":             {"TAINT-004", "public IActionResult X(string d)\n    {\n        System.IO.File.WriteAllText(path: \"a.txt\", contents: d);\n        return Ok();\n    }", false},
		"an address, by name":               {"TAINT-006", "public IActionResult X(string d)\n    {\n        new WebClient().DownloadFile(address: d, fileName: \"a.txt\");\n        return Ok();\n    }", true},
		"a serializer handed in":            {"TAINT-005", "public IActionResult X(string d, [FromServices] LosFormatter JsonSerializer)\n    {\n        return Ok(JsonSerializer.Deserialize(d));\n    }", true},
		"an own serializer":                 {"TAINT-005", "private LosFormatter JsonSerializer { get; }\n    public IActionResult X(string d)\n    {\n        return Ok(JsonSerializer.Deserialize(d));\n    }", true},
		"a lookup of its own":               {"TAINT-004", "private string GetPathByName(string name) => Path.Combine(Root, name);\n    public IActionResult X(string d)\n    {\n        return PhysicalFile(this.GetPathByName(d), \"t\");\n    }", true},
		"a lookup":                          {"TAINT-004", "public IActionResult X(string d)\n    {\n        return PhysicalFile(store.GetPathByName(d), \"t\");\n    }", true},
		"a fallback in a lookup":            {"TAINT-004", "public IActionResult X(string d)\n    {\n        var f = store.GetPathById(1, defaultPath: d);\n        System.IO.File.ReadAllText(f);\n        return Ok();\n    }", true},
		"a name like the label":             {"TAINT-004", "public IActionResult X(string path)\n    {\n        System.IO.File.WriteAllText(path: \"a.txt\", contents: path);\n        return Ok();\n    }", false},
		"the label and its value":           {"TAINT-004", "public IActionResult X(string path)\n    {\n        System.IO.File.WriteAllText(path: path, contents: \"a\");\n        return Ok();\n    }", true},
		"the call of an extension":          {"TAINT-006", "public IActionResult X(string d)\n    {\n        var o = HttpClientJsonExtensions.GetFromJsonAsync<Order>(client, d);\n        return Ok();\n    }", true},
		"only the text, by name":            {"TAINT-005", "public IActionResult X(string d)\n    {\n        var o = JsonSerializer.Deserialize<Order>(json: d);\n        return Ok();\n    }", false},
		"a type behind a name":              {"TAINT-005", "public IActionResult X(string d)\n    {\n        var o = JsonSerializer.Deserialize(json: \"1\", Type.GetType(d));\n        return Ok();\n    }", true},
		"the type is only named":            {"TAINT-005", "public IActionResult X(string d)\n    {\n        log(typeof(JsonSerializer), nameof(JsonSerializer));\n        var o = JsonSerializer.Deserialize<Order>(d);\n        return Ok();\n    }", false},
		"options by name":                   {"TAINT-005", "public IActionResult X(string d)\n    {\n        var o = JsonSerializer.Deserialize<Order>(d, options: options);\n        return Ok();\n    }", false},
		"all by name":                       {"TAINT-005", "public IActionResult X(string d)\n    {\n        var o = JsonSerializer.Deserialize<Order>(json: d, options: options);\n        return Ok();\n    }", false},
		"options, then the type":            {"TAINT-005", "public IActionResult X(string d)\n    {\n        var o = JsonSerializer.Deserialize(text, options: o, returnType: Type.GetType(d));\n        return Ok();\n    }", true},
		"an extension by its full name":     {"TAINT-006", "public IActionResult X(string d)\n    {\n        var o = System.Net.Http.Json.HttpClientJsonExtensions.GetFromJsonAsync<Order>(client, d);\n        return Ok();\n    }", true},
		"a number in the path of a request": {"TAINT-006", "public IActionResult X([FromQuery] int id)\n    {\n        var o = client.GetAsync($\"http://localhost/{id}\");\n        return Ok();\n    }", false},
		"a number as the port":              {"TAINT-006", "public IActionResult X([FromQuery] int port)\n    {\n        var o = client.GetAsync($\"http://localhost:{port}/\");\n        return Ok();\n    }", true},
		"a client of that name":             {"TAINT-006", "public IActionResult X(string d)\n    {\n        var o = myHttpClientJsonExtensions.GetFromJsonAsync<Order>(d);\n        return Ok();\n    }", true},
		"set while picking":                 {"TAINT-004", "public IActionResult X(string d)\n    {\n        var f = list.First(i => (i.Path = d) != null);\n        System.IO.File.ReadAllText(f.Path);\n        return Ok();\n    }", true},
		"a type in expression":              {"TAINT-006", "public Task<Order> X(string d) => client.GetFromJsonAsync<Order>(d);", true},
	} {
		src := "public class AController : BaseController\n{\n    " + c.member + "\n}\n"
		if got := csharpRule(t, src, c.rule); got != c.want {
			t.Errorf("%s: reported %v, want %v\n%s", name, got, c.want, src)
		}
	}
}

// An argument with a name nobody knows says nothing about where the others belong.
func TestCSharpUnknownArgumentName(t *testing.T) {
	for args, want := range map[string]bool{"filename: a, b": false, "a, contents: b": true} {
		if _, ok := csharpValueSlot(taint.VulnPathTraversal, taint.SinkArgInfo{PositionalArgs: strings.Split(args, ",")}, 0); ok != want {
			t.Errorf("%s: %v, want %v", args, ok, want)
		}
	}
}

// Only an address is a request: a cache has a GetStringAsync, too.
func TestCSharpCacheIsNoRequest(t *testing.T) {
	for call, want := range map[string]bool{"_cache.GetStringAsync(d)": false, "this.distributedCache.GetStringAsync(d)": false, "_http.GetStringAsync(d)": true, "_cachedHttpClient.GetStringAsync(d)": true, "cacheClient.Http.GetStringAsync(d)": true} {
		src := "public class A : Controller\n{\n    public async Task<IActionResult> X(string d)\n    {\n        return Ok(await " + call + ");\n    }\n}\n"
		if got := csharpRule(t, src, "TAINT-006"); got != want {
			t.Errorf("%s: reported = %v, want %v", call, got, want)
		}
	}
}
