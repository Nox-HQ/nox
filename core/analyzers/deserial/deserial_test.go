package deserial

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func count(path, src string) int {
	return len(ScanFile(path, lexctx.LangFromPath(path), []byte(src)))
}

func TestUnsafeDeserializerGivenData(t *testing.T) {
	cases := []struct{ name, path, src string }{
		{"pickle.loads", "app/ops.py", "bundle = pickle.loads(raw)\n"},
		{"pickle.load from a file", "app/about.py", "a = pickle.load(handle)\n"},
		{"jsonpickle", "app/ops.py", "obj = jsonpickle.decode(payload)\n"},
		{"yaml.load_all default loader", "app/app.py", "docs = yaml.load_all(y)\n"},
		{"yaml.unsafe_load", "app/views.py", "data = yaml.unsafe_load(doc)\n"},
		{"node-serialize member", "routes/index.js", "const uns = serialize.unserialize(req.body)\n"},
		{"node-serialize bare import", "utils/u.js", "const { unserialize } = require('node-serialize');\nvar obj = unserialize(str);\n"},
		{"ObjectInputStream", "src/main/java/Svc.java", "ObjectInputStream ois = new ObjectInputStream(in);\nreturn ois.readObject();\n"},
		{"ObjectInputStream one line", "src/main/java/Api.java", "try (var in = new ObjectInputStream(new ByteArrayInputStream(bytes))) { restored = in.readObject(); }\n"},
		{"XMLDecoder", "src/main/java/Svc.java", "XMLDecoder d = new XMLDecoder(in);\nObject o = d.readObject();\n"},
		{"XStream", "src/main/java/Admin.java", "XStream xstream = new XStream();\nObject profile = xstream.fromXML(definition);\n"},
		{"SnakeYAML", "src/main/java/Import.java", "Object parsed = new Yaml().load(document);\n"},
		{"Jackson default typing", "src/main/java/Admin.java", "mapper.activateDefaultTyping(ptv);\nObject layout = mapper.readValue(raw, Object.class);\n"},
		{"Kotlin ObjectInputStream", "src/main/kotlin/Svc.kt", "val ois = ObjectInputStream(input)\nval x = ObjectInputStream(b).readObject()\nval s = java.io.ObjectInputStream(b)\n"},
		{"BinaryFormatter", "Svc.cs", "var f = new BinaryFormatter();\nvar o = f.Deserialize(stream);\n"},
		{"Json.NET TypeNameHandling", "Svc.cs", "var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };\nvar o = JsonConvert.DeserializeObject<Order>(body, s);\n"},
		{"PHP unserialize", "src/cart.php", "$cart = unserialize($_COOKIE['cart']);\n"},
		{"Ruby Marshal", "app/models/s.rb", "obj = Marshal.load(Base64.decode64(cookie))\n"},
		{"Ruby Oj default mode", "app/models/s.rb", "obj = Oj.load(body)\n"},
		{"argument on the next line", "app/app.py", "data = pickle.loads(\n    stream)\n"},
	}
	for _, c := range cases {
		if got := count(c.path, c.src); got != 1 {
			t.Errorf("%s: %d findings, want 1", c.name, got)
		}
	}
}

func TestSafeOrHardened(t *testing.T) {
	cases := []struct{ name, path, src string }{
		{"yaml.load is VARIANT-002's", "app/app.py", "ydata = yaml.load(y)\n"},
		{"yaml SafeLoader", "app/app.py", "data = yaml.load_all(y, Loader=yaml.SafeLoader)\n"},
		{"yaml SafeLoader on the next line", "app/app.py", "data = yaml.load_all(\n    y,\n    Loader=SafeLoader)\n"},
		{"yaml.safe_load", "app/app.py", "data = yaml.safe_load(y)\n"},
		{"literal argument", "app/app.py", "x = pickle.loads(b'\\x80\\x04N.')\n"},
		{"json", "app/app.py", "x = json.loads(raw)\n"},
		{"quoted literal", "app/app.py", "x = pickle.loads(\"a: 1\")\n"},
		{"unserialize without node-serialize", "src/codec.js", "const v = unserialize(x);\n"},
		{"readObject without an ObjectInputStream", "src/main/java/Svc.java", "Object o = reader.readObject();\n"},
		{"ObjectInputFilter", "src/main/java/Svc.java", "ObjectInputStream ois = new ObjectInputStream(in);\nois.setObjectInputFilter(filter);\nreturn ois.readObject();\n"},
		{"resolveClass override", "src/main/java/Svc.java", "ObjectInputStream ois = new ObjectInputStream(in) { protected Class<?> resolveClass(ObjectStreamClass d) { return check(d); } };\nreturn ois.readObject();\n"},
		{"custom readObject hook", "src/main/java/Dto.java", "ObjectInputStream s = new ObjectInputStream(x);\nin.defaultReadObject();\n"},
		{"XStream permissions", "src/main/java/Svc.java", "XStream x = new XStream();\nx.allowTypes(new Class[]{Profile.class});\nObject p = x.fromXML(xml);\n"},
		{"fromXML without XStream", "src/main/java/Svc.java", "Object p = codec.fromXML(xml);\n"},
		{"SnakeYAML SafeConstructor", "src/main/java/Svc.java", "Yaml y = new Yaml(new SafeConstructor(new LoaderOptions()));\nObject o = y.load(doc);\n"},
		{"load without SnakeYAML", "src/main/java/Svc.java", "Properties p = new Properties();\np.load(stream);\n"},
		{"Jackson without default typing", "src/main/java/Svc.java", "Order o = mapper.readValue(body, Order.class);\n"},
		{"Jackson typing with a validator", "src/main/java/Svc.java", "var ptv = BasicPolymorphicTypeValidator.builder().allowIfSubType(\"com.acme.\").build();\nmapper.activateDefaultTyping(ptv);\nObject o = mapper.readValue(raw, Object.class);\n"},
		{"Json.NET binder", "Svc.cs", "var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto, SerializationBinder = binder };\nvar o = JsonConvert.DeserializeObject<Order>(body, s);\n"},
		{"Json.NET default", "Svc.cs", "var o = JsonConvert.DeserializeObject<Order>(body);\n"},
		{"Deserialize without a formatter", "Svc.cs", "var o = JsonSerializer.Deserialize<Order>(body);\n"},
		{"PHP allowed_classes", "src/cart.php", "$cart = unserialize($raw, ['allowed_classes' => false]);\n"},
		{"Oj strict mode", "app/models/s.rb", "obj = Oj.load(body, mode: :strict)\n"},
		{"comment", "app/app.py", "# bundle = pickle.loads(raw)\n"},
		{"test code", "tests/test_ops.py", "bundle = pickle.loads(raw)\n"},
		{"test file by name", "app/test_ops.py", "bundle = pickle.loads(raw)\n"},
		{"vendored", "vendor/lib/x.py", "bundle = pickle.loads(raw)\n"},
		{"minified", "public/a.min.js", "serialize.unserialize(x)\n"},
		{"unsupported language", "main.go", "pickle.loads(raw)\n"},
	}
	for _, c := range cases {
		if got := count(c.path, c.src); got != 0 {
			t.Errorf("%s: %d findings, want 0", c.name, got)
		}
	}
}

func TestOneFindingPerLineNamingTheCall(t *testing.T) {
	fs := ScanFile("app/ops.py", lexctx.LangPython, []byte("x = pickle.loads(yaml.unsafe_load(raw))\n"))
	if len(fs) != 1 || !strings.Contains(fs[0].Message, "pickle.loads") || fs[0].Metadata["cwe"] != "CWE-502" {
		t.Fatalf("got %+v", fs)
	}
}
