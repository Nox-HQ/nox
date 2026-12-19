package weakcrypto

import "testing"

// One-time codes and the 6-digit code shape, across Go, Java and Python.

func TestOneTimeCodesAreFlagged(t *testing.T) {
	for _, c := range []struct{ name, path, src, wantCtx string }{
		// Java: the benchmark's own lines.
		{"java accessCode via format and Math.random", "src/main/java/A.java",
			javaClass("  void f() {\n    String accessCode = String.format(\"%09d\", (long) (Math.random() * 1_000_000_000L));\n  }"), "access_code"},
		{"java inviteCode", "src/main/java/A.java",
			javaClass("  void f() {\n    String inviteCode = String.format(\"%08d\", (long)(Math.random() * 100_000_000L));\n  }"), "invite_code"},
		{"java bare code with a ThreadLocalRandom range", "src/main/java/A.java",
			"package p;\nimport java.util.concurrent.ThreadLocalRandom;\nclass A {\n  void f() {\n    int code = ThreadLocalRandom.current().nextInt(100000, 1000000);\n  }\n}\n", "code"},
		{"java nextInt(900000) + 100000", "src/main/java/A.java",
			javaClass("  void f() {\n    int code = new Random().nextInt(900000) + 100000;\n  }"), "code"},
		{"java String.format of a nextInt range, neutral name", "src/main/java/A.java",
			javaClass("  void f() {\n    Random rnd = new Random();\n    String s = String.format(\"%06d\", rnd.nextInt(1000000));\n  }"), shapeOnlyHit},
		{"java digits appended in a method named for a code", "src/main/java/A.java",
			javaClass("  String generateCouponCode() {\n    StringBuilder sb = new StringBuilder();\n    for (int i = 0; i < 8; i++) {\n      sb.append(new Random().nextInt(10));\n    }\n    return sb.toString();\n  }"), "generate_coupon_code"},
		{"java getter-named code method that draws", "src/main/java/A.java",
			javaClass("  String getCouponCode() {\n    StringBuilder sb = new StringBuilder();\n    sb.append(new Random().nextInt(10));\n    return sb.toString();\n  }"), "get_coupon_code"},
		{"java pin", "src/main/java/A.java", javaClass("  void f() {\n    int pin = new Random().nextInt(10000);\n  }"), "pin"},
		{"java ThreadLocalRandom held in a local", "src/main/java/A.java",
			"package p;\nimport java.util.concurrent.ThreadLocalRandom;\nclass A {\n  void f() {\n    ThreadLocalRandom rnd = ThreadLocalRandom.current();\n    int otpCode = rnd.nextInt(1000);\n  }\n}\n", "otp_code"},
		{"java commons RandomUtils", "src/main/java/A.java",
			"package p;\nclass A {\n  void f() {\n    int resetCode = RandomUtils.nextInt(0, 1000);\n  }\n}\n", "reset_code"},
		{"java RandomStringUtils.randomNumeric", "src/main/java/A.java",
			"package p;\nclass A {\n  void f() {\n    String verificationCode = RandomStringUtils.randomNumeric(6);\n  }\n}\n", "verification_code"},
		{"java Math.random", "src/main/java/A.java",
			javaClass("  void f() {\n    String confirmationCode = Double.toString(Math.random());\n  }"), "confirmation_code"},
		// Python.
		{"python alphabet join into code", "a.py",
			"import random\ndef f(alphabet, length):\n    code = \"\".join(random.choice(alphabet) for _ in range(length))\n    return code\n", "code"},
		{"python randint range into bare code", "a.py",
			"import random\ndef f():\n    code = random.randint(100000, 999999)\n    return code\n", "code"},
		{"python randrange(10**6) neutral name", "a.py",
			"import random\ndef f():\n    n = random.randrange(10**6)\n    return n\n", shapeOnlyHit},
		{"python random()*1000000", "a.py",
			"import random\ndef f():\n    n = int(random.random() * 1000000)\n    return n\n", shapeOnlyHit},
		{"python qualified code names", "a.py",
			"import random\ndef f():\n    activation_code = random.randint(0, 9999)\n    return activation_code\n", "activation_code"},
		{"python pin", "a.py", "import random\ndef f():\n    pin = random.randint(0, 9999)\n    return pin\n", "pin"},
		{"python one-time code", "a.py", "import random\ndef f():\n    one_time_code = random.randint(0, 9999)\n    return one_time_code\n", "one_time_code"},
		// Go.
		{"go release code", "a.go", "package p\nimport \"math/rand\"\nfunc f() int {\n\treleaseCode := rand.Intn(1000)\n\treturn releaseCode\n}\n", "releaseCode"},
		{"go bare code with six-digit shape", "a.go", "package p\nimport \"math/rand\"\nfunc f() int {\n\tcode := rand.Intn(900000) + 100000\n\treturn code\n}\n", "code"},
		{"go bare code, float scaled to six digits", "a.go", "package p\nimport \"math/rand\"\nfunc f() int {\n\tcode := int(rand.Float64() * 1000000)\n\treturn code\n}\n", "code"},
		{"go pin", "a.go", "package p\nimport \"math/rand\"\nfunc f() int {\n\tpin := rand.Intn(10000)\n\treturn pin\n}\n", "pin"},
		{"go unlockCode field", "a.go", "package p\nimport \"math/rand\"\ntype T struct{ UnlockCode int }\nfunc f() T {\n\treturn T{UnlockCode: rand.Intn(1000)}\n}\n", "UnlockCode"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := scanGo(t, c.path, c.src)
			if len(got) != 1 {
				t.Fatalf("want 1 finding, got %d: %+v", len(got), got)
			}
			if ctx := got[0].Metadata["context"]; ctx != c.wantCtx {
				t.Fatalf("blames %q, want %q", ctx, c.wantCtx)
			}
			if got[0].Metadata["cwe"] != "CWE-338, CWE-330" {
				t.Fatalf("cwe = %q", got[0].Metadata["cwe"])
			}
		})
	}
}

func TestAmbiguousCodesStaySilent(t *testing.T) {
	for _, c := range []struct{ name, path, src string }{
		{"java status code", "src/main/java/A.java", javaClass("  void f() {\n    int statusCode = new Random().nextInt(5);\n  }")},
		{"java error code", "src/main/java/A.java", javaClass("  void f() {\n    int errorCode = new Random().nextInt(100);\n  }")},
		{"java zip code, 5 digits", "src/main/java/A.java", javaClass("  void f() {\n    int zipCode = new Random().nextInt(99999);\n  }")},
		{"java country code", "src/main/java/A.java", javaClass("  void f() {\n    int countryCode = new Random().nextInt(250);\n  }")},
		{"java six-digit shape vetoed by retry", "src/main/java/A.java", javaClass("  void f() {\n    long retryDelayMs = new Random().nextInt(1000000);\n  }")},
		{"java six-digit shape vetoed by a jitter method", "src/main/java/A.java", javaClass("  long jitterMillis() {\n    return new Random().nextInt(1000000);\n  }")},
		{"java six-digit draw that picks an element", "src/main/java/A.java", javaClass("  void f(java.util.List<String> l) {\n    String x = l.get(new Random().nextInt(l.size() + 1000000));\n  }")},
		{"java SecureRandom range", "src/main/java/A.java", "package p;\nclass A {\n  void f() {\n    int code = new java.security.SecureRandom().nextInt(900000) + 100000;\n  }\n}\n"},
		{"java quantity name on shape", "src/main/java/A.java", javaClass("  void f() {\n    int maxCount = new Random().nextInt(1000000);\n  }")},
		{"java member id on a six-digit range", "src/main/java/A.java", javaClass("  void f() {\n    long memberId = new Random().nextInt(1000000);\n  }")},
		{"python slug on a six-digit range", "a.py", "import random\ndef f():\n    slug = random.randint(100000, 999999)\n    return slug\n"},
		{"go bare code beside an id word", "a.go", "package p\nimport \"math/rand\"\nfunc f() int {\n\tcodeId := rand.Intn(900000) + 100000\n\treturn codeId\n}\n"},
		{"python status code", "a.py", "import random\ndef f():\n    status_code = random.choice([200, 404])\n    return status_code\n"},
		{"python bare code, small range", "a.py", "import random\ndef f():\n    code = random.randint(0, 99)\n    return code\n"},
		{"python alphabet join into a neutral name", "a.py", "import random\ndef f(alphabet):\n    label = ''.join(random.choice(alphabet) for _ in range(8))\n    return label\n"},
		{"python alphabet join into a status code", "a.py", "import random\ndef f():\n    status_code = random.choice([200, 404])\n    return status_code\n"},
		{"python shape vetoed by backoff", "a.py", "import random\ndef f():\n    backoff = random.randint(100000, 999999)\n    return backoff\n"},
		{"python secrets.randbelow", "a.py", "import secrets\ndef f():\n    code = secrets.randbelow(900000) + 100000\n    return code\n"},
		{"python SystemRandom", "a.py", "import random\ndef f():\n    code = random.SystemRandom().randint(100000, 999999)\n    return code\n"},
		{"go status code", "a.go", "package p\nimport \"math/rand\"\nfunc f() int {\n\tstatusCode := rand.Intn(5)\n\treturn statusCode\n}\n"},
		{"go shape vetoed by sleep", "a.go", "package p\nimport (\"math/rand\"; \"time\")\nfunc f() {\n\ttime.Sleep(time.Duration(rand.Intn(1000000)))\n}\n"},
		{"go crypto/rand pin", "a.go", "package p\nimport \"crypto/rand\"\nfunc f() {\n\tpin := make([]byte, 4)\n\trand.Read(pin)\n}\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := scanGo(t, c.path, c.src); len(got) != 0 {
				t.Fatalf("want no finding, got %+v", got)
			}
		})
	}
}

func TestCodeShapeBounds(t *testing.T) {
	for _, c := range []struct {
		args, tail string
		want       bool
	}{
		{"100000, 1000000", "", true},
		{"900000", "", true},
		{"", " * 1000000)", true},
		{"", " * 1_000_000_000L)", true},
		{"", ") + 100000", true},
		{"10**6", "", true},
		{"", " * 1e6", true},
		{"99999", "", false},
		{"100", "", false},
		{"", " * 100", false},
		{"0, 10**4", "", false},
		{"", " * 4294967296e9", false},
		{"", ".toString(36)", false},
	} {
		if got := hasCodeShape(c.args, c.tail); got != c.want {
			t.Errorf("hasCodeShape(%q, %q) = %v, want %v", c.args, c.tail, got, c.want)
		}
	}
}
