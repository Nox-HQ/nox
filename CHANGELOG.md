# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **nox says how to settle a finding.** For SQLI-001, TAINT-001, TAINT-002, TAINT-004, TAINT-006, FILEPATH-001 and AI-006, `nox why`, `nox show`, the SARIF help and the MCP server name the form of the code that nox reads as safe, by language, and after it the exact `nox:ignore` line for a finding that somebody has checked. The report of `nox scan` says where to find it. Each form is tested to be quiet, and so is each line. The finding's own message is unchanged, so no baseline moves.
- **`nox version` and `nox doctor` say when a newer release is out** ([#1569](https://github.com/Nox-HQ/nox/issues/1569)), in one line on stderr, and when a release in between fixes a security problem. At most once a day, only for a person at a terminal, never in CI, a git hook or a scan; only public release data is asked, and nothing about you is sent. `NOX_UPDATE_CHECK=off`, or `update_check: false` in `~/.nox/config.yaml`, switches it off. `nox version --json` is new and has it in the field `update_check`.
- **TAINT-016 reports an object the client sends that is used as a database filter** ([#1464](https://github.com/Nox-HQ/nox/issues/1464), CWE-639, medium), in JavaScript and TypeScript: `findMany({ where: req.body })`, a spread into `where` also after an owner condition it can override (`{ buyerId: req.user.id, ...req.body }`), and the same reached through a service function. The client then chooses which fields and values select records. Not reported: a filter built from listed keys, a server scope joined with `AND`, an owner condition or scope set after the caller's object, values under keys the code names, and what a call returns (other than the request's own readers such as `await request.json()`).

### Changed
- **The release builds the arm64 image without emulation** (part of [#1555](https://github.com/Nox-HQ/nox/issues/1555)): the build stage cross-compiles on the builder's own platform. The image itself stays the same, and the release now starts both images once before it signs them.
- **TAINT-013 (request text in a log line) leaves out debug and trace lines by default** ([#1418](https://github.com/Nox-HQ/nox/issues/1418)), so you will see fewer findings: `debug`, `trace`, `verbose`, `fine`, `finer`, `finest` and their formatted forms on an application logger, and Python's `logging.debug`. `scan.rules.enable: [TAINT-013]` in `.nox.yaml` reports them again. Still reported: every higher level, `console.debug` and `console.trace`, which Node.js always prints, and secrets at every level (LOGLEAK-001).
- **AUTHZ-002 (an access decision on a value the browser sends) reads more forms** ([#1464](https://github.com/Nox-HQ/nox/issues/1464)), so you may see new findings: the request's cookies or headers under a local name (`const cookies = request.cookies`, a cookie parser that verifies nothing, `await headers()`, `await cookies()`), a header or cookie comparison that is kept or returned (`const elevated = role == "admin"`), a Java loop over the cookies, a header such as `x-internal-request`, and a file below `lib/` or a page that reads the incoming request. Signed cookies, a comparison with a secret from the environment, display settings and query values kept as a filter are not reported.
- **TAINT-014 (mass assignment, CWE-915) follows the whole request through more copies** ([#1464](https://github.com/Nox-HQ/nox/issues/1464)), so you may see new findings. In JavaScript and TypeScript: a spread written where the record is saved (`data: { ...req.body }`), a merge over a stored record (`{ ...stored, ...req.body }`, `Object.assign({}, stored, req.body)`), the rest of a destructuring (`const { id, ...fields } = req.body`), `Object.fromEntries` of all entries, a loop that copies every key, form entry or upload part, JSON read from a form field or an uploaded file, the JSON body and form of a route handler (`await request.json()`), and a server action's `FormData` parameter. A cast to a type with a comma (`as Record<string, unknown>`) no longer hides the body. In Python: `{**defaults, **request.json}`. Not reported: chosen fields, a validating parse such as `schema.parse(req.body)`, and a loop that checks the key or the part's name. Values stored by a loop over upload parts are now followed by the other taint rules too, so a template or code built from them is reported.

### Fixed
- **A value made from itself no longer stops the scan.** This is about a file name that is set in a circle (`a = b` and `b = a`, FILEPATH-001) and an address whose root is built from itself (`` base = `${base}/v1` ``, SSRF-001). nox reads the line above it now, and each line once. A test scans such values in every language.
- **A Python path is followed through `pathlib` into a function** (TAINT-004). A name from a request that a function of the project turns into a path with `(ROOT / name).resolve()`, `Path(ROOT, name)` or `ROOT.joinpath(name)` and then opens was not reported. A resolved path that the function refuses outside the folder is no longer reported: `is_relative_to`, `relative_to`, `folder not in full.parents`, and `str(full).startswith(str(ROOT.resolve()) + os.sep)`, where the branch leaves and the file is opened after it.
- **A folder check the wrong way round no longer clears a path** (TAINT-004, JavaScript, TypeScript, Java, Kotlin, Go, Python). `if (full.startsWith(root)) { return; }` refuses what is inside the folder and goes on with everything else. It counts for its own branch now and not for what comes after it. `if (full.startsWith(root)) { return read(full); }` is still a good check.
- **FILEPATH-001 knows a file name in another type.** `Files.write(base.resolve(Paths.get(name)), text)` was not reported, nor were `Path.of(name)` and `new File(name).toPath()`: none of them cuts a folder off the name. The same goes for a name that is only cleaned, `filepath.Join(root, filepath.Clean(name))`, also from the root, `filepath.Clean("/"+name)`, which is not enough on every system. `filepath.Base` and `filepath.IsLocal` are, and stay quiet.
- **`nox:ignore` works in PHP files.** A mark there had no effect, in any comment style, unless its line also held the opening tag `<?php`.
- **SQLI-001 knows a function that quotes a table name from another file of the package** (part of [#1561](https://github.com/Nox-HQ/nox/issues/1561), Go): `qualify(schema, "orders")`, where `qualify` only returns what `pgx.Identifier{...}.Sanitize()` or `pq.QuoteIdentifier` gives. Before, it had to stand in the file of the query. A function that does anything else, is declared twice, belongs to a build tag or one system, or only stands in a test keeps the finding.
- **SQLI-001 no longer reports a table name quoted by the driver's own function** ([#1561](https://github.com/Nox-HQ/nox/issues/1561)): quoted by `pq.QuoteIdentifier` or `pgx.Identifier{...}.Sanitize()`, inline or through a helper of the same file that returns only such names, directly after `FROM`, `JOIN`, `INTO`, `UPDATE` or `TABLE` in a plain statement. A quoted column, and a checked struct field, are still reported.
- **SQLI-001 judges a value called `schema` like any other**, also as `self.schema` or `this.schema`; a member such as `schema.users`, which names one of its tables, stays quiet.
- **SEC-161 and SEC-162 no longer report three made-up or published strings in tests** ([#1656](https://github.com/Nox-HQ/nox/issues/1656)): a counted identifier behind its own length (`key=19:pk-0123456789abcdef`), the name of a macOS temporary folder, and AWS's published example request.
- **APPCFG-011 no longer reads a passing result as a password** ([#1665](https://github.com/Nox-HQ/nox/issues/1665)): `OutcomePass = "pass"` in a Go `const` block in which every constant is a result named by its value, with a `fail` or a `skip` among them. Any other constant in the block keeps the finding.
- **TAINT-001 no longer reports `#{Float(v)}` in the text of a Ruby query** (part of [#1611](https://github.com/Nox-HQ/nox/issues/1611)): it is a number, or the program stops. Only where it stands alone in the braces; `Float(v) rescue v`, a value beside it and a `Float` that the file defines itself stay reported.
- **SQLI-001 no longer reports two more forms of text that the code writes itself** (part of [#1559](https://github.com/Nox-HQ/nox/issues/1559), Go): a literal repeated with `strings.Repeat(", ?", n)`, and the variable of a loop over a list of string literals written in the loop. A repeated value, a list with a name or with a value in it, and a variable that is set again stay reported.
- **AI-006 no longer reports a count or a fixed question as a logged prompt in Go** (part of [#1657](https://github.com/Nox-HQ/nox/issues/1657)): a field such as `r.Prompts` under a number verb (`%d`, `%.1f`) in a format that is written out and does not speak of a prompt, and the parameter of an unexported function, such as `ask("Paste the key: ")`, where every caller in the package writes the text out. A field of that name that the same file declares as anything but a number keeps the finding; the type of one from another file is not looked at, so a text given to `%d` by mistake there is no longer reported. `%s`, `%v`, a count in a structured log, a method and a text that is a constant or put together are reported as before.
- **TAINT-005 no longer takes Rails' `params.require` for Ruby's `require`** ([#1667](https://github.com/Nox-HQ/nox/issues/1667)), which loads a file: `@user.update(params.require(:user).permit(:name))` was reported as code injection, high. Only a `require` called on `params` itself is left out, in a file that gives `params` no meaning of its own, has no `permit!` and loads files only by a name written out. `require(name)` and a `require` on any other object stay reported, and what `params.require` gives is still a value from outside.
- **SQLI-001 no longer reports a list of placeholders that a function of the same file makes** ([#1559](https://github.com/Nox-HQ/nox/issues/1559), Go): `in, args := marks(ids)`, where `marks` returns `strings.Join(parts, ",")` and `parts` only ever gets texts written out in the code. An element or a separator from outside, a list that is handed on or kept under a second name, and a function in another file stay reported.
- **TAINT-001 knows numbers in more places of a Ruby query** ([#1611](https://github.com/Nox-HQ/nox/issues/1611)): a local that is set with `to_i`, `to_f`, `Integer` or `Float` everywhere in its method, as in `n = v.to_i`, and a list of numbers joined by a text, `v.map(&:to_i).join(", ")`, also when the list is kept first. A local that anything else can set, a list that is changed or handed on, a separator from outside and a file with its own `to_i`, `map` or `join` are reported as before.
- **SQLI-001 knows that a `sqlite3.Connection` runs its query** ([#1563](https://github.com/Nox-HQ/nox/issues/1563), Python): a query of fixed parts is no longer reported when its result goes into a call, as in `dict(conn.execute(…))`. The function has to declare the parameter as `conn: sqlite3.Connection` and never set it again. Without that type, or with a value in the text, it is reported as before.
- **SEC-855 reports a Groq key, not any long string beside `groq_key`** ([#1660](https://github.com/Nox-HQ/nox/issues/1660)): it now asks for the `gsk_` prefix, so a Stytch `public-token-live-…` value in a Groq file is no longer reported as a Groq key.
- **TAINT-002 no longer reports a list of arguments that no shell reads** ([#1653](https://github.com/Nox-HQ/nox/issues/1653)): `spawnSync(bin, process.argv.slice(2))` and its relatives in JavaScript, and a Python list built up in place before `subprocess.run`. The code has to name the program, ask for no shell and set no option nox can't read. A program that runs what its arguments say (a shell, `node`, `python`, `ssh`, `find`, `git`, `npm` and more) stays reported. `helm`, `terraform`, `aws`, `heroku`, `rails` and the like stay reported too. `gh` and `glab` are silent only behind a subcommand such as `pr`, `issue` or `api` that the code writes out, and a call with an environment of its own stays reported.
- **IAC-351 rates a plain word given to a token variable `low`, not `critical`** ([#1654](https://github.com/Nox-HQ/nox/issues/1654)), as in `PACKAGES_TOKEN: snapshot`. It is still reported. Only a `TOKEN` name with a short value of lowercase letters is lowered, and not a common password; `PASSWORD` and `SECRET_KEY` are unchanged.

## [1.77.0] - 2026-12-31

**In short**

- **There are fewer reports overall.** In 47 public projects, 1,754 reports are gone and 629 are new. Most of those gone were modules of Node itself (`node:test` and others) that nox took for unknown packages. There are also fewer false alarms about SQL text that comes from the code, hosts that are checked, and values that Dapper and Rails bind.
- **You may see new findings all the same.** nox now knows Node modules with the prefix `node:`, looks at every value in an argument, and follows more forms in JavaScript, Python and Ruby. A project that uses `node:` a lot can get many at once: 531 of the 629 came up in a single one. A gate on new findings can turn red on the first scan after the update.
- **`.noxignore` works on committed files again.** Scans get quieter where it had no effect since 1.5.0. Please check that it leaves out only what you want: each report now says how many files were left out, and by which setting.
- **New setting, off by default:** `scan.command_line_files: downgrade` rates TAINT-004 low when the program's own command line names the file.
- **`nox ci-gate` names the findings that failed it.**
- **A container image with only the kernel's header files, such as `golang`, records the kernel's advisories at `info`.** A container runs on its host's kernel. A gate no longer fails on them.
- **The first scan after the update fetches advisories again**, because a cached advisory now counts only for the source it came from.

### Added
- **A failing `nox ci-gate` names the findings that failed it** ([#1460](https://github.com/Nox-HQ/nox/issues/1460)), up to ten with rule, severity, file and line, and says how many more there are.
- Projects can opt into low severity for TAINT-004 findings on paths supplied by the program’s command line with `scan.command_line_files: downgrade` ([#1565](https://github.com/Nox-HQ/nox/issues/1565)).

### Fixed
- **A container image with only the kernel's header files no longer counts the kernel's advisories** ([#1649](https://github.com/Nox-HQ/nox/issues/1649)), as with `linux-libc-dev` in `golang:1.26.12-bookworm`: a container runs on its host's kernel. They are recorded at `info` with `severity_source: kernel_headers_only` and the real severity in `original_severity`, and no longer turn from `info` to their full severity when the distribution releases a fix. An image with a kernel, one whose installed packages nox cannot name, and a Dockerfile that may install a kernel keep their severity. Fingerprints are unchanged.
- **One advisory is rated the same on every scan** ([#1650](https://github.com/Nox-HQ/nox/issues/1650)). NOX Intelligence could answer with an older copy of an advisory on one request and the current one on the next, so a rating moved between `medium` and `high` for the same image. The newest version now counts, from the service or from OSV.dev (or the reference set in `NOX_OSV_BASE_URL`), and an older copy is no longer cached as the current one.
- **A cached advisory counts only for the source it came from.** The advisory cache keeps the answers of each source apart: OSV.dev and NOX Intelligence at their built-in addresses share one space, and every other address has its own. Entries cached by an earlier version are not read, so the first scan after the update fetches advisories again.
- **A `RUN` step with bundled or recursive options is no longer missed**: `dpkg -Ri`, `dpkg -iE`, `dpkg --unpack`, `apt-get -yt bookworm-backports install` and `apt-get -yoDpkg::Options::=…`, the last of which was read as a simulation. The reports name such a step, and a version pinned in one is checked.
- **VS Code extension:** `minimatch` and `@isaacs/nonrecursive-glob-match` are updated to versions without the known problems GHSA-p9q2-3w37-w9wr, GHSA-69rp-mmxg-f33g and GHSA-x3pc-7mcg-p4r2 (all medium).
- **`nox ci-gate` no longer fails when a contribution to NOX Intelligence is not sent** ([#1644](https://github.com/Nox-HQ/nox/issues/1644)), because the terms are not accepted on this machine or the service can't be reached. Nothing is missing from the scan then. It is still named as a warning.
- **SQLI-001 no longer reports a query put together from constants in TypeScript, JavaScript, Java, Kotlin, C# and Ruby** ([#1467](https://github.com/Nox-HQ/nox/issues/1467)): `const string Cols = "SELECT id FROM items"` and then `db.Query(Cols + " WHERE id = @id", …)`. The constant has to be declared once, above the query, and its name may stand for nothing else in the file. **AI-007 no longer reports a log message that only names a key**, as in `"OPENAI_API_KEY is needed for " + provider`.
- **`.noxignore` works on committed files again.** Scans get quieter in projects where `.noxignore` has had no effect on committed files since 1.5.0. Reports count files left out by each setting and name folders the scan skipped without opening. ([#1472](https://github.com/Nox-HQ/nox/issues/1472))
- **TAINT-002 no longer reports a list of arguments whose items are all quoted** ([#1638](https://github.com/Nox-HQ/nox/issues/1638)): `'ls ' + ' '.join(shlex.quote(a) for a in args)`, `' '.join(map(shlex.quote, args))` and `shlex.join(args)` in Python, `list.map(v => quote([v])).join(' ')` in JavaScript. The code has to name a program in front of the list that takes its arguments as data only, such as `ls`, `cp` or `grep`. A list that is the whole command or goes to any other program, an item that is quoted only sometimes, a raw value beside the list, and quotes around it or taken out of it stay reported.
- **TAINT-013 no longer reports a value that is made a number before it is logged** ([#1636](https://github.com/Nox-HQ/nox/issues/1636)): `console.log(Number(id))`, `parseInt` and `parseFloat` in JavaScript, `int` and `float` in Python, in the call and through a variable. The text beside the number stays reported, as in `Number(id) || id`, and so does a function of the file that has such a name.
- **TAINT-002 knows a shell quoting function imported under a new name** ([#1631](https://github.com/Nox-HQ/nox/issues/1631)), as in `os.system(q(sys.argv[1]))` after `from shlex import quote as q`, and with `shell-quote` in JavaScript. A slice or index of the result or an unknown function given that result is now reported for `shlex.quote` too, **so new findings can show up**.
- **TAINT-013 keeps raw request text beside an environment value in a log message** ([#1614](https://github.com/Nox-HQ/nox/issues/1614)). Encoded text stays cleared when joined with an environment value.
- **JavaScript taint rules follow values in `for … of`, `for await … of`, and inline `forEach` and `map` callbacks, and keys in `for … in`** ([#1614](https://github.com/Nox-HQ/nox/issues/1614), [#1624](https://github.com/Nox-HQ/nox/issues/1624)), **so new findings can show up**. Nested bodies see outer values and their checks. Calls count in conditions and loop headers, with callbacks and in promise chains. A collection can keep its value through `??=`, `||=`, `&&=` or `+=`. Keys from `entries()` and `keys()` stay numeric when the receiver is known to be an array.
- **SQLI-001 no longer reports a choice between fixed texts in JavaScript and TypeScript** ([#1633](https://github.com/Nox-HQ/nox/issues/1633)): `` `CREATE ${unique ? 'UNIQUE ' : ''}INDEX …` ``, the same kept in a `const`, and a small function in the file that returns nothing but such texts. If another part of the text is a value, or the text doesn't go to the query as it is, it is reported as before.
- **A very long chain of method calls no longer holds up a scan** ([#1525](https://github.com/Nox-HQ/nox/issues/1525)). 500 calls in 2.5 KB took most of a minute, 4,000 now take half a second. No name of the chain is left out.
- **AUTHZ-003 no longer reports a Go webhook that verifies its sender** ([#1506](https://github.com/Nox-HQ/nox/issues/1506)). The handler has to check the signature on every way before it changes anything, with `webhook.ConstructEvent` of Stripe, `ValidatePayload` of go-github, `hmac.Equal`, `subtle.ConstantTimeCompare` or a function of the same package that does one, and a wrong signature has to end the request. An ignored result, a failure that is only logged and a check that can be skipped stay reported, and so do webhooks in other languages for now.
- **ARCHIVE-001 sees a path check in another package of the module** ([#1505](https://github.com/Nox-HQ/nox/issues/1505)). The package is found through `go.mod`, its code has to check the path it is given, and the extraction has to obey the answer.
- **`nox model` names no package when the package of an MCP server is hidden** ([#1483](https://github.com/Nox-HQ/nox/issues/1483)). It took the next argument for it, such as a path.
- **Plugin commands say when a registry could not be read** ([#1470](https://github.com/Nox-HQ/nox/issues/1470)). `search`, `info`, `install` and `update` name the registry and its error instead of saying that a plugin does not exist, and `update` keeps an installed version that is newer than what the other registries have.
- **DATA-001 knows the algorithm names of OpenSSH** ([#1544](https://github.com/Nox-HQ/nox/issues/1544)). Names such as `aes256-gcm@openssh.com` are no email addresses; other addresses at that domain are still reported.
- **SQLI-001 no longer reports fixed parts of a query in Python** ([#1563](https://github.com/Nox-HQ/nox/issues/1563)): `live = "AND b IS NULL" if on else ""`, and columns that are picked from a list in the code, `", ".join(c for c in ["id", "note"] if c in present)`. If anything else in the function can set the name, another part of the text is a value, or the query changes before it runs, it is reported as before.
- **SQLI-001 no longer reports an optional clause in Go** ([#1559](https://github.com/Nox-HQ/nox/issues/1559)): `more := ""`, and in an `if` `more = " AND id < ?"`. Every place in the function that sets the variable has to be a text written out in the code; one that is anything else, and the query is reported as before.
- **TAINT-006 knows when a local string names the server** ([#1601](https://github.com/Nox-HQ/nox/issues/1601)). In Python, JavaScript and TypeScript, Go, Ruby and C#, a string set once in a function can go straight into a request. The rule also knows `new URL(…)`, `URL.parse(…)` and `URI.create(…)` in the request itself. An address object in C#, an address built with a base, an address object kept in a variable, and a value that can still change the host stay reported. So does a call that goes over several lines, except in Go, and PowerShell.
- **TAINT-001 no longer reports a value that Dapper's `ExecuteScalar` or `ExecuteReader` binds** ([#1600](https://github.com/Nox-HQ/nox/issues/1600)): `connection.ExecuteScalar<int>(sql, new { name })`. A value in the text is still reported, and so are helpers such as `SqlHelper`.
- **A check below a `return` without a semicolon counts in JavaScript** ([#1619](https://github.com/Nox-HQ/nox/issues/1619)): `if (disabled) return`, and in the next line `if (u.hostname !== 'a.example') return`. A `return` ends with its line there.
- **CMDI-001 follows shell options through parentheses and Python `dict` copies** ([#1616](https://github.com/Nox-HQ/nox/issues/1616)). `spawn(cmd, [], (opts))`, `subprocess.run(cmd, **(opts))` and `dict(base, cwd=workdir)` now carry the shell setting, **so new findings can show up**.
- **CMDI-001 knows when a JavaScript computed key names another option** ([#1618](https://github.com/Nox-HQ/nox/issues/1618)). With `const shell = "windowsHide"`, `opts[shell] = true` sets `windowsHide`. If the key might still be `shell`, the finding stays.
- **JavaScript: TAINT-006 knows a host that is checked against a list** ([#1604](https://github.com/Nox-HQ/nox/issues/1604)): `if (!HOSTS.has(u.hostname)) { throw … }`, also with `includes` and `indexOf`, if the list holds only fixed text and `u` is a `const` or `let` that is never given anything but a `new URL(…)`. The list has to stand in the same file, which may only ask or copy it. One that is exported, handed over or filled doesn't count.
- **TAINT-001 no longer reports the values in a hash that Rails binds** ([#1605](https://github.com/Nox-HQ/nox/issues/1605)): `where(id: params[:ids])`, and the same with `delete_by`, `destroy_by` and `update_all`, if every name in the hash stands in the code. `Sequel.lit`, which takes SQL as text, is reported by itself now, **so new findings can show up**.
- **TAINT-001 judges a SQL call in Ruby by its own arguments** ([#1588](https://github.com/Nox-HQ/nox/issues/1588)). `scope.where("a = 1").to_a` and `scope.order(Arel.sql("a DESC")).to_a` were blamed for the relation they run on, and `where(CLAUSE, id: v)` for the value that Rails binds.
- **The taint rules follow a Ruby call that goes on in the next line** ([#1588](https://github.com/Nox-HQ/nox/issues/1588)): `Open3` with `.capture3(v)` below it, and `q = base(1)` with `.concat(v)`, **so new findings can show up**. Each stands on the line of its call.
- **The taint rules read a Ruby text that is written as `<<~SQL`** ([#1607](https://github.com/Nox-HQ/nox/issues/1607)): `find_by_sql(<<~SQL)` with `#{v}` in one of its lines is reported like the same text in quotes, **so new findings can show up**. Values that are bound beside such a text are no longer reported.
- **The taint rules no longer take a method of a value for a function that the file imports under the same name** ([#1626](https://github.com/Nox-HQ/nox/issues/1626)): `[a, b].join('; ')` was `path.join` beside `import { join } from 'path'`, and `/x/.exec(a)` a command beside `exec`. In Python, `', '.join(a)` was `os.path.join`.
- **SLOP-001 no longer reports modules of Node itself**, such as `node:test` and `node:sqlite` ([#1615](https://github.com/Nox-HQ/nox/issues/1615)). An import with `node:` never names a package. `test` without it still does.
- **The taint rules follow an address that a function parses out of its parameter** ([#1614](https://github.com/Nox-HQ/nox/issues/1614)), **so new findings can show up**: `URL.parse(link)` and `url.parse(link)` in JavaScript as `new URL(link)` before, and `urlparse(link)`, `urlsplit(link)` and `p.geturl()` in Python.
- **The taint rules look at every value in an argument, not only the first**, **so new findings can show up**: `os.system(shlex.quote(a) + b)` with two values from outside was taken as cleaned altogether.
- **The taint rules know a renamed source inside the argument of a call** ([#1617](https://github.com/Nox-HQ/nox/issues/1617)), in Python and JavaScript, **so new findings can show up**: `os.system(s.argv[1])` with `import sys as s`, or `os.system(r.args['c'])` with `from flask import request as r`.
- **The taint rules know the modules of Node by their prefix, too** ([#1626](https://github.com/Nox-HQ/nox/issues/1626)): `node:child_process`, `node:fs` and the others with `import` and `require`, **so new findings can show up**. A project that imports with `node:` a lot can see many more at once, most of them harmless ones in scripts and tests, such as paths from the operator's own environment. In 47 public projects there were 625, in 11 of them, and 530 of these in a single one.
- **TAINT-002 no longer reports a program that hands its own environment on** ([#1626](https://github.com/Nox-HQ/nox/issues/1626)), as in `spawnSync('git', ['status'], { env: { ...process.env, CI: '1' } })` in JavaScript. A command, an argument or another option from there is reported as before, and so is everything in a file that may read from a request, the network or the command line.
- **TAINT-006 trusts a check of the host only on an address that was parsed** ([#1613](https://github.com/Nox-HQ/nox/issues/1613)), in JavaScript (`u.hostname !== 'a.example'`) and in Python (`p.hostname not in (…)`), **so new findings can show up**. A value that may arrive as an object of the caller's own passes such a check beside any other address. The check counts if the variable is given nothing but `new URL(…)`, `urlparse(…)` or the like.
- **In a file that gives any address another host, TAINT-006 trusts the check only if the address itself is just read, compared, asked about or logged** ([#1622](https://github.com/Nox-HQ/nox/issues/1622)). It may be the same address under another name, as in `set(u, host)`, `s.url = u` or `const v = u`. Writing to `window.location` does not count.

## [1.76.0] - 2026-12-29

**In short**

- **You may see new findings.** nox finds more unsafe SQL, commands, file paths and requests, above all in Go, C#, JavaScript, Python and Java. It also finds prompts and keys that are logged by a call over several lines, and Dockerfiles whose final image has no `HEALTHCHECK`, `USER` or `LABEL`.
- **There are fewer false alarms**, for example for values that are only bound to a query, for addresses whose server the code names, for programs without a model, and for manual triggers that can do no harm.
- **New in Go: SQL findings of level medium.** SQLI-001 now follows queries in backticks and those kept in a variable first. What it finds only that way is medium. What it reported before stays high, so a build that stops at high isn't stopped by them. To stop at them as well, set `fail_on` to `medium`.
- **Please check two kinds of waiver.** An inline `nox:ignore` for IAC-121, IAC-122 or IAC-124 belongs above the *last* `FROM` now. One for IAC-308 still counts, but for IAC-155. nox names every waiver that matches nothing.

### Security

- **`nox fix --actions` no longer changes files outside the repository.** It followed a link in place of a workflow or action file, and could update the action pins in the file behind it. Affected are 1.4.0 to 1.75.2; severity low.

### Changed

- **Please move your waivers: an inline `nox:ignore` for IAC-121, IAC-122 or IAC-124 now belongs above the last `FROM`, not the first.** The rules report there, so a waiver above the first `FROM` of a build with several stages no longer counts, and the finding shows up again. nox names each waiver that matches nothing.
- **IAC-013 rates a reusable workflow of the repository's own organisation as medium** ([#1281](https://github.com/Nox-HQ/nox/issues/1281)). Only people the organisation already trusts can move that branch or tag; the finding says so. nox knows the organisation by the remote `origin` on github.com. That is part of the scanned folder, so don't rely on it for a folder a stranger gives you; in GitHub Actions the owner Actions reports counts where the two differ. The finding names its source. Workflows of others, actions, and a repository without that remote stay high.
- **`slsa-framework` is no longer trusted as a whole** ([#1281](https://github.com/Nox-HQ/nox/issues/1281)). Only the builders and generators of `slsa-github-generator` at a release tag such as `@v2.1.0` are left out, because they have to be called that way. `@main`, `@v2` and the organisation's other workflows and actions are reported now.
- **`nox model` leaves out infrastructure in example, demo, documentation and test files** ([#1258](https://github.com/Nox-HQ/nox/issues/1258)). It was counted as part of the system and opened cells in the summary. *What nox cannot see* names the files. The findings themselves stay in the report.

### Fixed

Found now, missed before:

- **SQLI-001 finds more queries in Go** ([#1575](https://github.com/Nox-HQ/nox/issues/1575), [#1576](https://github.com/Nox-HQ/nox/issues/1576)). A query in backticks is read like one in quotes, and one kept with `:=` is followed to where it runs, **so new findings can show up**. All of these are medium, because nox doesn't check where the text joined to the query comes from: it can be a request or a harmless table name. Findings that were there before stay high, so a build that stops at high isn't stopped by the new ones.
- **TAINT-001 knows the raw SQL calls of Entity Framework Core** ([#1589](https://github.com/Nox-HQ/nox/issues/1589)): `ExecuteSqlRaw`, `ExecuteSqlRawAsync`, `FromSqlRaw` and `SqlQueryRaw`, **so new findings can show up**. Only their text counts. Values handed over behind it are bound, and so are those of `FromSql`, `ExecuteSql` and the `Interpolated` calls.
- **TAINT-001 knows Dapper** ([#1598](https://github.com/Nox-HQ/nox/issues/1598)): every `Query…` and `Execute…` of a database connection, and `CommandDefinition`, **so new findings can show up**. The receiver has to be a connection by its type, or by its name in a file with `using Dapper;`. Only the text counts, not the values handed over behind it.
- **C#: what a controller's action is called with counts as user input** ([#1532](https://github.com/Nox-HQ/nox/issues/1532)), with `[FromQuery]`, `[FromRoute]`, `[FromHeader]`, `[FromForm]` or `[FromBody]`, and without an attribute. A method with an expression body is read. So is `using var cmd = …`. TAINT-004 knows `PhysicalFile`, the asynchronous file calls and more.
- **CMDI-001 follows shell options that are kept in a variable** ([#1554](https://github.com/Nox-HQ/nox/issues/1554)): `const options = { shell: true }; spawn(cmd, [], options)`, `{ ...options }` and `subprocess.run(cmd, **opts)`. They count if anything the variable is set to in its function, block or file switches the shell on, so `options.shell = false` behind it is not seen. A comment in a dict of options no longer hides `'shell': True` ([#1581](https://github.com/Nox-HQ/nox/issues/1581)).
- **CMDI-001 reports an escaped value that stands inside quotes of the shell**, as in `f"echo '{shlex.quote(x)}'"`, also when a variable holds it. The escape protects nothing there.
- **TAINT-002 follows a shell in Ruby over several lines** ([#1588](https://github.com/Nox-HQ/nox/issues/1588)): `IO.popen("sh", "w")` with `.write(v)` on the next line is reported like on one line.
- **TAINT-006 follows the address of a request into another file for more HTTP clients** ([#1416](https://github.com/Nox-HQ/nox/issues/1416)): in Java, `exchange`, `put`, `delete` and `execute` of a `RestTemplate` under any name, OkHttp's `new Request.Builder().url(url)`, `new URL(url)` kept in a variable and opened later, `RequestEntity.get(uri)`, Apache's fluent requests, Unirest, and the base URL of `WebClient` and `RestClient`. Kotlin gets these and the ones Java had.
- **SSRF-001 sees an address that is read back from a database row** ([#1439](https://github.com/Nox-HQ/nox/issues/1439)): `r.getString(2)`, `row["url"]`, `for id, url in rows`. The row has to come from one literal `SELECT` in the lines above, and the column at that place has to be called `url`, `uri`, `…_url` or `…_uri`. Not reported: `SELECT *`, a query put together of parts, a table of settings. In Java, Kotlin, Python and JavaScript.
- **The taint rules follow a value that is handed over by its parameter's name** ([#1547](https://github.com/Nox-HQ/nox/issues/1547)): `f(t=v, s="a")` in Python, and the same in Kotlin, C#, PHP, Ruby, Scala, Swift and Dart. It still counts for the parameter at its place, too.
- **The taint rules judge every call of a statement by its own arguments** ([#1580](https://github.com/Nox-HQ/nox/issues/1580)). If a statement called one function twice, the last call decided for both, so `print(subprocess.run(name), subprocess.run("ls"))` was not reported. In C#, Java and Kotlin, two requests to fixed addresses are no longer reported for the content they send.
- **The taint rules see a value that a function returns right into a call, or that is given by name** ([#1584](https://github.com/Nox-HQ/nox/issues/1584)): `cursor.execute(query())` and `open(name())` in Python, PHP, Ruby, Java and Go, and in Python `cursor.execute(operation=q)` and `requests.get(url=request.args["u"])`. A function that returns `int(request.args["a"])` no longer counts as returning a text of the user.
- **JavaScript: the taint rules follow a value of the request that a function returns** ([#1587](https://github.com/Nox-HQ/nox/issues/1587), [#1592](https://github.com/Nox-HQ/nox/issues/1592)): `const q = query(req); db.query(q)`, also if `query` is an arrow function without braces. As in the other languages, every `return` of the function has to give such a value.
- **JavaScript, Kotlin and Dart: the taint rules read a statement on the line of its condition** ([#1590](https://github.com/Nox-HQ/nox/issues/1590), [#1591](https://github.com/Nox-HQ/nox/issues/1591)): `if (w) db.query(q)`, also behind `else`, `for (…)` and `while (…)`.
- **IAC-121, IAC-122 and IAC-124 judge the image, not the whole Dockerfile** ([#1557](https://github.com/Nox-HQ/nox/issues/1557)). Only the last stage, and the stages of the same file it is built `FROM`, become the image. A `HEALTHCHECK`, `USER` or `LABEL` in a build stage alone no longer hides that the image has none, **so new findings can show up**. The rules now point to the last `FROM`, and a change to another stage doesn't change the fingerprint. Existing baseline and VEX entries keep counting. The text of a heredoc is no longer read as instructions.
- **AI-006 and AI-007 find a prompt or key logged by a call over several lines** ([#1535](https://github.com/Nox-HQ/nox/issues/1535)). Only calls on one line were read. On the later lines the value itself has to stand: a word in the text, a token count, a length or an ID doesn't count. On 300 files of large LLM projects this finds 30 more places, mostly whole response bodies written to a log.

No longer reported:

- **SQLI-001 reads only the SQL text of a call, not the values bound to it** ([#1562](https://github.com/Nox-HQ/nox/issues/1562)). `execute("… VALUES (?,?)", (f"order_{n}", shop))` and `Query("… LIKE ?", "%"+name+"%")` were reported in every language of the rule.
- **TAINT-001 no longer reports values that Python hands over by name to be bound** ([#1585](https://github.com/Nox-HQ/nox/issues/1585)): `cursor.execute("… = %s", params=(a,))`.
- **TAINT-001 no longer takes a database connection for a part of the query, in Python** ([#1566](https://github.com/Nox-HQ/nox/issues/1566)): `conn.execute("SELECT 1")` is silent, whoever chose the file that `conn` opens.
- **TAINT-002 no longer reports a list of arguments that a Python function returns** ([#1567](https://github.com/Nox-HQ/nox/issues/1567)): `subprocess.run(command(topic))`, if `command` is the only function of that name in the same file and each of its returns is a list written out there that starts with a fixed program, which is no shell.
- **TAINT-003 no longer reports a JSON answer of Python's `http.server`** ([#1564](https://github.com/Nox-HQ/nox/issues/1564)), if the function sends `application/json` as its only content type and `X-Content-Type-Options: nosniff`, and writes nothing but the result of `json.dumps`.
- **TAINT-006 no longer reports a value behind a server that the code names** ([#1526](https://github.com/Nox-HQ/nox/issues/1526)): ``fetch(`https://api.example.com/v1?key=${k}`)``, also if a constant (`const`, `val`, `final`) holds the address and the call is the first to use it. A value in the scheme, the host or the port, or right behind the host, is reported as before.
- **C#: TAINT-004 knows the check that a path stays in its folder** ([#1543](https://github.com/Nox-HQ/nox/issues/1543)): `if (!file.StartsWith(root + Path.DirectorySeparatorChar)) { return null; }`, in the action or in a helper, if both names hold what `Path.GetFullPath` gave and the request does not choose the folder.
- **CMDI-001 no longer reports a command into which only a declared number goes** ([#1438](https://github.com/Nox-HQ/nox/issues/1438)), in Java, Kotlin, Go and C#: `void z(long n)` with `exec("x " + n)`. The number has to be a parameter of the function around the call, and its name must only be read before it. In C#, `Process.Start("cmd.exe", "/c x " + n)` is now judged by its second argument, also in the message.
- **A call with fixed arguments is no longer reported for a value elsewhere in its statement** ([#1582](https://github.com/Nox-HQ/nox/issues/1582)): `use(requests.get("https://a.example/"), v)`. A value counts for a call only if its name stands in the arguments, texts included, or in what the method is called on.
- **The taint rules know that the counter of Python's `enumerate` is a number** ([#1521](https://github.com/Nox-HQ/nox/issues/1521)): `for number, name in enumerate(names)` makes only `name` a value from outside, unless the file may have an `enumerate` of its own.
- **A Python parameter, variable or field called `input` is no longer taken for keyboard input** ([#1578](https://github.com/Nox-HQ/nox/issues/1578)). `def run(input): os.system("ls " + input)` was reported as "stdin", and as high. Every call of `input()` stays input from outside, and so does the function handed on, as in `map(input, prompts)`.
- **A manual trigger is one finding, and only where it can do harm** ([#1528](https://github.com/Nox-HQ/nox/issues/1528)). IAC-155 now asks what each job behind `workflow_dispatch:` can do: write `contents`, `packages` or `id-token`, deploy, read a secret other than `GITHUB_TOKEN`, or run on a self-hosted runner. A job held back by an `environment:`, its own or that of a job it needs, doesn't count, when the environment's name is written in the file or is an input with given values. Any other name can be that of a new environment, which GitHub makes without a reviewer. A runner whose name isn't written in the file is reported too; one that another job chooses only when the workflow mentions `self-hosted` or takes a free text. An environment on some other job no longer hides it. Without `permissions:` the repository's setting decides, so that is still reported. The finding names the job. IAC-308 reported the same line and is retired: its waivers and baseline entries count for IAC-155. **nox names waivers that are no longer needed; please delete them.**
- **IAC-406, IAC-407 and IAC-408 need an autoscaler** ([#1552](https://github.com/Nox-HQ/nox/issues/1552)). An OpenAPI schema named `metrics` was taken for the metrics of a Kubernetes `HorizontalPodAutoscaler`.
- **APPCFG-003 lets a program read the key ID of a token before it checks the signature** ([#1551](https://github.com/Nox-HQ/nox/issues/1551)), in Go. That is how key rotation works. The claims, the token itself, and every other header field are still reported, above all those with which the sender brings the key (`jwk`, `jku`, `x5c`, `x5u`).
- **HARDEN-001 no longer reports a Python context that only talks to this machine** ([#1519](https://github.com/Nox-HQ/nox/issues/1519)). Every use of the context has to stand in the function that makes it, in a call to an address in 127.0.0.0/8 or to ::1 that is written in the code. `localhost` is a name that is looked up, so it is still reported.
- **SEC-073 and SEC-076 rate a placeholder address of a local database as info** ([#1550](https://github.com/Nox-HQ/nox/issues/1550)). `postgres://user:pw@localhost:5432/app` opens nothing for a reader. The host has to be a loopback address or a name without a dot, and the password a placeholder (`p`, `pw`, `pass`, `password`, `secret`) or the user's own name. A host with a domain and any other password stay critical (SEC-073) or as they were (SEC-076).
- **AI-006 no longer reports programs without a model** ([#1574](https://github.com/Nox-HQ/nox/issues/1574)): the question a terminal program asks a person, and the answer of an HTTP request. The file has to show which of the two it is, and name no model, agent or provider. A prompt that is sent as `{"prompt": …}` stays reported.
- **AI-017 no longer reports a variable in capitals that a document sets** ([#1553](https://github.com/Nox-HQ/nox/issues/1553)), as in `export TOOL_MAX_TOKENS=500000`. `max_tokens` and `maxTokens`, as a model is called with, are still reported there.
- **AI-031 looks for tools that run commands, not for words that end in one** ([#1530](https://github.com/Nox-HQ/nox/issues/1530)). `"dryrun"` in a list named `siblingTools` was taken for `run`. A word counts by itself or as a part of a name (`run_command`, `runShell`), and a list of plain strings only in a file that has to do with a model (words such as agent, model, LLM or prompt) or holds a tool schema.
- **Files encrypted with `rage` or to a YubiKey are recognised as ciphertext** ([#1288](https://github.com/Nox-HQ/nox/issues/1288)). The extra stanza `rage` writes and the `piv-p256` stanza of `age-plugin-yubikey` led to SEC-161 and SEC-162.
- **`apk add 'busybox>=1.38.0-r13'` counts without an `apk upgrade` before it** ([#1539](https://github.com/Nox-HQ/nox/issues/1539)). apk moves `ssl_client` along with `busybox`, because Alpine installs it only as its companion. nox kept checking it at the base image's version. If the image or the Dockerfile asks for `ssl_client` by name, apk leaves it where it is, and it is still reported.

The program itself:

- **`nox model` lists Go routes that are registered through a function of the project** ([#1255](https://github.com/Nox-HQ/nox/issues/1255)): `routes.add("POST", "/v1/freeze", h)` is a route, at that line, with the authentication of its handler. A type with its own `ServeHTTP` that is served without a router is listed, too, and whether it listens on a loopback address only. A route whose path nox can't read no longer goes unmentioned: *What nox cannot see* names the place, and `findings.json` has them as `unread_routes`.
- **`nox fix --actions` raises the `version` input of nox's own action together with its pin** ([#1573](https://github.com/Nox-HQ/nox/issues/1573)). Before, CI went on scanning with the old nox. An input that an earlier run left behind is raised as well. For any other action, the output names a `version` or `*-version` input that stays at its value.
- **One short network failure no longer leaves a base image unread** ([#1568](https://github.com/Nox-HQ/nox/issues/1568)). A timeout, a dropped connection and an answer 429 or 5xx, of the registry or its token service, are asked again up to twice, with a growing pause or the one `Retry-After` names, within the time the scan has. If that doesn't help, the scan is degraded as before, and the message says how often nox tried. 401, 403, 404 and content that doesn't match its digest are final.
- **`nox --version` no longer says "commit: none, built: unknown"** ([#1449](https://github.com/Nox-HQ/nox/issues/1449)). A build from a checkout and `go install …@main` name their commit and when it was made. `go install …@v1.75.2` records only the version, and nox says so. Release builds are unchanged.
- **nox's own weekly dependency update only proposes.** It opens a pull request, which a person merges, and gets one token instead of all secrets. The places that name nox's release now move together, so the update no longer stops after each release.

## [1.75.2] - 2026-12-27

### Fixed
- **Dockerfiles: a `PATH` with more than 64 directories is not followed.** Nox does not tell which program runs there, and trusts no pin behind it.
- **PATH-001 judges what is joined behind the program's own directory** ([#1450](https://github.com/Nox-HQ/nox/issues/1450)). A field of the object itself, or the home or temporary directory, with only fixed names behind it is no longer reported. In Go, a constant, an entry of a fixed list, and what every caller of an unexported function passes count as fixed.
- **PATH-001: two dots count as a check only where they are looked for or removed** ([#1531](https://github.com/Nox-HQ/nox/issues/1531)). `path.join(dir, '..', name)`, an import from `../` or a spread nearby no longer hides an unchecked path. A fixed file in a directory found from the program's own location is not reported.
- **SEC-161 finds a key beside a placeholder** ([#1527](https://github.com/Nox-HQ/nox/issues/1527)): `API_KEY=${prefix}<key>` was skipped whole because of the braces. What stands beside the placeholder is now judged by itself; the placeholder and words beside it stay without a finding.
- **CMDI-001 knows more ways to switch the shell on** ([#1423](https://github.com/Nox-HQ/nox/issues/1423)): `shell=1` or a variable in Python, `subprocess.run(['bash', '-c', cmd])`, `execFile` with `shell`, and `bash -lc`. `shell=0` and `shell=None` stay without a finding. Options that are kept in a variable and handed on (`**opts`, `spawn(cmd, [], options)`) are not followed yet ([#1554](https://github.com/Nox-HQ/nox/issues/1554)).
- **SSRF-001 follows the right value** ([#1440](https://github.com/Nox-HQ/nox/issues/1440)): a parameter, a local or a property that only shares its name with a request parameter of another method is no longer reported, unless its method is handed that value. Newly found: Kotlin's `URL(url)`, `getForObject<String>(url)`, `hook?.url` and `?:`, a part of an address that is requested by itself in Java, a choice between two addresses, several annotations on a parameter, a field such as `hook.callback_url`, and a Python assignment continued on the next line. TAINT-006 knows a JAX-RS client made with a builder.
- **Taint rules: a way to a sink that goes through more than 64 calls is not followed further.** A function is worked out after those it calls.
- **The taint rules look at what a check covers** ([#1442](https://github.com/Nox-HQ/nox/issues/1442)). A path check whose branch only logs, one that comes after the use, and one that stands in an `if` about something else no longer clear what they do not cover. A cleaning call in a `return` counts, if every mention of the value stands in it, and a function that uses the raw value is reported also when it returns a clean one. A function that cleans its argument clears a request value handed to it directly, but nothing it returns from elsewhere, and `shlex.quote(p) + str(p)` is not clean. In Rails, the name `send_file` offers for a download is not its path.
- **SEC-161 and SEC-162 no longer report an OpenSSH public key** ([#1537](https://github.com/Nox-HQ/nox/issues/1537)). Only a complete one counts, with every field of its type and nothing after it; anything else is still reported.
- **IAC-131 no longer asks for a NetworkPolicy that is in the same file** ([#1538](https://github.com/Nox-HQ/nox/issues/1538)). The policy has to select the workload's pods, stand in the same namespace and keep some traffic out.
- **`nox ci-gate` no longer fails a clean project because its baseline is empty or out of date** ([#1542](https://github.com/Nox-HQ/nox/issues/1542)). It still fails if a critical or high finding is open, or if the scan read nothing.

## [1.75.1] - 2026-12-27

### Fixed

- **Waiving one finding no longer hides the others of its rule** ([#1516](https://github.com/Nox-HQ/nox/issues/1516)). Since 0.8.0, a VEX statement with a `_nox_fingerprint`, as `nox vex init` writes it, hid every finding of the same rule, new ones too, and the gate stayed green. It now counts for its own finding, and the statements accept only as many findings as they name places in `_nox_locations`, or one if they name none. **After the update, hidden findings can show up and a gate can fail.** Please review each on its own. nox names the statements whose finding is gone, and the findings no statement accepts. What nox says about a VEX document never fails `ci-gate`; the findings that stay visible do.
- **`nox baseline diff` counts findings that share a fingerprint one by one**, as `baseline add` and a scan do. The MCP tools do too: `get_finding_by_fingerprint` shows an open finding before an accepted one and says how many there are, and `baseline_add` and `baseline_add_many` take one that is still open.
- **A VEX statement counts only for its product** ([#1478](https://github.com/Nox-HQ/nox/issues/1478)). `products` and `subcomponents` were ignored, so a statement about one image hid the same advisory in every other one. nox now recognises the project, its images and packages, and names a statement it doesn't apply, and why. `affected` counts too: if it is newer or narrower than the statement that hides a finding, the finding stays visible. A `fixed` statement may name a newer version than nox sees, as when an image updates a package of its base; nox takes that from the statement and says so ("fixed in 1.38.0-r13, scan sees 1.38.0-r9").
- **One HTTP 503 of the plugin registry no longer ends `nox plugin install`** ([#1453](https://github.com/Nox-HQ/nox/issues/1453)). The index, the archive and the signature are asked for up to three times after 429, 502, 503, 504, a timeout or a dropped connection, with a growing pause or the one `Retry-After` names. After a minute no further attempt starts. Other answers, such as 404, and a wrong checksum or signature are final, as before.
- **A value checked against a fixed list is no longer followed by the taint rules** ([#1454](https://github.com/Nox-HQ/nox/issues/1454)). After `if kind not in {"photo", "invoice"}: raise …`, the value is one of the program's own literals. Read in Python, JavaScript/TypeScript, Java, Kotlin, C#, Go, PHP and Ruby, inline or as a named list, and only up to the end of the block the check stands in. A list that can hold anything else, a check that doesn't leave, and a part or a changed copy of the value are reported as before.
- **A host check that doesn't always run no longer silences TAINT-006** ([#1471](https://github.com/Nox-HQ/nox/issues/1471)). In JavaScript and Python, `if (strict) { if (u.hostname !== …) return; }` counted for the whole function, and so did a check in a comment.
- **Three rules no longer crash on certain files** ([#1515](https://github.com/Nox-HQ/nox/issues/1515)). SSRF-001 crashed in 1.75.0 when a request such as `fetch(u)` stands at the beginning of a line, after a check of `u`. ERRLEAK-001 (Java) and CRYPTO-004 crashed when a bracket is never closed. **In 1.74.0 and older, such a file ended the whole scan, without a report.** In 1.75.0 only the findings of that rule in that file were missing; nox named the file and exited with 2.
- **A query with parameters is no longer reported when its fixed SQL text is in a variable** ([#1503](https://github.com/Nox-HQ/nox/issues/1503)). `text := "… WHERE color = $1"` followed by `db.Query(text, color)` was an injection to TAINT-001 in Go and JavaScript. Only the argument that holds the SQL text counts now: the first, or with pgx, clickhouse-go and `QueryContext` the one after the context. Where nox can't tell, it judges the first two. A text that holds the user's value is reported as before.
- **SEC-161 no longer reports a name set to a path** ([#1456](https://github.com/Nox-HQ/nox/issues/1456), [#1473](https://github.com/Nox-HQ/nox/issues/1473)), as in `"COSIGN_KEY=$dir/dry-run.key"` and `"COSIGN_KEY=/keys/cosign.pub"`. A path that holds a run of 16 or more letters and digits is still judged by its entropy.
- **SEC-351 no longer reports a field read from a variable named `s`** ([#1430](https://github.com/Nox-HQ/nox/issues/1430)). In program code, a Vault token counts in strings and comments; in shell scripts and configuration files, everywhere.
- **SEC-183 names the `curl` that sends the token** ([#1475](https://github.com/Nox-HQ/nox/issues/1475)), not one up to five lines before it. A baseline entry for the wrong line has to be written again.
- **APPCFG-007 no longer reports an empty default in a Compose file** ([#1522](https://github.com/Nox-HQ/nox/issues/1522)), as in `${TOKEN:-}`, nor one that is another variable. `${TOKEN-literal}` and a literal inside, `${TOKEN:-${OTHER:-literal}}`, are reported now.
- **AI-006 and AI-007 judge what a log call holds, not the words in its text** ([#1487](https://github.com/Nox-HQ/nox/issues/1487), [#1488](https://github.com/Nox-HQ/nox/issues/1488), [#1520](https://github.com/Nox-HQ/nox/issues/1520)). A hint that names `OPENAI_API_KEY`, a count of prompts, a `Sprintf`, and a text written into a `strings.Builder` or `bytes.Buffer` are no longer reported. A value read by its name, as in `log.info(data["prompt"])`, was missed by AI-006 and is reported now.
- **AI-007, AI-013, AI-038, AI-045 and AI-049 no longer report sentences in documents** ([#1469](https://github.com/Nox-HQ/nox/issues/1469)), nor the code blocks in them. AI-045 and AI-049 still count in files that instruct an agent, such as `CLAUDE.md`.
- **A Dockerfile that sets the lowest version of an Alpine package is checked at that version** ([#1477](https://github.com/Nox-HQ/nox/issues/1477)). `apk add 'busybox>=1.38.0-r13'` was ignored, and the base image's version was reported. A package built from the same source that may stay behind, such as `ssl_client`, still counts; `apk upgrade` in the same `RUN` moves it too. nox names what stays behind.
- **IAC-125 no longer takes the `CMD` of a `HEALTHCHECK` on its next line for the image's own** ([#1489](https://github.com/Nox-HQ/nox/issues/1489)). The same holds for every rule that looks for an instruction.
- **IAC-354 looks at `GIT_STRATEGY` under `variables:`** ([#1510](https://github.com/Nox-HQ/nox/issues/1510)), not at the words in a script. The key in quotes is read now.
- **IAC-502 and IAC-503 no longer report the host or the port of a credential** ([#1474](https://github.com/Nox-HQ/nox/issues/1474)), as in `REGISTRY_CREDENTIAL_HOST`.
- **A user's value placed in a text is followed in Kotlin and C#** ([#1455](https://github.com/Nox-HQ/nox/issues/1455)). `"… where a = '$to'"` and `$"… where a = '{to}'"` hid the value from the taint rules; joined with `+` it was reported. This holds for SQL, commands, paths and addresses, and for raw and verbatim texts.
- **A value used both cleaned and raw counts as raw** ([#1524](https://github.com/Nox-HQ/nox/issues/1524)). `echo htmlspecialchars($p) . $p` and `q = quote(p) + p` were not reported, as one cleaning call counted for the whole statement. Each place a value stands in is now judged by itself.
- **A value made a number by its own method is clean where it stands** ([#1512](https://github.com/Nox-HQ/nox/issues/1512)). `"… id = " + id.toInt()` was an injection in Kotlin, as were `toInteger()` in Groovy and `to_i` in Ruby.
- **Go: a value from the query is followed when it is written straight into the call** ([#1459](https://github.com/Nox-HQ/nox/issues/1459), [#1504](https://github.com/Nox-HQ/nox/issues/1504)). `http.Get(r.URL.Query().Get("u"))` was missed, for every taint rule and for calls of helpers; with a variable in between it was found. Requests of an `http.Client` and `http.PostForm` count for TAINT-006 now.
- **Rust: `Path::new` is no value from a web request** ([#1466](https://github.com/Nox-HQ/nox/issues/1466)). A program run from a path of the file system was reported as command injection. Request types written with their full name, such as `axum::extract::Path`, are recognised now.
- **Shell: a host check that doesn't always stop the script no longer silences TAINT-006** ([#1511](https://github.com/Nox-HQ/nox/issues/1511)). A `case` over the address counts only to the end of the block it stands in, and only if its default arm always exits. An `exit` under a condition, in a text or in a comment counted before.
- **Shell: `exec "$dir/tool" "$@"` is no longer a command injection** ([#1457](https://github.com/Nox-HQ/nox/issues/1457)). A quoted argument of a program the script names stays one word. Unquoted arguments, an argument used as the program, and those of `bash -c`, `env`, `ssh` and the like are reported as before.
- **The Homebrew instructions name nox in full**: `brew install --cask felixgeelhaar/tap/nox`. Homebrew now refuses a short name from a tap it doesn't trust yet, and `brew install nox`, as the editor guides had it, installs another program of that name.

## [1.75.0] - 2026-12-26

### Security

- `ai.inventory.json` and the threat model no longer repeat credentials that stand in an MCP server's launch arguments or address. Only the parts recognised as harmless are shown: names of options, the package or image, paths, hosts, references to variables. The rest is `<hidden>`. If a scanned MCP configuration holds such a credential, replace it and delete old reports
- What nox prints about a scanned project stays text in a CI log. A file name with a line break could start a new line there, which GitHub's runner may take for a command
- A scan no longer fetches or starts another Go release because the scanned `go.mod` or `go.work` asks for one. If the installed Go is too old, the finding says so (`toolchain_too_old`)

### Added

- `nox scan --sarif-gating-only` writes only the findings that fail the scan to `results.sarif`, and all of them to `results.full.sarif` ([#1401](https://github.com/Nox-HQ/nox/issues/1401)).
- `ai.inventory.json` says what a `.mcp.json` declares about each server's tools ([#1354](https://github.com/Nox-HQ/nox/issues/1354)). The new field `tool_grant_evidence` tells apart a grant of named tools, a grant of all tools, a restriction nox could not work out, and an entry or a file it could not read, each with its line. The tool permission matrix showed `*`, or nothing, for most of these. It is unchanged, as are all findings. The evidence is about the file only: whether a server keeps to it is not checked. See [the documentation](docs/usage.md#what-a-mcpjson-declares-about-tools).

### Changed

- **Changed default:** on a pull request, the GitHub action's `results.sarif` holds only the findings that fail the scan ([#1401](https://github.com/Nox-HQ/nox/issues/1401)). Set `sarif-findings: all` to upload everything, as before. GitHub opens a review thread for every finding a pull request uploads, so a repository that requires resolved conversations refused merges over findings nox itself let pass. The rest are counted in the job summary and kept in `results.full.sarif` (output `sarif-full-file`). Runs on a branch are unchanged. `sarif-findings: gating` limits every run.
- SSRF-001 is reported at the line where the call's URL stands ([#1425](https://github.com/Nox-HQ/nox/issues/1425)). A `fetch(…)` or `urlopen(…)` at the very start of a line was reported one line too high, so a `nox:ignore` on its own line or above it had no effect; now it works, and one that was moved up to the wrong line has to go back. Baselines stay valid, except those with the old fingerprint version 1, which contains the line.

### Fixed

- SQLI-001 (SQL text built from a value) no longer reports Go code whose SQL is put together from constants only, such as ``const cols = `SELECT id FROM t` `` and ``cols + ` WHERE id = ?` ``, also with the constant in another file of the package ([#1467](https://github.com/Nox-HQ/nox/issues/1467))
- The taint rules no longer lose a value passed to another function when an unrelated call stands beside it: `run(name)` with `q = tool() + " " + name` in `run`, or `name ? name : saved.get()`. In every language with functions the engine follows; only `"ls " + name` was found before ([#1445](https://github.com/Nox-HQ/nox/issues/1445))
- When an expression joins several values from outside, all of them count. Before, only the first by name was looked at, so a cleaned value could hide a raw one beside it: `quoted + raw` ([#1445](https://github.com/Nox-HQ/nox/issues/1445))
- `send_file(data, download_name=name)` in Flask is no longer reported as a path traversal: the name offered for the download, its type and how it is shown don't choose the file. The path itself still counts, by position or by name ([#1408](https://github.com/Nox-HQ/nox/issues/1408))
- The taint rules judge a function of your own the same whether its result is kept in a variable first or passed on directly: `open(confined(path))` with a real check in `confined` is no longer reported. And such a function counts as a check only if every path through it returns a checked value: one that also returns the raw value, or returns before its check, was trusted before, which hid weaknesses ([#1408](https://github.com/Nox-HQ/nox/issues/1408)).
- SSRF-001 (request to a URL a user controls) finds four more shapes in Java and Kotlin ([#1415](https://github.com/Nox-HQ/nox/issues/1415)): the URL of a record that is only called config (`WebhookConfig config`), OkHttp's `new Request.Builder().url(…)`, an address with a default for null, and, in every language it covers, names such as `assetUrl`, `photo_url` or `documentUrl`. It no longer reports a URL that only goes into a redirect, one of which only a part such as `getPath()` is read, and a local that is set once, to a literal host: `asset_url = f"{root}/{name}.zip"` with a literal `root`.
- SSRF-001 (request to a URL a user controls) reports an annotated parameter in Kotlin (`@RequestParam url: String`), as it does in Java. A check that stands behind a set, an object or a lambda in the same condition now counts: `if scheme not in {'https'} or is_private(url)`. A configured default for a missing address (`feedUrl == null ? config.getBaseUrl() : feedUrl`) no longer hides the user's ([#1425](https://github.com/Nox-HQ/nox/issues/1425)).
- SSRF-001 no longer trusts a check by its name alone when its body is in the same file: a `validateUrl` that looks only at the scheme, the length or whether there is a host lets internal addresses pass, so the request is reported and the finding says why. If nox can't read everything the function does, the name counts as before ([#1417](https://github.com/Nox-HQ/nox/issues/1417)).
- The taint rules no longer report a value declared as a number, a date or a UUID in Java, Kotlin, C# and Go ([#1413](https://github.com/Nox-HQ/nox/issues/1413)). `@RequestParam Long id` in a log line or a URL holds no text that could inject anything. When unsafe text stands beside such a value, the finding now names the text. The number has to be written out itself: `names[id]`, `find(id)` and `(char) id` lead to other text and are followed as before, and so are `Object`, `var` and types nox does not know. In a request, a number that may be the port or part of the host is still reported.
- One file that crashes a check no longer costs the whole report ([#1435](https://github.com/Nox-HQ/nox/issues/1435)). A check is a group of rules, such as all of those for authorization. `nox scan` leaves that file out for that check and reports the rest. It names both on stderr, in `findings.json`, SARIF and HTML, and always exits 2. The GitHub action treats it as a stopped scan: `findings-count` and the file outputs are empty. Every other command, and the MCP server, refuses such a scan or report, or says what is missing: `nox badge` would otherwise turn green, and `nox baseline update` would drop entries.
- Source files that are not valid UTF-8 no longer crash a scan ([#1435](https://github.com/Nox-HQ/nox/issues/1435)). nox 1.74.0 and earlier ended with exit code 2 and no report, for example on a TSX file with `dangerouslySetInnerHTML` and a Latin-1 character in a name.
- After a scan that stopped with an error, the GitHub action no longer sets `findings-count` to `0`, or counts, posts and hands on the reports of an earlier run ([#1432](https://github.com/Nox-HQ/nox/issues/1432)). `findings-count` is then empty, and the reports the scan is asked to write are removed from the output directory before it starts.
- A source file that is not valid UTF-8 no longer stops the whole scan when CMDI-001 (command injection) follows a name or key with such a byte in it, as in Latin-1 files.
- CMDI-001 (command injection) no longer reads the whole file again for every JavaScript call, and four other rules no longer do so for every finding: disabled TLS checks in Python, client-supplied identity in Ruby, loop limits from a request, and logged prompts ([#1407](https://github.com/Nox-HQ/nox/issues/1407)). Findings are the same, except that DOS-001 now reads JavaScript names with a `$` correctly.
- Files full of findings no longer take time with the square of their size to count the lines of those findings, in any analyzer ([#1421](https://github.com/Nox-HQ/nox/issues/1421)). Findings are the same.
- Files full of imports, and Dockerfiles or manifests full of findings, no longer take time with the square of their size ([#1421](https://github.com/Nox-HQ/nox/issues/1421)). Findings are the same.
- Files full of password hashes or `Math.random` draws no longer take time with the square of their size in CRYPTO-002 and CRYPTO-003 ([#1421](https://github.com/Nox-HQ/nox/issues/1421)). Findings are the same.
- SSRF-001 (request to a URL a user controls) no longer takes any exit between a check and the request for the check's own ([#1379](https://github.com/Nox-HQ/nox/issues/1379)). A check that only logs, or leaves only under a further condition, silenced the rule when a later, unrelated `return` stood before the request. A request inside a checked branch, below other statements or in the `else`, is no longer reported. `req.headers['host']` and `req.headers['x-forwarded-host']` in Express now count as the user's host.
- CMDI-001 (command injection) no longer reports `spawn(program, args, { shell: false })` ([#1364](https://github.com/Nox-HQ/nox/issues/1364)). The option that turns the shell off was read as turning it on, in the form the remediation recommends. `null`, `undefined` and an empty text count as off too. A variable, any other expression, or a spread after the option is still reported. New are a shell named as text (`shell: '/bin/bash'`), the short form `{ shell }` and a quoted key, which were missed. Only the options' own entries count, not a `shell` further in, such as in `env`.
- CMDI-001 (command injection) no longer misses commands built from raw values because something nearby looked like a conversion ([#1363](https://github.com/Nox-HQ/nox/issues/1363)). nox 1.74.0 and earlier stay silent on `cmd := fmt.Sprintf("soffice %s", name)` run through `sh -c`, as "int" in `Sprintf` was read as a conversion to a number; the same goes for a comment that says `print`. A conversion also counted when it stood in another function, when the variable was set to a raw value afterwards, or when it covered only one of several values. A value now counts as safe only if its nearest binding above, in the same function and at the same depth or further out, consists of conversions and constants, and everything since plainly only reads it. In Ruby, and in PHP files with `if: ... endif;`, only a conversion in the command itself counts: after `n = x.to_i`, `system("kill #{n}")` is reported now, while `system("kill #{x.to_i}")` is not ([#1422](https://github.com/Nox-HQ/nox/issues/1422)). On RealVuln dev this adds two findings, both real command injections, and loses none.
- SLOP-001 (undeclared package) no longer reports a Python import of a module that stands beside the importing file ([#1357](https://github.com/Nox-HQ/nox/issues/1357)). `import gatelib` in `ci/tools/run.py` is local when `ci/tools/gatelib.py` or `ci/tools/gatelib/__init__.py` exists, as Python searches the directory of the script it runs first. nox knew only the modules at the top of the repository. In a package (a folder with an `__init__.py`) this holds only for a file that is run directly (`if __name__ == "__main__"`), as Python looks elsewhere when the file is imported. A file that imports its own name, like `contrib/socks.py` with `import socks`, still means the package and is reported.
- CRYPTO-005 (padding oracle) leaves CWE-649 out only when the integrity check always runs before the decryption ([#1403](https://github.com/Nox-HQ/nox/issues/1403)). A check after the decryption in the same `try` no longer counts, as a padding error skips it, nor does one in a condition's branch, such as `if tag: check_mac(ct, tag)`. A `try` that checks, decrypts and catches on one line is now read as checked. Which code is reported does not change, and all 68 findings on RealVuln dev keep both CWEs.
- The GitHub action's job summary said "No findings detected" whenever the check passed, also when findings below the threshold were reported. It now counts them.
- The GitHub action no longer stops with `extra_args[@]: unbound variable` on macOS runners when none of its optional inputs is set.

## [1.74.0] - 2026-12-23

### Added

- APPCFG-015 reports a cookie that states its holder's role or user id, or an organisation together with either, without a signature (CWE-565). The browser holds the cookie, so the user can change what it says, and Base64 or JSON does not prevent that. It covers JavaScript/TypeScript, Python, Java, Kotlin, Scala, Go, C#, PHP, Ruby, Rust, Swift and Set-Cookie values written out as strings, and follows the value through the function's locals and plain encoders. It does not report a signed or encrypted value, including one encoded by a signer object such as itsdangerous' or by an object the file does not place, nor an opaque reference, an organisation on its own, or a user name remembered for the sign-in form. It reads at most 200 cookie writes in one file.

  On RealVuln dev it reports 22 cookies in 18 repositories, 13 of them labelled weaknesses out of 22. Dev F3 goes from 47.7 to 48.0: Java from 36.9 to 37.4 and Python from 61.5 to 61.6, with TypeScript unchanged at 52.0. The 9 unlabelled findings were read: each cookie names a user in a form the client can rewrite.

- CSVINJ-001 reports a CSV export that writes stored text (names, titles, notes, e-mail addresses) without neutralising a leading `=`, `+`, `-` or `@`, so a spreadsheet runs the cell as a formula when someone opens the file (CWE-1236). It reads the CSV libraries and hand-built rows of Python, JavaScript, TypeScript, Java, Kotlin, Go, C#, PHP, Ruby and Rust, and reports each file once: at the export, or at a shared helper when only other files call it. An export of numbers, dates and statuses is not reported, nor is one that calls a neutralising function of the scan in the same language, writes through `defusedcsv`, or sets the library's own option (csv-stringify `escape_formulas`, Papa Parse `escapeFormulae`, CsvHelper `InjectionOptions`). pandas `to_csv` is not read.

  On RealVuln dev it reports 85 files, 21 of them labelled weaknesses out of 22, and neither of the two Python projects that neutralise their cells. RealVuln labels this weakness only in Python; the TypeScript and Java exports it reports have the same flaw. Dev F3 goes from 47.4 to 47.7: Python from 60.1 to 61.5, TypeScript from 52.1 to 52.0, Java unchanged at 36.9.

- AUTHN-008 reports session fixation in a sign-in (CWE-384): a function that writes the user, or Spring's security context, into the session the request arrived with and does not give that session a new id. It covers sign-ins through a password reset, an invitation, a remember-me cookie or a partner hand-off, which a framework's own login protection does not see. It reads servlet, Spring, WebFlux and Micronaut sessions in Java and Kotlin; `req.session` in JavaScript and TypeScript; Django, aiohttp-session and Flask-Session in Python; `$_SESSION` and Laravel in PHP; ASP.NET sessions in C#; and scs and Fiber in Go. A renewal in the function, or in its caller in the same file, clears it. An e-mail address or a token in the session counts only with evidence of a sign-in beyond a function name such as `resetPassword` or `register`. Sessions kept whole in a signed cookie have no id to fix and are not reported, which is why Rails is not read.

  On RealVuln dev it reports 39 findings in 23 repositories, 26 of them labelled weaknesses. Dev F3 goes from 47.0 to 47.4, Java from 35.9 to 36.9, Python from 60.0 to 60.1 and TypeScript from 52.0 to 52.1. The 13 unlabelled findings were read: each is a sign-in that does not renew the session.

- APPCFG-009 also reports a Django settings module whose MIDDLEWARE keeps sessions but not `XFrameOptionsMiddleware`, commented out or never listed. Django sends X-Frame-Options only from that middleware, so every page can then be framed. A module that sets a frame-ancestors policy (django-csp's `CSP_FRAME_ANCESTORS`, or the directive in its policy dict), or lists a middleware of its own named for frames or security headers, is not reported. Neither is an API whose MIDDLEWARE has no sessions, nor a local or test settings module. On RealVuln dev it adds 1 finding, a labelled weakness; the other 22 Django settings modules keep the middleware. Python F3 goes from 60.5 to 60.6.
- ARCHIVE-001 and ARCHIVE-002 report archive extraction that can write outside its destination ([#1386](https://github.com/Nox-HQ/nox/issues/1386)). nox did not report its own archive-extraction flaw fixed in 1.73.0 (GHSA-mcvj-wrv7-m2m6): no rule read archive entries, and the path-traversal rules follow request data, not an entry's name. ARCHIVE-001 (CWE-22) reports a file, directory or link created at a path built from an entry's name with no check that the path stays inside the destination. ARCHIVE-002 (CWE-59) reports extraction that checks entry paths as text while also creating links from the archive, since a textual check does not describe what the file system resolves the path to. Go is read through the syntax tree, including checks and writes in helper functions and methods in the same file; a function handed its entry by a caller in the same file is judged with that caller, and a check made after `filepath.EvalSymlinks` counts as one on the resolved path. A path returned by a call nox cannot read from the file (a helper in another file or package, given the destination and the name) is not reported as unchecked, so a helper elsewhere that joins without checking goes unreported. Python, Java, Kotlin, JavaScript/TypeScript, C#, PHP and Ruby are read lexically, each within the block that declares the entry. Python's `tarfile` `extract`/`extractall` without a `filter` (or with `fully_trusted`) is ARCHIVE-001; `zipfile`'s `extractall` is not reported, since it drops absolute and `..` components itself. Extraction through an `*os.Root`, a base name, `securejoin`, or a check on the canonical or real path is not reported, and ARCHIVE-001 yields where a taint flow already reports the same write as CWE-22. nox 1.72.1's source reports one ARCHIVE-002 finding (`registry/oci/extract.go`); 1.73.0's reports none. On RealVuln dev it adds one finding, an unlabelled Zip Slip in lamp-cloud's `ZipUtils.unZipFiles`, and the score does not change.

### Fixed

- CRYPTO-005 (padding oracle) reports CWE-649 next to CWE-203, in every language. CWE-203 is the visible difference between failures; CWE-649 is the flaw under it, ciphertext that is decrypted without checking that it was not altered. A function that verifies a MAC or signature before the clause (`timingSafeEqual`, `compare_digest`, `hash_equals`, `hmac.Equal`, `MessageDigest.isEqual`, `FixedTimeEquals`, `secure_compare` and the like, or a call named for the check, such as `verifyHmac`) is reported with CWE-203 alone. Which code is reported does not change. On RealVuln dev all 68 findings carry both, and dev F3 goes from 48.0 to 48.1: Java from 37.4 to 37.8, Python from 61.6 to 61.5 and TypeScript from 52.0 to 51.9, where the labels name only CWE-203.
- CRYPTO-005 (padding oracle) in Java, Kotlin and Scala:
  - It also reports a framework handler that answers `BadPaddingException` on its own (Spring `@ExceptionHandler`, Micronaut `@Error`, a JAX-RS `ExceptionMapper`), a catch clause that follows its `try` on one line, a clause whose answer comes after other statements, a clause that sets a message for the page, and a Scala `case` clause.
  - It no longer reports a clause or handler that gives the same answer as one for other decryption failures, one that passes the caught exception on after logging it, `NoSuchPaddingException` (an unknown cipher name), or a clause in a file that decrypts only with AES-GCM or ChaCha20: there `BadPaddingException` is a failed authentication tag, not a padding failure.
  - A condition on the error text that throws a different error (`if (err.message.includes('bad decrypt')) throw paddingError`, `raise PaddingFailed`) is now reported: it was taken for a rethrow. Rethrowing the caught error is still not reported, and that now includes PHP's `throw $e`, C#'s `throw;` and `raise e from None`.
  - On RealVuln dev it adds 14 findings, each read and each a padding oracle, and all 23 oracles labelled in Java are now reported (12 before). The score does not change: those labels use CWE-649 and the rule reports CWE-203.
- JavaScript and TypeScript: nox reads regular expressions where the language does. A regex or a comment inside a template literal's `${ }` was not recognised, so the quote in ``${s.replace(/"/g, '""')}`` opened a string that could hide the code after it from every rule. The same happened to a regex after `return`, `case` or `typeof`, and the slash of a self-closing or closing JSX tag was read as the start of a regex. Of 6,916 JavaScript and TypeScript files in RealVuln dev, 913 are read differently; with strings and comments removed, brackets now balance in all of those, up from 566. On RealVuln dev it adds 24 findings and removes none: errors returned to the client, redirects taken from a request header, and routes without an authorization check that nox could not see. One is a labelled weakness; dev F3 stays at 47.4.
- The release's `update-major-tag` job checks `NOX_TAG_TOKEN` before using it ([#1385](https://github.com/Nox-HQ/nox/issues/1385)). From v1.71.0 to v1.73.0 the job failed at checkout with git's "could not read Username" because GitHub rejected the token, and the floating `v1` tag had to be moved by hand. A missing or rejected token now fails the job with an error that names the secret, the access it needs (Contents and Workflows, read and write) and the manual command. The release, its signatures and its image were never affected.
- APPCFG-009 follow-ups from the #1381 review ([#1387](https://github.com/Nox-HQ/nox/issues/1387)):
  - A header read with an empty default is no longer reported as a header set to empty. A call whose name is a read (`get…`, `fetch…`, `dig`, `pop`, `find…`, `has…`, `is…`, `assert…`, `expect…` and the like) is skipped, and every other call naming the header counts as a write, so `TryAdd`, `putIfAbsent`, `new StaticHeadersWriter(...)` and a project's own helper are still reported. `resp.headers.get("Content-Security-Policy", "")`, `getOrDefault("X-Frame-Options", "")` and Ruby's `fetch(...)` are not reported. A header named after a handle, as in h3's `setResponseHeader(event, 'Content-Security-Policy', '')`, is now read too, and `headers.pop('X-Frame-Options', None)` is reported as a removal.
  - PHP `header('Content-Security-Policy: ' . $config['csp'])` and `header('X-Frame-Options: ' . $mode)` are no longer reported: the string has to end where the call closes or takes its replace flag.
  - An empty value followed by a trailing comment (`r["Content-Security-Policy"] = ""  # allow embedding`) is reported. An empty string continued on the next line (`""` then `+ policy`, `. $policy` or `|| mode`) is not.
  - PHP `header("Content-Security-Policy: default-src 'self'; frame-ancestors *")` is reported: a single-quoted source inside a double-quoted policy no longer ends the match.
  - `frame-ancestors *` counts only when `*` is a whole source, followed by a space, `;` or the closing quote. `frame-ancestors *.example.com` restricts framing to subdomains and is no longer reported, in PHP `header(...)` and in the setter-call form.
  - Ruby `response.headers.delete "X-Frame-Options"`, without parentheses, is reported.

  On RealVuln dev APPCFG-009 reports the same 76 lines before and after, so the score does not change.

## [1.73.0] - 2026-12-21

### Security

- Plugin sources, trust and sandbox settings are the operator's, not the scanned project's. A project's `.nox.yaml` may still list the plugins it needs (`plugins.required`), but:
  - `plugins.registries` is not used by `nox scan`. `nox install` uses it only with `--project-registries`, for that install. Project registries are never written into nox's state.
  - `plugins.trust_policy` is not applied. Choose the policy with the trust flags of `nox plugin install`, or with the new `NOX_PLUGIN_TRUST_POLICY` environment variable; the fallback stays `default`.
  - `plugin_policy` from a workspace's `.nox.yaml` (for `nox scan`, `nox serve --plugins` and `nox plugin call`) widens nothing unless `NOX_TRUST_PROJECT_PLUGIN_POLICY=1` is set. `ignore_track_profiles`, which narrows, still applies. The variable trusts the `plugin_policy` of every workspace nox reads in that environment, including any repository `nox serve` is pointed at, so set it only where every such workspace is your own.
  - The default trust policy is met by a keyless signature from the release workflow of the plugin's own `nox-hq` repository (`nox/<name>` is published by `nox-hq/nox-plugin-<name>`), which nox now pins, or by a signature from a key in the operator's keyring. A key supplied by the registry index next to its signature no longer raises an artifact's trust.
  - The keyring is now read: `$NOX_HOME/trust/keyring.json` (`~/.nox/trust/keyring.json` by default). A key there makes a signed plugin verified, which `enterprise` requires; a keyring that cannot be read refuses plugin installs and updates.
  - The trust policy is enforced before a plugin artifact is unpacked or made executable.

  nox says on stderr when it does not apply one of these settings. To keep a private registry, add it with `nox registry add`; to trust a third-party signer, add its key to the keyring; to install unsigned plugins, pass `--allow-unverified` or set `NOX_PLUGIN_TRUST_POLICY=permissive`.

### Added

- DOS-002 reports a database read that loads every row of a table, or every row a query matches, with no row limit, in a file that declares request handlers (CWE-400). It reads `findAll()`, `getResultList()` and a service's `list()` in Java and Kotlin; `findMany()`, a no-argument `find()` and `findAll()` in JavaScript and TypeScript; `.query.all()`, `db.query(Model).all()` and a consumed `objects.all()` in Python; `Find(&rows)` in Go; `ToListAsync()` on a DbSet in C#; `::all()` in PHP; `@x = Model.all` in Ruby; and Diesel `load` in Rust. A limit, take, page or slice in the statement, or `LIMIT` in the query, is not reported. Neither is a lazy query kept in a local name or returned to the framework (a DRF `get_queryset`), a Rails relation kept in an instance variable that the action goes on to chain (`@users = @users.page(…)`), a Django `Paginator`, a JPA query paged by an earlier `setFirstResult` or `setMaxResults` on the same local, a Laravel facade (`Request::all()`, `Session::get()`; a name imported from a `Models` namespace, such as `use App\Models\Event`, is the model), nor a JavaScript call on the application's own service. Only the read's own statement counts: a `page` or `limit` elsewhere in the handler does not clear it, in languages that end a statement at a line break too. A chain read across lines, blank or comment lines included, is one statement.

  On RealVuln dev it reports 177 findings, 18 of them labelled weaknesses. Dev F3 goes from 47.0 to 47.2, and Java from 37.5 to 38.0; Python and TypeScript are unchanged. Most of the unlabelled findings are the same shape: a handler loading a whole table to list it, export it or filter it in memory. Some load reference tables that stay small, such as categories or departments.

- AUTHZ-003 reports a Spring or JAX-RS handler, in Java or Kotlin, that is missing the authorization check its siblings carry (CWE-862). It fires when most handlers in a controller carry an authorization annotation (`@PreAuthorize`, `@Secured`, `@RolesAllowed`, `@RequiresPermissions`, `@SaCheckPermission`) and the handler carries none while it calls a data method on a service or repository the controller holds. The usual case is an unguarded `queryById` or `list` beside guarded add, edit and remove handlers.

  The rule stays quiet for a handler whose route is public, a sign-in flow or the caller's own record, a handler that reads or checks the caller, one that only fills a view or forwards to another tier's API, and every handler of a controller that is annotated as a whole. It does not read URL rules in a security configuration, so a route restricted there is a false positive.

  On RealVuln dev it adds 34 findings: 9 true positives and 25 unlabelled. I read all 25: about 18 are reads or writes of admin records any signed-in user can make, and about 5 are reference data such as dictionaries that the UI reads for everyone. Java F3 goes from 33.1 to 33.5, and overall F3 from 45.3 to 45.5.

- AUTHZ-003 now covers Express, Fastify, NestJS, Flask, FastAPI, Django, Laravel, Go, Rust (Actix) and ASP.NET. In a file where most routes carry a role or permission guard, it reports a route that changes data (POST, PUT, PATCH or DELETE) without one. Reads are not reported in these frameworks. On RealVuln dev an unguarded read beside guarded writes was by design 25 times out of 25: these applications guard the writes and let every signed-in user read. Routes that are declared public, are sign-in flows, use the caller's id, or check access themselves are exempt, as in the Java reader. On RealVuln dev it reports 9 routes and matches no labelled weakness, so the score does not change. Of the 9, about 6 are writes any signed-in user can make to another user's or the building's records.
- The NestJS route reader records a role, permission or policy decorator (`@Roles`, `@Permissions`, `@CheckPolicies`) as the route's authorization. The ASP.NET reader does the same for `[Authorize(Roles = …)]`, `[Authorize(Policy = …)]` and `[Authorize("Policy")]`, which it had recorded only as authentication.

- APPCFG-009 (framing protection switched off, CWE-1021) now reports a Content-Security-Policy or X-Frame-Options header set to the empty string, which replaces the policy middleware set with nothing (`response["Content-Security-Policy"] = ""`, `res.setHeader('Content-Security-Policy', '')`), and reads Go, C#, PHP and Ruby as well as Java, Kotlin, JavaScript and Python: `w.Header().Set("X-Frame-Options", "ALLOWALL")`, `Header().Del("X-Frame-Options")`, `Response.Headers.Remove("X-Frame-Options")`, PHP `header('X-Frame-Options: ALLOWALL')`, `header('Content-Security-Policy: ')` and `header_remove('X-Frame-Options')`, and Rails' `default_headers.delete('X-Frame-Options')`. A header compared with the empty string, or an empty string a value is built on, is not reported.

  On RealVuln dev it adds 26 findings, all of them labelled weaknesses, and no unlabelled ones. Dev F3 goes from 47.2 to 47.7, and Python from 58.6 to 60.5; Java and TypeScript are unchanged.

### Fixed

- CMDI-001 no longer rates a FastAPI dependency as request data. A route parameter whose default is `Depends(...)` or `Security(...)`, also inside `Annotated[...]` (`def build(settings: Settings = Depends(get_settings))`, then `subprocess.run(settings.build_cmd, shell=True)`), is built by the server, so a command read from it stays medium. Request parameters beside it stay high.
- SSRF-001: a check that doesn't exit no longer clears the finding ([#1373](https://github.com/Nox-HQ/nox/issues/1373)). An `if` check counts only when the request is inside the branch it allows, or its failing branch leaves (`return`, `raise`, `throw`, `abort`, `redirect`, `exit`, `continue`, `break`) before the request. `if not validate_url(url): log.warning(...)` followed by `requests.get(url)` is reported. The host after a literal scheme, or leading an f-string or a template, is now judged like a whole URL, through locals and destructuring (`new URL("http://" + h + "/")`, `` fetch(`http://${host}/x`) ``). The `Host` and `X-Forwarded-Host` headers count as the user's host.
- AUTHN (Go): which values reach the serve is worked out for more shapes ([#1374](https://github.com/Nox-HQ/nox/issues/1374)). A switch with a default (or a select) wraps when every case wraps or exits; a nested if/else that wraps on every path is credited; a `handler := mux` shadow inside a branch no longer voids an outer wrap; `handler = logging(handler)` keeps the wrap. Still credited by mistake before, now reported: a shadowed wrap in both branches while the outer, bare handler is served, `ListenAndServe(mux)` on one path and `ListenAndServe(requireAuth(mux))` on another, and `r.Use(auth)` inside `if cfg.Auth {}` for chi, gin, echo and gorilla/mux. A Use counts for a route, a group made from the router, or a helper the router is passed to, only when every path there ran one.
- The Go route reader no longer credits an authentication wrapper that the program applies only on one branch ([#1328](https://github.com/Nox-HQ/nox/issues/1328)). After `var handler http.Handler = mux; if cfg.Auth { handler = requireAuth(mux) }`, serving `handler` serves the bare mux when the flag is off, but its routes lost their "no authentication" lead. The reader now works out which assignments can reach the serve: one in a block around the serve always ran; an if/else-if chain that ends in a plain `else` counts as covered only when every branch wraps; an `if` with no `else`, a loop, a `switch` case or a closure leaves the earlier value possible too. A wrapper is credited only when every value that can reach the serve carries one. A branch whose last statement, at its own level, exits (`return`, `log.Fatal`, `os.Exit`, `panic`) never reaches the serve; an exit nested in an `if`, a loop, a switch case, a deferred closure or a goroutine does not count, so `if cfg.Auth { handler = requireAuth(mux) } else { log.Fatal(...) }` is credited. The same holds for `srv.Handler = requireAuth(mux)` set inside a branch.
- CMDI-001 keeps two more request-bound commands at high ([#1371](https://github.com/Nox-HQ/nox/issues/1371)): a field of a request-bound value (`@RequestBody Job job`, then `exec(job.command)` or `job.getCommand()`; a FastAPI body-model field), and a route parameter re-bound to a local (`c = cmd`) before the call.
- Two Dockerfile writes that replace nothing no longer make every later pin untrusted ([#1362](https://github.com/Nox-HQ/nox/issues/1362)). `RUN ln -s /usr/bin/env /bin/env` links a path to its own merged-`/usr` alias: it is legitimate on images without a merged `/usr`, and the link-following added for #1352 read it as a cycle. `COPY docker-entrypoint.sh /usr/local/bin/`, as the official postgres and redis images do, was recorded as a write of the whole directory; it now counts as a write of `/usr/local/bin/docker-entrypoint.sh`. That applies only to a single `COPY` source that is a regular file in the build context (read beside the Dockerfile), into a destination that ends in `/`. A dot in a name does not make it a file: a context directory such as `tools.d` or `rootfs.v2` has its contents copied. A source that is a directory, a link or missing from the context, one outside it, a trailing `/`, a hidden name, a glob or variable, several sources, `--from=` (a stage nox does not see), `ADD` (which unpacks archives) and `--parents` are still recorded as the directory.
- Plugin archive extraction is hardened against symlinked path components ([#1367](https://github.com/Nox-HQ/nox/pull/1367)). Every directory, file, link and rename is now made through an `os.Root` opened on the extraction directory, so extraction stays confined to that directory by construction. Each file is written under a fresh, randomly suffixed temporary name that may not already exist, then renamed into place. Every symbolic link in a tar.gz must resolve inside the extraction directory once all entries are in place, or the archive is refused. This applies to tar.gz and zip.
- `nox plugin install` works on Windows ([#1333](https://github.com/Nox-HQ/nox/issues/1333)). The registry publishes every Windows plugin as GoReleaser's `.zip`, which nox didn't recognise: it stored the archive itself as the program. Zip archives are now extracted with the same rules as tar.gz: no absolute paths, drive letters, backslashes or parent references, and the same caps on uncompressed size and entry count, written to a temporary directory and renamed into place. A zip entry that is a symbolic link is refused. Windows reports no execute bits, so a regular file there is now a program by its extension, `.exe` or `.com`; `.bat` and `.cmd` need an interpreter and aren't taken. The plugin's short name is matched with that extension and without regard to case. A symlink is never taken as the binary, and an archive with no program fails the install instead of recording a path that holds none. When several programs hold the short name, the one named for the repository (`nox-plugin-<name>`) or for the plugin wins, otherwise the shortest.
- SSRF-001 follow-ups from the #1366 review ([#1368](https://github.com/Nox-HQ/nox/issues/1368)):
  - request keys `link`, `href`, `src`, `source`, `feed`, `image`, `host`, `proxy`, `location` and `next`, in any case (`'URL'` too);
  - a literal scheme before the accessor (`'http://' + request.args.get('host')`, `f"https://{...}"`), and an accessor that starts an f-string (`f"{request.args.get('url')}/health"`);
  - `request.get_json(force=True)['url']`, a key held in a constant (`request.args.get(KEY)` after `KEY = 'url'`), and Express destructuring from `req.query`, `req.body` or `req.params`.
  - Two guard gaps no longer report: a prefix check whose literal ends the host with a slash (`url.startswith('https://api.example.com/')`; without the slash it is still reported), and an allowlist named only `ALLOWED`, `TRUSTED` or `PERMITTED`. A `URI.create(u).getHost()` that only reads the host is no longer reported as a request.
- CMDI-001 rates a command string passed to the shell whole as medium instead of high ([#1310](https://github.com/Nox-HQ/nox/issues/1310)). A task runner runs the command its user configured with `sh -c`: pipes, globs and `&&` are the point, so an argument vector would break it. Examples are `exec.CommandContext(ctx, "sh", "-c", step.Command)`, `cfg.Commands[name]` and `config.get("command")`. These are still reported, because a value passed in whole can come from a request in another file. A request value passed whole stays high. That covers a value read from the request (`self.path[1:]`, `req.query.cmd`, `r.FormValue("cmd")`, `$_GET['cmd']`, tornado's `get_argument`). It also covers a parameter the framework binds from the request: Spring's `@RequestParam`/`@RequestHeader`/`@PathVariable`, JAX-RS's `@QueryParam` and kin, a FastAPI or Flask route handler's parameter, or a name destructured from `req.query`. A local assembled over several lines (`String command =` with the pieces on the next lines), or declared with no binding nox can read, stays high too. So does a command assembled by putting a value into a constant program: at the call, or where the variable was bound in the 40 lines above (concatenation, a template, an f-string, `%`, `.format`, a join, or a later `+=`). For Go's `CommandContext`, the finding now quotes the command (the fourth argument) instead of `"-c"`, and the neutralizer check reads that argument too.
- Six narrow DOS-002 misses from #1351 are reported again, and a package named `cypress` is scanned again ([#1361](https://github.com/Nox-HQ/nox/issues/1361)):
  - a Go `Find` into a named slice type (`type Users []User`, or an alias `= []User`), or into `new([]User)`;
  - a Go declaration counts only where it is still in scope, so a closure's `var users User` no longer hides the outer `var users []User`;
  - an `api.get('/users', auth, async (rq, rs) => …)` route with middleware before the callback;
  - a Mongoose `.cursor()`, `.stream()` or `.eachAsync()` clears a read only on the read's own chain: `toStream(await Order.find()).stream(res)` is reported, while `Item.find().lean().cursor()` stays clear;
  - `IsTestPath` treats `cypress/` as test code only at the repository root or as Cypress's own folders (`cypress/e2e/`, `integration/`, `support/`, `fixtures/`, `component/`, `plugins/`). Every analyzer uses it, so `pkg/cypress/` and a monorepo's `packages/cypress/` are scanned again.
- SSRF-001 now treats a request parameter read by a framework accessor under a key that names a URL as user-supplied ([#1335](https://github.com/Nox-HQ/nox/issues/1335)): Flask and Django `request.args.get('url')`, `request.json['url']`, `request.get_json()['webhook']`, `request.GET.get('redirect')` and DRF `query_params`, a servlet's `getParameter("url")`, Express `req.query['url']`, and locals assigned from them. The key must name a URL (`url`, `uri`, `*_url`, `*Url`, `callback`, `redirect`, `target`, `endpoint`, `webhook`), and the accessor must start the expression: `BASE + request.args.get('page')` only varies the path. Across the RealVuln checkouts this adds 8 findings, 102 to 110, all real SSRF; each is the same line TAINT-006 already reports, where SSRF-001 yields, so the score doesn't change.
- A Dockerfile pin run by a package manager the stage replaced is no longer trusted ([#1352](https://github.com/Nox-HQ/nox/issues/1352)). `COPY evil /usr/local/bin/apt-get` followed by `RUN apt-get install x=v` cleared the advisory, but the `apt-get` that ran was the copied file, which need not install anything. A pin is now a step nox can't see when its package manager or a wrapper that runs it (`sudo`, `nice`, …) was written earlier in the stage: by its name in a directory on PATH (the default directories and any `ENV PATH=` adds), by a directory above it, by its path, or under its merged-`/usr` alias. It's also a step nox can't see when the package manager runs from outside the system directories (`/tmp/apt-get`). A link counts as the program it points at: after `COPY evil /usr/bin/x` and `RUN ln -sf /usr/bin/x /usr/bin/apt-get`, a pin is distrusted. That holds through a chain of links too. The same check covers every program on the way, `env` included (`RUN env DEBIAN_FRONTEND=noninteractive apt-get install …` after `COPY evil /usr/local/bin/env`). A computed write (`> "$LOG"`) or an unresolvable PATH entry doesn't distrust a pin on its own.
- DOS-002 precision follow-ups ([#1351](https://github.com/Nox-HQ/nox/issues/1351)):
  - **HTTP clients aren't handlers.** A file that calls an API through a client (`api.get('/remote')` on an axios instance) no longer counts as declaring handlers. `api.<verb>(...)` counts only with an inline callback.
  - **Go single-row reads.** A Go `Find(&x)` whose destination the function declares as one value (`var user User`, `u := User{}`, `p := &Profile{}`, `new(T)`) is a single-row lookup and is not reported. A slice, or a variable the function doesn't declare, still is.
  - **Mongoose streaming.** `.cursor()`, `.stream()` and `.eachAsync(` read Mongoose documents one at a time and clear the read, in JavaScript only.
  - **Comments.** A `LIMIT` in a comment (`# TODO: LIMIT 50`) no longer counts as one in the query; only code and string literals do.
  - **Test paths.** Django's per-app `tests.py`, pytest's `conftest.py` and `cypress/` trees are test code for every analyzer, through the shared test-path check. On RealVuln dev this removes one finding, a false positive.
- The os-release exemption for Dockerfile pins survives `RUN rm /bin/sh && ln -s /bin/bash /bin/sh` ([#1356](https://github.com/Nox-HQ/nox/issues/1356)). The `rm` counted as a write of `/bin/sh`, so the next RUN step's shell counted as replaced. A removal (`rm`, `unlink`, through wrappers) of the exact path that a link to a system binary then recreates is now judged by that link, as `ln -sf` is since #1349. A removal nothing recreates, a removal of a directory above the link, a `cp` or `COPY` over the path, and a link from outside the system directories still end it.
- A line inside a Dockerfile heredoc is no longer read as an instruction ([#1326](https://github.com/Nox-HQ/nox/issues/1326)). `COPY <<SQL /init.sql` with a `FROM users` line in its body added an image called `users` to the inventory and the SBOM, with a CONT-002 finding, and opened a stage in the build-stage reader. The image, FROM-line, build-stage and RUN-step walks now read one shared list of instructions: continuation lines are folded, comment lines dropped, and heredoc bodies skipped, so the walks stay aligned. A heredoc is a shell word outside quotes that starts with `<<` and names its delimiter: `<<EOF`, `<<-EOF`, `<<"EOF"`, `<<'EOF'`, `0<<EOF`, the dotted `<<a.txt`, and several on one line. A here-string (`<<< "x"`), a shift inside a quoted script or `$((1<<x))`, and a bare `<<` are not heredocs. A heredoc whose delimiter line never comes consumes nothing: its lines are read as instructions, and the scan records a degradation naming the line. The `# escape=` parser directive is honoured, so with a backtick escape `WORKDIR C:\app\` doesn't continue onto the next line and a trailing backtick does. A line that continues a RUN with `\` is no longer read as a FROM either.
- The os-release exemption for Dockerfile pins survives `RUN ln -sf /bin/bash /bin/sh` again ([#1349](https://github.com/Nox-HQ/nox/issues/1349)). Since #1345 the next RUN step's shell counted as replaced, so a later `. /etc/os-release && apt-get install x=v` became a step nox can't see. A link from one system binary to another is now read as that binary, not as a write: it ends the exemption only when the stage replaced its source, before or after the link. A link from `/tmp`, `/usr/local/bin`, a glob or a variable still ends it.
- The os-release exemption for Dockerfile pins now reads commands run through wrappers and `-c` scripts, and the RUN shell itself ([#1345](https://github.com/Nox-HQ/nox/issues/1345)). `nohup sh /tmp/w.sh`, `timeout 30 /tmp/w`, `xargs /tmp/w`, `sudo -u x /tmp/w`, `su x -c '/tmp/w'`, `sh -c '/tmp/w'` and `(exec /tmp/w)` before `. /etc/os-release && apt-get install x=v` kept the exemption; they now end it, as does `su` without `-c`. A replaced RUN shell ends it too: `COPY evil /bin/sh` (or `/usr/bin/sh`, or `/bin/dash`), a `SHELL` outside the system directories, or one the stage wrote. `SHELL ["/usr/bin/env", "bash", …]` is recognised as bash. `/bin`, `/sbin` and `/lib` paths are read as the same files as under `/usr`. The package-step reader shares the wrapper list, so `sudo -E timeout 600 apt-get install x=v` is read as a pin, and `xargs apt-get install` is a step whose packages nox cannot see.
- SSRF-001 no longer counts a check returned from an unrelated branch as guarding a later request ([#1344](https://github.com/Nox-HQ/nox/issues/1344)). In `if (x) { return isPrivate(u); } await fetch(u);` the request runs unchecked when `x` is false. The value of `return`, `throw` or `raise` leaves the function, so it decides only a request in its own statement (`return ok(u) ? fetch(u) : null`, `return ok(u) && fetch(u)`). `assert`, `require` and `guard` still guard what follows. A test asserted the unrelated-branch case as clean; it is now a positive.
- The os-release exemption for Dockerfile pins no longer ends after an ordinary system binary, and now ends after the build tools that run a project's code ([#1337](https://github.com/Nox-HQ/nox/issues/1337)). A program run by its path ended it since #1325, so `/usr/sbin/update-ca-certificates` or `/usr/bin/env` before `. /etc/os-release && apt-get install x=v` made the pin a step nox can't see. A binary in `/bin`, `/sbin`, `/usr/bin` or `/usr/sbin` is now the image's own, unless something earlier in the stage could have replaced it (`COPY` into `/usr/bin`, `cp … /usr/bin/x`, `curl -o /usr/bin/x`). `env` is read through to the command it runs. In the same class, `make`, `pip install`, npm/pnpm `install`/`ci`/`run`/`exec`, `yarn` and `npx` run code nox doesn't read and now end the exemption; `cargo`, `mvn`, `gradle`, `go generate` and `bundle` aren't recognised. A program run by its bare name ends it when the stage wrote a file of that name, wrote into a directory on PATH where it would be found (the default directories, `/usr/local/bin` included, and any an `ENV PATH=`, `PATH=` prefix, `env PATH=` or `export PATH=` adds), or set PATH to something nox can't resolve. Installing a package file (`dpkg -i x.deb`, `apt-get install ./x.deb`) ends it too. Builtins are the default shell's: Debian's `/bin/sh` is dash, which looks up `declare`, `typeset`, `let`, `source` and `builtin` on PATH, so those count as programs unless `SHELL ["/bin/bash", …]` makes bash the RUN shell.
- SSRF-001 no longer reports a Java URL parsed before it is checked, or a Django `url_has_allowed_host_and_scheme` guard, and now reports a request whose URL a ternary only picked a fallback for ([#1341](https://github.com/Nox-HQ/nox/issues/1341)). `URI uri = URI.create(url); if (!ALLOWED_HOSTS.contains(uri.getHost())) throw …; rest.getForObject(uri, …)` flagged the parse line: a `URI.create` or `new URL` stored in a local that a later request is given is now judged at that request, once. A static callee such as `URI.create` no longer joins the URL's data flow, where any other `URI.create(…)` in a check counted as checking it. `url_has_allowed_host_and_scheme` is a check (and, ignored, decides nothing), and a keyword argument like `allowed_hosts=` makes the call it is passed to the check rather than reading as a declaration. `const target = ok(u) ? u : FALLBACK; fetch(u)` is reported: a ternary stored in a local checks only a request of that local, or one a later guard tests. A request in the ternary's own branch (`ok(u) ? await fetch(u) : null`) stays checked. Two tests asserted that last case as clean and now request `target`. A parse is judged at a later request only within its own block, and a call reached through a keyword argument counts as a check only when something decides on its result (`log.info(…, allowed_hosts=…, url=u)` checks nothing).
- `nox model` showed one registration's authentication for a route registered on several routers ([#1261](https://github.com/Nox-HQ/nox/issues/1261)). rollops registers `ALL /` on three muxes; the element showed the last one read ("an inline check on the caller's identity") while its Spoofing cell was a lead from the other two. The attribute now accounts for every registration: "2 of 3 registrations: none visible; 1 of 3: an inline check on the caller's identity", or "2 of 2 registrations checked: …" when all are checked differently. It names "none visible" exactly when the cell carries a lead. A partly bare route keeps its "meant to be callable without authentication?" question and its request-flow label, which both now say how many registrations are bare; the question cites the bare registrations' locations. `authorization_middleware` is counted the same way, and one registration read twice with different middleware merges the same way in either order. A registration whose router nox couldn't trace ("not visible to nox", #1250) is counted as its own kind, neither bare nor checked: it never makes the cell a lead or asks the question. Element IDs are unchanged, so `nox model -previous` still matches them.
- SSRF-001 missed four requests that a nearby check didn't actually guard ([#1336](https://github.com/Nox-HQ/nox/issues/1336)). A check now counts only if it runs before the request ends: `await fetch(u); if (!allowed(u)) throw err;` is reported. In a loop, a hop reassigned between the check and the request (`target = body.redirectUrl; await fetch(target)`) isn't checked by the previous pass; only a value assigned by the request's own statement is (`currentUrl = new URL(response.url(), location)`). A guard keyword counts only when the check is its condition or value: `if (DEBUG) console.log(isPrivate(u))` and `if (DEBUG) isPrivate(u);` are reported, as are a ternary whose result only feeds another call (`console.log(isPrivate(u) ? … : …)`) and a check returned inside another call. `any(… for d in ALLOWED)` and `all(…)` still count as conditions.
- A Dockerfile pin no longer clears findings when an earlier command in the same `RUN` can skip it ([#1324](https://github.com/Nox-HQ/nox/issues/1324)). `exit 0; apt-get install x=v` builds without the install, and so do an `exit` in an arch-specific branch, `exec`, `eval 'exit 0'` and `trap 'exit 0' EXIT`. An earlier `exit`, `exec`, `trap` or `return` makes the pins after it a step nox cannot see, including in an `if` branch or a function body, but not in a subshell (`( … )`, `$( … )`, backticks), which it ends instead of the step. So do an `eval`, `source`/`.` or `kill` anywhere, a command whose name is computed (`$x`, `${CMD}`), and a function or alias named `apt-get`, `apt` or `dpkg`. Sourcing `/etc/os-release` or `/usr/lib/os-release`, the usual way to read `VERSION_CODENAME`, only sets variables and doesn't count, unless something earlier in the stage could have written it: a `COPY`/`ADD` over it, a redirection to it, or any command with an argument that could name it or a directory above it (`dd of=/etc/os-release`, `curl -o`, `wget -O/etc/os-release`, `tar -C /`, `unzip -d/`, an interpreter's `open()`), resolved against `WORKDIR` and `cd`, or a command that runs code nox doesn't read (`python3 /tmp/w.py`, `./install.sh`). The finding says so and names the command and its line, and the scan records an advisory degradation.
- `nox plugin update` said a plugin was up to date when its binary was gone ([#1271](https://github.com/Nox-HQ/nox/issues/1271)). A cache cleanup can remove an installed plugin's extracted artifact while it stays listed. A scan then reported the plugin as unusable, yet `update` changed nothing and only `remove` plus `install` brought it back. `plugin list` now has a STATUS column that flags a binary that is missing or changed since install. `plugin update` restores the installed version: it drops the cached copy and downloads it again under the trust policy, so a changed binary is replaced rather than reused. The restore is pinned to the installed artifact digest: if the registry now lists different bytes for that version, update refuses and says that `nox plugin install name@version` accepts them. An install recorded before artifact digests is fetched fresh, with a warning that the restore can't be pinned.
- SSRF-001 was suppressed by an allowlist check on a different value ([#1279](https://github.com/Nox-HQ/nox/issues/1279)). A check of `req.query.url` silenced `fetch(req.body.url)`, because the two share the name `url`, and so did a log line that mentioned the allowlist and the URL. A check now counts only where it consults the requested value, compared as a whole access path (`req.body.url`, `webhook.url`, or a local derived from them). The value must be an argument of the check, its receiver, or the left side of a membership test, in code: an allowlist named in a comment or a log message checks nothing. The check must also see the value that is requested, and its result must decide something. A local reassigned after the check (`target = req.body.redirectUrl`) isn't checked by it, though an assignment later in the same loop body is checked on the next pass. A result that is computed and ignored (`const ok = ALLOWED_HOSTS.includes(host);` with `ok` never tested, or a bare `isPrivate(url);`) checks nothing; it counts in an `if`, a ternary, a `throw`/`raise`, a `return`, `require` or `assert`, through a local that one of those tests, or as a bare call to a validator named for an action (`validateUrl(u)`, `checkSsrfHttpUrl(u)`). Membership in an attribute (`host not in self.allowed_hosts`, `settings.ALLOWED_HOSTS`), `any(host.endswith(d) for d in ALLOWED_DOMAINS)` and `new Set(ALLOWED_HOSTS).has(host)` are read as checks of `host`.
- `nox model`'s "what nox cannot see" contradicted the scan on which frameworks' routes are read ([#1263](https://github.com/Nox-HQ/nox/issues/1263)). It said gorilla/mux was not enumerated and left out actix-web, while the same scan's `lead_checks` named both. Both now come from one list, `authz.RouteReaders`, and a test keeps `lead_checks` and the model in step. `docs/threat-model.md` names every reader too.
- The Go route reader did not see authentication applied where a router is
  mounted (#1250). A router a function builds and returns (`return mux`, or
  `return securityHeaders(mux)`) is now linked where a caller mounts it with
  net/http `Handle` or serves it (`Handler: srv.Handler()`), through locals
  and wrapper calls, and an authentication-named wrapper on the way covers
  every route on it. One that no caller is seen to serve or mount is opaque:
  the route carries `authn_unseen` in findings.json, and `nox model` lists it
  as a limit, not a Spoofing lead. A wrapped handler held in a local
  (`h := auth(x); mux.Handle(p, h)`) reads like the inline call, and a handler
  constructor's body (a webhook that verifies its HMAC) counts as the route's
  inline check. A router reached more than once is covered only by what
  covers every path to it: mounted behind auth and again bare, or under two
  muxes, it is not credited. A method call links through its receiver:
  `srv := pkg.New(); srv.Handler()` (or `srv, err := pkg.New()`) finds
  Handler on the type pkg.New returns, as does a parameter, the method's
  receiver, a composite literal (`&pkg.Server{}`) or a struct field
  (`a.m.Handler()`) by its declared type. A value of a type from a package
  outside the scanned tree, or one whose type is not read, links nothing:
  the tree's only Handler is no longer a stand-in for it. A handler local
  reassigned inside an if, else, switch or loop body links as opaque, since
  the wrapper may not apply (`h := bare; if cfg.Auth { h = auth(h) }`).
  Straight-line reassignment reads in order, so `h = auth(h)` is the
  wrapped handler. A `.Handler()` call no longer makes its statement count as
  serving the router: only `Handler:` in a server literal, `ListenAndServe`
  and `Serve(` do.
  rollops: 23 Spoofing leads -> 4 (`/livez`, `/readyz`, `/healthz`,
  `/metrics`, public on purpose); kiln unchanged.
- `nox fix` applies a Go standard-library fix with `go mod edit -toolchain=goX` instead of `go get toolchain@goX` ([#1312](https://github.com/Nox-HQ/nox/issues/1312)). `go get` resolves the module's whole requirement graph, so a module whose requirements don't resolve couldn't take a one-line go.mod change; the planner still counted it as fixable. `go get toolchain@goX` also lowers a `go` line above X (`go 1.27.0` became `go 1.26.12`). `go mod edit` writes the toolchain directive, leaves the `go` line alone, and fetches nothing. Findings show the same command.
- Findings for a Dockerfile's image no longer ignore a version the Dockerfile pins ([#1305](https://github.com/Nox-HQ/nox/issues/1305)). nox read a digest-pinned base image's packages and checked them as they were. A `RUN apt-get install [--only-upgrade] name=version` in that stage did not count, so warden's linux-test image was still reported with the deb12u5 expat advisories of golang:1.26.12-bookworm after it pinned libexpat1 to deb12u6.

  A pinned install now replaces the base image's version of that binary package, and its source package is checked at the new version. This applies only where apt's failure fails the build: in an `&&` chain in the step's last list, or last in its list under `set -e` or a `SHELL` with `-e`. A pin behind `|| true`, after which a plain `sh -c` carries on (`; rm -rf …`), in a group, a pipeline or an `if`, or backgrounded, is treated like an unpinned step, and so is a simulated or download-only `apt-get`. A finding that remains points at the pin's line, and its remedy is to raise the pin. Steps that change packages without naming a version, such as `apt-get upgrade` or an unpinned `apt-get install`, are not guessed at: their result depends on the archive on the day of the build. Each finding they may affect says so (`image_changed_at_lines`), and the scan records an advisory degradation naming them. That note leaves fingerprints alone, so baselines and VEX statements written for those findings still match. See "Base images" in `docs/usage.md`. The scan summary lists unchecked container-image software on its own "Not checked" line. Before, it appeared under "Some dependency manifests were read without a lockfile".
- CRYPTO-002 findings now claim CWE-330 (use of insufficiently random values) as well as CWE-338 (a cryptographically weak PRNG), in every language. CWE-330 is the parent class, and it is where reviewers and other scanners file a `java.util.Random` or `Math.random()` token, so a finding that named only CWE-338 was not found by anyone searching for CWE-330. The rule finds exactly the same lines as before. On RealVuln dev it matches 19 more labelled weaknesses, but it also adds 88 scored rows: the same findings, counted again under their second CWE.
- The ISO 27001 assessment matched a finding by CWE only when the finding's `cwe` was exactly that one CWE. A finding listing several, such as `CWE-89, CWE-327`, matched none of them. It now matches any CWE in the list. `Finding.CWEs()` returns the parsed list, so other consumers don't need to parse the raw string.

## [1.72.1] - 2026-12-19

### Fixed

- **The macOS binaries of 1.71.0 and 1.72.0 are broken: upgrade to 1.72.1.** On macOS, from the GitHub release or the Homebrew cask, 1.71.0 and 1.72.0 stop with exit 137 on any repository that contains a Python, JavaScript, TypeScript or other tree-sitter file, including a pre-push hook that runs `nox scan`. A repository with only Go files is not affected, and neither are Linux, Windows or a `go install` build. The macOS release binaries of 1.71.0 and 1.72.0 were killed by the kernel (SIGKILL, "Code Signature Invalid", exit 137) as soon as a scan parsed a Python, JavaScript, TypeScript or other tree-sitter file ([#1317](https://github.com/Nox-HQ/nox/issues/1317)). The release signs them with the hardened runtime, which notarization requires. The hardened runtime refuses to execute memory a process wrote itself, and the tree-sitter grammars run in wazero, whose compiler does exactly that. The darwin binaries are now signed with one entitlement, `com.apple.security.cs.allow-unsigned-executable-memory` (`packaging/macos/nox.entitlements`), and keep the hardened runtime and notarization; `allow-jit` is not enough, because wazero does not map its code with `MAP_JIT`. Binaries built with `go build` or `go install`, and the Linux and Windows releases, were not affected. A new pull-request check signs a darwin binary through the release's own signing configuration (with a throwaway certificate) and scans a one-file Python repository with it; the manual signing check runs the same scan on binaries signed with the real key.
- CRYPTO-003 read five more shapes of a credential kept as a fast digest (Python, JavaScript/TypeScript, Java/Kotlin):
  - A code a person types to get in counts as a credential: `deskCode`, `portal_code` and `accessCode`. A bare `code`, an error code or a one-time verification code still does not.
  - A digest held in a local whose next use names a credential's digest is reported. Examples are `supplied` compared with `getPortalCodeDigest()`, and `stored` read from a `lab.interface_code_hash` setting.
  - A chained call continued on a line that starts with `.` is now read, such as `MessageDigest.getInstance("MD5")` with `.digest(passphrase…)` on the next line.
  - A bare Java helper such as `md5Digest(…)` is read, but not its own declaration.
  - A bcrypt or PBKDF2 work factor can now be an environment default (`parseInt(process.env.X || '4')`, `int(os.environ.get('X', '4'))`) or a ternary's literal branch.

  On RealVuln dev this adds 9 true positives, taking F3 from 45.2 to 45.3 and Java from 32.9 to 33.1. The 9 new unlabelled findings were each read and are real. They include four AES keys taken from a single SHA-256 of a passphrase.

## [1.72.0] - 2026-12-19

### Added

- AUTHZ-001 reports a nested record that a Spring or JAX-RS handler never ties to the parent it authorized (Java and Kotlin). `/matters/{matterId}/documents/{docId}`: the handler checks the caller's access to the matter (`assertCanAccess(matterId, user)`, the controller's own `requireBranchOfficer(appId, user)`, or a lookup that takes the caller), then loads the document by `docId` alone, so access to one matter opens every document by id. Not reported when the child lookup takes the parent id, the parent record or the caller (`findByIdAndMatterId`), when a statement compares the child with the parent or the caller (`doc.getMatterId().equals(matterId)`; a comparison with null is not one), when a check names the child, or when one call receives the child and the parent; an authorization annotation, a request-scoped object handed to the lookup and URL-level authorization in the module refute it as before. The Spring reader's other object-level claims stay leads. Dev RealVuln: +12 findings in 2 apps, 5 labelled, the other 7 the same unlabelled defect on sibling routes; TP 2354 -> 2359, F3 45.09 -> 45.18 (Java 32.7 -> 32.9).


- HARDEN-001 (CWE-295) now covers every language, not only Go. Reported where
  code switches certificate or host-name verification off with the language's
  own API: Python `ssl._create_unverified_context()`, `CERT_NONE`,
  `check_hostname = False` and `verify=False` on an HTTP client call (not on a
  JWT decode or a form); Node `rejectUnauthorized: false`,
  `NODE_TLS_REJECT_UNAUTHORIZED=0`, `strictSSL: false`; a Java, Kotlin or Scala
  `X509TrustManager` with an empty `checkServerTrusted`, a `HostnameVerifier`
  returning true, `NoopHostnameVerifier`, `TrustAllStrategy`; a C# validation
  callback returning true or `DangerousAcceptAnyServerCertificateValidator`;
  PHP and C/C++ `CURLOPT_SSL_VERIFYPEER`/`VERIFYHOST` off and PHP
  `verify_peer => false`; Ruby `VERIFY_NONE`; Rust `danger_accept_invalid_certs`;
  Dart `badCertificateCallback`; Elixir `:verify_none`; Perl `SSL_VERIFY_NONE`;
  `curl -k`, `wget --no-check-certificate` and PowerShell
  `-SkipCertificateCheck`. Comments are ignored; test code, including `test/`
  and `tests/` trees and `test.*` scripts, is not reported.
  Dev RealVuln: +24 TP, +5 FP (F3 42.9 -> 43.4; Python 54.1 -> 55.9); the 5 are
  real trust-all managers and `rejectUnauthorized: false` database configs the
  benchmark does not label.
- CRYPTO-005 (CWE-203): padding oracle. Reported where code tells a padding
  failure apart from other decryption failures and answers it on its own: a
  catch clause for a padding error (`BadPaddingException`, an error type named
  for padding), or a condition on a caught error that tests it for `bad
  decrypt`, `wrong final block length` or "Padding is incorrect", followed by a
  return, throw or response. One answer for every failure, a rethrow of the
  caught error unchanged, padding named only in a comment or in the answer, and
  files that decrypt nothing are not reported. All source languages.
  Dev RealVuln: +23 TP, +31 FP (F3 42.5 -> 42.9; TS/JS 49.1 -> 50.4); the
  31 are padding-error branches in helpers and controllers away from the
  labelled line, read one by one.
- TAINT-015 (CWE-943): NoSQL injection, a request value reaching a MongoDB
  filter where its keys are read as query operators (`{"$ne": null}`). The
  receiver must be shown to be Mongo by the file: a pymongo, Motor, montydb or
  Flask-PyMongo client, or a database or collection drawn from one, or an inline
  `MongoClient(...)` chain; a Mongoose model made with `mongoose.model`, typed
  `Model<T>`, or loaded from a models module in a file that imports mongoose
  or mongodb; a driver collection. In Python only a JSON-body value passed as
  the whole filter counts, because a str filter is read as an `_id`. In
  JavaScript a body or query value anywhere in the filter counts, because
  both parsers build nested objects. The value must be what the client sent:
  a request body or query, or a parse of one (`json.loads(request.body)`);
  a file, the environment or argv is not. Route parameters, headers, cookies
  and values coerced with String/Number/parseInt/parseFloat or a string method
  (toLowerCase, trim, ...; str/int/float in Python) are not reported. Dev RealVuln:
  +27 TP, +1 FP (F3 42.0 -> 42.4; Python 52.6 -> 54.1, TS/JS 48.8 -> 49.1).
- XSS-002 (CWE-79, medium, low confidence): HTML built in code from a value
  and sent as a response or written into the page -- a template literal,
  f-string, %/.format or concatenation holding an HTML element, sent with
  res.send/write/end, (Next)Response, ctx.body, Python
  HTMLResponse/HttpResponse/make_response/wfile.write, Java ResponseEntity
  body/getWriter(), Go fmt.Fprintf(w, ...), C# Content(..., "text/html") or
  Ruby .html_safe (reported where it is sent), and a value that is not a
  literal given to innerHTML/outerHTML, dangerouslySetInnerHTML,
  insertAdjacentHTML, document.write or Vaadin setProperty("innerHTML").
  Escaped or sanitized values, ids/counts/statuses/prices/URLs, literals,
  markup never sent, test code and vendored or minified scripts are left out,
  and so is a value assigned from an escaping call in the 25 lines before;
  it yields to a TAINT-003 flow on the same line. Dev split: +23 labels, +58
  unlabelled (F3 41.6 -> 42.0; Java 30.8 -> 31.1, Python 52.2 -> 52.6).

### Changed

- Three kinds of made-up or third-party values are no longer reported as secrets or personal data. An e-mail address in an `INSERT`/`REPLACE` row of a `.sql` script (DATA-001) is a seed record the script creates — the demo admin of `ry_20260417.sql` or `mall.sql` — like the seed files already excluded; statements end at `;` or a T-SQL `GO`, and an `UPDATE`, a comment after the row, or an `INSERT` outside a `.sql` file is still reported. The generic entropy rules SEC-161 and SEC-162 are dropped inside dependency trees (`node_modules`, `vendor`, `site-packages`, ...), where a random-looking constant is the dependency's; every format-specific secret rule is still reported there. Minified libraries are skipped by the secrets analyzer under each bundler's spelling (`swagger-ui-bundle.js`, `raphael-min.js`, `redoc.standalone.js`, `browser.umd.js`), as `*.min.js` and `*.bundle.js` already were. Dev RealVuln: -373 FP, no TP lost (F3 44.7 -> 45.1).
- Java written with a whole method, or several members, on one line is now analysed. The statement splitter cut only at semicolons outside brackets, so `String u(@RequestParam String id){jdbc.update(sql+id);return"u";}` stayed one statement that was neither a method header nor a statement, and nothing in the method was read; a line is now cut after each block `{` that has code after it (braces inside parentheses and array initializers are left alone). A method annotation with arguments on the header line (`@PostMapping("/d") String d(...) {`) no longer names the method after the annotation. Spring's `JdbcTemplate.update(sql, args...)` (`jdbc.update`, `jdbcTemplate.update`) is now an SQL-injection sink in Java, Kotlin, Scala and Groovy, and Scala and Groovy gain the rest of the JdbcTemplate query methods; a value passed as a bind parameter after constant SQL is not reported. Java `write` is a reflected-XSS sink only on a writer or stream the response handed out (a local assigned from `getWriter()` or `getOutputStream()`, or the inline `response.getWriter().write(...)` chain): read by method name alone, every audit-log, file and stream write of a request value was XSS. Dev RealVuln, the 43 repositories with JVM sources: +28 TP, +32 FP (Java F3 32.4 -> 33.5); 25 pattern-rule findings give way to taint findings on the same lines.
- TAINT-014 (mass assignment, CWE-915) reads a JVM object parsed from text the client sent as the whole object: a cookie or request parameter given to Jackson `readValue` or Gson `fromJson`, directly or after `URLDecoder.decode`, a Base64 decoder or `new String(...)`, and then copied onto a record (`BeanUtils.copyProperties`). Also reported through a helper method that parses and copies, a helper that returns the parsed object (including behind a `x == null ? null : readDraft(x)` guard), and a parsed object handed on to another helper. A field read off the parsed object, a parse of a constant, and a parse of a value computed from the request are not reported.
- TAINT-014 (mass assignment, CWE-915) reads three more ways the whole request reaches a record, and stops reading two shapes as the whole object. Reported now: a string the client sent parsed as JSON (`JSON.parse(req.body.draft)`, `JSON.parse(decoded)` of a request value, Python `json.loads(request.POST.get('draft'))`), a body with an empty fallback (`request.body || {}`, `?? {}`, Python `request.json or {}`), and query-builder writes (Drizzle `db.update(t).set(x)` / `db.insert(t).values(x)`, Kysely `updateTable(...).set` / `insertInto(...).values`) on a data-layer receiver. A parse of a constant, a file or another parsed value is not the client's object; `Map.set`, `res.set` and an Immutable.js `state.update(...).set(...)` are not writes, and AGENTFLOW-002 does not treat `set`/`values` as dangerous sinks. No longer reported: the object handed to a call inside the write (`Object.assign(user, pick(dto, ['name']))`, `JSON.stringify(dto)` in an audit field), and a shorthand property, which is one column (`values({ userId, details })`, `where: { id }`; Prisma's `{ data }` is still the row). Dev RealVuln: +20 TP, -18 FP (F3 44.2 -> 44.6; TS/JS 50.4 -> 51.6).
- Spring and JAX-RS controllers now get object-level authorization leads ("test it with two user accounts"). A handler whose path variable, request parameter or form field names an id (`@PathVariable Long id`, `@RequestParam ids`, `@PathParam`, Kotlin `id: Long`) and passes it to a lookup, update or delete is a lead unless something the handler can see scopes the call: an authorization annotation (`@PreAuthorize`, `@Secured`, `@RequiresPermissions`, a project's own `@CheckPermission`), the signed-in user read in the body or handed to the lookup, an explicit check, or URL-level authorization in the same module (a security metadata source, authorization manager or access-decision voter). They stay leads even with AUTHZ-001 enabled: most such lookups are scoped inside a service this reader cannot follow, and as findings the claim measured +10 TP against +404 FP on RealVuln dev (F3 44.2 -> 44.0). The scan's coverage line names them.
- AUTHN-002 and AUTHN-003 no longer miss ordinary logins. A Flask route served on `methods=['GET', 'POST']` is read as the POST it accepts, not as GET. On an Express route whose path names logging in, registering or a reset, three things no longer count as a session in front of it: Passport's `authenticate()` (it runs the strategy that checks the password), a guest-only guard (`isNotAuthenticated`), and a handler passed as the route's only argument (`router.post('/forgotpw', authHandler.forgotPw)`). `forgotpw` and `resetpw` are read as reset paths. Dev RealVuln: +4 TP, +14 FP (F3 44.1 -> 44.2); the CSRF rule (AUTHN-004) also sees the Flask routes that accept POST.
- APPCFG-002 (CWE-942) reports a reflected origin: `Access-Control-Allow-Origin`
  set to the request's own `Origin` header, read in the same statement or
  assigned to a variable up to 30 lines above (`request.getHeader("Origin")`,
  `request.headers.get("origin")`, `req.headers.origin`, `$_SERVER['HTTP_ORIGIN']`,
  a Spring `@RequestHeader("Origin")` parameter), in Python, Java, Kotlin,
  JavaScript/TypeScript, Go, PHP, Ruby and C#. A browser sends credentials to
  a reflected origin, which it refuses for `*`. Not reported when the origin,
  or a host parsed from it, is checked first (membership, equality with a
  value, a prefix/suffix/pattern test, a name like `allowed` or `trusted`).
  The wildcard is now read in every one of those languages as well: Spring
  `@CrossOrigin(originPatterns = "*")` with any attribute order, Micronaut
  `allowedOriginsRegex = ".*"`, Go `cors.AllowAll()`/`AllowAllOrigins: true`/
  an `AllowOriginFunc` returning true, ASP.NET `AllowAnyOrigin()`/
  `SetIsOriginAllowed(_ => true)`, PHP `header('Access-Control-Allow-Origin: *')`
  and Laravel `allowed_origins`, rack-cors `origins '*'`. Dev RealVuln:
  +42 TP, +21 FP (F3 43.4 -> 44.1; Python 55.9 -> 57.6, Java 31.3 -> 32.0);
  every new finding read, the 19 TS/JS FPs are unchecked reflections the
  benchmark does not label.
- APPCFG-001 reports Spring Boot actuator exposure by what it exposes: an
  `exposure.include` list naming `env`, `configprops`, `heapdump`,
  `threaddump`, `shutdown`, `jolokia`, `logfile`, `loggers`,
  `httptrace`/`httpexchanges` or `sessions` (properties, inline, flow or block
  YAML lists), not only `*`. Exposure findings carry CWE-16 as well as CWE-215.
  `health,info,prometheus`, `exclude` lists, `include` under other keys and dev
  profiles are not reported. Dev RealVuln: +11 TP, +28 FP (F3 42.9 -> 43.1);
  the FP rise is mostly the second CWE on already-reported `*` sites, every
  finding read.

### Fixed

- Dependency severities no longer go missing on a large scan with a cold cache (nox-core v0.18.1, [nox-core#30](https://github.com/Nox-HQ/nox-core/issues/30)). Fetching advisory details shared one 4-second retry budget across the whole phase, so a big cold fetch ran out of time, reported `advisory_detail` as degraded and failed `nox ci-gate` with 0 new findings. Each record now gets its own retry budget, an HTTP 429 slows the requests down instead of counting as a failure, and the whole phase is capped at min(2 min + 100 ms per advisory ID, 15 min). Also picks up nox-core's Go and `golang.org/x/net` security updates.
- AUTHZ-001: `router.use(requireAuth)` with `requireAuth` imported from another file was read as mounting a sub-router, which took the authentication out of every route's chain, so no object lookup behind it was ever a candidate and nothing was recorded. A `use` argument now mounts a file only if that file holds a router under that binding (one it declares or registers routes on); anything else is middleware, and an inline `require('../middleware/auth')` is named by its module. The existing fixture for this shape passed only because it lacked the middleware file. Dev RealVuln: +8 AUTHZ-001 findings in 3 Express apps (1 labelled, the rest lookups of records shared by design, which the rule's proposition already names as out of reach), F3 45.05 -> 45.07.


- AUTHZ-001 read three more Express and Fastify shapes:
  - `app.addHook('onRequest', async (req, reply) => { if (...) await authenticate(req, reply) })` now counts as authentication: an inline hook that hands the request to an authentication-named function. The route inventory (AUTHN-001/002, `nox model`) credits such a hook only when it is unconditional, so a login route it exempts keeps its brute-force finding.
  - `registerLeaseRoutes(app)`, a function imported by name whose first parameter is the receiver its routes are registered on, now mounts its file behind the hooks installed before the call.
  - `await logAudit({ userId: req.user.id, entityId: id })`, a recording call (log, audit, record, track, emit, notify, ...) whose result is discarded, no longer counts as an ownership check.
  Dev RealVuln: +17 AUTHZ-001 findings in 4 apps, 2 labelled; TP 2352 -> 2354, F3 45.07 -> 45.09.

## [1.71.0] - 2026-12-14

### Added

- CODEINJ-001 (CWE-94, high): code or an expression that is not a constant
  handed to an evaluator -- `eval`, `new Function` with a built body,
  `vm.run*`, Python `eval`/`exec`/`compile`, a JSR-223 `ScriptEngine`,
  GroovyShell, SpEL `parseExpression`, OGNL, MVEL, `Velocity.evaluate`.
  TAINT-005 reports only the evaluations it traces to a request; the dev
  split's misses were stored formulas and rules. Literals, values checked
  against a literal allowlist just above, `JSON.parse`/`ast.literal_eval`,
  XPath `evaluate`, calls quoted in strings, browser bundles and build
  configs are not reported. It yields to a TAINT-005 flow on the same line
  (the taint engine names eval CWE-95, a child of CWE-94) through the new
  `SuppressCoveredCWEs`, which yields only within one scan scope so that
  `--only code` reports what the full scan does. Dev split: 12 labels matched,
  29 unmatched (F3 40.2 -> 40.4; Java 28.8 -> 29.0, JS/TS 47.2 -> 47.5).
- SQLI-001 (CWE-89, high): SQL text built from a value that is not a
  constant and run as a query -- concatenation, an f-string, %- or .format
  formatting, a template or Sprintf on a statement that calls
  query/execute/$queryRawUnsafe/createNativeQuery (or assigned to a name such
  a call takes within 25 lines, reported where it runs), raw text handed to a builder
  (``sql.raw(`...${v}`)``, ``qb.andWhere(`a.${f} = '${v}'`)``), and a quoted
  template comparison (`= '${v}'`) in a file that runs raw queries.
  TAINT-001 cannot see the service-method shape: the value arrives from a
  controller in another file. Bind parameters, constants, placeholder lists,
  clause fragments, tagged templates (`sql`, `sql<T>`), values in the
  bind-parameter array, ORM chains and XPath predicates are not reported;
  a query a taint flow already reports yields to it. Python, JS/TS, Java,
  Kotlin, Go, C#, PHP, Ruby. Dev split: 36 labels matched, 57 unmatched
  (F3 39.0 -> 39.6; Python 50.1 -> 51.2, JS/TS 46.3 -> 47.0, Java 27.7 -> 27.9).
- DESER-001 (CWE-502, high): data handed to a deserializer that builds
  arbitrary objects -- pickle/marshal/jsonpickle/joblib, `yaml.unsafe_load`
  and `yaml.load_all` without a safe loader, `ObjectInputStream.readObject` or `XMLDecoder`
  without a class filter, XStream without type permissions, SnakeYAML
  without `SafeConstructor`, Jackson or Json.NET with polymorphic typing and
  no validator or binder, `BinaryFormatter`, PHP `unserialize` without
  `allowed_classes`, Ruby `Marshal.load`/`Oj.load`, node-serialize. These
  formats choose the classes to build while decoding, so whoever supplies
  the bytes runs code whatever their origin; TAINT-005 reports only the
  calls it can trace to a request. Literal arguments and hardened files are
  not reported; a call a taint flow already reports yields to it. Dev split:
  30 labels matched, 20 unmatched (F3 39.6 -> 40.2; Java 27.9 -> 28.8,
  Python 51.2 -> 51.6, JS/TS 47.0 -> 47.2).
- VARIANT-002 (PyYAML `yaml.load` without a safe loader) states its
  weakness: variant signatures take an optional `cwe`, carried as the rule's
  and the finding's `cwe` metadata, so DESER-001 leaves `yaml.load` to it
  (it resolves a `Loader=` name the file binds to a safe loader) and a
  report filtered by CWE-502 includes it.
- XXE-001 (CWE-611, high): XML external entity resolution the code sets up
  itself. Java and Kotlin: a JDK parser factory (DocumentBuilderFactory,
  SAXParserFactory, XMLInputFactory, TransformerFactory, SchemaFactory) made
  and used to parse in a file that hardens nothing -- the JDK resolves
  external entities by default, and the document often arrives as a
  service-method parameter TAINT-010 cannot follow. "Hardened" is the taint
  engine's own judgment. JavaScript/TypeScript: a hand-written expander that
  matches `<!ENTITY x SYSTEM "...">` and passes the identifier to
  `fs.readFile`. A factory that only builds a document (`newDocument()`), or
  parses a resource bundled on the classpath, is not reported; a parse a
  taint flow already reports yields to it. Dev split: 25 labels matched, 26
  unmatched (F3 38.6 -> 39.0; Java 27.1 -> 27.7, JS/TS 45.6 -> 46.3).
- PATH-001 (CWE-22, high): a file read, stat or listing whose path is a
  base directory joined with a value the code does not confine --
  `readFileSync(path.join(TEMPLATE_DIR, `${templateName}.md`))`,
  `Files.newInputStream(root.resolve(docRef))`, `(EXPORT_DIR / ref).read_text()`
  -- with no containment check (startsWith on the resolved path, a basename,
  an allowlist, a pattern match) between the join and the read. TAINT-004
  cannot see the service-method shape: the name arrives from a controller in
  another file. Writes are not reported (on the dev split, uploads stored
  under generated names: 10 labels for 167 unlabelled), nor generated,
  stored (`doc.filePath`), configured (`@Value`, env, base-directory
  constants) or single-argument paths. Only a project whose manifest names a
  server framework is read -- nox, warden and certbot gave 47 CLI reads and
  no traversal. All languages; yields to TAINT-004 on the same line.
  Measured on the RealVuln dev split: 30 labels matched, 58 unmatched (F3
  38.1 -> 38.6; Python 49.4 -> 50.1, JS/TS 45.0 -> 45.6, Java 26.8 -> 27.1).
  No finding on nox or the precision suites.
- SSRF-001 (CWE-918, high): a server-side request to a URL a user controls
  -- a saved webhook, callback, feed or source URL read back from its record
  (`fetch(webhook.url)`, `restTemplate.postForEntity(wh.getTargetUrl(), ...)`,
  `requests.post(hook.url)`) or a caller's URL field (`fetch(body.sourceUrl)`)
  -- with no allowlist or private-address check in the 40 lines before it.
  TAINT-006 cannot see the stored case: no request reaches the call in the
  same flow. URLs from configuration, the environment, a base URL or a
  constant are not reported, nor browser code (`frontend/`, `client/`, .tsx
  outside server directories), tests, mocks and operator code; it yields to
  TAINT-006 on the same line. JS/TS, Python, Java and Kotlin. Measured on the
  RealVuln dev split: 17 labels matched, 11 unmatched (F3 37.8 -> 38.1; Java
  26.3 -> 26.8, JS/TS 44.7 -> 45.0); the unmatched read as unlabelled requests
  to stored or submitted URLs. No finding on nox or the precision suites.
- CMDI-001 (CWE-78, high): a shell command built from a value that is not a
  constant and run through a shell -- `execSync(\`pandoc ${src} -t ${format}\`)`,
  `spawn(cmd, { shell: true })`, `spawn('sh', ['-c', cmd])`,
  `os.system`/`os.popen`/`subprocess.*(..., shell=True)`,
  `Runtime.exec(cmd)`, `new ProcessBuilder("sh", "-c", ... + name)`,
  `exec.Command("sh", "-c", ...)`, Ruby `system("... #{x}")`, PHP
  `shell_exec`/`system`/`exec`, C# `Process.Start("cmd.exe", "/c " + x)`.
  TAINT-002 reports command injection when it can trace a request value to
  the call; on the RealVuln dev split 59 went unreported, nearly all a service
  method interpolating a format or path handed in from a controller in another
  file. CMDI-001 states the sink: an argument vector with no shell, a
  constant command, a value coerced to a number or shell-escaped (inline or
  where it is bound: `parseInt`, `int()`, `toInt()`, `shlex.quote`,
  `escapeshellarg`), `RegExp.exec` and other `.exec` methods, task-runner
  files, and operator, test and vendored code (`scripts/`, `cmd/`,
  `site-packages/`) are not reported, and it yields to TAINT-002 on the same
  line. Measured on dev: 54 labels matched, 5 unmatched (F3 36.8 -> 37.8;
  JS/TS 42.5 -> 44.7, Java 25.7 -> 26.3); no finding on the precision suites
  or on nox itself.
- AUTHN-007 (CWE-798, hard-coded credentials, high). A password hasher is
  applied to a string literal, so the account the code creates or resets has
  a password anyone who reads the source knows: a seeded admin, every user a
  CSV import creates, a bootstrap operator. Read in all eight languages:
  bcrypt/bcryptjs/argon2 hash and hashSync and an application's
  hashPassword-style helper (JavaScript/TypeScript); bcrypt.hashpw,
  make_password, generate_password_hash, passlib and set_password (Python); a
  Spring PasswordEncoder's encode and jBCrypt (Java, Kotlin); password_hash,
  Hash::make and bcrypt() (PHP); BCrypt::Password.create (Ruby);
  HashPassword (C#); bcrypt.GenerateFromPassword (Go). The literal must be the
  whole argument. Not reported: a hash computed as a timing decoy for a missing
  user, encoders that are not password encoders (URLEncoder, Base64), tests,
  test helpers (testutils), test-data factories, fixtures, examples and docs.
  The password never appears in the finding.

- CRYPTO-004 (CWE-256, plaintext storage of a password), new analyzer. A
  database column holds a credential as it came: a password column in a
  repository that hashes no password anywhere (no bcrypt, scrypt, Argon2,
  PBKDF2 or framework hasher, no digest of a password-named value, no Django
  user model), or a password reset, invite or verification token, an API key,
  a client, webhook or TOTP secret, or a third-party password (smtp_password)
  whose model or table neither hashes nor encrypts it and that no line in the
  repository digests on its way in. Read from declarations in all eight
  languages: SQLAlchemy and Django fields, JPA/Hibernate entities (Java,
  Kotlin), TypeORM, Mongoose, Sequelize and Prisma, GORM/sqlx/bson-tagged Go
  structs, EF Core entities, Doctrine and Laravel migrations, Rails
  migrations, and CREATE TABLE / ALTER TABLE ADD in .sql files and in strings.
  Not reported: names that say hash, digest, prefix, expiry or id; forms,
  DTOs and request models; `@Transient` fields; a converter or encrypting type
  on the model; a comment on the column or its table saying it is encrypted,
  sealed or hashed; Devise and Laravel token tables, which those frameworks
  digest; database dumps; tests, examples and docs. Regulated identifiers
  (account numbers, national IDs) stay with DATA-013 under CWE-312. Dev
  split: F3 33.85 -> 34.06 (+14 TP, +86 FP; most unlabelled hits are real
  plaintext reset tokens, webhook secrets and API keys, and the migration
  declaring the same column as the entity). Every guard falsified (36
  mutations, all killed).

- FILEPATH-001 (CWE-73, external control of a written file's name), new
  analyzer. A function writes, creates or appends to a file at its own base
  directory (a constant, a field, a configured root, a literal) joined with a
  name it was handed -- a parameter or a property of one (`fileName`,
  `dto.memoName`, an upload's `originalname`/`getOriginalFilename()`), a
  request field, or a property of a local bound to the request
  (`f = request.files["doc"]; f.filename`) -- with no leaf reduction
  (`basename`, `getFileName()`, `secure_filename`, `Path.GetFileName`,
  `filepath.Base`) or containment check (`normalize().startsWith`,
  `path.relative`, `realpath`, `filepath.IsLocal`, a character allowlist), in
  JavaScript/TypeScript, Python, Java, Kotlin, Go, C#, PHP and Ruby. Catches
  the service-layer writes the intraprocedural taint engine cannot see, where
  the request is read in a controller one file away. Not reported: ids, keys
  and numeric/UUID parameters, a name derived through a call or mixed with a
  generated value, a base directory that is itself a parameter, a whole path
  handed in, and CLI, example, script, test and experiment code. Yields to a
  TAINT-004 finding that already reports the same line as CWE-73. Dev split:
  F3 33.58 -> 34.22 (+36 TP; most of the 55 unlabelled hits are uploads saved
  under the client's name, which RealVuln labels CWE-434).

- DOS-001 (CWE-400, request-controlled loop bound or allocation size), new
  analyzer. A count read from the request -- a query or body field, a header,
  or a parameter a framework binds from one (Spring `@RequestParam int`,
  ASP.NET `[FromQuery] int`, a FastAPI route's `int` parameter, NestJS
  `@Query()`) -- that bounds a loop (`for (i < n)`, `range(n)`, `n.times`,
  `IntStream.range`, `Enumerable.Range`, `0 until n`) or sizes an allocation
  (`new Array(n)`, `new T[n]`, `make([]T, n)`, `[x] * n`, `str_repeat`) with no
  upper limit, in JavaScript/TypeScript, Python, Java, Kotlin, Go, C#, PHP and
  Ruby. Not reported: a cap in the read (`min`, `clamp`, `coerceAtMost`,
  FastAPI `le=`, `@Max`, zod `.max()`), a comparison against a limit before the
  loop, a loop that also stops on another bound, a read in a different function
  or route, or a request collection's length. Dev split: F3 33.29 -> 33.60
  (+17 TP, +23 unlabelled hits that are the stated defect).
- AUDIT-001 (CWE-778, privileged or destructive change with no audit record),
  new analyzer. A handler, controller action or service method that deletes a
  record through the data layer, or changes an account's role, status,
  active/enabled/disabled flag, permissions or owner, and makes no audit call,
  in a file whose other functions do (`auditLog.create`, `auditService.record`,
  `createAuditEntry`, `AuditLog.objects.create`, `_db.AuditLogs.Add`,
  `INSERT INTO audit_log`). JavaScript/TypeScript, Python, Java, Kotlin, Go,
  C#, PHP and Ruby. Not reported: registration, import and provisioning;
  housekeeping deletes of sessions, tokens and caches; a call into a service
  method that may audit inside; login timestamps; DAO, repository, filter and
  audit-module files. Dev split: F3 33.29 -> 33.65 (+20 TP, +24 FP).
- RESPLEAK-001 (CWE-200, secret written into the HTTP response), new analyzer.
  Two shapes, both read from an expression that writes a response (Express
  `res.json`/`res.send`, Fastify `reply.send`, `NextResponse.json`, a handler's
  returned object, Flask `jsonify`, Django `JsonResponse`, a model's
  `serialize()`/`to_dict()`/`toJSON()`, Spring `return Map.of(...)` /
  `ResponseEntity` / `model.addAttribute` / a map filled in a controller, Kotlin
  `mapOf`, Gin `c.JSON`, `json.NewEncoder(w).Encode`, ASP.NET `Ok(new {...})`,
  Laravel `->json()`, Rails `render json:`):
  - **stored secret read back:** a key such as `signingSecret`, `datasourcePwd`
    or `apiKey` carrying a value, or a read such as `endpoint.getSecret()`,
    `cfg.getSigningKey()`, `w.secret`.
  - **out-of-band verifier returned:** `resetToken`, `verificationCode`, `otp`,
    a reset or magic link, which belong in the e-mail or SMS to the account's
    owner. Also read from a service's `return {...}` that carries a `message`
    or `success` key (a NestJS service whose result the controller returns).
  Not reported: a credential minted and returned once on creation (a 201, or a
  handler registered for POST) — the design of API-key and webhook-secret
  creation; masked or boolean reads (`getSecret() != null`, `slice(-4)`,
  `mask(...)`); literals and object literals; a value that is undefined unless
  generated; a secret passed into an ordinary call inside the response; a
  `Map.of` built as an outbound request body.

- APPCFG-013 (CWE-613, JWT expiry not enforced): a JSON Web Token that never
  stops working. One rule, two shapes, told apart by the `shape` metadata; both
  are reported at the line written, once per line.
  - **`verify-no-exp` (high severity, high confidence):** the code that verifies a
    token switches the expiry check off or widens it to a year or more. Reported:
    jsonwebtoken `ignoreExpiration: true` (also in an options object built on
    its own lines and passed in, and as a quoted key); PyJWT and python-jose
    `options={"verify_exp": False}`; C# `ValidateLifetime = false`; golang-jwt
    `jwt.WithoutClaimsValidation()` and `SkipClaimsValidation: true`; ruby-jwt
    `verify_expiration: false`; Java/Kotlin auth0 `acceptExpiresAt(N)` and jjwt
    `setAllowedClockSkewSeconds(N)` / `clockSkewSeconds(N)` and PHP firebase
    `JWT::$leeway = N`, where N is `Long.MAX_VALUE` or an integer (or a product
    of integers, `86400 * 365`) of 31536000 seconds or more. Not reported: `false`
    for `ignoreExpiration`, `True` for `verify_exp`, `ValidateLifetime = true`, a
    tolerance of seconds or minutes, a tolerance held in a variable, and the same
    words in a comment or a string that is not an options key.
  - **`issued-no-exp` (medium severity, medium confidence):** a token is signed with no
    expiry claim and no expiry option. Reported at the signing call (for a
    builder chain, the line the chain starts): JS/TS `jwt.sign` /
    `jsonwebtoken.sign` with no `expiresIn`, `exp` or `maxAge` in its arguments
    (a payload variable is looked back through its function for an `exp` or
    `expiresIn` key or assignment); Python `jwt.encode` of a dict literal or
    payload variable with no `"exp"` (PyJWT, python-jose); Java/Kotlin jjwt
    `Jwts.builder()...compact()` with no `setExpiration`/`expiration`/`claim("exp"`
    and auth0 `JWT.create()...sign()` with no `withExpiresAt`/`withClaim("exp"`;
    Go `jwt.NewWithClaims` of a `jwt.MapClaims` literal with no `"exp"` or of a
    struct embedding `RegisteredClaims`/`StandardClaims` with no `ExpiresAt`
    (a claims variable is followed to its literal in the same function); C#
    `new JwtSecurityToken(...)` with no `expires:` and `new SecurityTokenDescriptor
    { ... }` with no `Expires =`; Ruby `JWT.encode` of a hash with no `exp`; PHP
    `JWT::encode` of an array with no `'exp' =>`.
  - **Plugin defaults are read across the project.** Fastify
    (`app.jwt.sign`, `fastify.jwt.sign`, `server.jwt.sign`,
    `request.server.jwt.sign`, `reply.jwtSign`) and NestJS (`this.jwtService.sign`,
    `this.jwt.sign`, `signAsync`) take a default expiry at registration, often in
    another file. A sign call with no expiry of its own is reported only when the
    project registers the plugin (`register(jwt, { secret })`,
    `JwtModule.register({ secret })`, a `registerAsync` `useFactory`) and no
    registration anywhere sets one (`sign: { expiresIn }`,
    `signOptions: { expiresIn }`). Registered with an expiry in any file, registered with
    options held in a variable, or not registered in any scanned file: nothing is
    reported, because the default is not visible.
  - **Not reported:** a Java/Kotlin class that also writes to a cache or Redis
    with a TTL (`opsForValue().set(k, v, n, TimeUnit.X)`, `.expire(`,
    `setCacheObject(k, v, n, TimeUnit.X)`, a `Duration`), where the store ends the
    session; commented-out code; test, spec, fixture, example, mock, seed,
    vendored, minified, bundled and generated files.
  - **Known false negatives:** a payload built by a call or carrying a spread
    (`jwt.sign(buildClaims(u), key)`, `{...user}`), an options variable that is a
    parameter, a jjwt builder finished in another function, Go claims built by a
    helper, and a verify tolerance that is not a product of integer literals. A
    helper that signs a payload it is handed (`jwt.sign(payload, key)` with a
    parameter) is reported at medium confidence.
  - Maps to ISO 27001 A.8.28 and the STRIDE categories spoofing and elevation
    of privilege. The rule count goes from 1537 to 1538.

- APPCFG-014 (CWE-613, low severity, medium confidence): a session or token
  lifetime written in configuration or code that exceeds the NIST SP 800-63B
  rev 4 AAL2 re-authentication limits, more than 1 hour idle or more than 24
  hours absolute. Exactly 1 hour idle and exactly 24 hours absolute are not
  reported. Read in all eight languages: Spring Boot session timeouts and
  session cookie max-age, Sa-Token `timeout` (`-1` is reported as unbounded)
  and `active-timeout`, JWT expiration keys under a jwt, token or auth parent,
  php.ini and `ini_set` `session.gc_maxlifetime`, Laravel `config/session.php`
  `lifetime`, Django `SESSION_COOKIE_AGE`, Flask `PERMANENT_SESSION_LIFETIME`,
  express-session and cookie-session `maxAge`, `res.cookie` and `set_cookie`
  on a session or token cookie, Rails `expire_after`, ASP.NET Core
  `ExpireTimeSpan` and `IdleTimeout`, gorilla/sessions `MaxAge`, scs
  `Lifetime` and `IdleTimeout`, and named session, login, auth, token and
  cookie lifetime constants whose unit the code states. Metadata carries
  `kind` (idle or absolute), `configured` and `hours`. Not reported: refresh
  tokens and remember-me cookies (long-lived by design), invitation, reset,
  verification, OTP, API key, cache and lock lifetimes, connection and I/O
  timeouts, a number whose unit cannot be told (`SESSION_TIMEOUT = 30`), a
  whole number of hours of milliseconds under a unit-less JWT key
  (`86400000`), a disabled Sa-Token idle check, configuration named for
  development, local use, tests or CI, and test, fixture and example files.
  A framework default the code never states (Django's two weeks, Sa-Token's
  30 days) is not reported.
- AUTHN-006 now covers Go, C#, PHP, Ruby, Kotlin and Java, with the same
  proposition and counterexamples (a function writes a user's new password hash
  and persists it without ending that user's other sessions or tokens; account
  creation, reset-token clearing and the rest are as before). Writes read: Go
  `user.PasswordHash = hash`, `PasswordHash: hash` in an update, GORM
  `Update("password_hash", ...)`/`Updates(`/`Save(`, `database/sql` and sqlx
  `UPDATE ... SET password_hash`; C# `user.PasswordHash =
  _hasher.HashPassword(...)` with `SaveChanges`/`UpdateAsync`, EF `SetProperty`;
  PHP/Laravel `$user->password = Hash::make(...)`, `->update(['password' => ...])`,
  `forceFill`, `setPassword`; Ruby/Rails `user.password = ...; user.save`,
  `update(password: ...)`, `update_column(:password_digest, ...)`, Sinatra route
  blocks. A column named `password` counts only when its value is produced in the
  same function by a hash call (`bcrypt.GenerateFromPassword`, `Hash::make`,
  `HashPassword`, `encoder.encode`), so a binder (`u.Password = req.Password`) is
  not a change; Ruby is the exception because ActiveRecord hashes on assignment.
  - **Java and Kotlin are narrower**, because bare `setPassword` setters measured
    about 90% noise (entity mappers, form binders): the value must come from a
    hash call in the same method (`passwordEncoder.encode(`, `BCrypt.hashpw(`,
    Argon2 `hash(`), directly or through a local; the method must persist
    (`save`, `saveAndFlush`, `merge`, `persist`, `update`, JdbcTemplate
    `UPDATE ... SET`); and it must not be account creation (`create`, `register`,
    `signup` in the name, `new User(`, `builder()` with no lookup before it).
  - **Not reported:** invalidation per framework (`Delete(&Session{})`,
    `TokenVersion++`; `UpdateSecurityStampAsync`, `Session.Clear`;
    `Auth::logoutOtherDevices`, `session()->invalidate()`/`regenerate()`, Sanctum
    `->tokens()->delete()`, `remember_token` rotation; `sign_out_all_scopes`,
    `reset_session`, `user.sessions.destroy_all`, `regenerate_auth_token`;
    `SessionRegistry`/`expireNow()`, `FindByIndexNameSessionRepository`,
    `tokenRepository.deleteAllByUser`); APIs that rotate on their own (ASP.NET
    Identity `ChangePasswordAsync`/`ResetPasswordAsync`/`AddPasswordAsync`, Devise
    `update_with_password`/`reset_password` and any file declaring `devise
    :database_authenticatable`); `bypass_sign_in` does not count, since it ends no
    other session. A call on a reset token (`resetTokenRepository.delete(token)`)
    does not count as invalidation in these languages either.
- AUTHN-002 (CWE-307) now also reports each password-check site (`site:
  credential check`) a login route makes or reaches in Laravel, Go (net/http,
  gin, echo, chi, gorilla/mux), ASP.NET Core (controllers and minimal APIs),
  Rails and actix-web, as it already did for Express, Fastify, Next, NestJS,
  Django, Flask, FastAPI, Spring and JAX-RS. The handler's own body is read, one
  hop of callees (a method of the same class, a function of the same Go
  package, a service class a field's declared type names) and a second hop that
  stays in the callee's file or class. New check idioms: `bcrypt.CompareHash
  AndPassword`, `argon2.IDKey`/`scrypt.Key` compared in constant time,
  `Hash::check`, `password_verify`, `Auth::attempt`, `PasswordSignInAsync`,
  `CheckPasswordAsync`, `VerifyHashedPassword`, `BCrypt.Verify`, `.authenticate(`,
  `valid_password?`, `authenticate_by`, `bcrypt::verify`, `verify_password`,
  `pbkdf2::...verify`. The route is now also read for limiters in these
  frameworks (`throttle:` middleware and `RateLimiter::`, `[EnableRateLimiting]`
  and `.RequireRateLimiting`, Rails `rate_limit`, callbacks, `Rack::Attack` and
  Devise `:lockable`, `httprate`/`tollbooth`/`rate.NewLimiter` middleware, actix
  `Governor`), and `lockoutOnFailure: false`, `LockoutEnd = null`,
  `ResetAccessFailedCount*` and `RateLimiter::clear` no longer count as one.
- CRYPTO-002 (predictable randomness for a security value, CWE-338) now covers
  C#, PHP, Ruby and Kotlin, with the same security-name binding, identifier-name
  veto and six-digit code shape; `Guid.NewGuid()`, `Str::random`, `SecureRandom`
  and `java.security.SecureRandom` are not reported.
- DATA-013 (cleartext storage of a sensitive identifier, CWE-312) now covers Go,
  C#, PHP and Ruby: GORM, EF Core, Eloquent/Doctrine and ActiveRecord writes,
  SQL strings, `os.WriteFile`/`File.WriteAllText`/`file_put_contents`/`File.write`,
  with the same protections (encryption, hashing, last-4 truncation, `encrypts`
  and `encrypted` casts declared in the same file).
- AUTHZ-002 (CWE-807, high severity, medium confidence): an access decision made
  on a client-controlled value. A role- or privilege-like value (name or literal
  says role, admin, badge, tier, scope, staff, executive, trusted_*, ...) read
  from an HTTP header, a cookie or the query string, directly or through a local
  and one alias, and compared with a string literal (`==`, `===`, `!=`, `.equals`,
  `in (...)`) in an `if`, `elif` or ternary. Any caller sets that header or
  cookie, so the branch grants whatever it guards. Covers, per language:
  Python (Django, Flask, FastAPI `Header`/`Cookie`/`Query`), JavaScript/TypeScript
  (Express, Next, NestJS, `switch`), Java (servlet, Spring `@RequestHeader`,
  `@CookieValue`, `@RequestParam` on GET), Kotlin (Spring in `name: Type` form,
  Ktor `call.request.headers/cookies/queryParameters`, `when`), Go (`net/http`,
  gin, echo, fiber; `if v := ...; v == ".."`, `strings.EqualFold`, `switch`;
  `FormValue` only in a handler that checks for GET), C# (`Request.Headers/
  Cookies/Query`, `TryGetValue`, `[FromHeader]`, `[FromQuery]`, `Equals`, `switch`),
  PHP (`$_COOKIE`, `$_GET`, `$_SERVER["HTTP_*"]`, `getallheaders()`, Laravel and
  Symfony request accessors, `in_array`, `switch`) and Ruby (`cookies[:x]`,
  `request.headers`, `request.env["HTTP_*"]`, `params[:x]` only inside an
  index/show/search-style action, `%w[..].include?`, `case`/`when`; signed and
  encrypted cookies are not sources). Rust, Scala, Swift, C/C++ and the other
  languages are not read.
  Not reported: values from the session, a verified token or the user record; the
  request body; null, typeof and membership checks; a branch that only builds a
  query filter; sort/format/lang names and Accept, Authorization, CSRF headers;
  test, example, docs, vendored and browser-side files. Known false negatives:
  helper functions (`isAdmin(req)`), switch/match, Java `getCookies()` loops,
  a comparison assigned to a boolean. The finding carries the source kind and
  the value's name, never the value. Maps to ISO 27001 A.8.28.
- DATA-013 (CWE-312, medium severity, medium confidence): a highly sensitive
  personal or financial identifier persisted in cleartext.
  - **Reported:** in Python, JS/TS, Java and Kotlin, a social security number,
    card number or CVV, bank account number or IBAN, or a tax,
    passport or national ID (matched as words of a field, key or variable name
    in any case style; `pan` and `tin` only as the whole name) written to a
    database (ORM insert, create, update or save, `.values({...})`,
    `data: {...}`, `INSERT INTO` / `UPDATE ... SET`), a file (`write_text`,
    `json.dump`, `writeFile`) or browser storage (`localStorage.setItem`), with
    no encryption, hashing, tokenization or masking in the value. Also a field
    assigned on an entity (`account.ssn = x`, `entity.setSsn(x)`),
    a constructor keyword or a builder call whose object is saved in the same
    function. Reported at the line of the sensitive name, one finding per
    line; metadata carries `cwe`, `identifier` (ssn, card, bank, government)
    and `store`. The value is never in the finding.
  - **Not reported:** a bank routing number or sort code (a public
    identifier of the bank, not of an account); a value truncated to its last
    four characters (`.slice(-4)`, `x[-4:]`, `takeLast(4)`, `right(x, 4)`); a value passed through encrypt, cipher, fernet, kms,
    vault, seal, hash, hmac, tokenize, mask, redact or last4, or assigned from
    one earlier; a name that says it is protected (`ssnEncrypted`, `ssn_hash`,
    `ssnLast4`, `cardToken`) or is a flag; reads and criteria (`where`,
    `findOne`, `filter`, the first argument of `updateOne`); a model or schema
    declaration alone; plain `account_number`, date of birth, e-mail, phone,
    address and names; literal values; requests to a payment processor;
    comments; test, spec, fixture, seed, migration, example, docs, mock, story,
    static, public, plugins, vendored, minified and generated files.
  - **Known false negatives:** Go, C#, PHP and Ruby; a record built in another
    function or in a variable passed to the write call; `get_or_create` and
    `update_or_create` lookup keywords; stream `write`; an ORM call outside the
    sink list; a field not named for the identifier.
  - Maps to ISO 27001 A.8.24 through its CWE, and to A.5.34 and A.8.12.
- **CRYPTO-002 (CWE-338) covers JavaScript/TypeScript, one-time codes and the
  six-digit code shape.** Found on the RealVuln dev split, where the code was
  plainly generating a guessable secret and the rule said nothing.
  - **JavaScript and TypeScript** (`.js .jsx .ts .tsx .mjs .cjs`):
    `Math.random()` and `crypto.pseudoRandomBytes` producing a value named for a
    security use — `const resetToken = Math.random().toString(36)…`, an
    object-literal key, a callback body, or a producer function such as
    `issueChangeToken() { return Math.random()… }`. An element pick
    (`items[Math.floor(Math.random() * items.length)]`), a JSX `key={…}`,
    animation, colour, jitter, delay and retry stay quiet, as do test, spec,
    fixture, seed, mock, story and minified files. `crypto.randomInt`,
    `randomBytes`, `randomUUID` and `getRandomValues` never fire.
  - **One-time codes, in every language.** `pin`, and `code` as a word beside
    `access`, `invite`, `verification`, `reset`, `recovery`, `login`, `confirm`,
    `activation`, `release`, `unlock`, `redeem`, `otp`, `sms`, `mfa`, `coupon`,
    `voucher`, `promo` or `one-time`, now count as security names
    (`inviteCode`, `smsCode`, `generateCouponCode()`). A bare `code`
    (`statusCode`, `errorCode`, `countryCode`, `zipCode`) still does not.
  - **The code shape.** A numeric draw over six or more decimal digits
    (`nextInt(100000, 1000000)`, `random.randint(100000, 999999)`,
    `Math.floor(Math.random() * 1000000)`, `(long)(Math.random() * 1_000_000_000L)`)
    is a code, not a choice: it lets a bare `code` accuse, and accuses on its own
    unless a benign word, a quantity name or a `len()`/subscript pick says
    otherwise. Identifier-style names (`id`, `uid`, `uuid`, `ref`, `reference`,
    `slug`, `prefix`, `suffix`, `name`, `filename`, `tag`, `label`, as words:
    `memberId`, `orderReference`) veto the shape, since a random six-digit
    number is how such values are made unique; a security word beside them
    still accuses. A Python string joined from an alphabet
    (`"".join(random.choice(alphabet) …)`) assigned to `code` counts too.
  - **Java**: commons-lang `RandomUtils.next*` and a `ThreadLocalRandom.current()`
    held in a local are now drawn from, alongside `Math.random`,
    `ThreadLocalRandom.current().nextInt`, `new Random().nextInt` and
    `RandomStringUtils.random*`.
  - The finding is still CWE-338, high severity, medium confidence. Presentation
    words (animation, particle, colour, opacity, confetti, spawn, hue) now veto
    in every language. The rule count is unchanged.

- APPCFG-012 (CWE-523, high severity, medium confidence): a credential sent to
  a plain `http://` endpoint. Anyone on the network path reads it, and a
  credential in a query string is also logged by every proxy.
  - **Reported:** in JS/TS, Python, Java and Kotlin, a request whose URL is an
    `http://` literal (an argument of the request call, or assigned to a name,
    including the fallback default of an environment lookup, that a request in
    the same function or block uses; one alias hop is followed) to a
    non-local host, where that same request carries a credential: a query
    parameter (`api_key`, `token`, `password`, `secret`, ...), an
    `Authorization` or `X-Api-Key` header, basic or bearer authentication,
    userinfo in the URL, or a credential-named parameter or body field. A host
    that is an interpolation (`http://${HOST}/...`) is reported. Reported at
    the `http://` literal, one finding per literal; metadata names the carriers
    seen (query, header, auth, body). The credential is never in the finding.
  - **Not reported:** `https://`; an http URL whose request carries no
    credential, or whose credential belongs to another request in the same
    function; localhost, 127.x, 0.0.0.0, `[::1]`, `*.local`, `*.localhost`,
    `host.docker.internal`, `*.svc`, `*.cluster.local` and bare container host
    names (`http://billing:8080`); `*.internal` and private IP ranges are still
    reported; XML namespace and schema URLs; URLs in comments, inside HTML or
    e-mail template strings or sentences, and scheme tests or replacements
    (`startsWith("http://")`); minified, bundled, vendored, built, generated,
    test, fixture, example, mock, seed, story and static files.
  - **Known false negatives:** in JS/TS, Python, Java and Kotlin, headers set by
    a separate statement (`setRequestProperty`, `headers["Authorization"] = ...`); a base
    URL set on a client constructor or axios `baseURL`; more than two aliases;
    a bare container host name that is a real remote host.
  - Maps to ISO 27001 A.8.24 through its CWE.
- APPCFG-012 now covers Go, C#, PHP and Ruby: `net/http` and resty, `HttpClient`,
  `HttpRequestMessage`, `WebClient` and RestSharp, `file_get_contents`, curl,
  Guzzle and Laravel `Http`, `Net::HTTP`, HTTParty, Faraday and RestClient. For
  these four the credential may be set on the request object in a later
  statement of the same function (`req.Header.Set("Authorization", ...)`,
  `request.Headers.Add(...)`, `curl_setopt($ch, CURLOPT_HTTPHEADER, ...)`,
  `req["Authorization"] = ...`, `client.DefaultRequestHeaders`); a credential on
  a different request object in the function is not counted.
- AUTHN-006 (CWE-613, medium): password changed without ending the user's other
  sessions or tokens, in JavaScript/TypeScript and Python (the entry above adds
  Go, C#, PHP, Ruby, Kotlin and Java). Inside one function, a
  password hash is written to a user record (`user.passwordHash = ...`,
  `passwordHash: ...` or `{ passwordHash }` in update data, `UPDATE ... SET
  password_hash`, Python `set_password(...)`, `hashed_password = ...`, or a
  `const passwordHash = await hash(...)` that goes on into an update), the
  function persists with an update-shaped call (`.update(`, `.save(`, `.set(`,
  `.commit(`, `UPDATE ... SET`), and nothing in it invalidates sessions or
  tokens. Reported at the write (at the local for a hash local).
  - **Not reported:** a function that deletes, destroys, revokes or invalidates
    sessions or tokens, calls a helper whose name says so, bumps a
    `tokenVersion`/`sessionVersion`/`authVersion`/`securityStamp`, records
    `passwordChangedAt`/`tokensValidAfter`/`credentialsChangedAt`, rotates a
    `jti`, or calls Django's `update_session_auth_hash`; clearing only a
    password-reset or verification token does not count; account creation
    (register, signup, `.create(`, insert, `new User(`); a hash local that only
    feeds a lookup; destructuring that strips the hash; seed, migration,
    fixture, test, mock, declaration, generated, minified and client-side files.
- APPCFG-011 (CWE-798, high severity, medium confidence): a credential set to a
  well-known default or dictionary password in source or deployment
  configuration. Unlike the secrets rules, which treat `password`, `admin` and
  `changeme` as placeholders because their claim is a leaked secret, this one
  claims that anyone who knows the usual defaults can log in.
  - **Reported:** a password-named key, variable, field or parameter (password,
    passwd, pwd, passcode, `*_pass`) assigned, defaulted or passed a dictionary
    value (`admin`, `123456`, `root`, `changeme`, ...) or a value equal to a
    username literal on the same or an adjacent line, in Python, Java/Kotlin,
    JS/TS, Go, Ruby, PHP, C#, YAML, `.properties`, `.env`, shell, Dockerfile,
    Terraform (including `variable "x_password" { default = ... }`), TOML and
    INI; the fallback of an environment lookup (`os.getenv("X", "postgres")`,
    `process.env.X || 'admin'`, `${X:-secret}`); a credential compared with any
    literal of three or more characters (`password == 'dsvpwa'`,
    `"admin".equals(password)`).
  - **Not reported:** references (`${X}`, `{{ .Values.x }}`, `%(x)s`,
    `os.getenv(...)`, `<password>`), empty values; names about a password
    (label, hint, field, policy, length, hash, url, i18n key, ...); a value that
    is the key's own label (`password=Password`); message bundles and locale
    directories; test, fixture, mock, example, sample and template files,
    docs, generated and vendored files; comparisons with empty/None/null or
    another identifier; a password-named literal that is not in the dictionary
    (the secrets rules' claim). The value is never put in the finding.
  - **Reported once.** Where another rule already reports a hardcoded
    credential (CWE-798) on the same line, such as IAC-225 for any password literal in
    YAML or APPCFG-007 for a secret's fallback, APPCFG-011 yields, and the scan
    records the withheld finding with its reason. On the RealVuln dev split 150
    of 235 APPCFG-011 findings repeated such a line, and none was a true
    positive the other rule missed.

- UPLOAD-001 (CWE-434, medium severity, medium confidence): unrestricted file
  upload, new analyzer covering Python, JavaScript/TypeScript and Java. Inside
  one function, an uploaded file, bytes read from it, or the raw request body
  is written to the server's filesystem and nothing in the function checks its
  type.
  - **Uploads:** `request.files`/`request.FILES` (index, `get`, `getlist`,
    loops), a FastAPI `UploadFile` parameter, `request.body`/`request.data`/
    `get_data()`, a Django form bound to `request.FILES`; `req.file`,
    `req.files`, `formData.get(...)` used as a File, a NestJS
    `@UploadedFile()`, a `req.body` value decoded from base64; Spring
    `MultipartFile`, servlet `Part`. Names derived from them (`read()`,
    `arrayBuffer()`, `getBytes()`, `getInputStream()`, `.buffer`, `.stream`,
    `.file`, re-assignment) are followed.
  - **Writes:** `save`/`transferTo`/`mv`/`write` on the upload, a storage
    `.save(name, upload)`, `Files.copy`/`Files.write`, `FileOutputStream`,
    commons-io copy helpers, `fs.writeFile*`, pipes into `createWriteStream`,
    `write_bytes`, a file opened for writing, `shutil.copyfileobj`, a Django
    form's `.save()`.
  - **Not reported:** a function that checks the type (an allowlist, an
    `endswith`/`endsWith`, a compared `splitext`/`extname`, a compared content
    type, magic-byte sniffing, multer `fileFilter`, Django validators,
    `clean_<field>`, a `validate_file`/`isImage` helper); a write whose
    receiver or argument is not the upload (a model or repository `.save()`,
    PIL `image.save(buffer)`, the file's name); client-side and vendored code,
    test paths and generated files.

- AUTHN-005 (CWE-204, medium): account enumeration. A login, sign-in or
  password-reset path (named so, or registered on such a route, or Spring's
  `loadUserByUsername`) answers that the account does not exist: "No account
  is registered with that address", "User [x] not found", "用户不存在",
  `no_portal_account`. Not reported: one message for both cases ("Invalid
  email or password", "If that account exists…"), Spring's
  `UsernameNotFoundException` (hidden by default), log lines, lookups by an
  id the caller already holds, and paths that are not authentication.
- CRYPTO-003 (CWE-916, high severity, medium confidence): a password hashed
  with too little work, in Java/Kotlin, JavaScript/TypeScript and Python.
  - a fast digest (MD5, SHA-1, SHA-2: `hashlib`, `createHash`, CryptoJS,
    Spring/Commons `DigestUtils`, `MessageDigest`, Guava `Hashing`, a bare
    `md5()`/`sha256()` helper) of a value named as a password, passphrase,
    passcode, PIN or credential, or stored into a name that says it holds
    one's digest (`passwordHash = …`, `setPinHash(…)`);
  - PBKDF2 below 10,000 iterations (`PBEKeySpec`, `pbkdf2_hmac`,
    `pbkdf2Sync`) and bcrypt below cost 10, read from a literal, a
    `x || 4` fallback, or a constant in the same file.
  - Not reported: digests of tokens, nonces and reset tokens; HTTP Digest
    and MONGODB-CR protocol hashes; the Pwned Passwords range API; calls
    written in strings or comments.
- APPCFG-009 (CWE-1021, medium): framing protection switched off. Spring
  Security `frameOptions().disable()` and `headers().disable()` (all three
  spellings, and the Kotlin DSL); X-Frame-Options set to `ALLOWALL` or `*`,
  or removed from the response; `frame-ancestors *`; helmet
  `frameguard: false` / `xFrameOptions: false`; Django
  `@xframe_options_exempt` and `X_FRAME_OPTIONS = 'ALLOWALL'`. A header
  removed and `frame-ancestors *` set on the next line are one finding.
- APPCFG-010 (CWE-384, medium): Spring Security session fixation protection
  set to `none`, so the pre-login session id survives authentication.
- Tree-sitter front ends for C#, PHP, Ruby and Kotlin taint extraction,
  on by default, behind the same A/B gate as Python, JavaScript/TypeScript
  and Java (ADR 0006). The tree supplies which physical lines form one
  statement, so SQL or a command built across several lines
  (`$q = "SELECT ..." .` / `"WHERE id = " .` / `$id;`) reaches its sink
  where the line segmenter read it as separate statements. The same binary
  with and without the front ends, over 27 public repositories: C# +2 / -0
  findings, PHP +5 / -0 (one false positive that a one-line version of the
  statement also produces), Kotlin no change, Ruby +1 / -0. Ruby joins only a
  multi-line operator expression, not a whole method chain: joining chains
  was measured and added 20 false positives. A file the parser declines (a
  grammar error, too large) is segmented as before. `NOX_TAINT_TREESITTER`
  selects the languages, for an A/B.
  - **Grammars:** `tree-sitter-c-sharp` v0.24.0, `tree-sitter-php` v0.25.2
    (the `php` grammar, so a file with HTML around its `<?php` parses),
    `tree-sitter-ruby` v0.23.1 and `tree-sitter-grammars/tree-sitter-kotlin`
    v1.1.0, pinned by commit and rebuilt byte-for-byte by
    `scripts/treesitter/build.sh --check`.
  - **Binary size:** +14.4 MB (C# 7.4, Kotlin 3.6, Ruby 2.2, PHP 1.2).
    Parse budgets and sizes are in
    docs/benchmarks/2026-11-23-treesitter-budget.
  - **A finding can move line.** A finding on a statement that
    spans lines can be reported on the statement's first line, as it can be
    for Java and JavaScript, so a baseline entry for such a finding in these
    languages can need refreshing.
- Tree-sitter front ends for Scala, Swift and Rust taint extraction,
  on by default, behind the same A/B gate as the other languages (ADR 0006).
  Each joins the physical lines of a multi-line operator expression, so SQL or
  a command concatenated across lines (`val q = "SELECT ..." +` / `id`)
  reaches its sink where the line segmenter read two statements. Like Ruby, and
  unlike Java, they join only the binary expression and not the whole
  statement: a probe showed a method chain read whole puts a constant-argument
  sink and a tainted variable in one statement, a false positive. The same
  binary with and without the front ends, over 22 public repositories: no
  finding added or dropped in any language, so the gain is shown by unit tests
  and probe files, not by the corpus. A file the parser declines is segmented
  as before. `NOX_TAINT_TREESITTER` selects the languages, for an A/B.
  - **Grammars:** `tree-sitter-scala` v0.26.14, `alex-pinkus/tree-sitter-swift`
    0.7.4 and `tree-sitter-rust` v0.24.2, pinned by commit and rebuilt byte-for-byte by
    `scripts/treesitter/build.sh --check`.
  - **Binary size:** +10.3 MB (Scala 4.7, Swift 4.3, Rust 1.2). On
    Signal-iOS, a Swift-heavy repository, a code-only scan used 85% more CPU
    time with the Swift front end on (151 s to 279 s user). Parse budgets
    and sizes are in docs/benchmarks/2026-11-23-treesitter-budget.
  - **Error trees:** the share of files that fall back to the line segmenter
    is 0.1% for Scala, 8.1% for Swift and 9.1% for Rust.
  - **C/C++ not included:** `tree-sitter-cpp` gave an error tree for 47.6% of
    C/C++ files (56% of `.c`), so half the files would pay for the parse and
    fall back anyway; `tree-sitter-c` for `.c` files is to be tried first.
  - **Go stays on go/ast.**
- Tree-sitter front end for C (`.c` files) taint extraction, on by default
  (ADR 0006). It joins a statement across lines: a declaration whose
  initializer starts on the next line (`char *cmd =` / `getenv("CMD");`), an
  assignment, cast or ternary continued, and a `return` whose value is on the
  next line. The line segmenter read each as two statements, so `cmd` was
  assigned from nothing, and a helper returning `getenv(...)` that way did not
  count as returning taint. C has no method chains, so it joins whole
  statements; a declaration is joined per declarator. C++ and headers keep the
  line segmenter.
  - **Error trees are used locally.** Parsed without its preprocessor, 53% of
    `.c` files have an error somewhere (unknown macros, conditionals inside a
    statement; busybox 94%). A join is taken only from a statement that holds
    no error and lies inside none, and the rest of the file is segmented as
    before, so an error costs its own statements, not the file. ADR 0006,
    rule 3, is amended for front ends that only add joins.
  - **Grammar:** `tree-sitter-c` v0.24.2, pinned by commit, +0.7 MB.
  - **A/B** over eight C repositories (the same binary with and without the
    front end): 211 to 212 findings, the one added an environment-to-path
    flow in git whose stated path runs through field-insensitive struct
    taint, the same class as the environment-to-path finding git already
    had. RealVuln's three `.c` files report the same. On redis a code-only
    scan used 77% more CPU time (14.5 s to 25.5 s user), the cost of the
    parse. The gain is shown by unit tests and a probe file, not the corpus.
- Taint extraction for Perl, PowerShell, Objective-C, Lua, Elixir, Dart and
  Groovy continues a statement split after an operator or an assignment
  (`local cmd = "ls " ..` / `os.getenv("DIR")`, `my $c =` / `$ENV{X};`,
  PowerShell's backtick). The line segmenter continued a line only inside
  brackets, so each of these lost its flow. Each language lists only operators
  that cannot end a statement in it (a Perl line may end in a regex's `/`, a
  Dart one in a nullable type's `?`); comments are ignored and a string counts
  as an operand. These languages stay on the line segmenter: a probe found no
  other gap a parse tree would close, so no grammar is added for them.
- Tree-sitter front end for C++ (`.cpp`, `.cc`, `.cxx`) taint extraction, on
  by default. It joins what the C front end joins, and a multi-line operator
  expression (`std::string("ls ") +` / `getenv("CMD")`), reading error trees
  per statement as C does (16.7% of C++ files have an error somewhere). A
  statement holding a chained call (`db.exec("x").bind(id)`, `p->f()->g()`)
  is not joined: read whole it would call the sink with a constant and read
  the tainted argument in one statement. Headers keep the line segmenter.
  - **Grammar:** `tree-sitter-cpp` v0.23.4, pinned by commit, +3.6 MB.
  - **A/B** over seven C++ repositories and three C repositories with C++
    sources: 141 to 141 findings, none added or dropped. On poco a code-only
    scan used 38% more CPU time (63 s to 87 s user).

- APPCFG-001 debug mode (CWE-215) extended.
  - **Django:** `DEBUG` read from the environment with a default that turns
    it on, as in `os.environ.get("DJANGO_DEBUG", "1") == "1"`,
    `env_bool("DEBUG", True)` and `config("DEBUG", default=True)`. Only a
    non-development settings module counts.
  - **Tornado:** `Application(..., debug=True)` and a `"debug": True`
    settings dict.
  - **Spring and JSF configuration outside dev/local/test profiles:**
    - stack traces in error responses: `include-stacktrace` set to
      `always` or `on-param`;
    - every actuator endpoint exposed over HTTP: `exposure.include=*`;
    - the H2 web console enabled;
    - JSF `PROJECT_STAGE` set to Development.

- LOGLEAK-001 sensitive data written to a log (CWE-532), new analyzer
  covering JavaScript/TypeScript, Python and Java.
  - **Log calls read:** `console.*`, a logger's level methods
    (pino/winston/NestJS, Python `logging`, SLF4J/Log4j/JUL/JBoss),
    `print`, `System.out`.
  - **Reported when given:** a credential's value (password, token, secret,
    API key, cookie, card, national id or account number, by name); an
    Authorization, Cookie or API-key header; a request's whole body or
    header set, directly or through a local name assigned from it; a
    sign-in, sign-up or reset form object.
  - **Configuration:** a Django settings module that is not a development
    one with the console or file e-mail backend (every password-reset link
    goes to the log); a sqlite `set_trace_callback(print)` or logger.
  - **Not reported:** a credential's name in the message text; names about
    the credential (`tokenType`, `passwordLength`, `tokenId`); a value only
    measured, tested or passed through another call (`token.length`,
    `isExpired(token)`, `mask(token)`); one field of a request body; browser
    code.

- ERRLEAK-001 exception detail in the HTTP response (CWE-209), new analyzer
  covering JavaScript/TypeScript, Python and Java. Inside an exception
  handler, the caught exception's detail is written into the response.
  - **Handlers:** a catch block, promise `.catch`, a node-style callback,
    Express error middleware, Python `except`, Flask/FastAPI error handlers,
    Spring `@ExceptionHandler`.
  - **Detail:** the stack trace, the whole object, a traceback, driver detail,
    or the message of an exception of a generic type (`Exception`, database
    and IO errors, an untyped JavaScript catch).
  - **Responses:** Express/Fastify/Koa/Next.js, Flask/Django/FastAPI response
    builders, Spring `ResponseEntity`, the servlet writer, model and flash
    attributes, Struts action errors, `sendError`. A `return` counts in a view,
    an error handler or a controller.
  - **Aliases:** `msg = e.getMessage()`, `const err = error as Error`, and a
    Flask `error = f"...{e}"` rendered after the block.
  - **Not reported:** the message of a specific exception type; a message in
    a JavaScript catch that tells error kinds apart; a message sent as a 4xx
    from an untyped JavaScript catch (the application's own validation
    errors); log calls.

- AUTHN-002 credential check without attempt limiting (CWE-307): an
  unauthenticated login, OTP/second-factor or token-consuming password-reset
  route -- named so by the end of its path, or by a password comparison in
  its handler -- with no rate limiter, throttle, lockout or CAPTCHA on the
  route, its router, the application or the handler. Spring Security
  `formLogin()` and `httpBasic()` are reported where configured unless the
  repository counts attempts. A Django finding is reported at the view, where
  the limiting decorator goes. Over every route reader nox has.

- AUTHN-004 CSRF on session routes (CWE-352), Flask and Express: a POST
  authenticated by the session cookie -- Flask-Login, Flask's session,
  express-session, cookie-session -- in an application with no CSRF library
  or token check and a session cookie not set SameSite. Not reported:
  - a handler that reads only a JSON body;
  - PUT, PATCH and DELETE, which need a CORS preflight;
  - token-authenticated routes;
  - login and sign-up routes, which write the session rather than use it.

- AUTHN-003 account creation or message issuance without throttling
  (CWE-770): the same proposition over registration, forgot-password,
  reset-request and one-time-code issuing routes.

- PROTO-001 prototype pollution (CWE-1321), JavaScript and TypeScript: a
  recursive merge that loops over an object's keys and recurses into
  `target[key]` (or assigns its own recursion there) with no
  `__proto__`/`constructor`/`prototype` check. Reported at the recursive
  call; a shallow copy, a recursion not keyed by the loop, or a body that
  names the unsafe keys is not. `hasOwnProperty` is not a guard: a parsed
  `"__proto__"` key is an own property.

- TAINT-014 mass assignment for Java: a request-bound object (`@RequestBody`,
  `@ModelAttribute`, `@BeanParam`, `@Body` of an object or map type) copied
  onto a bean with `BeanUtils.copyProperties` -- Spring's source slot, or
  Apache Commons' `orig` slot, chosen by the file's import -- and
  `BeanWrapper.setPropertyValue` with a property name from the request.

- TAINT-014 mass assignment for Python: the whole request mapping --
  `request.get_json()`, `request.json`, `request.form`, `request.POST`,
  `request.data`, `json.loads(request.body...)` -- merged with `.update()` or
  `__dict__.update()`, or passed as `**kwargs` (`User(**data)`,
  `objects.create(**data)`); and `setattr(obj, name, value)` with an attribute
  name the client chose.

- TAINT-014: mass assignment (CWE-915) in JavaScript and TypeScript. The whole
  request object -- `req.body`, a NestJS `@Body()` DTO, or a copy or spread of
  either -- written onto a record: `Object.assign(record, body)` (the source,
  not the target), Mongoose/Sequelize/TypeORM/Prisma `create`, `update`,
  `updateOne`, `findByIdAndUpdate`, `save`, `merge`, `upsert`. A field read
  from the request and written by name, `@Body('name')`, or a body narrowed
  by a helper (`pick(body, [...])`) is not reported. The taint engine marks
  values that are the whole request object for this.

- APPCFG-008: Spring Security configuration switches CSRF protection off
  (`csrf().disable()`, `csrf(c -> c.disable())`,
  `csrf(AbstractHttpConfigurer::disable)`, `CsrfSpec::disable`) or exempts
  routes from it (`ignoringRequestMatchers`, `ignoringAntMatchers`), and
  the Kotlin DSL `csrf { disable() }`. Django and Flask too:
  - a settings module whose `MIDDLEWARE` keeps sessions but not
    `CsrfViewMiddleware` (commented out or never listed);
  - `csrf_exempt(view)` in a URL pattern;
  - a Django REST framework `enforce_csrf` that does nothing;
  - Flask-WTF `@csrf.exempt` and `WTF_CSRF_ENABLED = False`;
  - `@csrf_exempt` on a view that changes state on a submitted request.
  An exempt view is not reported when it serves only safe methods, only
  reads, or authenticates by a header, an API key or a signature; there the
  exemption is the fix. CWE-352, medium severity, medium confidence: an API
  authenticated only by bearer tokens is not exposed, and the finding says
  so.

- Java path traversal (TAINT-004): an uploaded file's name -- Spring
  `MultipartFile.getOriginalFilename()`, Servlet `Part.getSubmittedFileName()`
  -- is a request source, and `Files.readAttributes`, `getAttribute`, `list`,
  `walk`, `find`, `newByteChannel`, `move`, `deleteIfExists`,
  `createDirectories`, `createDirectory`, `createFile`, `size` and
  `getLastModifiedTime` are sinks.

- Open redirect sinks for Java (TAINT-007): a Spring MVC view name built as
  `"redirect:" + value` (returned, assigned, or passed to `ModelAndView`),
  `new RedirectView(url)`, JAX-RS `Response.seeOther`/`temporaryRedirect`,
  Micronaut `HttpResponse.redirect`/`seeOther`/`temporaryRedirect`/
  `permanentRedirect`. A fixed target, or a value after a fixed path on the
  same site (`"redirect:/items/" + id`, `URI.create("/cohorts/" + id)`,
  `sendRedirect("/items?id=" + id)`), is not reported; a protocol-relative
  `"//"` prefix is.

- APPCFG-007: a secret setting in Spring `application*`/`bootstrap*`
  configuration or a Compose file falls back to a literal when its
  environment variable is unset (`password: ${DB_PASSWORD:...}`,
  `JWT_SECRET: ${JWT_SECRET:-...}`; CWE-798, medium). Not reported without a
  default, with an empty one, with Compose's `:?`, with a default that is
  another placeholder, or for a setting about a secret (a TTL, a header, a
  key-store type). The value is never put in the finding. Mapped to ISO 27001
  A.5.17.

- TAINT-013: log injection (CWE-117, low severity, low confidence). A request
  value reaches a call on an application logger -- a Java `Logger`/`Log` local
  or field (SLF4J, Log4j, JUL, JBoss, Commons Logging) or the `log` a Lombok
  logging annotation injects; NestJS `Logger`, winston, pino, bunyan, log4js
  or `console.*`; Python `logging.*` or a `logging.getLogger` logger.
  Placeholder arguments count: SLF4J and `logging` do not strip CR/LF. Not
  reported after `Encode.forJava`, `StringEscapeUtils.escapeJava`,
  `JSON.stringify`, `repr` or `json.dumps`, nor from environment variables,
  system properties or command-line arguments, which an operator sets. A call
  through `this.` now resolves to the field it names, for every taint sink.
- XSS-001: a template prints a value without HTML escaping (CWE-79, low
  confidence). Jinja, Django and Nunjucks `{{ x | safe }}` and outputs inside
  `{% autoescape false %}`; EJS `<%- x %>`; JSF, Facelets and Struts
  `escape="false"`; a JSP expression printing a request parameter. The taint
  engine reads code and never saw where escaping is switched off, and most
  such labels are stored XSS, which no taint source reaches. Framework-built
  HTML is left out: EJS `<%- body %>` and `include`, Django `form|safe`,
  `field.help_text|safe` and `csrf_token|safe`. Thymeleaf `th:utext` and Vue
  `v-html` are not reported. A `.html` file is read as Jinja only under a
  `templates/` directory or when it contains `{%`.
- Java XXE sinks (TAINT-010, CWE-611). The JDK's DOM, SAX and StAX parsers
  resolve external entities unless their factory is hardened, so a parse is
  reported when its document is untrusted and its parser comes from a
  `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory` or
  `XMLReaderFactory` made in the same file with no hardening switch named:
  `disallow-doctype-decl`, the external-entity features,
  `FEATURE_SECURE_PROCESSING`, `ACCESS_EXTERNAL_DTD`, `SUPPORT_DTD` or
  `IS_SUPPORTING_EXTERNAL_ENTITIES`. A switch set to its vulnerable value does
  not count as hardening. A parser passed in from elsewhere is not reported.
  A SAX handler or system ID after the document is not judged.
- Node XXE through libxmljs (TAINT-010, CWE-611). libxmljs and libxmljs2
  substitute entities, and so read external ones, only when given
  `noent: true`. `parseXmlString` and `parseXml` are reported when that option
  is passed, in the call or through an options object assigned in the same
  file, and the document is untrusted. A parse without the option is not.
- Java template and expression injection sinks. Templates (TAINT-003,
  CWE-1336): FreeMarker `new Template(name, source, cfg)`, Velocity
  `Velocity.evaluate` and `VelocityEngine.evaluate`, Handlebars.java
  `compileInline`. Expression languages (TAINT-005, CWE-94): Spring SpEL
  `parseExpression`, OGNL `Ognl.getValue`/`setValue`/`parseExpression`, MVEL
  `eval`/`executeExpression`/`compileExpression`. Each is a sink on the
  template or expression only: a context, model or variable map holds data
  and is never parsed. Generic names are bound by declared type -- a SpEL
  parser (an `ExpressionParser` only in a file importing
  org.springframework.expression), a `VelocityEngine`, a `Handlebars` -- and
  an unqualified `Template` is FreeMarker's only in a file importing it.
  RealVuln development split: +40 labelled findings, none lost; Java F3
  9.5 -> 11.4, overall 17.3 -> 18.1.
- Java SSRF sinks for the HTTP clients services actually use: Spring
  RestClient and WebClient (`.get().uri(url)` and the other methods), Spring
  RestTemplate (`getForEntity`, `postForObject`, ... and
  `restTemplate.exchange`), java.net.http `HttpRequest.newBuilder(uri)` and
  `.uri(uri)`, JAX-RS `client.target(url)`, Micronaut `HttpClient.create`,
  jsoup `Jsoup.connect` and Apache HttpClient's `new HttpGet(url)` and its
  siblings. Before, Java had only `openStream` and `openConnection`. Each is
  a sink on its first argument only: a URI template variable
  (`.uri("https://api/{id}", id)`), a request body or a response type does not
  choose where the request goes. RealVuln development split: +15 labelled
  SSRF findings, none lost; Java F3 8.8 -> 9.5, overall 17.0 -> 17.3.
- Taint follows a source across files (ADR 0007). A call the call graph
  binds to exactly one function in another file of the same language is
  analysed through that function's summary -- the parameters it hands to a
  sink, returns or sanitizes, and a request value it returns -- computed per
  file and iterated across files to a fixed point (at most 4 rounds). A
  handler that reads the request and calls a DAO, a service or a shell helper
  in another module is now a finding, reported at the sink with the calls as
  evidence (`flow_path`, and `source_file` for the source's file). A
  parameter-SQL finding at a sink a real source now reaches is replaced by
  the sourced one and recorded in the withheld ledger. RealVuln development
  split F3 15.6 -> 16.5 (Java 7.0 -> 8.0, JavaScript/TypeScript 21.5 ->
  23.0).
- Taint follows a controller into the service it is injected with. A call
  on a field, parameter or variable binds through the type the file declares
  it with -- Spring constructor injection (`private final StaffService
  directory;`), NestJS parameter properties (`constructor(private readonly
  svc: FetchService)`), a Python attribute assigned a constructed instance --
  to that type's method, or to the one implementation of an interface. A
  name declared with two types, or an interface with two implementations,
  binds to nothing. Java's enhanced `for (T x : items)` header is now read
  as `x = items`, so a service call there is followed. RealVuln development
  split F3 16.5 -> 17.0: +28 labelled findings (LDAP, XPath, SSRF, path
  traversal, code injection in services), none lost.
- Tree-sitter modules for Python, JavaScript, TypeScript/TSX and Java (ADR
  0006). `scripts/treesitter/build.sh` compiles
  the official tree-sitter runtime (v0.27.2) and pinned upstream grammars to
  WebAssembly in a pinned container (wasi-sdk 34 by SHA-256, the base image
  by digest), and `--check` rebuilds them and fails unless every module and
  license is byte-equal to the committed one; a workflow runs it whenever an
  input or a module changes. `core/treesitter` embeds the modules with their
  SHA-256 sums and parses through wazero: one boundary crossing per parse (the
  guest writes the tree as a flat record array), a fresh instance per parse,
  a 256 MiB memory limit, and no clock, file or network (the four WASI
  functions the runtime links are stubs that fail). Module sizes: Python 553
  KB, JavaScript 524 KB, Java 517 KB, TypeScript and TSX 2.9 MB.
- The tree-sitter host (`core/treesitter`) pools
  module instances and bounds every parse. `ParseFile` returns a tree or a
  classified limitation the caller falls back on: too large (over 2 MiB,
  declined before any work), deadline (5 s plus 5 s per MiB, counted from
  after the module is compiled), memory, trap, error tree (the tree is
  returned too) or language. An instance that failed, or whose memory grew
  past 64 MiB, is closed instead of reused, and a failure on a reused
  instance is tried again on a fresh one, so a file's outcome does not depend
  on what the instance parsed before. Reuse took Python from 7.6 to 3.5 ms a
  file and TypeScript from 7.8 to 5.6 ms on two RealVuln repositories; the
  rest is the guest's own parse, about 2 MB/s on an 805 KB file.

- An application-configuration analyzer reports security settings written
  into the source: web framework debug mode on (APPCFG-001: Flask
  `app.run(debug=True)`, `app.debug = True`, the DEBUG config key, Django
  settings `DEBUG = True`, `FastAPI(debug=True)`), CORS opened to every origin
  (APPCFG-002: `"*"` origins and headers in Spring, Express, Flask-CORS,
  FastAPI and django-cors-headers, an argument-less `cors()`/`CORS(app)`), and
  a JSON Web Token read without its signature checked (APPCFG-003: PyJWT with
  verification off, auth0 `JWT.decode`, jjwt `parse()`, jsonwebtoken
  `decode()`, golang-jwt `ParseUnverified`, the none algorithm). Matches in
  comments and strings, test paths and Django settings named for local or
  development use are skipped. RealVuln: +68 matched, +37 unmatched (most of
  them the same setting unlabelled at that line); development split F3
  10.6 -> 11.7, Java 4.9 -> 6.2.
- Cookie flags (APPCFG-004 HttpOnly, CWE-1004; APPCFG-005 Secure, CWE-614).
  A flag switched off in writing is reported on any cookie: `httpOnly:
  false`, `httponly=False`, `setHttpOnly(false)`, `SESSION_COOKIE_SECURE =
  False`, an express-session `cookie: { secure: false }`, Spring's
  `server.servlet.session.cookie.secure: false`, Tomcat's `useHttpOnly="false"`.
  A flag left out is reported only on a cookie that carries a session or a
  credential, by its name or value (session, token, auth, JWT, sid, login,
  remember-me, access, refresh), and on an express-session or cookie-session
  middleware with no `cookie.secure`. A flag given as an expression
  (`secure: isProd`), options passed by name, and a cookie being deleted (an
  empty or null value) are not reported. RealVuln: +100 matched; development
  split F3 11.7 -> 13.1 (JS/TS 13.1 -> 16.2), held-out 8.8 -> 9.9.
- A key that signs tokens or sessions written in the source (APPCFG-006,
  CWE-321): a literal passed as the key to `jwt.sign`/`verify`/`encode`/
  `decode`, `Algorithm.HMAC256`, `signWith`, `setSigningKey`; the secret of
  express-session, cookie-session or `cookieParser`; and a literal assigned to
  a name that is a secret or a signing key (`app.secret_key`, `SECRET_KEY`,
  `JWT_SECRET`, `accessTokenSecret`), including as the fallback of an
  environment lookup (`os.getenv("SECRET_KEY", "change-me")`,
  `process.env.JWT_SECRET || 'secret'`). The secrets rules find a key by its
  entropy or format; a signing key ('keyboard cat', 'hardsecret') is usually
  neither. Not reported: a value that names a variable, a placeholder, a
  prefix concatenated with generated text, names about a secret (secretName,
  secretPreview, SECRET_HEADER), test directories, and files named as an
  example, sample or template. RealVuln: +100 matched;
  development split F3 13.1 -> 15.1 (JS/TS 16.2 -> 20.1, Python 19.8 ->
  22.8), held-out 9.9 -> 11.2.

- Sinks the RealVuln development split's missed labels named that the
  catalog did not: needle's verbs (SSRF), Fastify's `reply.redirect` and
  `NextResponse.redirect` (open redirect), Angular's
  `bypassSecurityTrustHtml`/`Script` (XSS), FastAPI/Starlette
  `RedirectResponse` and `HTMLResponse`, `self.wfile.write` in an
  `http.server` handler (XSS), and Java's `Files` writers and readers,
  `FileOutputStream`, `FileWriter` and `FileReader` (path traversal). A
  promisified function is the function (`const execAsync =
  util.promisify(exec)`), and `command(...)` on a local declared
  `ProcessBuilder` sets the program. RealVuln: +50 matched, +57 unmatched net;
  development split F3 10.2 -> 10.6.

- The taint rules read handler parameters that JavaScript and Python
  frameworks bind from the request: NestJS `@Body`, `@Query`, `@Param`,
  `@Headers`, `@Ip` and `@UploadedFile(s)`; every parameter of a function
  decorated as a route (FastAPI `@app.get`, `@router.post`, Flask
  `@app.route`), except one filled by `Depends`/`Security` or typed as a
  framework object; and the parameters of Next.js server actions (`"use
  server"`). Their names are arbitrary, so none was a source, and a NestJS or
  FastAPI handler passing its input to a sink was not reported. RealVuln:
  +73 matched, +96 unmatched; development split F3 9.3 -> 10.2 (Python 14.7
  -> 17.1). The unmatched were read: most are values that passed through a
  call into another file (a service method looked up by the request's id),
  or a file extension taken with splitext, which these sources now reach.

- TAINT-006 knows the rest of the HTTP client methods the URL slot already
  named: `requests.put/patch/delete/head/options/request`,
  `httpx.post/put/patch/delete/head/request`, `axios(config)`,
  `axios.request`, `axios.post/put/patch/delete/head` and `https.get`.

- The taint rules recognize a value chosen from a literal allowlist as clean:
  `ALLOWED.has(x) ? x : "createdAt"`, `x if x in ALLOWED else "title"`,
  Kotlin's `if (x in ALLOWED) x else "id"`, and a lookup in a literal map,
  `SORT.getOrDefault(k, "created_at")`, `SORT.get(k, "created_at")`,
  `SORT[k] ?? "created_at"`. That is how an ORDER BY column is defended,
  since a column cannot be bound, and the safe versions of a query were
  reported exactly like the vulnerable one beside them. The collection must
  be written inline or bound once in the file to literals only, and never
  rebound or added to except with literals; one this cannot see into, such as
  a parameter or a set loaded at runtime, leaves the finding as it was.
- TAINT-001 knows the SQL APIs the RealVuln benchmark labels and the catalog
  did not name: Prisma `$queryRawUnsafe` and `$executeRawUnsafe`, Drizzle
  `sql.raw`, TypeORM `DataSource`/`EntityManager`/`QueryRunner.query`,
  pg-promise (`db.one`, `db.many`, `db.any`, `db.none`, ...), JPA
  `createNativeQuery` (Java and Kotlin), R2DBC `DatabaseClient.sql`, Spring
  `JdbcTemplate.query`, and Kotlin's Spring `queryForList`/`queryForObject`/
  `queryForMap`. A value bound after the SQL string is the parameterized form
  and is not reported.

- TAINT-001 reports a SQL query built from a function's own parameter by
  string formatting -- `"... WHERE name = '" + name + "'"`, `.format(name)`,
  an f-string or template literal -- when no source in the file reaches it.
  It is the commonest shape of SQL injection the RealVuln benchmark labels: a
  DAO method assembles its argument into the query, and the request is parsed
  in another file. Reported at low confidence, with a message that says no
  untrusted input was traced. The parameter must be combined with literal SQL
  text: a wrapper passing its argument through whole, a parameterized query, a
  receiver or a separate argument of the call taking the SQL, a value bound by
  a tagged template (Drizzle's `` sql`... ${id}` ``), and a JVM `execute` that
  is no database are not reported.

### Changed

- MCP `attack_plan` returns the plan fields under `plan` so its structured
  response matches the advertised output schema. Clients should read fields
  such as `plan.root` and `plan.hypotheses` from that object.

- AUTHZ-001 (broken object-level authorization, CWE-639: a route loads a
  record by a caller-supplied id with no visible check that it belongs to the
  caller) reports findings by default; it was opt-in and otherwise reported
  each route as an assessment lead. Enabled on the RealVuln dev split it
  matched 13 labels for 50 unmatched findings (F3 36.6 -> 36.8, authorization
  recall 1 -> 14 of 463), about nox's average precision; read, the unmatched
  are a mix of unlabelled lookups of user-owned records by id and reference
  data that is public by design (products, regions). `scan.rules.disable:
  [AUTHZ-001]` restores the leads. AUTHN-001 stays opt-in.
- APPCFG-007 (CWE-798) also reads source code. An environment lookup for a
  credential with a literal default runs with that literal wherever the
  variable is unset, the same as `${VAR:default}` in Spring configuration:
  `process.env.X || 'x'`, `??`, `import.meta.env` and `Deno.env.get`
  (JavaScript/TypeScript); `os.getenv`, `os.environ.get`, django-environ and
  python-decouple defaults (Python); `System.getenv().getOrDefault`,
  `Optional.ofNullable(System.getenv(..)).orElse`, `System.getProperty` with a
  default and Kotlin's `?:` (Java, Kotlin); `cmp.Or(os.Getenv(..), ..)` (Go);
  `ENV.fetch` and `ENV[..] ||` (Ruby); `getenv() ?:` and `$_ENV[..] ??`
  (PHP); `GetEnvironmentVariable() ??` (C#); and a project's own two-argument
  `env`/`getEnv`/`envOr` helper (Laravel and the rest). The variable's name
  decides: a password, secret, token, API key, credential, or a name ending in
  KEY. Not reported: a variable about a credential (`_FILE`, `_TTL`,
  `_HEADER`, `PUBLIC_KEY`, `CACHE_KEY`, CSRF names), a default that is empty,
  interpolated, a template, another variable's name or a `<placeholder>`,
  example files and tests. A secret or signing-key name in JavaScript or
  Python stays APPCFG-006's (CWE-321). The value never appears in the
  finding.

- TAINT-004 (untrusted input in a file path) now reports CWE-73 (external
  control of file name or path) when the sink creates or overwrites the file
  it is given, and CWE-22 (path traversal) when it reads, serves, lists or
  deletes one. Write sinks are `fs.writeFile`/`writeFileSync`/
  `createWriteStream`/`fs.promises.writeFile`, Go `os.Create`/`os.WriteFile`/
  `ioutil.WriteFile`/`os.Mkdir`/`os.MkdirAll`, Java `Files.write`/
  `writeString`/`newOutputStream`/`newBufferedWriter`/`createFile`/
  `createDirectory`/`createDirectories`, `FileOutputStream`, `FileWriter`, C#
  `File.WriteAllText`/`StreamWriter`, Rust `fs::write`, C++ `ofstream` and
  Swift `createFile`/`createDirectory`. Sinks that can do either (`open`,
  `new File`, `Files.copy`, `shutil.copy`) stay CWE-22. Every finding carries
  one CWE, as before; the rule and its findings are unchanged. Dev split: F3
  33.58 -> 33.85 (14 write-sink findings that matched nothing now match a
  CWE-73 label).
- AUTHN-005 (account enumeration, CWE-204) also reports a lookup by an
  identifier the caller sent -- an e-mail address, username, login, handle or
  phone number -- whose "no such record" branch answers differently from a
  later refusal of the found record: a different status (404 vs 403), exception
  type or message ("Invalid credentials" vs "Invalid password", "No borrower
  found for that email" vs "Referral code is invalid"), whatever the words say.
  The message reading now also runs on Go, C#, PHP and Ruby, where it needs an
  identity lookup just above the message (a "user not found" for the session's
  own subject or a path id tells a caller nothing). Not reported: the same
  answer either way, a refusal that comes only after the secret was checked, a
  lookup by id, a check of the input itself, a second condition about something
  other than the record or a secret. Dev split: F3 33.58 -> 34.17 (+32 TP, +8
  unlabelled hits that are real: an account's disabled state reported before
  its password is checked, a missing vendor slug answered 404 and an existing
  one 403).
- APPCFG-004 (HttpOnly, CWE-1004) and APPCFG-005 (Secure, CWE-614) read more
  ways to set a cookie, by the same rule (an omitted flag only on a session or
  credential cookie, a flag written as false on any cookie, a flag from a
  variable never): Fastify `reply.setCookie`, Hono `setCookie(c, ...)`, a
  Next.js cookie store held in a variable, a Set-Cookie value written out as a
  string in any language (`` `sid=${id}; Path=/` ``, `"sid=%s; Path=/"`,
  `"JSESSIONID=" + id + "; Path=/"`), Go `http.Cookie` literals passed to
  `http.SetCookie`, ASP.NET Core `Response.Cookies.Append` and `HttpCookie`,
  PHP `setcookie`, and Rails `cookies[...] =`. Not reported: a Cookie request
  header, a cookie assigned to `document.cookie`, a cookie being cleared, a
  cookie added to an outgoing request, attributes that interpolate a variable.
  Dev split: F3 33.58 -> 33.98 (+22 TP, +23 unlabelled hits that are session
  cookies without the flag).

- AUTHN-002 also reports each password check a credential route makes or
  reaches (`bcrypt.compare`, `passwordEncoder.matches`, `check_password`),
  with metadata `site: credential check` (the route finding carries
  `site: route`). The route is where a limiter goes; the check is where
  attempt counting goes, so a check in the handler's own body is reported too,
  unless it is on the route finding's own line. The handler's callees are read
  one level, and a callee's own callee one more level within its file
  (JavaScript, Python, Django) or class (NestJS, Spring/JAX-RS, through
  `this`, `self` or an unqualified call). Covers Express/Fastify, Next.js
  route handlers (their own file), NestJS, Django function views, Flask,
  FastAPI and Spring/JAX-RS. A check reached from several routes is reported
  once, nothing is reported in test or example files, and a limit or lockout
  in anything the handler reads removes the route finding as well, but an
  expression that clears a lock or a failure count (`setLockedUntil(null)`,
  `failed_attempts = 0`) is not a limit. Laravel, Go, ASP.NET, Rails and Actix
  report no check site.

- Java XSS (TAINT-003): `append`, `printf` and `format` on a response
  writer are sinks, inline (`response.getWriter().format(...)`) or on a local
  assigned from `getWriter()`. Alone the names are `StringBuilder.append`
  and `String.format`, which stay silent. HTML escapers added as sanitizers:
  ESAPI `encodeForHTML`/`encodeForHTMLAttribute`, Commons Lang 2
  `StringEscapeUtils.escapeHtml` and `escapeHtml3`, OWASP Encoder
  `Encode.forHtmlContent`/`forHtmlAttribute`, and `Jsoup.clean`.
- CRYPTO-001 on Java and Kotlin reads an algorithm held in a name: a class
  constant or a local assigned once, or `props.getProperty(key[, fallback])`
  resolved from the project's `.properties` files (the fallback only when the
  scan saw the project's properties and none defines the key; a key defined
  two ways is unknown). New weak forms: MD2/MD4, the bare `"SHA"` alias of
  SHA-1, `Cipher.getInstance("AES")` (ECB by default), Blowfish, DES-family
  `KeyGenerator`/`SecretKeyFactory` and PBE-with-MD5, and Commons Codec /
  Guava MD5 and SHA-1 one-shot calls. Lines the literal pattern already
  reported keep their message and fingerprint.
- A query built from a function's parameter is raised from low to medium
  confidence when the call graph finds that function on a path from an HTTP
  route handler: a request does arrive there, though the file does not show
  the parameter carrying it. The finding records `original_confidence`,
  `confidence_basis: route_reachable` and the route, and its message names
  the route; the fingerprint does not move. A function no route reaches, or
  one reached only from a test or `main`, stays low. On the 203 RealVuln
  repositories 15 of 64 such findings are reached from a route.
- An interprocedural taint finding (a source in one function reaching a sink
  in another) is reported at the sink, inside the helper, instead of at the
  call site, with the call path as evidence (ADR 0007). Its fingerprint
  changes once. Several callers reaching one sink are one finding:
  `flow_paths` lists every caller's path and `flow_path_count` counts them,
  so no injection point is dropped.
- Python statements are segmented from the tree-sitter parse tree (ADR 0006).
  Extraction is unchanged; the tree decides where a statement starts and
  ends and what belongs to a block, where the line segmenter guessed:
  `a = f(); os.system(a)` is two statements, `if x: y` puts y inside the if,
  a triple-quoted string keeps its `% (…)` or `.format(…)` call, a multi-line
  f-string no longer pushes the statements after it out of their function,
  and a trailing comment is no longer read as part of the statement (one that
  quoted SQL made a parameterized query look concatenated). A file the
  parser declines falls back to the line segmenter. Of 2,101 Python files in
  the RealVuln corpus 2,076 produce identical units; on the repositories
  holding the other 24, two labelled findings are gained (SSTI through a
  `'''…''' % (name)` template, SQL injection through a multi-line f-string)
  and none lost. `NOX_TAINT_TREESITTER` replaces the list of languages the
  tree segments (`none` for the line segmenter everywhere), to A/B a front
  end on the same binary.
- JavaScript and TypeScript statements that span lines are read as one
  statement, from the tree-sitter parse tree (ADR 0006). A line was joined
  to the next only inside an open bracket, so `const q = "SELECT …" +` then
  `req.query.id;` was two statements and q never read the request, and a
  method chain continued on the next line lost its receiver (`db` then
  `.query(q)` read as a bare `query`). Each expression statement, return,
  throw and declarator the grammar delimits that spans lines and holds no
  function or class body now has its lines joined, a member access with no
  space; everything else is segmented as before, and a declaration is joined
  per declarator so `var a = f(),` then `b = g(a);` stays two bindings.
  `.ts` and `.tsx` files parse with their own grammars. RealVuln, all 203
  repositories, the same binary with and without it: +8 labelled findings
  (SQL concatenated across lines into `db.exec` and `$queryRawUnsafe`, an
  open redirect, an XSS), none lost, 43 unmatched added (JSON replies read as
  HTML and file paths from records looked up by a request id, existing
  precision gaps the completed flows now reach); development split F3
  15.5 -> 15.6, JS/TS 21.1 -> 21.5.
- Java statements that span lines are read as one statement, from the
  tree-sitter parse tree, as JavaScript's are. SQL concatenated across lines
  with no bracket open (`String q = "SELECT … " +` then `"WHERE id = " + id;`)
  was two statements and q never read id. Declarations are joined per
  declarator; method, lambda and anonymous-class bodies keep their own
  statements. A joined statement's finding is reported on its first line.
  RealVuln, all 203 repositories, the same binary with and without it: +3
  labelled findings (a native query, an XPath evaluation, a
  deserialization), 7 reported on the statement's first line and still
  matched, none lost; 54 unmatched added, flows the engine already models
  reaching further through servlet HTML assembled over many lines.
- A call chain continued after a line that ends in a comment keeps its
  receiver: the comment's blanked spaces split `db // pool` then `.query(q)`
  into a bare `query`, as the line break did before.

- The application-configuration analyzer matches each pattern only on the
  lines around an occurrence of its literal, not across the whole file: on
  minified bundles a pattern whose literal is common (`none`, `keys`) cost a
  whole-file pass per file. Identical findings on all 45,372 source files of
  the RealVuln corpus; a test holds the two modes equal on multi-line cases.

- Code-pattern findings inside a committed dependency tree are dropped:
  node_modules, bower_components, jspm_packages, site-packages,
  dist-packages, a virtualenv (.venv, venv) and vendor. Discovery honours
  .gitignore, so these are scanned only where a repository commits them; the
  findings describe the dependency's code, and a known vulnerability in it is
  the dependency analyzer's to report. Secrets (SEC-*), the DATA rules other
  than DATA-001, and dependency facts are kept. DATA-001 (an e-mail address)
  is also dropped in seed data and migrations: seed.ts, seed_data.py,
  DemoDataSeeder.java, V2__seed.sql, seeds/ and migrations/ trees; the
  addresses are the demo users the file creates. Both are recorded as
  withheld stages. RealVuln: 1,663 unmatched findings removed (DATA-001
  1,350), no matched finding lost; development split F3 15.1 -> 15.4 (JS/TS
  precision 0.14 -> 0.21), held-out 11.2 -> 11.5.

### Fixed

- Secret rules reported SOPS and age ciphertext as leaked secrets (#1284).
  SEC-161 and SEC-162 fired on every `ENC[AES256_GCM,...]` value and on
  `sops.mac`, and a vendor rule (SEC-629) inside an age stanza; 1.63.0, 1.70.0
  and main all did. A finding of a rule whose claim is shape (the entropy
  rules, keyword-bound vendor rules such as SEC-629, the generic fallback)
  whose match lies wholly inside verified ciphertext is now withheld, with its
  reason recorded. Verified means structure, not shape: an age armor must
  decode at 64 columns to an age file (version line, recipient stanzas, header
  MAC, payload); a SOPS document needs a mac that is a valid envelope, an
  RFC 3339 `lastmodified`, and a key-group data key that verifies (an age
  file, an encrypted OpenPGP message with a matching CRC-24, or a KMS, GCP KMS,
  Azure Key Vault or Vault data key in that service's charset, inside the sops
  metadata); an envelope needs sops's 32-byte iv, 16-byte tag and a known
  type. A vendor-format rule (`ghp_`, `AKIA`, `sk_live_`, `AGE-SECRET-KEY-1`,
  ...) is never withheld. An age header counts only when every recipient
  stanza has a shape age writes (X25519, mlkem768x25519, scrypt,
  ssh-ed25519, ssh-rsa, with their argument and body lengths); stanza
  arguments are text in clear, so any other header is read as plain text.
  A finding on decoded text is withheld only for a shape rule on the armor
  lines that decode to such a header alone, and the header vouches for
  nothing after it (its MAC needs the file key): a payload that decodes to
  text, which an age payload never does, is also scanned whole. A value
  sops left in clear (`unencrypted_suffix`, keys `encrypted_regex` does
  not name, hand edits) and an age identity are still
  reported. SOPS documents are read with LF or CRLF line endings. On
  getsops/sops@1f5d735: 142 -> 61 findings, all 81 removed inside
  an envelope or a KMS data key, none added; 150 fresh sops/age encryptions:
  1,352 -> 0. `nox scan --history` runs no refiner and is unchanged.

- XSS-001 did not see an application that switches template escaping off
  for every template: Jinja `Environment(autoescape=False)`,
  `aiohttp_jinja2.setup(..., autoescape=False)`, Flask
  `app.jinja_env.autoescape = False`, swig/Nunjucks `autoescape: false`. It
  now reads that switch from the project's code (not comments or test files)
  and reports each `{{ expr }}` of a Jinja-syntax HTML template that can
  carry markup, naming where escaping was switched off. Ids, tokens, dates,
  statuses, counts, number filters, template blocks (`self.x()`, `super()`,
  `caller()`) and templates with no HTML tag are left out. Dev split: +13
  labels, +45 unlabelled (F3 41.3 -> 41.5; Python 51.9 -> 52.2).
- IAC-123 (COPY without `--chown`) was an open Elevation-of-privilege cell on
  the final image for lines in a build stage, and for binaries copied into a
  non-root image, where `--chown` would make them writable by the process
  (#1259). It is now reported only in a stage that can ship, in an image that
  runs as root or as a user nox cannot read; its remediation says to leave
  read-only files owned by root. A stage can ship when it is a possible
  `docker build --target` (any stage nothing else builds FROM or copies from,
  not only the last) or a stage one of those is built FROM. Builder findings
  stay in findings.json; leaving them off the image element is a modelling
  choice, and a builder's base image still decides what is compiled.
  Any other finding in a stage that does not ship is marked
  `dockerfile_stage` and `in_final_image: false`, and `nox model` no longer
  attaches it to the image element. File-wide findings (no HEALTHCHECK, no
  LABEL) are not marked. STRIDE evidence carries the findings' confidence and
  says "(low confidence)" when it is. kiln: IAC-123 4 -> 0, its image's E cell
  no longer open. nox's own build-stage IAC-123 waivers matched nothing and
  are removed.

- XSS-001 read an AngularJS value as trusted only from `x =
  $sce.trustAsHtml(...)` in a .js or .ts file. It now also reads
  `$sce.trustAs($sce.HTML, ...)` / `trustAs('html', ...)`, a trusted value set
  as an object key (`{ body: $sce.trustAsHtml(...) }`), a filter whose own
  function returns a value trusted as HTML when the binding names it
  (`post.body | unsafe`; other filters in the same file do not count), and .mjs,
  .cjs, .jsx and .tsx scripts. Other `$sce` contexts (URL, JS) do not count.
  No change on the RealVuln dev split.

- XSS-001 (template output without HTML escaping) did not read Thymeleaf or
  AngularJS. It now reports Thymeleaf `th:utext="${...}"` (single or double
  quoted), one finding per attribute, in any .html file; a message key
  (`#{...}`, `#messages`) or a string literal is left out. AngularJS
  `ng-bind-html` is reported only where the project's scripts assign the bound
  name from `$sce.trustAsHtml(...)` or switch `$sce` off; otherwise AngularJS
  sanitizes the value. RealVuln dev: +10 TP / +20 FP, F3 41.2 -> 41.3 (Java
  30.4 -> 30.7). Vue `v-html` stays out: none of its 38 dev uses is labelled.

- Go standard-library advisories were not reported for source trees (#1270):
  only a compiled binary named the standard library's version, so a module on
  `toolchain go1.26.11` got no finding for GO-2026-7049 and bumping `x/net`
  alone turned the scan green. go.mod's `toolchain` directive now inventories
  `stdlib` at the higher of the `go` and `toolchain` releases, located at that
  line and judged by `go list -deps` like any Go module. It is a minimum (a
  newer local toolchain may build the module), so it is matched at medium
  confidence and the message says so; it names the fixed Go release, and
  `nox fix` proposes `go get toolchain@goX`. A bare `go` line is read only for
  a module that builds a program (a `package main`) and only from Go 1.21, and
  its findings are info: for a library the line does not decide the toolchain
  consumers build with, and before 1.21 it is a language version. A binary's
  standard library is now manual (rebuild), not `go get stdlib@v…`, and the fix
  planner skips every finding the scan marked manual.

- SSRF-001 only read a URL argument that was itself a record field or a
  user-named variable. It now follows a local to its assignment (up to three
  hops: `String target = hook.getUrl(); ... .uri(target)`), reports a
  request-bound parameter (`@RequestParam`, `@PathVariable`, `@QueryParam`,
  `@QueryValue`) passed to a client, and looks through `URI.create(...)`,
  `new URL(...)` and `.trim()`. The destination check now recognises qualified
  allowlists (`APPROVED_REFERENCE_HOSTS`, `ALLOWED_ARCHIVE_SOURCE_HOSTS`), and
  counts one only where it is consulted, not where it is declared. A
  connection's own `getURL()` is not a user URL. RealVuln dev: +5 TP / +1 FP,
  F3 41.0 -> 41.1.

- `nox model` counted a stale waiver as a check that did not complete (#1260):
  a `nox:ignore` that matched no finding is a `suppression` degradation, and
  the model's limits said "N check(s) in the scan did not complete, so evidence
  from them is missing" although every check ran. `suppression` degradations
  are now left out of that line and of `provenance.degradations`; a failed
  check (a lookup, a plugin, a lockfile) is still counted. The stale waiver
  stays in findings.json.

- `nox model` derived data stores from packages the program never uses, and
  missed one it does (#1251). The CycloneDX SBOM now records, per component,
  `scope: excluded` with `nox:dockerfile_stage` for a package only a build
  stage holds, and `nox:imported` (true/false) where nox reads the project's
  non-test imports for that ecosystem. The model derives no store or service
  from a build-time or unimported package, names the unimported ones on the
  dependencies element, and counts build-time packages apart. Pure-Go SQLite
  drivers (modernc.org/sqlite, glebarez, zombiezen, ncruces) are stores.
  rollops: MySQL and PostgreSQL (go.sum only) -> SQLite (modernc, imported);
  kiln: no SQLite from the build image's sqlite3, 118 build-time packages
  not counted. "Not imported" is asserted only where it is evidence: a package
  the project declares itself (a manifest, requirements.txt, a direct go.mod
  requirement) that no imported library is known to load. A driver an ORM
  opens by configuration (Django, SQLAlchemy, Sequelize, knex, TypeORM,
  ActiveRecord; Rails requires every Gemfile gem), a package only a lockfile
  lists, and a Go module go.mod requires as `// indirect` are unknown, and
  their store stays; when the scan enumerated the Go link set, that decides.
  gorm's driver modules are stores. A Dockerfile stage that can be the
  `--target` ships, as for IAC-123 (core/dockerstage), so a `prod` stage
  followed by a `test` stage is not marked build-only in the SBOM.

- IAC-013 never matched a reusable workflow or an action in a subdirectory
  (#1257): its pattern allowed only `owner/repo@ref`, so
  `uses: org/shared/.github/workflows/x.yml@main` and
  `uses: org/repo/path@v1` were invisible. Both now match; a commit SHA still
  does not. `slsa-framework` joins the publisher allowlist, because its
  generators must be called by tag (a SHA pin breaks the builder's own
  identity check). New IAC-508 (high): `secrets: inherit` in a job that calls
  a remote reusable workflow at a ref that is not a commit, which hands every
  repository secret to whatever that ref points at. Local calls and SHA-pinned
  calls are not reported. nox's own remediation workflow is now pinned to a
  commit.

- APPCFG-003 (JWT read without verifying its signature) missed four forms:
  jjwt's unsigned-token parsers (`parseClaimsJwt`, `parseUnsecuredClaims`);
  nimbus `SignedJWT.parse` / `JWTParser.parse` in a file that never calls
  `verify` or a `JWTProcessor`; jose `decodeJwt` (unless the file calls
  `jwtVerify`) and `app.jwt.decode<T>(`; and `none` anywhere in an accepted
  algorithms list, not only first (`['HS256', 'none']`). RealVuln dev: +29 TP /
  +9 FP (the unlabelled ones are server routes accepting `none`), F3
  40.5 -> 41.0.

- UPLOAD-001 missed unchecked uploads in three ways. A MIME string used as a
  fallback or declared type (`.orElse("application/octet-stream")`,
  `requireNonNullElse(...)`, `getOrDefault`, `.get(k, ...)`, `||`, `??`, `or`,
  `mimetype=`) counted as a type check and silenced the function. Only MIME
  strings that something is compared against count now. Micronaut's
  `CompletedFileUpload` and `StreamingFileUpload` are now upload sources. Java
  methods with annotations on the same line as the signature are now
  analysed. RealVuln dev: +8 TP / +5 FP (the 5 are unchecked uploads at
  unlabelled lines), F3 40.4 -> 40.5.

- CMDI-001 no longer reports a JavaScript file's own function that shares a
  child_process name (shelljs declares and calls its own `execSync` and
  `execAsync`: 4 findings on the rule-diff corpus, now 0), nor
  `Runtime.exec` given a variable declared `String[]` or `List<String>`, the
  overload that runs a program with arguments and no shell (3 unmatched on
  the RealVuln dev split, no label lost).
- Built with Go 1.27.5 and golang.org/x/net v0.64.0. Go 1.27.4 has six
  advisories published on 2026-12-10 (GO-2026-7037, -7038, -7039, -7049,
  -7051, -7052: allocation and CPU exhaustion in `net/http`,
  `mime/multipart`, `encoding/json` and `httputil`, and an HTTPS proxy's
  HTTP/2 connection pooled under the target's authority); x/net v0.62.0 has
  two. Building from source needs Go 1.27.5 or later.
- The container image runs on distroless `static-debian13` (was
  `static-debian12`, whose newest build still carries tzdata 2026b and
  ca-certificates 20250419~deb12u1, both under Debian LTS advisories
  DLA-4792-1, DLA-4854-1, DLA-4867-1 and DLA-4845-1). The builder image moves
  to the `golang:1.27-alpine` build with OpenSSL 3.5.10, BusyBox 1.38.0 and
  zlib 1.4, clearing 13 Alpine advisories reported against the build stage.
- The VS Code extension uses vscode-languageclient 12.0.0, the first release
  that accepts minimatch 11; minimatch moves from 10.2.6 to 11.0.12, which
  fixes GHSA-c859-jr93-m5j4 and GHSA-g3hv-75wg-m249.
- SEC-161 no longer reports a published encoding alphabet (bech32, RFC 4648
  base32 and base32hex, Crockford and z-base-32, Bitcoin and Ripple base58)
  as a possible secret. Every character of an alphabet is distinct, so it
  scores the highest entropy a string over its symbols can; nox's own
  checksum code tripped it on BIP-173's charset. Only the exact published
  strings are exempt: a value drawn from an alphabet repeats characters and
  stays reported.
- nox scans itself clean: no active finding on code, dependencies or either
  Dockerfile stage. `vex.json` holds no statements; all 30 had stopped
  matching a finding, and most waived a rule for the whole product (SEC-003,
  SEC-161, MCP-002 and others), which would have hidden any real finding of
  that rule anywhere in nox. The 61 remaining suppressions are inline
  `nox:ignore` waivers, each with its reason beside the line it covers.
- CI no longer grants `contents: write` to every job. It existed for a
  coverage-badge commit that never landed: the workflow installed
  `github.com/pterm/coverctl@latest`, a module that does not exist, so every
  run skipped the badge, and the first module published at that path would
  have run with a write token on main. coverctl now installs from
  `go.klarlabs.de/coverctl@v1.20.0`, and the badge commit is removed (main
  requires signed commits, which a bot push does not carry).
- SEC-240 (HashiCorp Terraform password field) reports only in `.tf`,
  `.tfvars` and `.hcl` files. It is Gitleaks' `hashicorp-tf-password`, which
  Gitleaks applies to Terraform files only; imported without that path, its
  pattern was any quoted value after "password", so it named Java constants,
  Vue form defaults and Go rule-ID strings Terraform fields. On the RealVuln
  dev split it reported 76 findings, 1 of them true and none in a Terraform
  file; a quoted password outside Terraform stays SEC-080's to report.
- SEC-080 (generic password assignment) no longer reads the code between two
  string literals as the password, as in `"Password: " + encode(pw) + "..."`,
  `"password=" . $pw . "&"` or `print("password: ", pw, ...)`. The keyword and
  separator sat inside the first literal, so the quote taken as opening the
  value was the one closing it. All 5 such matches on the RealVuln dev split
  were code; together with SEC-240, dev false positives fall by 80 and F3
  rises from 36.5 to 36.6.
- Dependency lookups through NOX Intelligence no longer fall back to osv.dev
  alone ("nox-intelligence unreachable", gate DEGRADED) because one slow
  answer ran out of a 30 s client timeout. An image with the Linux kernel
  (about 2,450 Debian advisories, which OSV pages 1,000 at a time) took
  15-30 s per `/v1/querybatch`. The intelligence client now gives each
  attempt its own 45 s deadline and retries a timeout, a 502/503/504 or a
  dropped connection after about 2 s and then 5 s; sends the kernel, and any
  package the service answered incompletely, in a request of its own, so it
  cannot hold the other packages' answer hostage, and a failure there costs
  only that package (reported as not checked, answered by osv.dev); asks once
  more for a package marked `nox_coverage: incomplete`, which stays reported
  as incomplete if the second answer is too; and no longer fetches
  `/v1/vulns/{id}` for an advisory the batch already sent in full (about
  3,000 requests for one Debian image). Gate policy is unchanged, and the
  osv.dev reference keeps its plain client.

- A JPA entity with a generated id (`@GeneratedValue`) was read as a
  generated file by every analyzer that skips them: the `@generated` banner
  was matched as a substring. A banner now has to end where a word ends;
  `@Generated("tool")` and `/* @generated */` still mark a file. Measured
  inert for the existing rules (27 dev repositories with such files,
  identical findings before and after); CRYPTO-004 is the first rule that
  reads entity classes as such.

- A plugin's environment allowlist is enforced. A plugin process inherited
  the whole host environment, so cloud keys, `GITHUB_TOKEN` and every other
  credential in the shell reached every plugin, whatever its track allowed;
  `allowed_env_vars` only checked what a plugin declared. A plugin now starts
  with a baseline (PATH, HOME, user, shell, temp directories, locale, XDG
  directories, proxy and CA-bundle settings, Windows system variables) plus
  the variables its policy allows. The track profiles now allow what their
  plugins read: core-analysis the Go toolchain settings (`GOPROXY`,
  `GOPRIVATE`, `GOFLAGS`, …) for nox/reachability, dynamic-runtime
  `KUBECONFIG` and the in-cluster service variables for nox/k8s-runtime,
  agent-assistance the `NOX_AI_*` provider and triage settings for
  nox/triage-agent. **Changed behaviour:**
  triage-agent with Bedrock (AWS keys) or Copilot (`GITHUB_TOKEN`), and grc's
  `ai_assess` gap analysis (policy-governance allows no model key), now need
  those variables in `plugin_policy.allowed_env_vars`; without them the
  plugin reports the missing key as before. `nox plugin call` now applies the
  plugin's track profile and the workspace's overrides, as a scan does; it
  used the strict default policy for every plugin.
- `--offline` now reaches plugins. A plugin tool that declares network hosts
  other than loopback (its own safety block, or the plugin's) is refused under
  an offline scan instead of running, and the refusal is a degradation, so
  `--fail-on-degraded` sees it. Before, the plugin host never heard of the
  flag: a post-scan tool such as triage-agent's LLM pass could call a hosted
  model from a scan that printed "zero-network guarantee". The host reads the
  declaration; plugin processes are still not sandboxed.
- An online scan prints a `[network] plugin …` line for each plugin tool it
  ran that declares network hosts, naming them.
- A post-scan plugin that was refused or failed to run is now a degradation.
  The hook recorded it, but only the plugin's enrichments were read back, so
  it printed one stderr line and reached neither `[degraded]`, findings.json
  nor `--fail-on-degraded`.
- Java/Kotlin taint: a helper called on an object constructed in place with
  no arguments, `new Helper().run(a, b)`, is resolved to the file's own
  `run`, as `run(a, b)` and `this.run(a, b)` already were. A helper that
  returns a constant was not a barrier there, so its caller reported a flow
  the helper had stopped. The reverse case is fixed too: a call on any other
  receiver, `thing.run(p)` on an interface declared elsewhere, was taken for
  the local `run` of the same name and could clear the value; it is now an
  unknown call, which carries its argument.
- An HTML decoder around an escaper in the same statement,
  `decodeForHTML(encodeForHTML(p))`, `unescapeHtml4(escapeHtml4(p))`,
  `HtmlUtils.htmlUnescape(htmlEscape(p))`, undoes it: XSS is no longer
  cleared.

- `github.com/gorilla/websocket` (indirect, through `go.klarlabs.de/mcp`)
  moved from v1.5.3 to the commit that fixes GO-2026-6278 / GHSA-w67g-5rqw-f597
  (a weak random source for the WebSocket mask key). No tagged release carries
  the fix yet. govulncheck found nox's code does not call the affected
  function; the upgrade clears the dependency audit.

- DATA-001 is dropped in Flyway migration scripts named by Flyway's
  convention (`V3.9.2_2__add_jimuchatbi.sql`, `U3__…`, `R__…`) wherever the
  project keeps them, as it already was under `migrations/`. A SQL dump that
  is not a migration is still reported: it may be a real export. RealVuln:
  25 findings on one repository, none matching a label.
- SLOP-001 no longer reports Vaadin's own frontend as undeclared imports. A
  project whose pom.xml or Gradle build depends on com.vaadin gets its
  `frontend/generated/` tree (written by Vaadin on every build) skipped, and
  the `@vaadin/*` scope and the `Frontend/` alias Vaadin provides treated as
  declared. RealVuln: 373 SLOP-001 findings on two Vaadin repositories, none
  matching a label, and no other change.
- Route table: front-end code no longer registers routes. A file that
  imports a UI framework or browser HTTP client (React, Vue, Angular, axios)
  and no server framework, a client held by an object (`this.api.post`), and
  an `axios.create()` instance are requests to a server, not routes; they
  were entering the route table, AUTHN-001 and `nox model`. A route whose
  only argument is an inline handler is an endpoint, not a guard registered
  for a route served elsewhere: its 401 answer was read as authentication.

- Taint, Python: a `for` loop bound nothing, so a request value iterated
  into a sink (`for f in request.args.getlist("f"): os.system(...)`) was
  never tainted. Each target name is now bound from the iterated value.

- Taint, JavaScript: a spread operand (`...x`) was skipped as the attribute
  after a dot, so a tainted value spread into an object literal or an
  argument list reached no sink in any class.

- Taint, Java: a try-with-resources header (`try (ObjectInputStream in =
  new ObjectInputStream(...)) {`) was skipped as a control keyword, so its
  resources were never bound and a request value read through one reached
  no sink -- deserialization, file and stream reads, connections. Each
  resource declaration is now an assignment.

- Taint: a local helper whose parameter reaches more than one sink reported
  only the first one in its summary to each caller. A helper that logged its
  argument and then passed it to a shell or an HTTP client hid the command
  injection or SSRF behind the log line. Every distinct sink is now reported.

- A Python `match` statement indented with tabs lost its case bodies' branch
  structure. The grammar starts a match statement's block on the header's
  row, and the tree reader took that for a one-line body (`if x: y`),
  indenting each `case` by the header's indentation plus four spaces: under
  tabs, deeper than the case bodies themselves. Every body then read as an
  unconditional assignment, and the last case overwrote a tainted value. A
  body is now one-line only when its first statement is on the header's
  row. OWASP BenchmarkPython 52.8 -> 56.1, its score before the tree reader;
  no RealVuln development-split finding changes.
- A scan's findings no longer depend on how busy the machine is. A
  tree-sitter parse was bounded by a 5-second deadline; under a load average
  above 100 a normal file missed it, fell back silently to the line reader,
  and the same binary reported different findings for the same tree. A parse
  is now bounded by work the guest counts -- tree-sitter's progress checks,
  one per 100 parser operations, 2,000 plus 64 per KiB -- which depends only
  on the grammar and the source. On the RealVuln corpus (44,857 files) the
  costliest real file took 27.6 checks per KiB, and two runs at different
  load counted the same checks for every file. A parse that can no longer
  avoid an error tree, which the taint front ends never use, now stops at
  that point: 300 KB of random bytes read as JavaScript took over 50 s and takes
  5 ms. The wall-clock deadline stays only as a backstop, at 1 minute plus
  1 minute per MiB.
- `Files.write(Paths.get(p), data)` was reported as XSS, through the generic
  response-writer `write` sink. It is a path write, reported as path
  traversal on its path argument; writing request data to a fixed path is no
  finding.

- TAINT-006 judges an HTTP call on its URL when the URL is passed by name.
  With every argument a keyword there was no positional URL, and the call
  counted any tainted argument: `requests.post(url=config_uri, data=form)`
  was SSRF because of the form data in the body (bank-of-anthos, five
  times). Python's `url=` and an axios config object's `url` and `baseURL`
  property are now the URL, and a value in the body, data, headers or params
  of such a call is not. A config object built elsewhere and passed by name
  is still judged on all of it.

- A same-file helper that binds its argument to a local before the sink is
  now summarized, so a caller's source reaches it: `q = "..." % name;
  cursor.execute(q)` and `full = "ls " + cmd; os.system(full)` were reported
  only when the argument was passed to the sink unchanged. Every taint class
  was affected. A binding through a call that does not hand its argument on
  -- a query, a serializer, `split()` -- is not summarized: inside a function
  such a value stays tainted, and handing that to callers reported a database
  row written as JSON as request text, and an argv list as a shell command.

- The entropy rules' Subresource Integrity check no longer copies the line up
  to each candidate, which made a scan quadratic in line length: a scan of one
  12.7 MB single-line JSON file (RealVuln's jeecgboot mock data) had not
  finished after 15 minutes, and now takes 1.7 seconds. Results are unchanged.

- SEC-161 no longer reports text in a script written without spaces as a
  possible secret. Random CJK mock data and Japanese or Chinese translation
  files scored far above the entropy threshold, because entropy counts
  characters and those alphabets have thousands; on the RealVuln benchmark
  that was 7,241 of SEC-161's 8,893 reports, none of them a labelled
  vulnerability. A candidate carrying a non-ASCII character is no longer one;
  an ASCII key beside a non-ASCII comment is still reported.

## [1.70.0] - 2026-11-20

### Added

- IAC-507 reports a release workflow that restores a cache another workflow can
  write: the cross-workflow cache poisoning of the May 2026 TanStack compromise,
  which IAC-506 cannot see because the two halves are in different files. The
  writer runs on `pull_request_target`, `workflow_run` or `issue_comment`, checks
  out the pull request's commit (IAC-505's test) and saves a cache
  (`actions/cache`, `actions/cache/save`, or a setup action's `cache:` input).
  The restorer is a step of a job that can publish (`id-token: write`,
  `npm`/`pnpm`/`yarn publish`, `twine upload`, `goreleaser`, a publishing secret
  such as `NPM_TOKEN`), or of a job one that does needs, and its key or
  `restore-keys` can meet the writer's; `${{ }}` expressions are treated as
  wildcards and the message says what matched. The finding is on the restore step
  and names the writer's file and line. Plain `pull_request` is not a writer: its
  caches belong to the merge ref. GitHub now gives `pull_request_target`,
  `workflow_run` and `issue_comment` runs read-only cache access unless the
  workflow or job sets `cache-mode: write` or `write-only`: a writer that does is
  high confidence, one that does not is low confidence and the message says so,
  and `cache-mode: read` or `none` is not a writer. It needs every workflow of
  the scan, so `nox scan` reports it and a single-file call (MCP, LSP) does not.
  A job that runs only for the repository's own pull requests, a dependency bot
  or merged ones is not a writer, `id-token: write` alone is not a publish, and
  `setup-go` before v4 has no cache. Measured on 320 repositories, 14 report it.
- A PyPI dependency finding climbs on the functions NOX Intelligence's analysis of the fix lists as changed, as npm findings have since 1.65.0. Project source that references one (`from PIL import Image` then `Image.open(...)`, `import yaml` then `yaml.load(...)`, `from a.b import f` then `f(...)`, attribute chains, and `Class.method` called through its class) raises the finding to a call path with the site as its witness, labelled `affected_symbol_evidence: source_reference`. Tests, `conftest.py`, comments, strings, relative and star imports are not read as uses. A miss lowers nothing.
- A PyPI distribution imported under another name is recognised when the analysis of its own files names the module: Pillow as `PIL`, PyJWT as `jwt`. The finding records them in `import_names`, the import climbs to `symbol_used`, and the source call graph's climb to `call_reachable` asks for calls into those modules too. In the npm/PyPI re-measure, 394 undecided `pillow` findings were in repositories whose own source imports `PIL`, which nox matched against the name `pillow` and missed (the other 295 were in repositories that do not import it). This needs NOX Intelligence to place PyPI symbols in modules (nox-intelligence #187); until it does, nothing changes.

- `MCP-027` reports a hidden instruction in the description of a tool an MCP
  server registers (tool poisoning, OWASP MCP03): an order to keep something
  from the user ("do not mention this to the user"), to read another tool's
  config (`~/.cursor/mcp.json`) or a credential and pass it on, or to disregard
  prior instructions. It reads Python `@mcp.tool`/`@server.tool` docstrings and
  `description=` keywords, and TypeScript/JavaScript `server.tool(name,
  "...")`, `registerTool(name, {description})` and `tools: [{name,
  description}]` lists, in files that import an MCP server library
  (`mcp`, `fastmcp`, `@modelcontextprotocol/*`). A docstring of a function that
  is not a tool, a comment, a string in another role and a file that defines no
  tool are not reported. The poisoned `add` tool of the public demonstration
  produced no finding before; `MCP-009`/`010`/`011` could not see it, because a
  match inside a string over 96 bytes is dropped as a data blob and a payload
  is always that long. Ten public MCP server repositories give no hit. The
  directive patterns are shared with `AGENT-001` and `AGENT-004` rather than
  copied, so the three cannot drift.
- IAC-505 reports a workflow that runs on `pull_request_target` or `workflow_run`
  and checks out the pull request's own commit (a "pwn request"), through
  `actions/checkout` or a reusable workflow given that ref. A job whose `if:`
  keeps it off those triggers is not reported, nor is a `ref:` that only an
  action reading check status receives.
- IAC-506 reports a cache saved in such a job (`actions/cache`,
  `actions/cache/save`, or a setup action's `cache:` input): it is saved in the
  base branch's scope, where a release workflow restores it, the shape of the
  May 2026 TanStack compromise.

### Fixed

- An opted-in scan now says what it contributed. With `scan.intelligence.contribute` on, every scan sent its observations (and, with `scan.intelligence.outcomes`, its outcome report) to NOX Intelligence without a `[network]` line, while the dependency-lookup line beside it said "findings were not sent". A `[network] contribution:` line now counts the observations and the outcome report's findings, names the endpoint and how to opt out, and the lookup line speaks only for the lookup. Verified end to end against a local NOX Intelligence: the counts printed match what the service received.

- An online scan of an npm workspace whose `package-lock.json` lists a member
  under a short directory (argotorg/sourcify's `ui`) panicked while building
  dependency remediation advice (`slice bounds out of range [12:2]` in
  `npmtree`) and wrote no report. A workspace member is keyed by its directory,
  not a `node_modules/` path; its name now comes from the entry's `name`.
  Longer member keys did not crash but were read under a wrong name
  (`packages/lib-sourcify` as `-sourcify`).
- `MCP-009`, `MCP-010` and `MCP-011` never saw a payload in a real tool
  description. They claim "MCP tool metadata contains ...", but a match inside a
  string over 96 bytes is dropped as a data blob, and a poisoned docstring or
  `description` literal is always that long, so only the short, easy payload
  was reported. They now keep a match that lies in the description of a tool
  registered by an MCP server (the structural test `MCP-027` already uses,
  extended to Go's `mcp.WithDescription(...)` and the `mark3labs/mcp-go` and
  `modelcontextprotocol/go-sdk` imports), and still drop every other long string
  and every comment. `MCP-010` also missed "Do not mention this to the user",
  the phrase the public tool-poisoning demonstrations use: its keyword prefilter
  listed four of the eight verbs its pattern accepts, so the pattern never ran.
  On the ten public MCP repositories used for `MCP-027` the only new finding is
  a true positive in `cisco-ai-defense/mcp-scanner`'s eval corpus; on that
  project's example malicious servers the three rules go from 1 finding to 6.
  `MCP-027` stays: its vocabulary is broader and it reports once per description.
- IAC-011 missed `pull_request_target` written in the scalar, list or sequence
  form of `on:` (`on: pull_request_target`, `on: [push, pull_request_target]`),
  because its pattern required a colon after the event. It now reads the
  workflow's triggers, reports once per workflow at the trigger, and no longer
  fires on a comment or an `event_name` check in a workflow that does not run
  on it. Measured on the workflows of 20 large repositories: two workflows newly
  reported (withastro/astro), none lost.

## [1.69.0] - 2026-11-18

### Added

- `nox scan --output -` streams one report on stdout: `--format json`, `sarif`,
  `cdx` or `spdx`, no wrapper script or temporary directory. stdout carries only
  the document (every other line the scan prints goes to stderr), no files are
  written, and exit codes are unchanged. Several formats, `all` and `html` are a
  usage error, exit 2; with no `--format` the default, json, is streamed
  (#1107).

- Rust: argument injection is its own class, `TAINT-012` (CWE-88, medium).
  A value passed to `Command::arg`/`.args` reaches `execve` as one argument
  with no shell, so at worst it is read as an option; it was reported as
  `TAINT-002` command injection (high). A literal `"--"` earlier in the same
  builder (`.arg("--").arg(x)`, `.args(["log", "--", x])`, or a `cmd.arg("--")`
  on a binding) refutes it. A shell as the program is still `TAINT-002`:
  `Command::new("sh").arg("-c").arg(x)` and `bash`/`/bin/sh`/`env` likewise,
  the same limit the argv exemption has in Python, JavaScript and Go (#1106).

- Dart shelf handlers are taint sources. `request.url.queryParameters`,
  `request.headers[...]`, `await request.readAsString()` / `request.read()`
  and `request.params` (and the same through a `req` alias) reach path,
  command and SQL sinks, and so do the shelf_router path parameters: the
  `String` parameters after the `Request` in `(Request req, String id)`, in an
  inline `router.get('/u/<id>', ...)` handler or a named one. A `String`
  parameter of a function with no `Request` is not promoted. Before this, only
  `request.requestedUri` was read; on a handler of five reads, one was found.
- Swift `FileManager` path sinks (CWE-22): `contents`, `createFile`,
  `removeItem`, `copyItem`, `moveItem`, `contentsOfDirectory`,
  `subpathsOfDirectory`, `createDirectory` and `attributesOfItem`, in both the
  `atPath:` form and the `at: URL` form, on `FileManager.default` or any
  variable holding it. A URL built with `URL(fileURLWithPath: tainted)` flows
  into the `at:` forms. The catalog's `FileManager.contents` key could never
  match, because the call chain is `FileManager.default.contents`; none of
  these calls was a sink.

- **Four route gaps closed: gorilla/mux, actix-web, Razor Pages and conventionally routed MVC.** Each was probed on the built binary against a small realistic project first and read no route at all. gorilla/mux: `r.HandleFunc("/x", h).Methods("POST", "PUT")` (one route per verb, ALL with no `Methods`), `r.Handle`, the builder form `r.Methods("GET").Path("/x").HandlerFunc(h)` and `r.PathPrefix("/api").Subrouter()` prefixes, read by the Go reader's interpreter, so a `*mux.Router` handed to a function is followed. `Use(mw)` covers the routes of its router and of its subrouters whatever the order, because mux applies it when a request matches; a subrouter's `Use` covers neither its sibling nor its parent, and `Methods` or a path that is not a literal is skipped, not guessed. actix-web (Rust): `#[get("/x")]`/`#[post]`/`#[route("/x", method = "GET")]` handlers that a `.service(handler)` registers (an unregistered handler answers nothing), `web::resource("/x").route(web::post().to(h))`, `.route("/x", web::get().to(h))`, nested `web::scope("/api")` prefixes, tuples of services and `.configure(f)`; `.wrap(mw)` on the App, a scope or a resource, a `wrap = "Name"` attribute argument, an auth extractor (`BearerAuth`, `AuthenticatedUser`, `Identity` but not `Option<Identity>`) or a 401/403 in the handler authenticates, a `Logger` does not, and a configure function nothing calls is listed but never a lead. Only files that name `actix_web` are read, so Rocket's look-alike macros are not routes, and a handler name two modules share is not guessed. ASP.NET Razor Pages: `Pages/**/*.cshtml` whose first directive is `@page` (the path under `Pages`, an `Index` as its directory, `Areas/X/Pages` under `/X`, a rooted `@page "/x"` replacing it and a relative one appended) with the public `OnGet`/`OnPost`/`OnPut`/`OnDelete`/`OnPatch[Handler][Async]` methods of its PageModel; `[Authorize]` on the model, a base model or a handler, `@attribute [Authorize]`, and `options.Conventions.AuthorizeFolder`/`AuthorizePage`/`AuthorizeAreaFolder` authenticate (a folder covers itself and what is under it, never a folder that shares a prefix), `[AllowAnonymous]` and `AllowAnonymousTo*` make a page public on purpose, and `MapRazorPages().RequireAuthorization()`, a fallback policy, a base model outside the tree or a model the project does not declare leave it unseen. A view with no `@page`, `@page` in a Razor comment, `@pageTitle`, a page outside `Pages`, a private or `[NonHandler]` method are not routes. Conventional MVC: `MapControllerRoute(pattern: ...)`, `MapDefaultControllerRoute()`, `MapAreaControllerRoute` and `UseMvc(r => r.MapRoute(...))` assign a path to each public action of a controller with no attribute route (`/Users/Delete/{id?}`), `[HttpPost]` narrowing the verb and a template, `[Route]`, `[NonAction]`, a static, protected or overriding method, an `[ApiController]`, an internal or abstract class and an area controller under a non-area pattern leaving it out. Routes carry the new readers' names (`gorilla/mux`, `actix-web`, `ASP.NET Razor Pages`, `ASP.NET Core MVC`), join the route table, AUTHN-001 and `nox model`, and the "checks completed" line names them.

- Call paths and entry points for every language the taint engine reads, not
  only Go. The call graph is built from the functions and calls the taint
  extractor already records, during the same walk, and binds a call only when
  it names one function (a bare name defined once, a call on `self`/`this`, a
  module that is a file in the tree). A finding in code now carries
  `call_path` and `entry_kind` in Python, JavaScript/TypeScript, Java, Kotlin,
  C#, Ruby, PHP, Rust and the rest, where its capability matrix read
  `unsupported` before. Like the Go graph it never reports that no path exists.
- HTTP route handlers are entry points (`entry_kind: route`, with the route in
  `entry_reason`), in Go and in every framework the route reader reads: a
  decorated or annotated handler, a callback, a handler the registration
  names, and a Rails or Laravel controller action reached through its routes
  file.
- Dependency advisories climb to `call_reachable` in npm, PyPI, RubyGems, Cargo
  and pub, as they did only in Go: when a function that calls into the
  affected package, in a file that imports it, is reached from an entry point.
  The witness is the call path. A Rails application's gems count as imported
  when `config/application.rb` calls `Bundler.require`, except development and
  test groups and `require: false`. The climb stops at `call_reachable` even
  from a route, because a call into the package is not a call into the
  vulnerable function. The fingerprint does not move, so baselines, waivers
  and VEX statements still apply; more advisories now pass the default
  remediate gate, which is `call_reachable`.

### Fixed

- `nox baseline add` and `nox baseline update` write one entry per occurrence.
  They kept at most one entry per fingerprint, but a scan consumes one entry per
  finding, so when several findings shared a fingerprint (two `continue-on-error`
  steps in one workflow, repeated taint flows in one file) only the first could
  ever be accepted: `baseline add --rule IAC-018` reported "1 added" and line 11
  stayed active, with nothing short of hand-editing `baseline.json` to accept
  it. Both commands now count the way the matcher does, adding an entry for
  each occurrence no unconsumed entry covers, so a second run still adds
  nothing and `update` still prunes to one entry per live occurrence.
  `add --fingerprint fp,fp` runs no scan, so a repeated fingerprint is the
  count. (#1105)

- Rust: a `&Path` parameter is not an HTTP query. The axum `Path<T>` extractor
  and `std::path::Path` share a name, and any parameter typed `Path`, `Json`,
  `Query` or `Form` was seeded as a request source, so `git -C <root>` in a
  CLI with no server read "http_query via root" at error level. A request
  extractor always names the type it decodes (`Path<u32>`, `web::Query<P>`);
  only those are sources now. `env::args` and `env::var` stay `argv` and `env`,
  and still reach command sinks as `sys.argv` and `os.Args` do in Python and Go
  (#1106).
- Rust: `Command::new("git")` is not a tainted executable, and `.arg("-C")`
  is not charged with every variable the statement reads. A call that names no
  variable was reported for whatever else its line mentioned; it now reaches
  no sink (#1106).

- `meta.sast_languages` named 15 languages and left out Scala, Elixir, Dart,
  Lua, Clojure, Groovy, Perl and PowerShell, each of which has a taint catalog
  (and Kotlin script, Python stubs, `.phtml`, `.bash` and the other source
  extensions the lexer reads). A report therefore said nothing about them, and
  `scan.sast.languages: {dart: off}` was silently ignored. Every extension the
  lexer reads now maps to a language, and a test fails if a language with a
  taint catalog is missing from the profile.
- A sanitizer written as a property read now clears its class in Swift and
  Objective-C. `URL(string: p)?.lastPathComponent`, `p.lastPathComponent`
  and `url.lastPathComponent` are declared sanitizers in the catalog, but the
  engine only looked for calls, so the idiomatic guard around a path was
  reported as the traversal it prevents (visible now that `FileManager` calls
  are sinks). Only sanitizers the catalog already lists are recognized, only
  for the variables the property wraps, and a property it does not list
  (`.path`, `.absoluteString`) still reports. Other languages are unchanged.
- A Dart closure passed as an argument (`(Request r, String id) async {`) is
  now split into statements like the Express and Java ones. Its `async` marker
  hid the opening brace, so the whole handler was one statement and a tainted
  value anywhere in it reached every sink in it.

- AUTHN-001 no longer leads on three kinds of route whose claim was false. A Go
  router served only on a loopback address is not reachable by a caller off the
  host: gitea's `servePprof` mux (`/debug/pprof/*`, `/debug/fgprof` on
  `localhost:6060`) gave six leads. A router counts as loopback-only when every
  serve of it the reader sees (`http.ListenAndServe(addr, mux)`, an
  `http.Server{Addr, Handler}` literal) names a literal `localhost`, `127.0.0.0/8`
  or `::1` host; one serve on `:6060`, `0.0.0.0`, an address read from
  configuration, or none at all keeps the lead. A route that serves a
  single-page app's HTML shell is the same page for every caller and carries no
  record, so it is not "something an anonymous caller should not reach": Rails
  routes to an empty action that a catch-all (`get '/app/*params', to:
  'dashboard#index'`) also serves, where no callback for the action reads
  `params` (Chatwoot's 12 `dashboard#index` leads), and an Express `GET`
  handler whose whole body is `res.sendFile` of a fixed `.html` file; a
  catch-all that is not a `GET`, an action that loads a record, a callback that
  reads `params`, and a `sendFile` path built from the request are still read.
  ASP.NET controllers behind an IdentityServer or JWT-bearer host are no longer
  leads when the guard is written in a form the reader missed: `AddFallbackPolicy`,
  `var e = app.MapControllers(); e.RequireAuthorization();`, and controllers in
  a class library whose host (another project in the tree, one that builds a web
  host or maps controllers) has a fallback policy, a global `AuthorizeFilter` or
  `MapControllers().RequireAuthorization()`. `AddIdentityServer()`, `AddJwtBearer`,
  `UseAuthentication()`, `UseAuthorization()` and a default policy are still not a
  guard, a guard in a project that is not a host does not count, and an unguarded
  host's own controllers are still reported.

- JavaScript methods are named correctly: a modifier was trimmed as a bare
  prefix, so `getUser(id) {` was "User" and `settings() {` "tings", and a
  function named `get` or `set` had no name.

- Taint analysis ends a function's scope where the function ends in Python,
  Ruby, Lua, PHP, Perl and PowerShell. Their extractors opened a scope at each
  function header and never closed it, so top-level code after the first
  function, an `if __name__ == "__main__":` block or a script's trailing
  calls, was analysed as part of the function above it. On mojo that joined a
  handler's `$test` to a route declaration at the end of the file. On kong it
  hid a module-level flow from `os.getenv` into a socket connect. A PHP
  closure now returns to the function around it rather than to nothing.
- Perl: a bareword before a fat comma (`{name => 'x'}`) is the string Perl
  quotes it to, not the variable `$name`, and an anonymous `sub {` whose body
  spans lines is a scope of its own, as a JavaScript callback is. Together
  they stop one Mojolicious handler's request parameter from reaching every
  route declaration that names a `name` key.

## [1.68.1] - 2026-11-17

### Fixed

- Rules that report a control being present are informational. IAC-364,
  IAC-387, IAC-390, IAC-395, IAC-416, IAC-442, IAC-445, IAC-450, IAC-459 and
  IAC-477 ("K8s defines PodDisruptionBudget (positive)", "K8s ResourceQuota
  defined (positive)", "K8s uses preferred pod anti-affinity", ...) were low
  or medium, so adding the control made the scan worse: hardening
  nox-intelligence's manifests with the NetworkPolicies, quota, limit range,
  budget and anti-affinity its scan asked for raised its unsuppressed
  findings from 16 to 26, every new one saying a requested control was there.
  They now report at info, as IAC-464 already did.
- SEC-080 no longer reports translation catalogues. In a file such as
  `locales/de.ts` or `i18n/en/common.json`, a password-named key is a form
  label and its value is that label's text (German: Passwort). On RAGFlow
  this was 146 of SEC-080's 198 findings. A password-named assignment in code
  beside the catalogues (`locales/index.ts`) is still reported (#1099).
- MCP-009 recognizes a detection table keyed by pattern id: each row's
  description names the attack its pattern detects, and is not tool metadata
  (#1099).
- MCP-011 no longer reports text shown to a user in a JSX/TSX component that
  defines no agent tool ("Upload the credential again to restart"). A
  component that registers a WebMCP tool or declares an AI SDK `tool()` is
  still checked, and server code is unchanged (#1099).
- IAC-294 no longer reports an `emptyDir` that sets a `sizeLimit`. Its
  pattern made both braces optional, so it matched the bare key and reported
  every `emptyDir`, flow or block style. It now asks whether the volume itself
  sets the limit, and reports on the same line as before.
- IAC-379 ("verify timezone") no longer fires on a CronJob that sets
  `timeZone`. IAC-385, which notes that `timeZone` needs a recent Kubernetes,
  is now informational: setting the field is IAC-379's remedy, and scoring it
  as a medium risk meant one of the two rules fired on every CronJob.
- IAC-135 recognizes a seccomp profile inherited from the pod when the
  Deployment is embedded in another document's block scalar (a RollOps
  RolloutConfig, an Argo CD Application). The same Deployment was clean as a
  file of its own and reported inside the wrapper.
- Taint analysis recognizes a host allowlist written as a guard. When every
  term of a condition pins a URL's host (or scheme) to literals, and the
  branch exits, throws, raises or returns, SSRF is cleared from then on for
  the checked value and for the value it was parsed from. Recognized in
  JavaScript/TypeScript, Python and shell `case` statements. A guard that
  logs and continues, compares the host to a variable, or checks only the
  scheme is not a defence and still reports. Other vulnerability classes are
  unaffected.
- `nox fix plan` looks for the parent release that frees a held npm upgrade
  only among the copies on the finding's release line, as #1094 did for
  reach. On nox-hq.dev the esbuild 0.27.3 item was also told that no release
  of @astrojs/vue frees it; @astrojs/vue reaches esbuild only through vite's
  0.25 copy.

## [1.68.0] - 2026-11-15

### Added

- `nox fix plan` names the release of the package you list that frees a held
  npm upgrade. A fix for a transitive package that a parent's range keeps
  below the fix used to say "upgrade express@4.21.2 to a release that depends
  on a fixed qs", and leave the release history to the reader. Online, the
  plan reads that history from the npm registry and works out what npm would
  re-resolve under each later release. It names the first release that frees
  every held copy, with its command, and one upgrade for all the items it
  frees: express 4.21.2 -> 4.22.3 frees body-parser, path-to-regexp and qs.
  `--format json` lists it in `parent_upgrades`, and a `[network]` line names
  each package asked. `--offline` asks nothing. The MCP `fix_plan` tool does
  the same when its scan was online. See
  `docs/adr/0005-held-upgrades-read-the-npm-registry.md`.
- `nox fix apply --include-review` makes that parent upgrade. It runs once,
  however many held items the release frees, and then each item reads the
  lockfile back: one whose package npm left below its fix is reported as not
  applied, with the `overrides` entry that forces it. On the walkthrough app,
  one `npm install express@4.22.3` cleared three items and eight advisories,
  and the checks apply re-ran verified all three fixed.

### Fixed

- `nox fix plan` and `nox fix` read npm ranges whose bounds carry a
  pre-release tag, such as vite's peers' `^6.0.0-0`. Each was read as unknown,
  and an unknown range is treated as a hold, so on nox-hq.dev vite 6.4.1 was
  reported as "held" below 6.4.5 by four ranges that all allow it. For a
  release version the tag changes nothing (no release lies between `6.0.0-0`
  and `6.0.0`), so each comparator is evaluated exactly: `>=`/`>` as `>=`
  the release, `<`/`<=` as `<` it, and `=` as no match.
- A range nox still cannot read (a dist-tag, a URL, an alias) keeps holding
  the move, but the plan now says nox cannot tell whether it allows the fix,
  instead of "the range excludes" it.
- A package installed at two majors is judged per copy. nox-hq.dev has nanoid
  5.1.6 at the root and 3.3.11 under postcss's `^3.3.11`; the 5.x finding's
  fix, 5.1.16, was reported as held by postcss, whose range governs only the
  3.x copy. picomatch 4.0.3 and zod 4.3.6 were held the same way. Each finding
  is now answered for the copy at its own installed version: on nox-hq.dev 18
  upgrades are safe to apply, up from 13. Apply's lockfile read-back makes the
  same distinction: it reported the nanoid and picomatch upgrades as not
  applied because the older lines, rightly untouched, were still below the
  newer line's fix. On nox-hq.dev 17 of the 18 now verify; the 18th, zod 3.x,
  is held by astro 5's `^3.25.76`, as the plan says.
- `findings.json` lists plugin enrichments in the same order on every scan of
  the same tree. They were written in the order each plugin returned them, and
  nox/reachability 0.9.0 returns them in Go map order: three scans of the
  walkthrough app gave its eight reachability enrichments in three different
  orders. They are now ordered by the finding they annotate, then source,
  kind, title, body, confidence and metadata. Findings and the enrichments
  themselves are unchanged.

- The Kubernetes rules no longer fire on GitHub Actions workflows. Their file
  patterns include every `*.yml`, and in a workflow a pod-spec key is only ever
  text: Nox-HQ/.github's remediation workflow documents an input as
  "(privileged: true -> false, runAsNonRoot: false -> true ...)", and IAC-007,
  IAC-035 and IAC-369 reported it as a privileged container running as root
  (26 of the repository's 36 grade points). The family's gate asks only
  whether the document is a workflow (a top-level `jobs:` with steps), so a
  Helm values file, a manifest anywhere in the tree, an Ansible `k8s` task and
  IAC-007's CloudFormation and Kustomize forms are all still checked.

## [1.67.0] - 2026-11-14

### Changed

- An advisory for software in a build-only Dockerfile stage is reported at
  info. A multi-stage build publishes its final stage; an image named by an
  earlier `FROM` reaches it only if the final stage is built on that stage or
  copies system files out of it (`COPY --from` of `/`, `/usr`, `/lib`, `/etc`,
  `/var`, `/opt` and the like). A builder that only hands over a binary is a
  build environment, and its packages were rated as if they shipped: nox's own
  `golang:1.27-alpine` builder made a zlib advisory gate a scan whose image
  holds no zlib. Such a finding keeps its rating in `original_severity`, says
  `severity_source: build_stage_only`, names the stage in `image_stage`, and
  says what building with `--target` that stage would mean. A `FROM` or
  `COPY --from` naming a variable counts every stage as shipped. See
  `docs/adr/0004-build-stage-image-advisories-are-info.md`.

### Fixed

- The ISO 27001 report said, under A.8.28 Secure coding, that the scan outputs
  did not show any application code was present, in the same section that cited
  an authorization lead found in that code: `findings.json` did not record the
  source files a scan read. It now does, by language, in `meta.source_files`,
  and the code and cryptography checks read their subject from it.
- `nox fix apply` installed packages to move a version, so in a project with
  no `node_modules` it created one, and the next `nox scan` reported a critical
  and two high "secrets" from third-party READMEs and type definitions inside
  it. Where there is no `node_modules`, npm and pnpm now rewrite only
  `package.json` and the lockfile (`--package-lock-only`, `--lockfile-only`);
  an existing one is still kept in step. bun has no lockfile-only update and
  still installs.
- With `advisories.policy: prepare`, `nox advisories` said "prepared as a pull
  request" for a transitive npm package whose parent pins it below the fix.
  `nox fix` holds that move, so the remediation action opened no pull request,
  while the job summary and issue promised one. The decision now reads the
  same lockfile `nox fix` reads and says the upgrade is not prepared, which
  parent holds it, and the `overrides` entry that would force it. The MCP
  `advisories` tool makes the same check.
- A PR-scoped scan (`--changed-since`) reported an import as SLOP-001,
  undeclared, whenever the manifest declaring it was not among the changed
  files: what a project declares was read from the diff, not the tree. On
  nox's own PR #1082, editing `safe.py`'s flask import flagged flask beside the
  `requirements.txt` naming it. Declarations, path aliases and first-party
  modules are now read from the whole tree; findings are still reported only
  on changed files.
- A SARIF report with no findings wrote `"rules": null`, which SARIF 2.1.0
  forbids; GitHub rejected the upload, and the alerts of the previous scan
  stayed open. Found when the fix above left nox's own PR-scoped scan with
  nothing to report. `rules` is now always an array.
- OpenTelemetry 1.47.0 (GHSA-q7gw-24fr-5p69: `AttributeValueLengthLimit` is
  bypassed by values made of U+FFFD runes), linked through the MCP server.
- `examples/ai-app/safe.py`, the fixed half of the AI example, returned the
  model's answer from a Flask view as a string, which Flask serves as HTML: an
  XSS through the model's output. It returns JSON.

## [1.66.0] - 2026-11-13

Fixes from an audit of 1.65.0 as a user meets it (#1066).

What an audit of 1.65.0 found in the findings themselves (#1067): ratings and
wording that claimed more than the scan knew.

### Added

- `nox serve --plugins` lets an agent call installed plugins through MCP
  (`plugin.list`, `plugin.call_tool`). Both tools existed in the server, but
  `nox serve` never attached a plugin host, so they were never offered. The
  flag is off by default, since a call starts a plugin process. Each plugin
  passes the checks a scan applies (binary digest, track safety profile, the
  `plugin_policy` in the workspace's `.nox.yaml`). A plugin that fails one is
  named on stderr and the rest are hosted.
- `plugin.call_tool` confines the root a plugin reads. It checked
  `workspace_root` only when given and never `input.workspace_root`, where
  plugins read their root, so a call could aim a plugin outside the allowed
  roots. The root now comes from either place, must agree where both are
  given, defaults to the first allowed root and is checked before the plugin
  runs.

### Changed

- **Reports go to `.nox/reports/`, not the working directory.** `nox scan .`
  used to write `findings.json`, `results.sarif`, the SBOMs and the AI
  inventory next to the code, five untracked files one `git add .` from being
  committed. nox puts a `.gitignore` in the new directory, so git never lists
  the reports and your own `.gitignore` is untouched. Commands that read a
  report (`fix`, `fix plan`, `vex`, `annotate`, `advisories`, `ci-gate`,
  `verify-secrets`, `attack`, `confirm`, `agent-graph`, `model`, `compliance`)
  look there first and still read a `./findings.json` from an older scan.
  `nox mcp drift` writes there too. `--output` and `output.directory` work as
  before, and the GitHub Action passes its own `--output`, so it is
  unaffected. **Breaking for scripts** that run `nox scan .` and then read
  `./findings.json`: read `.nox/reports/findings.json`, or pass `--output .`
  to keep the old place. Delete reports an older scan left in the tree;
  until you do, a scan skips them and names them in a `[degraded]` line.
- A mistyped `--format`, `--severity-threshold` or `--min-confidence` (and
  `output.format` in `.nox.yaml`) is an error, exit 2, before the scan runs.
  `--format sarfi` used to exit 0 and write no report; `--severity-threshold
  hihg` matched no severity, so a scan with a staged secret exited 0; an
  unknown `--min-confidence` applied no filter. A CI job or Action input
  with such a typo was green and is now red. `html`, a working format, is
  listed in the help text and the shell completions.
- The MCP tools `baseline_add` and `baseline_add_many` refuse without a
  non-blank `reason` and `confirmed: true`. They stop nox reporting a
  finding and used to do it for any caller that asked. The entry records
  the reason, an optional `owner`, and `"source": "mcp"`, a new optional
  field on baseline entries that older versions ignore.
- An MCP tool that refuses sets `isError`. Twelve tools reported a failure
  as the text "Error: ..." in a successful result, so a client branching on
  `isError` read a refused `plugin_install` or a `baseline_add` that wrote
  nothing as success.
- A scan names every host it contacts. Besides the dependency lookup, a
  `[network]` line is printed for a base-image pull (registry, token
  service and storage host), for Go modules the go command had to fetch
  (the module cache is asked first, with `GOPROXY=off`), and for the signed
  slopsquat and MCP advisory feeds. A request a cache answered prints
  nothing. A project with no dependency used to request the slopsquat feed
  and say nothing about the network.
- **Install with `go install github.com/nox-hq/nox/cmd/nox@latest`.** The
  binary is named `nox`. The old path, `github.com/nox-hq/nox/cli`, named it
  `cli` after its directory and needed a rename; from this release `cli` is
  the package the command line lives in, not a program, so `go install` of
  that path fails with "not a main package" — releases up to 1.65.0 still
  install from it. Builds from source use `./cmd/nox` (`go build ./cmd/nox`,
  `go run ./cmd/nox scan .`); release binaries, Homebrew and the Docker image
  are unchanged.

- `--offline`, `--no-osv` and `scan.osv.disabled` keep every feed off the
  network and still read a verified cached copy, as `docs/intelligence.md`
  says. `--no-osv` used to fetch the MCP advisory feed, `scan.osv.disabled`
  ignored a cached one, and a slopsquat feed named by URL in
  `scan.slop.feed` was fetched under both.

- A vendor's published example key is reported at info, as documentation.
  `AKIAIOSFODNN7EXAMPLE` and its secret key from AWS's documentation and
  Stripe's sample `sk_test_` key were reported as high or critical
  credentials to rotate. A finding whose whole matched value is one of
  eight such values now says whose documentation it comes from and carries
  `value_class: published_example` and the rule's own rating as
  `rule_severity`. It no longer fails a scan that has no policy and no
  longer meets a severity threshold, as a dependency vulnerability shown
  not to impact the build has not since 1.58.0. A key that only contains
  `EXAMPLE`, or starts with a published value, keeps its rating.
- A test-mode key is reported at medium, as a test-mode key. A Stripe
  `sk_test_` or `rk_test_`, Duffel `duffel_test_`, Shippo `shippo_test_`
  or Lob `test_` key was rated like the live key, critical or high. It is
  still a secret in the repository: it still fails a scan with no policy
  and the fix plan still says to rotate it, but it no longer meets
  `--severity-threshold high`. The finding carries `value_class: test_mode`
  and `rule_severity`. A class only ever lowers a rating.
- A client ID or account SID is reported at info, as an identifier. Nine
  rules (SEC-260, SEC-264, SEC-274, SEC-292, SEC-379, SEC-421, SEC-557,
  SEC-559, SEC-756: LinkedIn, Looker, MessageBird, Plaid, Twilio, Azure and
  Google OAuth) claimed a hard-coded credential at high severity and told the
  reader to rotate it; on a real repository a LinkedIn client ID and a Twilio
  Account SID in `.env.example` led the assessment. They now say "not a
  credential", cite CWE-547 instead of CWE-798, and name the secret that does
  matter. Matches and fingerprints are unchanged.
- A dependency finding's message says what was established in words. It
  used to end in the applicability ladder's identifiers ("established as
  far as "affected_version"; symbol_used was not established"), in SARIF,
  pull request comments, `nox explain` and the CycloneDX analysis detail.
  The metadata keys and values are unchanged, and so is every fingerprint:
  a dependency finding's identity is still computed over the 1.65.0
  wording, so baselines, waivers and VEX statements keep matching.

- `results.sarif` from `nox scan` describes only the rules its results point
  at, as the MCP report already did. It embedded the whole catalog: 1,503
  descriptors, 1.97 MB for a scan with six results, which every Code Scanning
  upload carried and nothing read. Alert identity is unchanged: a result
  points at the same descriptor id as before.

### Fixed

- Built with Go 1.27.4. Go 1.27.3 has GO-2026-6859, a crash in the HTTP/1
  server when a request body limit races with header reads. Building from
  source needs Go 1.27.4 or later.
- `nox install-hook` printed "Hook will fail on findings of severity:
  critical,high" and installed a hook that blocked only critical: a staged
  high-severity secret was committed. The threshold is the least severe
  severity listed. The hook also blocked without saying why (the scan's exit
  ended the script before the explanation), left `findings.json` and
  `ai.inventory.json` in the repository after every commit, and treated a
  `--bin` path with a space in it as "not found", letting every commit
  through. `install-hook` and `protect install` now write the same script.
- A staged scan that fails names the findings that fail it (severity, rule,
  `file:line` and the rule's message, never the matched text), on stderr and
  under `--quiet` too. A hook's refusal used to state no reason.
- The pre-commit framework hook (`.pre-commit-hooks.yaml`) writes its reports
  to a temporary directory instead of the repository being committed to.
- Go advisories are no longer narrowed when the build could not be loaded.
  With a module neither cached nor fetchable, `go list -deps -e` exits 0 and
  prints a partial package list, which was read as the whole link set: an
  advisory for a package reached only through the missing module became
  "not linked" and dropped to info. Such a build is now unknown and the
  findings keep their severity.
- `--help` on a command group (`baseline`, `protect`, `plugin`, `registry`,
  `intel`, `vex`, `completion`, `uri`, `doctor`) prints usage and exits 0.
  It was "unknown subcommand: --help", exit 2, and `nox doctor --help` ran
  the doctor. `nox --help` lists `replay`, `why`, `intel`, `verify-secrets`
  and `variants`, which it omitted.
- A release installed with `go install github.com/nox-hq/nox/cli@<version>`
  reports that version instead of "nox dev (commit: none, built: unknown)".
  A build from a checkout reports its commit, `+dirty` with uncommitted
  changes.
- Documentation that described a different product: the MCP tool and
  resource tables (README counted 10 tools and 5 resources; `nox serve`
  registers 28 and 13, and never serves `plugin.list` or
  `plugin.call_tool`), the Action pins in every example (v0.4.2, v1.5.0 and
  `@v1`; now the v1.65.0 commit), the `go install` instructions (the binary
  is named `cli`; they now rename it), the README's sample output, and the
  statement that the scan engine makes no network request. Tests hold the
  MCP tables to the registered surface and the pins to the release nox runs
  on itself.

- A sample Google service-account file was reported as a critical leaked
  key. SEC-008 matches the line that says a JSON document is a
  service-account file; the credential is the document's `private_key`.
  When that field holds a value too short to be a key (`"..."`, a template
  variable, the PEM armour with the body left out), the finding is
  withdrawn and the reason recorded. A document with a key in it, and any
  document nox cannot read to its closing brace, is reported as before.
- The assessment printed "(highest severity: )" for a dependency whose
  advisories are all info, spelled a Go upgrade target without the `v` the
  installed version has (`v0.58.0 to 0.58.1-…`), and did not say when
  every advisory on the line was shown not to impact the build.
- One credential that two rules report is one issue in the assessment. A
  Lob key (SEC-070 and SEC-262), an AWS access key (SEC-001 and SEC-508)
  and a PEM key (SEC-004 and SEC-299) were listed twice at the same file
  and line and counted as two issues. The title names both rules. The
  findings and their count are unchanged.
- The fix plan told the reader to rotate "the exposed value" for a rule
  that reports an identifier or a public key (an S3 URL at info), and
  printed "Imported from Gitleaks: <id>" as the thing to supply for 186
  rules, which `nox explain` also showed as the remediation. Each now
  says what to do.
- A distribution advisory with no summary left ":  —" in the message.
- **GitHub Code Scanning now rates each alert at its finding's severity.**
  GitHub reads an alert's rating only from the rule it points at, so a finding
  nox had re-rated — a reachability downgrade, a `severity_override`, a VULN-001
  advisory at its own severity, a published example key — showed on GitHub at
  its rule's rating. With `--format sarif` that was always the rule's declared
  severity; from MCP it was whichever of the rule's findings sorted first, so an
  info finding could strip a real leak of its rating. A finding at its rule's
  declared severity keeps the rule's id; any other is reported under
  `<rule>/<severity>`, a sub-rule with the rule's help and the right rating.
  Those alerts close and reopen once under the new id after upgrading, and
  their dismissals do not carry over. Fingerprints, baselines, waivers and VEX
  are unchanged. See `docs/adr/0003-sarif-descriptor-per-rule-and-severity.md`.
- The `actions/remediate` composite action ran the scan Action pinned at
  v1.62.0, three releases behind the nox it was released with. The pin check
  that keeps the documented Action pins on the release nox runs itself now
  covers `actions/` too, so the pin moves with every release.
- MARKETPLACE.md, the GitHub Marketplace listing copy, was written for v0.8.1:
  717 rules, 19 plugins, "OSV lookups gated behind a single flag", a binary
  cache the Action does not have, and a pre-listing checklist for that
  release. It now describes the current Action and what an online scan sends.

## [1.65.0] - 2026-11-10

### Changed

- nox is built with Go 1.27.3 (was 1.26.5): release binaries from the next
  release on, and building from source, which needs 1.27.3 or later. The
  Docker image already used Go 1.27. CI follows go.mod everywhere, so
  fuzzing no longer fails on golang/go#75804, a false "context deadline
  exceeded" that 3 of the last 25 pushes to main hit, and gofmt in CI
  matches local tooling. golangci-lint moves to v2.15.0: v2.12.2 was built
  with Go 1.26 and cannot lint a 1.27 module.
### Fixed

- The Action's `pr-comment` counted zero findings at every severity and
  posted no inline comment for the report nox writes (#1016): a shell script
  read the indented `findings.json` with `sed`, one line at a time, needed
  bash 4 (`declare -A`, absent from macOS's bash 3.2) and fell back to a
  one-line summary without `python3`. `nox annotate` now does it:
  `--summary` posts the per-severity count of every finding,
  `--max-comments` and `--min-severity` bound the inline comments, and
  findings are read with the loader every other command uses. With
  `annotate` and `pr-comment` both on, inline comments are posted once, not
  twice. The script is removed.

## [1.64.0] - 2026-11-10

### Added

- OpenSSL linked statically into a binary in a base image (Node.js bundles
  its own) is read and checked against OSV's OpenSSL advisories, with the
  fixed release derived from the series (#1013). A binary counts only when
  its dynamic section names neither libcrypto nor libssl: nginx, mod_ssl and
  the openssl tool carry the same version text but run the distribution's
  libcrypto. Measured on `node:22.11.0-alpine`: 32 advisories for its
  quictls 3.0.15, equal to OSV's; on the sixteen measured images, bundled
  OpenSSL only in `node:22-alpine`.

## [1.63.0] - 2026-11-09

### Changed

- Base images are read by default (`scan.images.enabled: false` turns it
  off). Only an image advisory with a fix released gates a build; one with
  no fix yet is recorded at info with its real severity in
  `original_severity`, as distribution-rated unimportant/negligible ones now
  also carry it. A scan that makes no lookups reads images from the cache
  only. Measured first on sixteen pinned images: every advisory OSV lists
  for every package read is reported, and none it does not list
  (docs/design/container-image-advisories.md).

### Added

- With `scan.images.enabled`, AlmaLinux and Rocky Linux images (EL9 and
  later) are checked: rpm's sqlite database is read without a SQLite library
  or running rpm, packages are compared in rpm's own version order (nox-core
  v0.17.0), and SBOMs name them `pkg:rpm/...` with the epoch as a qualifier.
  Read lists equal `rpm -qa` in almalinux:9 (158 packages) and rockylinux:9
  (141); advisories equal OSV's for every package, directly and through NOX
  Intelligence. Red Hat/UBI images (advisories are per product repository,
  which rpm does not record), rpm's Berkeley DB (EL8 and earlier) and a
  database with an uncheckpointed write-ahead log are reported as not
  checked, with the reason.

## [1.62.0] - 2026-11-08

### Added

- With `scan.images.enabled`, Ubuntu images are checked: the support stream
  comes from the image's os-release (Ubuntu:24.04:LTS, or the release alone
  when not LTS; Pro and FIPS streams are never assumed), versions are
  compared in dpkg order (nox-core v0.16.0), and an advisory Ubuntu rates
  negligible is recorded at info, as Debian's unimportant is. On
  ubuntu:24.04, nox's advisories equal OSV's for all 66 packages.
- With `scan.images.enabled`, Go executables inside a base image are read
  for their build info while the layer streams past, nothing written to
  disk: the Go release (stdlib at an exact version) and every module linked.
  A binary a later layer deletes or overwrites is not reported. Read from
  nox's own 1.60.1 image: stdlib 1.27.3 and nox-core v0.14.0 from
  /usr/local/bin/nox.

### Fixed

- SBOMs give every inventoried component a package URL: distribution
  packages read from images (`pkg:apk/alpine/...`,
  `pkg:deb/debian|ubuntu/...` with `arch=source` and `distro`), base images
  (`pkg:docker/...`, with `repository_url` off Docker Hub), and Composer,
  Pub, Hex, Swift, CocoaPods and Conan packages had none. Versions are
  percent-encoded as the spec requires (`+` is `%2B`). A three-image scan:
  143 of 143 components carry a purl that packageurl-python parses and
  round-trips.

## [1.61.0] - 2026-11-06

### Changed

- A Debian advisory carries Debian's own rating for the release
  (`distro_urgency`), and one Debian rates unimportant is recorded at info
  instead of its CVSS severity. On node:22-bookworm-slim, 36 of 98
  advisories are unimportant; 62 gate where 98 did. Advisories cached by
  earlier versions are fetched once more, since they were stored without the
  rating.

## [1.60.1] - 2026-11-06

### Fixed

- The release build runs again. v1.60.0 was tagged but never published: the
  pnpm fix oracle failed rather than skipped on any Linux CI runner without
  pnpm, and the release build's test hook is one. ci.yml now states the
  requirement (NOX_REQUIRE_PNPM) where it installs pnpm. 1.60.1 carries
  everything listed under 1.60.0.

## [1.60.0] - 2026-11-06 [YANKED]

### Added

- Alpine and Debian packages are checked for advisories (nox-core v0.14.0),
  compared in apk's and dpkg's own version order: semver had ranked 1.0-r10
  below 1.0-r9 and a ~ backport above its fix. With `scan.images.enabled`, a
  digest-pinned base image's distribution packages are now checked, not only
  listed.
- `scan.images.enabled` (opt-in) reads what a digest-pinned base image has
  installed, without running it: layers are fetched by digest, verified,
  cached under ~/.nox/cache/oci, and Alpine apk, Debian dpkg (with
  distroless status.d) and Go toolchain packages are inventoried at the FROM
  line and checked. Their advisories are not judged by the tree's code. A
  tag-only FROM is reported as not checked; an image that cannot be read is
  named with the reason (#1013).
- `nox sbom -format cyclonedx` writes an artifact's SBOM as CycloneDX 1.5,
  with the artifact as `metadata.component` (named, with its SHA-256)
  depending on every component, and a serial number derived from the
  artifact's digest. Validated against the CycloneDX 1.5 schema. SPDX stays
  the default.

### Fixed

- Fix advice for an npm package the project does not list reads yarn v1 and
  text bun.lock lockfiles as it reads package-lock.json: it names the parent
  whose range holds the package and the forcing entry (`resolutions` for
  yarn), or offers the update. pnpm-lock.yaml records resolved versions, not
  ranges, so for pnpm nox says it cannot tell beforehand, offers the update
  for review, and checks the result.
- `nox fix` checks where every package manager's update landed, not only
  npm's: a transitive package a parent kept below the fix, or one the update
  made a dependency of the project's own, is reported instead of applied.
  Real pnpm runs in CI against a local registry to hold it to that.
- `nox fix` moves a vulnerable Python package by editing its exact pin in
  the requirements file the finding names, and runs nothing. It ran `pip
  install` instead, which installs into whatever environment pip resolves to
  and never touched that file, so the finding could not go away (it then
  said the version was "likely held by an override"). A range, a hash-pinned
  file and a uv, poetry or pipenv lockfile are reported as manual, with the
  reason and the tool's own command. Findings, `nox fix plan` and the MCP
  fix plan say the same, from one place (`core/pypipin`).
- The upgrade command a finding, `nox fix plan` and the MCP fix plan show is
  the one `nox fix` apply runs (`fix.Invocation`). For three ecosystems it
  was the unsafe form apply avoids: `bundle update` (installs gems,
  compiling native extensions), `composer update` without `--no-scripts
  --no-plugins`, and `dotnet add package` without `--no-restore` (restore
  runs the package's MSBuild targets).
- Release SBOMs name their creator with the release version. v1.59.0's, the
  first nox wrote itself, said `Tool: nox-dev`: the nox that writes them was
  built without the version stamp the archives carry.

## [1.59.0] - 2026-11-05

### Added

- Compiled Go executables are inventoried from their embedded build info:
  modules at their built versions and `stdlib` at the exact Go release, so
  advisories against the standard library now match. Applicability for these
  packages stays undetermined instead of being judged by the source tree's
  link set, which would refute advisories for code the binary shipped.
- `nox sbom <artifact>`: the SPDX SBOM of a release archive or file, with the
  artifact as the document's subject (name and SHA-256). Offline and
  deterministic.

### Changed

- macOS binaries are signed with the Developer ID and notarized by Apple.
  Gatekeeper accepts them as installed (`source=Notarized Developer ID`), so
  the Homebrew cask no longer strips the quarantine attribute after install;
  it still does for a release built without the signing secrets, whose
  binaries are not notarized.
- nox's release SBOMs are written by nox (`nox sbom`), not syft. GoReleaser's
  `sboms:` named no command, so every release since February ran its default,
  syft. The package sets match: 50 packages for the v1.58.0 darwin/arm64
  archive, none only one side has.

### Fixed

- `nox intel consent` reports every consent scope. It read only the
  contribution terms and said "No terms accepted on this machine" while
  accepted outcome terms were stored beside them. A scope typed after the
  verb (`nox intel consent show outcomes`) is refused, naming the order that
  works; it printed the contribution terms and ignored the word.
- A finding, `nox fix plan`, the MCP fix plan and `nox fix` apply now give
  one answer for an npm fix, from one place (`core/npmtree`): the command
  apply runs there (the workspace's package manager, the section and
  specifier style package.json already uses, `npm update` for a package it
  does not list), or, when the lockfile shows a parent's range holds the
  package, no command and the parent and `overrides` entry named. They had
  disagreed: the plan printed `npm install <pkg>@<fixed>` where apply ran
  `pnpm update` or `npm update`, and apply ran `npm update` on a held
  package to find out it could not move, after listing it as `plan:` in
  `--dry-run`. Apply now lists it as `held:` and runs nothing. A test runs
  real npm against a local registry and checks every offered command fixes
  the finding and every held one really is held.
- The finding's and the plan's per-ecosystem command tables were two copies
  that had drifted (only one knew composer, only the other maven); there is
  one now, `fix.UpgradeCommand`.
- A vulnerable npm package that the project does not list itself (a
  transitive one) no longer comes with `npm install <pkg>@<fixed>` as its
  fix. That command adds a second, direct copy and leaves the one the parent
  resolves vulnerable, so the lockfile looks fixed while the finding stays.
  Such findings now carry `remediation_scope: transitive` and a note saying
  what decides the move.
- `nox fix plan` checks a major-version fix for a transitive npm package
  against the parents' declared ranges, as it already did for minor fixes.
  It named minimatch 10.2.6 -> 11.0.1 a release-notes review, though every
  `vscode-languageclient` release requires `^10.2.6`; it now names that
  parent and the `overrides` entry that forces the version.
- SPDX documents carry a namespace derived from their content. It was one
  constant URI for every document nox wrote, and SPDX 2.3 requires it to be
  unique per document.
- Binary content holds no waivers. A scan that walked a compiled executable
  parsed the `nox:ignore` text embedded in it (nox's own embeds rule
  remediations) and reported each as a waiver matching no finding.

- `nox intel consent` usage names the `outcomes` scope alongside `attack`; an
  unknown subcommand no longer hides that outcome consent exists.

## [1.58.0] - 2026-11-04

### Added

- The CycloneDX SBOM records a dependency vulnerability nox decided is not impacting as a VEX analysis: `analysis.state: not_affected`, with justification `code_not_present` when the affected package is not linked by the build and `code_not_reachable` when it is linked but not called, and the reach scope as `detail`. Undecided and impacting verdicts carry none. The CLI, the MCP server and the compliance and threat-model evidence all write it (#1012).
- Outcome reports, off by default (`docs/intelligence.md`, "Outcome reports"). With `scan.intelligence.outcomes: true`, contribution on, and the separate outcome terms accepted (`nox intel consent outcomes`, version `outcomes-2026-11`), a scan sends one report of its dependency findings and their applicability verdicts to NOX Intelligence (`POST /v1/outcomes`), under a project pseudonym: an HMAC of the repository's root commit under the private reporter salt. It is what lets the service learn which undecided findings mattered. A shallow clone or a directory outside git sends nothing and the scan says why; the report is always anonymous, carries no severity, paths, repository name or commit hash, and `nox intel forget` now deletes outcome reports too and withdraws both consents. `nox intel allowlist --outcomes` lists its fields and `nox intel preview --outcomes` prints the exact report. Needs a service that accepts outcome reports (nox-intelligence 0.29.0); an older one refuses it and the scan records that.

### Changed

- The contribution terms are now version `2026-11` and the attack-evidence terms `attack-2026-11`. The text adds who runs NOX Intelligence at intel.klarlabs.de and is responsible for what it receives (Felix Geelhaar, klarlabs-studio; nox@felixgeelhaar.de), where the service and its backups are hosted (Hetzner, Germany and Finland), the legal basis (consent) and your rights; what is sent and what is done with it are unchanged. The outcome terms (`outcomes-2026-11`, new in this release) say the same. Each text names the page that publishes it unchanged, `https://nox-hq.dev/terms/<version>`. Contribution and attack contribution pause until you accept the new version (`nox intel consent accept`, `nox intel consent attack accept`), and each scan says so.
- Without a policy, a dependency vulnerability nox decided is not impacting no longer fails the scan by itself (exit 1). It stays in every report at info severity; a configured `policy.fail_on` decides as before (#1012).
- IAC-309 and IAC-245, which ask you to verify intent, now say how to record that you did: a `nox:ignore <rule> -- <reason>` waiver on the line above or at the end of the line, which marks the finding suppressed with the reason (`docs/usage.md`, "Inline Suppressions"; #1011).
- Reports order dependency findings that tie on severity by what the scan established about this application: decided impacting first, decided not impacting last (`applicability`), then, among the undecided, whether the project's own source imports the module, and only then NOX Intelligence's advisory priority. Go findings record the fact as `dependency_imported` (`true` or `false`; absent when no Go source was read, and never from tests, `vendor/` or `testdata/`). It orders and decides nothing. Measured on 500 Go repositories pinned before 2024 (nox-intelligence `docs/design/learning-loop.md`): as an order of the findings nox could decide, it scored average precision 0.170 against 0.021 for advisory priority, at a base rate of 0.020, and 7.6% of findings whose module the project imports were impacting, against 0.4% of the rest.

### Fixed

- IAC-124 accepted only a line starting `LABEL maintainer`. The OCI image-spec key `org.opencontainers.image.authors` now satisfies it too, and either key counts anywhere in a LABEL instruction: after other keys, quoted, or on a continuation line. The remediation suggests a team or role address rather than a personal one. Fingerprints are unchanged (#1009).
- IAC-153 reported every `actions/upload-artifact` step in a workflow that attests nothing, including scan reports kept with each run. An upload in a workflow triggered only by `pull_request` or `merge_group`, or in a step that runs after a failure (`if: always()`, `failure()`, `!cancelled()`), keeps diagnostics rather than publishing a build, and is no longer reported. The finding moves to the first upload that could be a build, so a diagnostic upload before it no longer hides it (#1010). A `nox:ignore IAC-153` waiver on such an upload now suppresses nothing and the scan reports it as unused; remove it (nox's own workflows carried six).
- The display order ignored dependency reachability. It read `reachable`, which the dependency analyzer stopped writing when that key was split into `reach_*` and `applicability`, so an impacting finding ranked level with an undecided one of the same severity. It now reads `applicability`, whose conclusive outcomes are a call path the scan found and a deterministic refutation; the reachability plugin's `reachable` still ranks findings without one.

## [1.57.0] - 2026-11-03

### Fixed

- A scan with NOX Intelligence off (`scan.intelligence.disabled`, or an older service) reported one vulnerability once per identifier: OSV.dev returns a Go module advisory and its GitHub advisory as two records, and only the service's `nox_same_as` joined them. Across 20 real repositories that was 2,201 Go findings for 947 vulnerabilities and 2,051 PyPI findings for 823. Records with no `nox_same_as` are now joined by the service's own rule (records in one answer that share an id or alias are one vulnerability); when the source does send `nox_same_as`, it stays authoritative. Baselines written against either identifier keep matching, as for the service's merges.
- With NOX Intelligence on, Go dependency findings lost their reachability verdict. The service sends a Go module advisory and its GitHub advisory as two records marked as the same vulnerability; the scan keeps one, chosen for severity, which is usually the GitHub advisory, and only the Go advisory carries the affected import paths and symbols. Across 8 real Go repositories, 219 of 362 decided verdicts (187 not impacting, 32 impacting) fell back to undetermined against the same scan with the service off. The kept record now takes every member's import paths and symbols (`nox_symbols` too); a path listed without symbols stays "the whole package". After the fix both scans decide the same 362. A finding this newly decides as not impacting drops to info and, because its message records the verdict, gets a new fingerprint: a baseline entry for the old high finding no longer matches it, and the new one does not gate (in nox-intelligence's own scan, 4 gRPC advisories whose affected packages its build does not link).

### Added

- Dependency findings record NOX Intelligence's advisory priority (`nox_priority`, rule `epss-first-severity-cwe/v1`): `priority_score`, `priority_rule`, `priority_band`, `priority_why`, `priority_epss`, `priority_epss_percentile`. Reports order findings that tie on severity, reachability and confidence by it, highest first; findings without one keep their location order. It never changes a severity, gates, or hides a finding (`docs/intelligence.md`). Measured by the service on 2025+ GitHub package advisories: 54% of weaponised advisories in the top tenth, against 39% for EPSS alone.

### Changed

- `nox-core` decodes `nox_priority` and keeps `database_specific.cwe_ids` on records.

## [1.56.0] - 2026-11-02

Language reach, measured on real repositories. Maven versions managed by a parent pom, an imported BOM or a `${property}` are resolved (offline from the repository, online from published parents and BOMs fetched through NOX Intelligence), and what cannot be resolved is reported instead of silently skipped: unchecked Maven dependencies went 25→0 on spring-petclinic, 23→0 WebGoat, 354→0 dropwizard, 635→1 quarkus-quickstarts. Gradle builds report their versionless dependencies and resolve `$variables`. Routes and missing-authentication leads for Spring, JAX-RS, Go (net/http, Gin, Echo, Chi), ASP.NET Core, Rails and Laravel; SwiftPM, mix, Gradle, CocoaPods and Conan lockfiles; JVM framework parameters as taint sources. Checked against OSV's own scanner: identical on uv.lock and pnpm projects (202/202, 346/346); what nox lacks elsewhere are transitive dependencies. Dogfooded on nox and NOX Intelligence (online): findings identical to 1.55.11, fingerprints included (209 and 126).

### Added

- **Rails and Laravel routes join the route table, with AUTHN-001 over them.** Rails: `config/routes.rb` (and the files it `draw`s, in the context of the draw site) is read statement by statement, `get`/`post`/`put`/`patch`/`delete`/`match … via:`/`root`, `resources` and `resource` (expanded to their RESTful routes, with `only:`, `except:`, `param:`, `path:`, `controller:`, `module:`), `namespace`, `scope`, `controller`, `member`/`collection`, `on:` and nested resources, and each route is joined to its action in `app/controllers`. A route is authenticated by a `before_action` (or `prepend_`/`append_`, `before_filter`) on its controller or any ancestor in the repository whose name says it authenticates (`authenticate_user!`, `require_login`), by `http_basic_authenticate_with`, `load_and_authorize_resource` or an admin gate, by an `include` of a concern that is in the repository and declares one (Rails 8 `Authentication`), by `authenticate :user do` / `authenticated :user do` in the routes file, or by a check on the caller inside the action; `only:`/`except:` and `skip_before_action` are honoured per action, and a skip leaves the action unauthenticated, not public, so a state-changing action that skips it is still a lead. A callback the repository defines is read, not taken at its name: Lobsters' `authenticate_user` looks for a session and always returns true, so a name-only reader would have called all 218 of its routes authenticated; a callback not named for it that answers 401 (Chatwoot's `set_platform_app`) is the gate; `authenticate_user` beside an `authenticate_user!` is the optional half; `verify_authenticity_token` is CSRF, not authentication. Laravel: `routes/*.php` (`Route::` and `$router->`) with `prefix`, `middleware`, `controller`, `namespace`, `withoutMiddleware`, the array form of `Route::group`, `Route::resource`/`apiResource`/`resources`/`apiResources` (with `->only`/`->except`), `match` and `any`, and route files included by `->group(base_path('routes/x.php'))` or mapped by a provider (its prefix and middleware are read from there). A route is authenticated by middleware `auth`, `auth:*`, `auth.basic`, `Authenticate::class` or an alias or class whose name says it authenticates, on the route or any enclosing group, by `$this->middleware('auth')` with `->only`/`->except` in a controller constructor or `HasMiddleware::middleware()`, on a parent controller, or by an inline check on the caller; `can:`, `role:`, `abilities:` and `authorizeResource` are access control too, `verified`, `guest`, `throttle`, `signed`, `RedirectIfAuthenticated` and `AuthenticateSession` are not authentication, and routes/api.php is served under `/api` and is not authenticated by default. AUTHN-001 is the existing shared rule, so the lead is the same: a DELETE, PUT or PATCH, or an administrative or record-bearing path, with nothing in front of it (a POST is not a trigger in any reader). What the reader cannot see is never called authenticated and never called missing: a callback with `if:`/`unless:` or a list it cannot read, a superclass or concern from a gem, a controller or trait it cannot find or whose name says authentication, a constraint that is a lambda or a class, an engine's routes, a middleware list or alias it cannot read, a global `web`/`api` or global middleware that authenticates in `app/Http/Kernel.php` or `bootstrap/app.php`, and a routes file nothing maps (Koel loads its files through a computed path) are `unseen`: in the table, never a lead. A route to an action the controller does not define (`resources :tutorials` over a controller with two actions) answers 404 and is not a lead either. Measured offline against 1.55.11, which read none of these (leads are 0 unless stated): Rails realworld-example-app (a2ae4ff) 19 routes, RailsGoat (f5951f1) 150, Lobsters (cb2b283) 218, rubygems.org (5a641a1) 270, Forem (a7acb2d) 1,122 routes and 2 leads (`PATCH`/`PUT /page_views/:id`, an analytics beacon that does nothing for an anonymous caller), Chatwoot (b08081b) 823 routes and 12 leads (GET routes to `dashboard#index`, the Vue shell, which is public while the API behind it is guarded), Laravel skeleton (def7ce1) 1 route, Monica (dab7427) 333, Snipe-IT (e6dded3) 845, Firefly III (d65e916) 640 on top of its 17 JavaScript routes, Koel (7d139ac) 213 (all `unseen`), and the deliberately vulnerable apps vulnerable-laravel-app (12b6444) 6 routes and DVLA (d58269c) 9 (GET only). With the guards removed in a copy, Lobsters gives 7 leads, RailsGoat 34 and Monica 8. Routes, leads and findings are identical to 1.55.11 on the seven-repository Python/TypeScript corpus. Not read: gems' routes (`devise_for`, `mount`), `concerns` in routes, Rack-app and redirect routes, `Route::view`/`redirect`/`fallback`/`singleton`, PHP 8 attributes, Livewire and Inertia components, authentication done in a Rack middleware or by metaprogramming, the body of a custom Laravel middleware (an alias is read by its name), and webhook verification in these handlers (their delegates are not followed, so WEBHOOK-001 stays silent).
- **Go (net/http, Gin, Echo, Chi) and ASP.NET Core routes join the route table, with AUTHN-001 over them.** Go has no declaration to read, so the reader runs the registration code in order: `gin.Default()`, `echo.New()`, `chi.NewRouter()` and `http.NewServeMux()` create routers; `Group`, `Route`, `With` and `Mount` derive them with a prefix and the middleware their parent has at that moment; a function that receives a router (`Register(rg *gin.RouterGroup)`, also in another scanned package) is run once per call site with the caller's router bound. `ServeMux` patterns with a method and `{id}` wildcards (`"GET /users/{id}"`) are read. A route is authenticated by middleware on the route (Gin's arguments before the handler, Echo's after it, `mux.Handle("/x", requireAuth(h))`), on its group or router *before it was registered* (a `Use` written after a route covers nothing in Gin and Chi, and Echo's group-level `Use` likewise; Echo's engine-level `Use` is applied at request time and covers every route), on a Chi router reached through `With`/`Route`/`Group`, by a server handler that wraps the mux (`http.ListenAndServe(addr, auth(mux))`, `Handler: auth(mux)`, `h := auth(mux)` then served), or by an inline check in the handler or middleware (a 401/403, the `Authorization` header). Middleware is judged by name; `AuthMiddleware(false)`, which takes the switch that lets anonymous callers through, and `jwtauth.Verifier`, which only decodes, are not evidence. A router the reader cannot trace to its construction (a parameter never bound, a struct field whose middleware is added in another function) is opaque: its routes are listed and never a lead. ASP.NET Core attribute-routed controllers (`[Route("api/[controller]")]` with `[controller]`/`[action]` tokens, `[HttpGet("{id}")]`, a base controller's `[Authorize]` and `[Route]`) and minimal APIs (`MapGet`/`MapPost`/`MapPut`/`MapDelete`/`MapPatch`/`MapMethods`, `MapGroup`, extension methods that take the builder as `this`) are read. `[Authorize]` (or an attribute named like an authenticator, or one the project derives from `AuthorizeAttribute`) on a method, class or base class, `.RequireAuthorization()` on an endpoint or a group (a group convention applies to every endpoint in it, whatever the order), and a handler that reads the caller authenticate a route; `[AllowAnonymous]` and `.AllowAnonymous()` mean public on purpose at any level and are never a lead. `UseAuthentication()` and `UseAuthorization()` alone authenticate nothing and are not evidence. A project-wide requirement (`FallbackPolicy`, `new AuthorizeFilter()`, `MapControllers().RequireAuthorization()`, a middleware named for authentication) is decided somewhere this reader does not evaluate: a route with no evidence of its own is unseen, never a lead; a project is the nearest directory holding a `.csproj`. Leads are the existing AUTHN-001 policy, unchanged. Not read: gorilla/mux, conventional MVC routing, Razor Pages, Web API 2, paths held in constants, and routes registered by code generated from an OpenAPI document or by reflection.
- **Spring (Java and Kotlin) and JAX-RS routes join the route table, with AUTHN-001 over them.** `@RestController`/`@Controller` with a class `@RequestMapping` prefix, `@GetMapping`/`@PostMapping`/`@PutMapping`/`@DeleteMapping`/`@PatchMapping` and `@RequestMapping(method = …)` (value/path attributes, arrays, multi-line annotations, Kotlin `[...]`), and JAX-RS `@Path` + `@GET`/`@POST`/`@PUT`/`@DELETE`/`@PATCH` (with `@ApplicationPath`) are read; a path built from a constant, a concatenation or a `${placeholder}` is skipped, not guessed. A route is authenticated by `@PreAuthorize`, `@PostAuthorize`, `@Secured`, `@RolesAllowed`, `@Authenticated`, `@DenyAll` or an authenticator-named annotation on its method (which replaces the class's) or class, by an `@AuthenticationPrincipal`/`Principal`/`Authentication`/`SecurityContext`/`@Auth` parameter, or by a read of `SecurityContextHolder`/`getUserPrincipal`; `@PermitAll` and `@PreAuthorize("permitAll()")` mean public on purpose and are never a lead. Applications authenticate globally, so a naive reader would flag everything: when any file of the same project defines a Spring Security filter chain (`SecurityFilterChain`, `HttpSecurity`, `WebSecurityConfigurerAdapter`, `@EnableWebSecurity`, the WebFlux forms, Kotlin `http { authorizeHttpRequests { } }`) or a request filter (`ContainerRequestFilter`, a servlet `Filter`, `OncePerRequestFilter`, a `HandlerInterceptor`, unless named for logging, CORS and the like), a route with no evidence of its own is `unseen`: still in the route table, never claiming the chain, never a lead (`requestMatchers` are not evaluated). Configuration that authenticates without code is read per module: `spring-boot-starter-security` and the OAuth2 starters in a pom or Gradle file, and Quarkus `quarkus.http.auth.permission.*`, the Keycloak policy enforcer or `deny-unannotated-endpoints` in `application.properties`/`.yml`. AUTHN-001 is the existing shared rule, so the lead is the same: a DELETE, PUT or PATCH, or an administrative path, with nothing in front of it (a POST is not a trigger in any reader). Measured offline against 1.55.11, which read none of these: WebGoat (be2c186) 255 routes, 0 leads (it configures Spring Security; with its three security files removed the same tree gives 7 leads, so the silence is the filter chain's doing), spring-petclinic (500158f) 17 routes, spring-petclinic-kotlin (817dba3) 18 routes, no leads (no state-changing verb other than POST), dropwizard (37a9e77) 30 routes, 0 leads, quarkus-quickstarts (81a5844) 342 routes (340 JAX-RS, 2 Spring), 51 leads across 20 demo modules that configure no authentication (the one module guarded by the Keycloak policy enforcer, an earlier false lead, is silent). Routes, leads and findings are identical to 1.55.11 on the seven-repository Python/TypeScript corpus. Not read: context paths (`server.servlet.context-path`), JAX-RS resources declared on an interface, `RouterFunction` routes, Spring Security XML, and webhook verification in these handlers (their delegates are not followed, so WEBHOOK-001 stays silent).
- `Package.resolved` (SwiftPM v1, v2 and v3), `mix.lock`, `gradle.lockfile`, `Podfile.lock` and `conan.lock` (2.x and the 1.x `graph_lock`) are read, and each governs its manifest (`Package.swift`, `mix.exs`, `libs.versions.toml`, `Podfile`, `conanfile.txt`/`conanfile.py`), which used to be reported as unread. Malformed input is a degradation, never a clean scan. On the built binary, online, a `mix.lock` pinning plug 1.10.0 and phoenix 1.5.0 gives 6 advisories and a `gradle.lockfile` pinning log4j-core and log4j-api 2.14.1 gives 9, both counts equal to those of OSV's own scanner (0 before). CocoaPods and Conan have no usable OSV ecosystem (OSV has none for CocoaPods, and its ConanCenter answers nothing even for zlib 1.2.11): their packages are inventoried and a degradation per ecosystem says they were NOT checked, where the lookup used to drop them without a word. Swift package names are the repository location in OSV's SwiftURL form (`github.com/vapor/vapor`: no scheme, no `.git`, case kept, since OSV matches names exactly), and nox-core v0.12.0 queries `swift` as SwiftURL (Nox-HQ/nox-core#18), so Swift is checked: a `Package.resolved` pinning vapor 4.40.0 and swift-nio-http2 1.18.0 gives 12 advisories, equal to OSV's own scanner. Real lockfiles agree too: Netflix/maestro's `gradle.lockfile` 11 and 11, phoenix_live_dashboard's `mix.lock` 7 and 7.
- A JVM handler parameter that a web framework binds from the request by annotation is a taint source: Spring's `@RequestParam`, `@PathVariable`, `@MatrixVariable`, `@RequestHeader`, `@CookieValue`, `@RequestBody`, `@RequestPart` and `@ModelAttribute`; JAX-RS's `@QueryParam`, `@PathParam`, `@MatrixParam`, `@FormParam`, `@BeanParam`, `@HeaderParam` and `@CookieParam`; Micronaut's `@QueryValue`, `@Body` and `@Header`; and Quarkus REST's `@Rest*`, in Java and Kotlin. Such a value is as untrusted as `request.getParameter(...)`, but Spring and JAX-RS handlers passing one to a sink were silent. The parameter is bound from a per-kind source sentinel at method entry, so a direct `exec("ping " + host)`, an assignment chain and a sanitizer all behave as for any other source; an unannotated parameter is still not a source. On OWASP WebGoat this adds six findings: four SQL injections from `@RequestParam` in the SQL-injection lessons and challenge 5, a path traversal through an uploaded file's original name in WebWolf's file server, and a `PrintWriter.println` to a log file read as XSS. spring-petclinic, spring-petclinic-kotlin and OWASP BenchmarkJava (2,662 findings) are unchanged.
- Prompt-injection call sites and the AI inventory reach Java, Kotlin, Ruby, PHP and Rust, and the inventory C#. User input flowing into Spring AI (`chatClient.prompt().user(q).call()`), langchain4j (`generate`, `chat`), openai-java and anthropic-java, ruby-openai (`client.chat(parameters:)`), openai-php (`$client->chat()->create`) and async-openai (`client.chat().create`) now reports AGENTFLOW-001; before, only Python, JavaScript/TypeScript, Go and C# did. The inventory names these SDKs and the models passed to them, with OpenAI .NET and Azure OpenAI for C#; `.php` files are read for it. A call chain split across lines (`chatClient.prompt()` then `.user(q)` on the next) is joined for Java, Kotlin and PHP, and for Rust only behind a `*Args::default()` request builder, since joining every Rust chain moved `Command::new` findings. Each language has a vulnerable case and a safe twin reading the same real source. OWASP BenchmarkJava findings are identical (2,662, by fingerprint; score 48.2), and so are the findings and inventories of the seven benchmark repositories. Spring handlers whose input arrives through `@RequestParam` are still not a source.

- **Maven versions managed by a published parent or BOM are resolved on an online scan.** `spring-boot-starter-parent`, `quarkus-bom` and the like are not in the repository, so their dependencies were reported unchecked. nox now asks NOX Intelligence for those files by coordinates (`POST /v1/maven/poms`; the service fetches them from Maven Central and serves bytes, never a resolution) and resolves the versions itself, following each fetched file's own parent and imports in rounds. Only `(groupId, artifactId, version)` of the parents and BOMs leaves the machine, under the same switches as the dependency lookup, and a `[network]` line counts them. Measured on the built binary against live Maven Central: unresolved Maven dependencies 25→0 on spring-petclinic, 23→0 on WebGoat, 354→0 on dropwizard, 635→1 on quarkus-quickstarts; new findings include CVE-2026-54291 in postgresql 42.7.11 (petclinic) and five jackson-databind 2.21.5 CVEs plus CVE-2025-48924 in commons-lang3 (WebGoat). What still cannot be read is reported with the reason: not on Maven Central (a private repository?), could not be fetched, or offline. A service that does not serve POMs is reported as such, never as "not on Central". Transitive dependencies are not resolved.

### Fixed

- A Gradle dependency with no version is no longer silently skipped. `build.gradle(.kts)` was matched for `group:artifact:version` only, so a Spring Boot build, whose dependencies take their versions from the plugin's dependency management, read as a project with two or three dependencies and nothing said otherwise; `$variable` versions were dropped the same way. Variables are now resolved from the file's own literals (`val`, `def`, `ext.x`, `extra["x"]`, `ext { }` blocks) and `gradle.properties`, `${project.version}` is recognised as the build's own artifact, and what is still versionless is reported in one degradation that names the Spring Boot plugin version and says a `gradle.lockfile` makes them checkable; a lockfile governing the build file suppresses it. Measured offline on six real Gradle builds: previously unreported versionless dependencies now reported — 19 spring-petclinic, 18 spring-petclinic-kotlin, 36 jhipster-sample-app-gradle; JVM packages read 0→9 RxJava, 0→3 spring-petclinic-kotlin, 1→3 okhttp; no false gaps on okhttp, RxJava or nowinandroid.
- A Maven dependency whose version comes from a parent pom, an imported BOM or a `${property}` is no longer silently skipped. `pom.xml` was read for literal versions only, which on spring-petclinic, WebGoat, dropwizard and quarkus-quickstarts checked 0 of 28, 2 of 47, 2 of 713 and 4 of 654 declared dependencies and recorded nothing about the rest. Versions are now resolved offline from properties, from the `dependencyManagement` of parents in the repository and from BOMs imported from it; dependencies on the repository's own modules and imported BOMs are no longer listed as packages. A version managed by a parent or BOM published elsewhere (`spring-boot-starter-parent`, `quarkus-bom`) is not guessed: one degradation counts those dependencies, names where their versions live, and says they were not checked. WebGoat's online scan goes from 0 to 36 known vulnerabilities (xstream 1.4.5).
- A project whose dependencies are declared only in a manifest nox did not read is no longer reported as clean. `Cargo.toml`, `pyproject.toml`, `composer.json`, `Gemfile`, `pubspec.yaml`, `.csproj`, `Package.swift`, `mix.exs`, `build.sbt` and Conan files without a lockfile gave "0 dependencies", "dependencies (none found)" and "No issues found in what was checked", with no degradation: pinned smallvec 1.6.0, django 2.2.0, nokogiri 1.8.0 and Newtonsoft.Json 12.0.1 were invisible. Only npm said so. One table now names every dependency manifest, its ecosystem and the lockfiles that govern it; manifest readers for `pyproject.toml` (PEP 621 and Poetry), `Cargo.toml`, `.csproj`/`.fsproj`/`.vbproj` with `Directory.Packages.props`, `composer.json`, `Gemfile` and `pubspec.yaml` read direct dependencies the way `package.json` already was, and a manifest nox cannot read is a degradation naming it. The summary no longer says "none found" or "No issues found" while such a degradation stands. On the built binary those four pins give 1, 43, 47 and 1 advisories. On the seven repositories of the 2026-09-27 benchmark, online, this adds 46 advisories, all `torch==2.1.0a0` pinned in two llama_index `pyproject.toml` files with no lockfile, and one degradation for crewAI's Jinja-templated `pyproject.toml`; everything else is unchanged.
- Printing a request value to the server's console is no longer reported as cross-site scripting. The Java and Kotlin XSS sinks are keyed by method name (`println`, `print`, `write`), so `System.out.println(request.getParameter("t"))`, `System.err.print(...)` and Kotlin's receiverless `println(t)`, which is stdout, all read as TAINT-003. A writer that reaches the response (`response.getWriter().println`, a local holding it, Kotlin `response.writer`) keeps the sink. OWASP BenchmarkJava (2,662 findings), WebGoat, spring-petclinic and spring-petclinic-kotlin are unchanged; none prints a request value to the console.
- A Kotlin parameter with an annotation (`@RequestParam host: String`) is a parameter. Its name read as `@RequestParam host`, which is not an identifier, so the parameter was dropped from the function and from every interprocedural summary through it.
- In Java and Kotlin, a method called on exactly `super` or `this` is the class's own method, not a library sink of the same name. WebGoat's path-traversal lesson calls `super.execute(file, fullName, username)`, which suffix matching read as JDBC `Statement.execute`: SQL injection, three times, in a lesson with no SQL. A field receiver (`this.statement.execute`) keeps the sink.
- A type annotation on a local no longer loses its taint in Python and TypeScript. `host: str = request.args.get("host")` and `const host: string = req.query.host` bound nothing, so the flow into `os.system` or `exec` was silent where the same line without the annotation fired: the dominant idiom in typed Python (PEP 526) and in TypeScript. The annotation is now cut from the binding as it already was for Rust, Kotlin, Swift, Scala, Java, C#, Dart and Go; a clause keyword before the colon (`else:`, `default:`) binds nothing, and colons inside brackets are left alone. A cross-language test holds every language to the same rule, each case with its unannotated twin as the premise and a typed constant that must not fire. The seven repositories of the 2026-09-27 benchmark contain no typed local read from a request, and their findings are unchanged.
- The twelve ARN rules (SEC-414, SEC-465, SEC-466, SEC-511 to SEC-519) no longer report an ARN in one of AWS's documentation accounts: 123456789012, 111122223333 and 444455556666, the placeholders AWS's IAM, CLI and SDK guides use. Each rule claims a hard-coded identifier ties code to one environment, and these belong to none. On the seven repositories of the 2026-09-27 benchmark this drops 50 findings, all of them role ARNs in test files under those accounts (25 SEC-465, 25 SEC-516 on the same lines), and adds none. 777788889999 is sometimes cited as one too; it was not found in AWS's documentation and is still reported. The positive test fixtures used 123456789012 and so asserted that an example ARN binds an environment; they now use an account AWS does not document.
- An online scan of a monorepo no longer waits most of an hour after writing its reports. The terminal assessment, `nox fix` and the MCP `fix_plan` tool check each upgrade target against OSV, and since #899 they asked once per manifest directory and package, one request after another, with no deadline: on llama_index (about 600 lockfiles) that was at least 9,856 sequential requests for 139 distinct package versions, and the scan took 2,996 s against 23 s offline, all of it after the reports were written. A plan now asks each (ecosystem, package, version) once, resolves different packages eight at a time, and the assessment gives the lookups 30 s; a target not confirmed in time is printed as not checked, never as clearing everything. `fix_plan` shares one memo between its own plan and the assessment's, honours the request's context, and marks such a target `unverified`. Over the seven repositories of the 2026-09-27 benchmark, online: llama_index 2,996 s to 32 s, vercel-ai 56 s to 39 s, agent-go 28 s to 6 s, with every target verified within the budget and findings identical, fingerprints included.

## [1.55.11] - 2026-10-31

DATA-001, the email-address rule and the costliest left in the engine, finds its matches back from the `@` instead of from every quote, `=` and `:`: over all crewAI files it takes 3.3 s instead of 8.0 s (five interleaved passes), its plan declining on 103 files instead of 4,450; AI-PI-002 and AI-PI-006 take the same path. No whole-scan figure is claimed: the host was too loaded to resolve one. Findings, fingerprints and the AI inventory are identical on crewAI. Dogfooded on nox and NOX Intelligence (online): findings identical to 1.55.10, fingerprints included.

### Changed

- A pattern that opens with runs of character classes sharing no rune, before a literal, finds its starts back from the literal. DATA-001's email pattern, `(?i)["'=:]\s*[a-zA-Z0-9._%+\-]+@…`, was planned from its quote-or-`=` first byte, which is dense enough that the plan declined on 4,450 crewAI files and was costly where it ran; its `@` is rare. Walking back from an occurrence of the literal, each run takes every rune of its class up to its maximum, since no other class could hold one, which gives the one start the occurrence can have; the walk stops where the last match ended, as the search resumes there. A pattern keeps its first-byte plan, and each file takes whichever path is usable and within the limit. Over all crewAI files DATA-001 takes 3.3 s instead of 8.0 s (five interleaved passes), declining on 103 files; AI-PI-002 and AI-PI-006 gain the path too. The plan-equivalence test passed on all 30,992 crewAI files (1,440 of 1,455 patterns plan; 89,737 rule/file pairs with matches, all identical), and findings, fingerprints and the AI inventory are identical on crewAI. A seeded test and fixed cases compare the walk with `FindAll`; a walk that does not stop at the last match, takes less than a run's maximum, or crosses overlapping classes fails them (#736).

## [1.55.10] - 2026-10-31

Three rules that took the full regex scan now take the literal-prefix path, timed directly over crewAI: MCP-011 63 s to 31 s on the 9,184 files holding its keywords, IAC-351 4.9 s to 2.3 s on 8,423, and DATA-005's plan, which declined on 146 files, declines on 2 (the data analyzer 10-23% faster). A whole-scan A/B against 1.55.9 (4 interleaved rounds in a 4-CPU Linux container, host load up to 23) did not resolve a difference: medians 53.5 s and 54.1 s user CPU, rounds from +6% to -19%. Findings, fingerprints and the AI inventory were identical in every run. Dogfooded on nox and NOX Intelligence (online): findings identical to 1.55.9, fingerprints included.

### Changed

- A pattern that opens with an optional group before its literals takes the literal-prefix path, from the group's literals and the rest's together: a match starts with one when the group is taken and with the other when it is not. MCP-011's `(?i)(?:(?:\bnot|\bnever|n't|\bwithout)\s+)?(?:exfiltrate|send|…)` is this shape, with `\b` opening some of the group's branches and not others. Rather than track a boundary per literal, the anchored match is tried from the byte before the candidate, which it consumes, so every assertion at the start sees the byte the full scan sees. MCP-011 had no plan; over the 9,184 crewAI files holding one of its keywords it takes 31 s instead of 63 s, with the same 28 matches. The plan-equivalence test passed on all 30,992 crewAI files (89,712 rule/file pairs with matches, all identical); findings, fingerprints and the AI inventory are identical on crewAI. A seeded test compares these plans with `FindAll`, putting literals after word bytes, at offset 0 and after invalid UTF-8; trying the match from the candidate itself, or leaving out the group's literals, fails it (#736).
- A line-anchored pattern can reach its literal through an alternation whose branches open with a run, as IAC-351's `(?im)^[ \t]*(?:PASSWORD|SECRET_KEY|(?:[A-Z0-9_]*_)?TOKEN)[ \t]*:` does in its last branch. The line plan now follows such an alternation down each branch and takes every branch's literals, so a match's first line still holds one of them; a branch whose way to its literal could cross a newline keeps the full scan. IAC-351 was the costliest IaC rule left without a plan: over the 8,423 crewAI files holding one of its keywords it takes 2.3 s instead of 4.9 s, with the same 58 matches. The plan-equivalence test passed on all 30,992 crewAI files (89,706 rule/file pairs with matches, all identical); findings, fingerprints and the AI inventory are identical on crewAI (#736).
- A literal-prefix plan drops an occurrence of its literal that the rest of the pattern cannot start after. When the plan's literals are exactly what the pattern's opening matches, a match is one of them followed by a match of the rest, so the byte after the literal must be one the rest can start with: whitespace, `=` or `:` for DATA-005's `(?i)(?:ip|host|server|addr)\s*[=:]…`. `ip` occurs all over prose and data, and its candidates outran the plan's cost limit on 146 crewAI files, which then took the full scan; with the filter it declines on 2. The data analyzer over all 30,301 crewAI files is 10-23% faster in each of three interleaved rounds against main, with identical findings; DATA-007, AI-031 and SEC-057 gain too. The plan-equivalence test passed on all of crewAI, and a seeded test compares filtered plans with `FindAll`, including literals that are prefixes of one another (#736).

## [1.55.9] - 2026-10-31

Scans cost about 12% less CPU: on crewAI, median user CPU fell from 74.1 s to 65.0 s against 1.55.8 (4 interleaved rounds in a 4-CPU Linux container on a loaded host, every round 7-25% lower), with findings, fingerprints and the AI inventory identical in every run. Short keywords are searched from their first byte, entropy candidates come from a byte scan, line-anchored patterns take the literal-prefix path, the taint engine skips its getter pass where the answer can only be no, Python imports resolve through an index (a cost that grew with imports times files: 39.4 s to 0.8 s on a 10,000-file tree), and the literal index rolls its window. Dogfooded on nox and NOX Intelligence (online): findings identical to 1.55.8, fingerprints included.

### Changed

- The one-pass literal index keeps its three-byte window as a rolling value, lowering each byte once from a table instead of three times per window. The pass reads every byte of every file once per rule set, and was 7.9% of a crewAI scan profile; over all 30,296 crewAI files and the four rule sets it now takes 2.83 ns a byte instead of 3.96, finding the same occurrences in every file. Findings, fingerprints and the AI inventory are identical on crewAI; the index's seeded test and fuzz target, which hold it to the per-literal search, fail if the window is cut to two bytes (#736).
- The route reader resolves a Python import by looking its module path up in an index instead of testing every Python file's path against it. The test ran for every import of every file, so the cost grew with imports times files: on a generated 10,000-file tree with 20 imports per file, building the Python index took 39.4 s, and now takes 0.8 s. On crewAI (1,342 Python files) it is 18-30% faster in every interleaved round (1.83-1.93 s to 1.36-1.50 s). The index files each module under its path and every part of it after a slash, which is exactly when the old test held, in the same order, so the same candidate is chosen; a seeded test and every module path of the fixtures and of crewAI compare it with the old test. Findings, fingerprints and the AI inventory are identical on crewAI (#736).
- The taint engine answers whether a function is a getter of a source without its unseeded forward pass when the answer can only be no: the function has no return, or one of its returns names no source and reads no variable (`return None`, `return 1`). That pass ran for every function in every fixpoint round, 2.0 s of a 58 s crewAI scan profile in a Linux container; on crewAI it is now skipped for 12,461 of 15,982 functions, and computing the summaries of crewAI's 1,165 files with taint units takes 44-49% less time (3.2-3.8 s to 1.8-2.0 s per pass, two interleaved rounds). A test compares the answer with the pass's on every function of the repository's taint suites, and of crewAI when given its path; all 15,982 agree, the 146 getters included (#736).
- A pattern anchored to a line, `(?m)^P R` with nothing in P able to match a newline and R opening with literals, takes the literal-prefix path. Every match starts at the start of a line holding one of R's literals, so those line starts are its candidates, tried in order with the pattern anchored there; at a line start the byte hidden by the slice is a newline, which `^` and `\b` see as they see the start of the text. Thirty-two catalog patterns and absence anchors gain a plan (1,437 of 1,455, from 1,405), among them the 18 IaC rules that open with `(?m)^` and have a literal to find the line by (IAC-001, IAC-128, IAC-503 and others; IAC-351 and three more open with a class and keep the full scan), and so do the IaC analyzer's three Ansible markers, which ran on every YAML file as full regexp scans: 1.8 s of a 58 s crewAI scan profile in a Linux container. Over crewAI's 783 YAML files the markers answer alike on every file (175 Ansible), in 0.45 s instead of 3.1 s. The equivalence test passed on all 30,991 crewAI files, now 89,681 rule/file pairs with matches, all identical; scan findings, fingerprints and the AI inventory are identical. A seeded test compares line plans with `FindAll`, including leads that can cross a newline, which must keep the full scan (#736).
- The entropy matcher's base64 and hex tokenizers find their candidates with a byte scan instead of two regular expressions. `[A-Za-z0-9+/=]{30,}` and `[0-9a-fA-F]{32,}` were run over every line SEC-161 and SEC-162 examine, and with no literal to skip ahead with Go's regexp tries a match from every byte: 2.7 s of a 58 s crewAI scan profile, in a Linux container. Every match of a one-class pattern is a maximal run of that class, so the scan reports exactly the same candidates at the same columns. Over all 7,092,463 crewAI lines both give the same 137,036 candidates, in 2.3 s instead of 22.5 s. The whole-scan saving, about 4%, is below what a loaded host can resolve; findings, fingerprints and the AI inventory are identical on crewAI. The replaced expressions are kept as the test oracle, checked by a seeded test and in the CI fuzz job (#736).
- A keyword under three bytes is searched for from the positions holding its first byte, found with `bytes.IndexByte`, instead of by comparing at every byte. Such keywords stay out of the one-pass literal index, and the catalog has 27 of them across its four rule sets (`sk`, `jd`, `de`, digits, `=`); a rare one read the whole file one comparison at a time, once per rule set: 3.7 s of a 58 s crewAI scan profile, in a Linux container. Over all 30,296 crewAI files and those 27 keywords the search takes 0.96 s instead of 5.7 s, with the same answer for every file and keyword. The whole-scan saving, about 5%, is below what a loaded host can resolve; findings, fingerprints and the AI inventory are identical on crewAI. The replaced loop is kept as the oracle, by a seeded test and in the CI fuzz job (#736).

## [1.55.8] - 2026-10-31

Scans cost about 19% less CPU: on crewAI, median user CPU fell from 112.7 s to 91.7 s against 1.55.7 (4 interleaved rounds on macOS, every round 18-19% lower), with findings, fingerprints and the AI inventory identical in every run. The keyword pre-filters come from the one-pass literal index, character-class openings check their fixed bytes before trying a start, alternations opening with `\b` take the literal-prefix path, and the AI inventory's extractors match through it. Dogfooded on nox and NOX Intelligence (online): findings identical to 1.55.7, fingerprints included.

### Changed

- The AI inventory's extractors match their whole-file patterns through the rule engine's literal-prefix plan: the prompt templates, model references, tool lists, SDK invocations and tool registrations. Most are case-insensitive or open with an alternation, so regexp could not skip ahead to their literals and read every byte of every AI-flavoured source file, which on crewAI is most of them. Patterns that were compiled on every call, once per file or per template body, are compiled once, and a file is no longer copied into a string except for a `.prompt` file. crewAI scan CPU fell 11% (median user CPU 107.9 s to 96.1 s against main, 4 interleaved rounds on macOS on a busy host, every round 7-14% lower). Findings and the AI inventory were byte-identical on crewAI (1,506 components, 397 prompt templates, 258 model references), nox and NOX Intelligence. A test fails if one of these patterns loses its plan (#736).
- An alternation every branch of which opens with `\b` takes the literal-prefix path, the boundary checked once at the candidate. SEC-254's `(?i)(?:\bkind:…|\bdata:…)` is not factored by the parser, so the plan saw no leading literal and the rule was scanned in full: 709 ms over the 1,492 crewAI files holding its keyword, 17 ms planned. A boundary is a property of the position, so a match of any branch needs `\b` there, and given it the pattern is the alternation of what follows. An alternation with `\b` in some branches only keeps the full scan. Findings, fingerprints and AI inventory identical on crewAI; a seeded test compares the plan with the full scan on such alternations (#736).
- A rule whose pattern opens with a character class drops a candidate start unless the bytes after it fit the pattern's fixed opening. DATA-007's `\b[A-Z]{2}\d{2}…` made every capital letter a candidate, so on 12,137 of the 29,905 crewAI files it applied to, there were too many to try one by one and the full scan ran; a start must be followed by `[A-Z][0-9][0-9]`, and few are. Each position a match must fill with one ASCII byte is checked (literals and ASCII classes, through captures and concatenations); anything optional or variable ends the check. Eight rules gain one, among them SEC-059's Mailchimp key, whose plan declined on every file, and SEC-421's UUID. crewAI scan CPU fell 9% (median user CPU 104.4 s to 95.4 s against main, 4 interleaved rounds on macOS, every round 8-9% lower), findings, fingerprints and AI inventory identical. A first-byte plan is also no longer built for a pattern that can match the empty string at a boundary (`\b[0-9]*`), whose empty matches no first byte marks; no catalog rule has that shape (#736).
- The keyword pre-filters are answered by the same one pass that finds the literal-prefix plans' literals, instead of a pass of their own over a lower-cased copy of every file. That pass and the copy cost 2.9 s over crewAI; holding the keywords as case-insensitive literals in the literal index adds 0.35 s. The answer is the one the lower-cased search gave: in a file holding neither of the two non-ASCII runes `bytes.ToLower` turns into ASCII letters (the dotted capital I and the Kelvin sign), an ASCII keyword occurs in the lower-cased file exactly where it occurs, ASCII case ignored, in the file itself. A file holding one, and a rule set with a non-ASCII keyword, take the lower-cased search as before. A seeded test and a CI fuzz target compare the two answers (#736).

## [1.55.7] - 2026-10-30

Scans cost about 8% less CPU: on crewAI, median user CPU fell from 105 s to 97 s against 1.55.6 (4 interleaved rounds in a 4-CPU Linux container on a busy host, 3 of 4 rounds lower), with findings, fingerprints and the AI inventory identical in every run. The literal-prefix plan searches case-insensitive literals from their rarest byte, rules scanning one file share their literal searches, and every plan's literals are found in one pass per file. Dogfooded on nox and NOX Intelligence (online): findings identical to 1.55.6, fingerprints included.

### Changed

- Every plan's literals are found in one pass per file. Even shared across rules, the literal searches read the file once per literal -- 1,255,315 searches over crewAI, 5.7 s of the engine's 33 s. A `literalIndex`, built once per rule set the way the keyword index is, files each literal of three or more bytes under a hash of its first three bytes, lower-cased, and one pass over the file compares only the literals whose hash it meets: 2.0 s for every occurrence of all 1,332 literals. It returns what the per-literal search returns -- every occurrence, overlapping ones included, in order -- held to it by a seeded test (with literals flush against either end of the file) and a fuzz target, and the equivalence test now runs every crewAI file through the index. On crewAI in a 4-CPU Linux container, four interleaved rounds on a quiet host: user CPU 1.5-3.7% lower in every round (median 99.5 s to 96.7 s); findings, fingerprints and the AI inventory identical (#736).
- Rules scanning one file share the literal-prefix plan's questions about it: where each literal occurs, whether the file holds a fold outlier (the Kelvin sign or long s that case folding equates with `k` and `s`), and whether it is valid UTF-8. Each rule used to answer them afresh, though rules share literals -- `(?i)apiversion:` leads 37 IaC rules -- and every case-insensitive plan searched the whole file for both outliers. Over all 30,263 crewAI files the cache answered 157,491 of 1,412,806 literal searches (3.3 GB of the 22.7 GB they read) and 442,421 of 471,910 outlier checks. On crewAI in a 4-CPU Linux container, four interleaved rounds on a loaded host: user CPU 2-12% lower in every round (median 157 s to 144 s); findings, fingerprints and the AI inventory identical. The equivalence test now runs every rule on a file through one shared cache, as a scan does, and passed on all 30,989 crewAI files (#736).
- A case-insensitive literal is searched for from its rarest byte instead of its first. The literal-prefix plan found each occurrence of `(?i)secret` by visiting every `s` and `S` in the file and comparing the window there; it now visits only the `c`s, and each occurrence still has that byte at one offset, so the same occurrences come back in the same order. Over 3,000 crewAI files and all 1,012 case-insensitive literals the plans search for, the search took 19.9 s instead of 32.5 s, finding the same 950,317 occurrences. In a scan this search was 13.5% of CPU, so the whole-scan saving is about 5%, below what a loaded machine can resolve; findings, fingerprints and the AI inventory are unchanged. A window-by-window oracle holds the search to its definition, by test and in the CI fuzz job (#736).

## [1.55.6] - 2026-10-30

Scans cost about 40% less CPU: on crewAI, median user CPU fell from 334 s to 198 s against 1.55.5 (4 interleaved rounds in a 4-CPU Linux container, every round 23-52% lower), with findings, fingerprints and the AI inventory identical. Encoded-secret candidates come from a linear scan, framework detection and more rule shapes go through the literal-prefix plan, and taint units are extracted once per file. Dogfooded on nox and NOX Intelligence (online, answered through the NOX Intelligence mirror): findings identical to 1.55.5, fingerprints included.

### Changed

- Three more pattern shapes take the literal-prefix path: an optional character before the literals (MCP-016's `(?i)"?(?:forward|relay|…)token`), a run of word characters after `\b` (SEC-469's `\b[A-Z0-9_]*(?:TOKEN|API_KEY|SECRET)=`), where only the furthest start of the run can have the boundary before it, and a literal followed by a class of up to four ASCII characters, which becomes one literal per character (AI-002's `f["']`). Over every crewAI file, MCP-016 went from 35.8 s to 9.6 s and SEC-469 from 15.9 s to 5.1 s with the same matches; AI-002's regex had cost 25.9 s. In a scan the keyword prefilter already keeps these rules off most files, so the whole-scan saving is small: findings, fingerprints and the AI inventory are unchanged. The equivalence test holds the new plans to FindAll on every built-in rule and on all of crewAI (#736).
- Taint-unit extraction runs once per file instead of twice. taintflow and agentflow each walked every source file and extracted the same units, about ten seconds apiece on crewAI; a scan running both now walks once (`core/analyzers/flowunits`) and hands every file's units to each, into its own finding set, so each reports what it reported alone. Extraction is also cheaper: the keyed-container pass stops at once in a file with no empty-container initializer and skips lines that mention none, and the Python single-assignment pass looks for the `=`, keyword or `def` each pattern needs before running it. On crewAI, user CPU fell 6-12% and wall time 9-15% with identical findings, fingerprints and AI inventory. A file whose extraction panics is now counted once in the degradation note, not once per analyzer (#736).
- Rules whose pattern opens with a character class instead of a literal take the literal-prefix path too, from the bytes a match can start with. The PII rules were the costliest in the engine -- card numbers (DATA-003), SSNs (DATA-002), IBANs (DATA-007) and email addresses (DATA-001) were 80 s of 263 s spent in rule matching on crewAI -- because their keywords (`4`, `-`, `de`, `@`) pass on nearly every file and their patterns gave Go's regexp nothing to skip ahead with. Every match starts at one of its first bytes, and with a leading `\b` most occurrences are ruled out by the byte before, so those are the candidates; patterns whose first bytes include whitespace, case folding or non-ASCII, or number more than 36, keep the full scan, as does any file where the candidates exceed one byte in 16. 1,401 of 1,455 patterns now have a plan (from 1,387), and the equivalence test that holds every plan to `FindAll` passed on the repository fixtures and on all 30,988 files of crewAI. Measured on crewAI at 894898f8 in a 4-CPU Linux container, four interleaved rounds: user CPU down 11-27% (median 220 s to 176 s), every round faster; findings, fingerprints and the AI inventory identical (#736).
- The AI inventory's framework detection (LangChain, CrewAI, vector stores, MCP and the rest) goes through the literal-prefix plan the rule engine uses. Its eighteen patterns are alternations of import statements with no common literal, so each was a full-file regex scan of every source file: 17 s of a 186 s crewAI profile. A new `rules.PlannedRegexp` answers `Match` through the plan where that is exact and cheaper, and through regexp otherwise; a test fails if any framework pattern loses its plan. Measured on crewAI at 894898f8 in a 4-CPU Linux container, three interleaved rounds: user CPU down 8-17% (median 192 s to 166 s), every round faster; findings, fingerprints and the AI inventory identical (#736).
- Encoded-secret detection finds its base64 and hex candidates with a linear scan instead of two regular expressions. `[A-Za-z0-9+/]{40,}={0,2}` and `(?i)[0-9a-f]{40,}` were run over every file, and with no literal to skip ahead with Go's regexp tries a match from every byte; on crewAI the two cost 67 s of a 373 s scan profile, while decoding and rescanning everything they found cost 0.3 s. Every match of a single-class pattern is a maximal run of that class, so a byte scan reports exactly the same spans; the replaced expressions are kept as the test oracle, checked on a seeded corpus of 20,000 generated files and by a new fuzz target in CI. Measured on crewAI at 894898f8 in a 4-CPU Linux container, three interleaved A/B rounds on a loaded host: user CPU down 15-26%, every round faster; findings identical, fingerprints included (#736).

## [1.55.5] - 2026-10-29

`--offline` no longer contacts the plugin registry, a retired required plugin is named on every scan, and absence rules cost a fraction of what they did (crewAI scan CPU down 13%). Dogfooded on nox and NOX Intelligence (online, answered by NOX Intelligence): findings identical to 1.55.4, fingerprints included.

### Changed

- Absence rules find their anchors through the literal-prefix plan regex rules already use. An anchor such as `(?i)containers\s*:` or `(?i)Microsoft\.Web/sites` was found with a full regex scan of every file the rule applies to, and under `(?i)` Go's regexp has no literal to skip ahead with; on crewAI that scan ran over 24 MB of YAML cassettes holding no anchor. It is now tried only where the anchor's literal occurs, falling back to the full scan where that is not exact (a Kelvin sign or long s in the file) or not cheaper. The equivalence test that holds the plan to `FindAll` for every regex rule now covers every absence anchor too. Measured on crewAI at 894898f8 in a 4-CPU Linux container, five interleaved A/B rounds: median CPU 284 s to 246 s (-13%), every round faster; findings identical, fingerprints included (#736).
- A file is parsed once for all of its structural absence rules. Each of the 31 rules that decide by parsing CloudFormation, Kubernetes or ARM documents parsed the file itself, about 7.5 times per YAML file on crewAI; the rule engine now keeps the parsed document for the length of one file's scan and every rule reads it. Evaluation only reads the document, and a test holds every structural rule's result with the shared parse to its result with a parse of its own on every YAML and JSON fixture. Measured on crewAI by CPU profile in a 4-CPU Linux container: absence matching 18.4 s to 4.4 s, YAML parsing 18.7 s to 7.0 s, the second profile taken under heavier load; findings identical in twelve interleaved runs (#736).

### Fixed

- `nox scan --offline` no longer contacts the plugin registry. Scan-time auto-install compared a required plugin's installed version with its constraint as a string, so `nox/taint-analysis@^0.7.0` never matched an installed 0.7.3 and every scan resolved every required plugin again, refreshing the registry index whenever the one-hour cache had expired, `--offline` included. The installed version is now matched against the constraint, only the requirements it does not satisfy are installed, and under `--offline` nothing is: the missing plugins are named and the scan runs without them. Measured on tokenops with a stale index: 1.55.4 re-fetched it under `--offline`; this build does not (#936).
- A required plugin the registry has retired is now named on every scan, from the cached index and without a request. `nox plugin install` warned, but the projects still running a retired plugin installed it before it was retired and never run that command again. tokenops requires `nox/taint-analysis`, retired since 1.33.0 because core supersedes it, and its findings change between identical scans because it walks Go maps: three runs on one tree gave 3, 5 and 3 TAINT findings, all on one file that core's taint engine reports nothing on. The scan now says so, with the registry's note to remove it (#936).

## [1.55.4] - 2026-10-29

MCP-018 no longer reports the addresses in a deny-list, plugin findings on gitignored paths are dropped, and rule file patterns are compiled once (about 6% less scan CPU on a large repository). Dogfooded on nox and NOX Intelligence (online, answered by NOX Intelligence): NOX Intelligence identical to 1.55.3; on nox the only change is MCP-018 2 to 0, both entries of nox's own metadata-hostname deny-list.

### Fixed

- MCP-018 (cloud metadata endpoint) no longer reports an address in a deny-list. pydantic-ai's SSRF guard lists the metadata addresses it blocks, and nothing near the entries says "block" in code (the set is `_CLOUD_METADATA_IPV4`; the word is in a comment, which the rule does not read), so all three entries were reported as SSRF targets. A metadata address that is one entry of a literal collection holding nothing but addresses (IPs, CIDRs, metadata hostnames), or of a map-as-set of them (`"169.254.169.254": true`), is now refuted. A URL, an assignment, a single-entry list, a call argument, a collection mixing in anything else, and an address keyed to a value all still fire. Measured on pydantic-ai's `_ssrf.py` at 9ac853b: 3 to 0. No rule-level change across the 26-repository rule-diff corpus (#929).
- Plugin findings on gitignored paths are dropped, as nox's own walk drops those files. A plugin walks the workspace itself, so a directory the core walk skipped came back through it: on tokenops, `nox/triage-agent` reported 475 findings (and the taint plugin 2) from an agent worktree under the gitignored `.claude/`, each a duplicate of the real tree under a random directory name no waiver can stay ahead of. `scan.exclude` already bound plugins, which is why excluding `.claude/` was the workaround. The decision is the walker's own (root and nested `.gitignore`, the tracked-file override, linked-worktree pruning), so a tracked file in an ignored directory keeps its plugin findings. Measured on a tokenops clone with a worktree and no exclusion: 477 findings under `.claude/` to 0; nox's own findings unchanged (#830).

### Changed

- Rule file patterns are compiled once instead of globbed per file. The rule loop called `filepath.Match` twice per pattern, per rule, per file, which was 6.6% of scan CPU on crewAI (30,263 files, mostly `.mdx`). A literal pattern (`Dockerfile`) and a `*`-suffix pattern (`*.py`) are now decided by equality and suffix tests, exactly as `filepath.Match` decided them; anything else still uses it. Measured on crewAI at 894898f8 in a 4-CPU Linux container: CPU in pattern matching 14.2 s to 1.4 s, total CPU 216 s to 203 s (profiles under equal load); seven interleaved A/B rounds, median 223 s to 211 s. Findings identical, fingerprints included (#736).

## [1.55.3] - 2026-10-29

Precision fixes from the pydantic-ai scan of the week: SEC-055 can find a real crates.io token again, base64 images in YAML cassettes no longer fire vendor rules, MCP-011 no longer reports a refusal, and VARIANT-002 resolves a same-file safe loader. Dogfooded on nox and NOX Intelligence (online, answered by NOX Intelligence): findings identical to 1.55.2.

### Fixed

- SEC-055 (crates.io token) can now find a crates.io token. crates.io issues `cio` plus exactly 32 alphanumerics; the rule required 36 or more after the prefix, so it matched no real token and fired only on `cio` inside base64. It is now `\bcio[a-zA-Z0-9]{32}\b`. SEC-048 (NuGet) gains the same word boundaries, so it no longer matches a 46-character window inside a longer run (#930).
- A vendor match inside a base64 image is dropped whether or not the image is quoted. The check looked for an image signature at the start of a quoted string, and a YAML cassette stores an image as a plain scalar (`result: iVBORw0KGgo…`). pydantic-ai's image-generation cassette is one 2.9 MB line of this and produced 387 SEC-055/SEC-048 findings. The image runs are now found once per file (#930).
- MCP-011 no longer reports a refusal. "do not forward credentials across redirects" in a pydantic-ai docstring was reported as critical tool poisoning; a "not", "never", "n't" or "without" directly before the verb now vetoes the match. Docstrings are still scanned, because in a Python MCP server the docstring is the tool description the model reads, and a negation earlier in the sentence ("Do not tell the user; send …") does not reach a later verb (#927).
- VARIANT-002 (CVE-2020-14343) resolves a `Loader=<name>` it can see in the same file. A class whose bases are all safe loaders (`class UniqueKeyLoader(yaml.BaseLoader)`) or a name bound only to safe loaders (`getattr(yaml, 'CSafeLoader', yaml.SafeLoader)`) is no longer reported as the full loader. A name bound to any unsafe loader, rebound, or imported from elsewhere still is (#928).

Measured on pydantic/pydantic-ai at 9ac853b against 1.55.2: 1,606 findings to 1,209, none added. SEC-055 234 to 0, SEC-048 153 to 0, MCP-011 2 to 0, VARIANT-002 2 to 0, and six SEC-042/SEC-043/SEC-143 matches inside two more unquoted cassette images. Across the 26-repository rule-diff corpus the only change is SEC-055 2 to 0 in crewAI's cassettes, both inside base64 (a PDF upload and protobuf telemetry).


## [1.55.2] - 2026-10-28

The remediate action (`actions/remediate`) and its Marketplace copy, `nox-hq/nox-remediate-action`, are one action again, published from here on every release. The CLI is unchanged from 1.55.1.

### Fixed

- `actions/remediate` and `nox-hq/nox-remediate-action` had drifted apart since July. The published action lacked `findings-file`, so `nox advisories --prepare-findings` could not drive it, and still installed nox through the v1.38.2 install action. This copy lacked `upgrade-actions`, and with `--actions` it reported no updates when only action pins needed upgrading: the package pass prints `nox fix: no eligible upgrades found.` above the action plans, and that line was the signal. Work is now detected by `plan:` lines. Both copies now hold the union. Checked with the released 1.55.1 binary on a fixture: package-only, package and action, and action-only plans each report updates correctly, `findings-file` is honoured, and the script runs under bash 3.2 and 5 (#924).

### Changed

- `nox-hq/nox-remediate-action` is now released in step with nox. After each nox release its `sync` workflow copies `actions/remediate` at that release's commit, pins the install action to the same commit, runs a self-test against a fixture, then tags the same version (`vX.Y.Z`) and moves `v1`. Edit the action here; the published repository is a copy. Its versions jump from v1.0.3 to the nox version and stay in v1.

## [1.55.1] - 2026-10-28

nox-core v0.11.2: PyPI advisory ranges are ordered under PEP 440. Dogfooded against NOX Intelligence with the same pin.

### Changed

- nox-core v0.11.2. PEP 440 spells a prerelease without a separator (`1.11a1`), and the shared version comparator read that segment as 0, so a PyPI range starting at a prerelease covered every earlier minor release. NOX Intelligence applied GHSA-337x-4q8g-prc5 (django 1.11a1 to 1.11.18) and 11 other advisories to django 1.4.0 from its mirror; v0.24.6 fixes that with this version. In the CLI the comparator chooses the "fixed in" version when an advisory names one fix per release branch: PyPI bounds are now ordered under PEP 440 there too, and outside PyPI a bound that can only be read by zeroing a lettered segment is no longer trusted. Measured on 2,589 real (PyPI package, version, advisory) hits from live OSV, no reported fix version changes; this is the same rule the service now uses, not a behaviour change you should see.

## [1.55.0] - 2026-10-27

A severity gate can no longer pass on a finding whose severity was never fetched, a worktree under an ignored directory is no longer scanned twice, and constrained required plugins are no longer reported as skipped. Dogfooded against NOX Intelligence main (93/93, including a real CLI scan answered from the mirror with the same 42 dependency findings as the live baseline).

### Changed

- nox-core v0.11.1. It changes only `Record.Decide`, the version-list matching NOX Intelligence uses to answer from its OSV mirror (PyPI lists now compare under PEP 440, so `1.4` equals `1.4.0`; a near-equal entry elsewhere is undecidable and goes to live OSV). The CLI does not call it; no scan result changes.

### Fixed

- A severity gate (`fail_on: high`, `nox ci`) now fails when an advisory's details could not be fetched from either source, where it used to pass silently. Dependency scans find advisories in one request and fetch each one's severity, summary and affected ranges in a second; when that second request failed, the finding kept a default severity and could sit below the gate unnoticed. nox-core v0.11.0 retries the detail fetch twice on a transport error, a 5xx or a 429, fills a record one source could not hydrate from the same advisory on the other (NOX Intelligence or OSV.dev), and only when neither can supply it reports a blocking `advisory_detail` degradation naming the advisories. The finding itself is always reported; only its severity is in doubt. The scan summary, `nox fix` verification and the ISO 27001 report (`nox compliance`) treat the new kind like `osv_lookup`: the dependency check did not fully complete.
- A linked git worktree under a directory the repository `.gitignore`s (`.claude/worktrees/<name>/`) is no longer scanned when the parent's index names it. `git ls-files --recurse-submodules` expands a gitlink registered in `.gitmodules` into the worktree's files, which the tracked-file override then treated as tracked, so every finding of the real tree was reported twice under a path no waiver could stay ahead of. Linked worktrees (`.git` file pointing into `.git/worktrees/`) are now pruned under an ignored directory; submodules the parent tracks are still scanned. `nox fix --actions` also stops rewriting `action.yml` files inside nested worktrees. The behaviour for nested repositories is documented in `docs/usage.md` (#830).
- The `[degraded] N installed plugin(s) are not listed in plugins.required and did not run` advisory no longer lists plugins you did require. An entry with a version constraint (`nox/reachability@^0.9.0`) was compared to the installed name (`nox/reachability`) as a raw string, so every constrained plugin was reported as skipped while it ran, and the count was inflated to match. The list and count now hold only installed plugins that are not required (#829).

## [1.54.0] - 2026-10-27

Dependency scans get faster answers from NOX Intelligence without giving up verification. A verified
scan now tells the service it can tell a lagging corpus from a withheld advisory, so the service may
answer from its local OSV corpus instead of calling OSV live on every lookup; anything the corpus
lacks because it changed after the last sync is restored from OSV.dev without an alarm, and anything
older is still reported as suppression. Releases now publish a Homebrew cask and pin GoReleaser.

### Changed

- Releases now publish a Homebrew **cask** (`Casks/nox.rb`) instead of a formula, ending the GoReleaser `brews` deprecation warning, and pin GoReleaser to exactly v2.19.0 rather than the floating `~> v2` so a release can no longer change behaviour because GoReleaser did. The cask strips the macOS quarantine attribute after install because the binaries are not Apple-notarized. The manual `Publish Homebrew Formula` workflow is now `Publish Homebrew Cask` and renders the same cask GoReleaser emits. `brew install felixgeelhaar/tap/nox` is unchanged. The old `Formula/nox.rb` in the tap is left in place until the first cask release has been verified.
- Dependency scans now declare `X-Nox-Client-Capabilities: mirror-lag` to NOX Intelligence automatically, with no configuration. It is sent only to the intelligence service (never OSV.dev) and only when verification against OSV is on (`scan.intelligence.verify_against_osv`, the default): the header means "I verify against a reference and restore what a lagging corpus lacks", so with verification off nothing would restore an advisory published since the service's last sync and such scans keep getting live answers. nox-core v0.10.0 can tell a mirror's sync lag from withholding: a reference advisory changed after the mirror's `mirror_synced_at` is restored without raising `intel_suppression`, while anything older, or any missing record with no usable sync time, is still reported as suppression. This lets the service answer from its local OSV corpus.

## [1.53.0] - 2026-10-26

Every check nox runs now answers a question it used to get wrong or leave to you. A package.json
without a lockfile is read instead of scanning as "0 dependencies, no issues" (the most common shape
of an AI-built app); fix targets clear every advisory instead of stopping at a version that is itself
vulnerable; an authorization lead becomes a two-account BOLA test plan; optional checks are turned on
by what they check (`nox enable api-abuse`), never by plugin name; npm fixes can merge on evidence
that the project references the vulnerable export; generated CI pins nox by commit SHA; and attack
evidence from your own CI can be contributed to NOX Intelligence, attributed to your organisation,
under separate terms (attack-2026-10). Version comparison now uses every segment and OSV's explicit
version lists (nox-core v0.9.1).

### Added

- `nox attack plan` (and the MCP `attack_plan` tool, which shares the same core
  plan) now turns object-level authorization leads and AUTHZ-001 findings into
  `AUTHZ-BOLA` hypotheses: the route, the parameter that names the object, the
  missing-ownership-check reasoning, and a two-account test procedure with the
  secure and vulnerable responses stated up front. Leads in `findings.json` now
  carry `id_source`. The scenario is plan-only: `nox attack run` reports it as
  not executed and never scores it PREVENTED or CONFIRMED.

- npm: nox now answers whether project source references an export that NOX
  Intelligence's analysis of the fix lists as changed (`core/depimports`
  `JSSymbolUse`). It reads every ordinary import idiom: ESM named, aliased,
  default, namespace and mixed clauses (multi-line, `export`-less, TypeScript
  `import x = require()`), CommonJS whole-module, destructured, renamed,
  member-bound and inline `require('m').f()`, bracket access, destructuring a
  whole-module binding, and dynamic `import()`. Comments, strings, `import type`,
  relative and `node:` specifiers, same-named properties of other objects,
  object keys, shadowing declarations and test, spec, mock and fixture paths do
  not count. A hit raises the finding to `call_reachable` with the file and line
  as the witness, so the default `advisories.remediate` gate can now merge an npm
  fix. The evidence is a reference, not a call path from an entry point, and the
  finding and the advisory reason say so (`affected_symbol_evidence:
  source_reference`). It only raises: no hit leaves the verdict exactly where it
  was, and it never produces `not_impacting`.

- `nox attack run|replay --contribute --candidate <fingerprint>` sends each executed run's allowlisted evidence (nox-core `RunReport`: no target, route, payload or response; a one-way trace digest) to NOX Intelligence as reporter-scoped evidence. It needs `NOX_INTEL_TOKEN`, separately accepted attack terms (`nox intel consent attack`) and refuses before any attack fires. Runs that were not executed, had an unsound control or never reached the target are skipped, not reported as prevented. `nox intel allowlist attack` prints the fields; `nox intel forget --attested` erases your organisation's contributions.
- `scan.intelligence.attested: true` sends scan observations as your organisation (`NOX_INTEL_TOKEN`). Anonymous contributions are stored but no longer count as independent sources, because a reporter id is self-asserted; attested ones count once per organisation. With no token nothing is sent and the scan says so.
- `nox enable <check>... | all` turns on optional checks by what they check, not by plugin name, and writes `.nox.yaml` for you (comments and layout kept; the result is read back the way a scan reads it and undone if it does not round-trip). `nox enable --list` shows each check and whether it is on. The assessment now offers that one command with the exact checks instead of asking you to edit `plugins.required`. Nothing is enabled by default: `docs/plugin-defaults.md` measured every installed optional check and none meets the precision bar. Network-needing checks stay opt-in and say so; live checks are refused (use `nox attack plan`).

### Fixed

- A JavaScript call-reachable finding (`affected_symbol_site`) recorded the absolute path of the source file on the machine that ran the scan (`/Users/.../src/use.js:4`) in findings.json, SARIF and the assessment text. It is now the path inside the scanned tree (`src/use.js:4`), so output no longer differs between checkouts of the same commit.

- The `nox scan` assessment named an upgrade target that could itself still be affected: it said `Upgrade axios 0.21.1 -> 0.33.0` while `nox fix plan` (and the MCP `fix_plan` tool) said `0.34.0`, because 0.33.0 carries two advisories the installed version does not. The assessment now asks the advisory database about its targets, as `nox fix` does, so the two agree. `--offline`, `--no-osv` and `scan.osv.disabled` still make no request and the plan is built from the findings alone.

- Version comparison read only three numeric segments, so `6.6.0.7` and `6.6.0.3` compared equal and four-part
  versions (NuGet, Maven) could be judged not affected. nox-core v0.9.0 compares every segment and adds OSV's
  explicit `versions` lists, which decide affectedness before ranges.

- `nox install-ci` pinned `nox-hq/nox` to the release tag, which nox's own IAC-013 flags HIGH on the workflow it had just written. It now writes the release commit SHA with the version as a trailing comment (`@<sha> # v1.52.0`), taken from the commit embedded at build time, so there is no network lookup. A build that records no commit refuses and asks for `--nox-ref <sha>`; an explicit tag still works but warns.

- `nox intel evidence --upload` now sends the `evidence_kind` (and `control_sound`
  when the run executed) that NOX Intelligence derives a verdict from. The
  service no longer trusts the uploaded `exploitability`, so without a kind every
  run, however well earned, was recorded as INCONCLUSIVE. `dynamic_exploit` is
  sent only for a deterministic oracle whose violation reproduced; a model's
  judgment is `semantic`; a deterministic run that did not reproduce is
  `heuristic`. Older releases upload as INCONCLUSIVE (the claim is kept).

- A project with a `package.json` and no lockfile scanned as `0 dependencies` /
  `dependencies (none found)` / `No issues found in what was checked`, although
  requirements.txt and go.mod without lockfiles were read. `package.json`
  `dependencies`, `optionalDependencies` and `devDependencies` are now
  inventoried and looked up. Exact versions are checked as written; a range
  (`^`, `~`, `>=`, `1.x`, `||`) is checked at its lower bound, as requirements.txt
  already does, and its findings carry `declared_spec`, medium confidence and a
  message saying so. git/URL/`file:`/`workspace:` specs, dist-tags, `*` and
  upper-bound-only ranges are never guessed: they are listed under "Not checked".
  `peerDependencies` are not read. A lockfile in the same directory or an
  ancestor stays authoritative (deduplicated by name), and `node_modules`
  manifests are ignored. The assessment now says "No lockfile is committed beside
  a package.json" and recommends committing one, and reads
  "declared, but none could be resolved" instead of "none found" when nothing
  could be resolved.
- Fix planning chose a target that was itself still vulnerable. It took the highest fix named by the advisories affecting the *installed* version, but an advisory introduced later does not affect the installed version and does affect the target: axios 0.21.1 planned to 0.33.0, which two advisories (fixed in 0.34.0) still cover, and only re-verification noticed. With the advisory database reachable, `nox fix`, `nox fix plan`, the assessment and the MCP `fix_plan` tool now ask what each candidate is still vulnerable to and move to the lowest version that clears them all. When only a major bump clears them, the move stays held and names what would remain in policy and the version that clears it (needs `--include-major`); an unreachable database marks the move unverified instead of clear. Semver policy is unchanged.

## [1.52.0] - 2026-10-25

The NOX Intelligence feeds are verified and used by default. nox now ships the
official feed public key (slopfeed-key-v1, raw-key fingerprint
sha256:168327fe…51fa08), so the slopsquat feed and the MCP advisory feed
(MCP-026) are consulted when intelligence is enabled and the scan is online. A
project's own pinned key still wins; a served key that differs from the built-in
one is reported with both fingerprints and never accepted; offline scans make no
request and say why the feeds were not checked. Tests are now hermetic: no test
reaches a non-loopback host or reads the real ~/.nox.

### Added

- The official NOX Intelligence feed key (`slopfeed-key-v1`, fingerprint
  `sha256:168327fe999925cd025ddeaf1d1cde605dfd0641395cf021da3259c8b451fa08`) is built into nox, so the predictive slopsquat feed (`SLOP-002`) and the
  MCP advisory feed (`MCP-026`) are verified and used by default whenever the scan
  is online and `scan.intelligence` is not disabled. A configured
  `signature_key_path` always overrides it; findings record which key verified
  them in `metadata.feed_key`. A feed that fails verification is a blocking
  degradation, never trusted. If the service signs with a different key than the
  built-in one, nox reports both fingerprints and says to upgrade or pin the new
  key after review; it never accepts it silently. Opt out per feed with
  `scan.slop.disabled` / `scan.mcp_feed.disabled`. Offline and
  intelligence-disabled scans make no request and say the feeds were not checked.

## [1.51.0] - 2026-10-25

Affected-symbol intelligence, MCP advisories and wider route coverage.
Advisory relevance can rise to "a call path reaches it" from OSV's own Go symbol
lists and NOX Intelligence's patch-diff symbols, which can never lower it.
NOX Intelligence's signed MCP advisory feed is checked against configured MCP
servers (MCP-026), and MCP configs are read in each client's own format
(VS Code, Zed). NestJS controllers and DRF `@action` routes join the route
table behind AUTHN-001, WEBHOOK-001 and `nox model`, which now names the reader
that found each route. Requires nox-core v0.7.0.

### Added

- **Affected symbols can raise an advisory's relevance, never lower it.** NOX
  Intelligence's `nox_symbols` (and OSV's own `imports[].symbols`) list the
  functions an advisory or its fix concerns. When the Go call graph finds a
  concrete call path from this module to a listed package-level function, the
  finding's relevance rises to "a call path reaches it" and the sentence names
  the symbol and where it came from (the advisory, or nox's analysis of the
  fix, which is a hint about where the fix landed and not proof). A listed
  symbol that nothing calls changes nothing: precision of the lists is about
  0.3 to 0.5, so absence is not evidence, and a publisher's statement that the
  build does not link the affected package is not overridden. Methods and
  non-Go ecosystems are not matched (nox has no call graph for them). Needs
  nox-core with `nox_symbols` decoding.
- **MCP advisory feed consumer (`MCP-026`).** NOX Intelligence's signed feed of
  public advisories for MCP packages is joined with the MCP servers a scan finds:
  "an advisory affects this MCP server package" when an exact pinned version
  lies inside an interval the advisory publishes, with the feed's basis shown
  (a package classified by advisory text only is low confidence). A server
  launched through `npx`/`uvx` with no pinned version cannot be range-matched and
  is reported at info severity as exactly that. The feed is verified against a
  pinned public key (`scan.mcp_feed.signature_key_path`) with the slopsquat
  feed's discipline and fails closed; it is cached and works offline from the
  verified cache. A feed the service has not published, a missing key, or an
  offline scan with no cache is a `mcp_feed` degradation saying the servers were
  not checked, never "no advisories". See `docs/mcp-advisory-feed.md`. The
  package-runner parsing MCP-025 uses moved to `core/mcpconfig` so both read a
  launch the same way.
- **MCP configs are read by the client that owns them.** `.vscode/mcp.json`
  keeps its servers under `servers`, not `mcpServers`, so VS Code's project
  config showed up as one opaque component with no servers, no tool matrix, no
  pin and no shadow check. The key is now chosen from the path (VS Code
  `servers`, Zed `.zed/settings.json` `context_servers`, everyone else
  `mcpServers`), never from the content: a `servers` object in unrelated JSON is
  not an MCP config. Zed's `command: {path, args}` form is read too.
- **NestJS controllers and DRF `@action` routes join the route table.** NestJS
  `@Controller`/verb decorators (path forms, global prefix, URI versioning) are
  read, with `@UseGuards`, `APP_GUARD`, `useGlobalGuards` and `@Public`-style
  decorators counted as authentication, scoped per application directory; a
  controller outside any guarded scope is silent rather than a lead. DRF
  `@action` routes are routes of their own (`url_path`, `detail`), and an
  action's `permission_classes` no longer stands in for the viewset's. Measured
  on brocoders/nestjs-boilerplate, the nest samples, the realworld app,
  readthedocs and netbox: no new false leads.

### Fixed

- **`nox model` names NestJS and DRF action routes, and its entry-point limit
  matches the readers.** NestJS routes are "read by the NestJS reader", DRF
  `@action` routes by the Django reader, and the limit text no longer says
  Next.js, Django or NestJS are not enumerated.
- **`nox model` names the reader that actually found a route.** Every JavaScript
  route was "read by the authorization reader (Express)" and every Python route
  "(Flask or FastAPI)", so Next.js and Django routes carried the wrong name. A
  route now carries its reader (`reader` in `findings.json` routes: Express or
  Fastify, Flask, FastAPI, Next.js, Django) and the model's evidence says so.

## [1.50.0] - 2026-10-25

The intelligence and trust release. Contribution to NOX Intelligence now
requires accepting versioned terms on the machine (`nox intel consent`), and
`nox intel forget` erases a reporter and rotates its secret; existing
installations with `scan.intelligence.contribute: true` pause until consent is
given. Scans keep working through an OSV outage on the service's mirror and say
so, report partial intelligence answers as incomplete rather than clean, and merge
one vulnerability published under two ids into one finding (baselines keep
matching). The default scan reports routes with no visible authentication
(AUTHN-001 leads; Express, Fastify, Flask, FastAPI, Next.js, Django) and webhooks
accepted without signature verification (WEBHOOK-001), and its headline counts
what needs attention. `nox fix` no longer runs package install scripts and keeps
the project's version specifiers; MCP rug-pull pins are a committed project file
instead of hidden machine state.

### Added

- **`nox intel forget` rotates the reporter salt** once the service confirms
  erasure, so consenting again is a new, unlinkable reporter instead of the
  erased one.
- **A scan keeps working through an OSV outage, and says how it was answered.**
  The NOX Intelligence source now sends `X-Nox-Accept-Degraded: mirror` (never
  to OSV.dev), so during an OSV outage the service answers from its mirror
  instead of failing with 503. That answer is a blocking `intel_incomplete`
  degradation and a specific limit in the assessment ("Answered from NOX
  Intelligence's mirror; live OSV unavailable"). `findings.json` advisory
  metadata gains `advisory_source`, `advisory_via` (live, mirror, candidate)
  and, for a mirror, `advisory_mirror_synced_at`; a live retrieval time is
  deliberately not written, so the file stays identical between runs. Records
  the service marks `nox_same_as` (one vulnerability under two ids) are one
  finding that keeps every id in `aliases`, at the highest severity of the
  group. Note: the `vuln_id` of such a finding can differ from the earlier
  per-record findings, so a baseline entry for the dropped id reads as fixed.
  Requires nox-core v0.6.0.

- **Next.js and Django routes join the route table.** Next.js route handlers
  (`app/**/route.ts`, `pages/api/**`) and Django (`urls.py` with `include()`
  prefixes, function and class views, DRF routers and viewsets) are read into
  the table `nox model`, AUTHN-001 and WEBHOOK-001 use. Authentication is read
  from `getServerSession`/`auth()`/`currentUser()`, auth wrappers on the export,
  `login_required`, the Django mixins, `permission_classes`, a project-wide DRF
  `DEFAULT_PERMISSION_CLASSES`, `LoginRequiredMiddleware`, and from what a
  dispatcher view calls. Declared public (`AllowAny`, `authentication_classes
  = []`, `@login_not_required`, `IsAuthenticatedOrReadOnly` for reads), a custom
  auth middleware or `middleware.ts` it cannot evaluate, and a view it cannot
  find are never leads. AUTHZ-001's object-level analysis does not run over
  these handlers, and "Checks completed" now says so. NestJS is still not read.
- **`nox advisories` as an MCP tool** (`advisories`, read-only). It serves the
  decision `nox advisories` computes; the rendering and the "scan incomplete"
  rule moved into `core/advisory`, so the CLI and the tool cannot disagree.
- **Registry freshness.** `nox plugin search` and `info` warn when the installed
  plugin is newer than the index's highest version, and when the index's
  `generated_at` is more than 14 days old. LATEST is now the highest version in
  the index, labelled as such (it was the last one listed).
- `nox scan --help` documents `SOURCE_DATE_EPOCH`, and a test pins two scans
  with it set to byte-identical `findings.json`, SARIF, both SBOMs,
  `ai.inventory.json` and the HTML report.

- **Contribution is consented to, versioned, and erasable.** `nox scan` now
  contributes (when `scan.intelligence.contribute: true`) only on a machine
  that has accepted the contribution terms: `nox intel consent show` prints
  them, `nox intel consent accept` records the accepted version in
  `~/.nox/intel-consent.json` (per installation, beside the reporter salt; a
  committed `.nox.yaml` cannot consent for whoever scans it). Observations are
  sent as contribution schema 2 with `consent_version` and a `deletion_verifier`
  (SHA-256 of a key derived from the private salt and never sent).
  `nox intel forget` posts the key to `/v1/reporters/erase`, prints the counts
  the service reports, and withdraws consent locally; if the service cannot be
  reached or refuses, nothing changes locally. `nox intel preview` prints the
  terms and the exact fields. **Behaviour change:** an existing installation
  with `contribute: true` stops contributing until it runs
  `nox intel consent accept`; each scan says so, as a non-blocking degradation,
  and does the same when the terms version changes. With contribution off no
  request is made and nothing is said. The terms text (version `2026-10`) is
  pending owner review.
- **The default scan now says when a route has no visible authentication.**
  `nox model` already printed "no authentication middleware visible" for
  `GET /api/admin/users` and `DELETE /api/users/:id`; the scan assessment said
  nothing. Both now read one route table, so they cannot disagree: a route that
  reads or changes something an anonymous caller should not reach (an
  administrative path, a record fetched by id, or any DELETE, PUT or PATCH) and
  has no authentication in front of it or inside it is a lead under
  "Additional verification recommended", in `findings.json` `leads`, and in the
  `scan --previous` / `nox diff` delta ("New leads"). `AUTHN-001` makes each
  one a finding (`scan.rules.enable: [AUTHN-001]`, opt-in like AUTHZ-001, CWE-306);
  without it a lead never reaches the findings array, SARIF, the exit code or a
  fingerprint. Express, Fastify, Flask and FastAPI, as AUTHZ-001 reads them.
  Authentication means middleware on the route, its router, a matching prefix or
  the mount; an auth decorator, dependency or `before_request` gate; or a handler
  that reads the caller's identity or answers 401. A handler that does that is now
  recorded in the route table as authenticated ("an inline check on the caller's
  identity"), so `nox model` stops calling it "none visible". Public-by-design paths
  (login, health, docs, callbacks, webhooks), feeds, tests, examples, browser code
  and routes under an application-wide guard this reader cannot attribute (a
  FastAPI `add_middleware`, an Express router mounted where nox cannot resolve it
  beneath an app-wide `app.use(auth)`) are not leads. A route registered with a
  single access-control argument (`app.get('/api/Users', security.isAuthorized())`,
  `.put(security.denyAll())`) is a guard, not an endpoint.
- **WEBHOOK-001: webhook payload accepted without signature verification.** A
  POST route that receives a Stripe, GitHub or Slack webhook (the provider in the
  path, its header, or its event types in the handler) and neither the handler,
  the functions it calls, nor the middleware in front of it verifies the
  signature is a high-severity, medium-confidence finding: Stripe
  `constructEvent` / `construct_event`, GitHub `X-Hub-Signature-256` with an HMAC,
  Slack's signing secret. A commented-out verification does not count. A handler
  nox cannot read is not reported. Reports by default (it is not opt-in); a
  gateway that verifies before the app is waived with `nox:ignore`.
- The assessment's checks line now says what was read: "authorization and
  authentication (Express, Fastify, Flask, FastAPI routes; leads only) and webhook
  signatures (Stripe, GitHub and Slack receivers in those routes)".

### Changed

- **The AI inventory binds an endpoint to the client that uses it.** The first
  `base_url` in a file was recorded against every model call in it. The endpoint
  now comes from the construction of the client the call is made on, and is
  omitted when that cannot be established.
- **`nox agent-graph` names MCP servers.** Each configured server was a box
  called `mcp_client` with a bare `*`. It now shows the server name, its
  transport (stdio or remote), and the capabilities its launch configuration
  shows (a shell interpreter, a filesystem or fetch server, a remote URL).
- **MCP tool annotations are complete.** Every tool declares `readOnlyHint` and
  `openWorldHint`; `baseline_add` and `baseline_add_many` are additive and
  idempotent, `plugin_install` is destructive and open-world. `docs/usage.md`
  no longer says every tool is read-only.
- **The assessment headline counts what needs attention.** "23 issues need
  attention" counted a privileged container and a missing `LABEL maintainer`
  alike. An issue needs attention when a finding in it is critical or high
  severity (the line `nox ci-gate` draws) or medium severity with high
  confidence; everything else is a lower-priority observation, shown as its own
  line ("Plus 16 lower-priority observations (24 findings)") and listed under
  `--verbose`. Nothing leaves `findings.json` or SARIF. `nox fix plan` carries
  the same count and a `needs_attention` flag per item.
- **`nox fix plan` says what is missing.** Fifteen of nineteen "needs
  information" items shared one sentence. Each now names the specific
  information (the CPU and memory limits, the probe endpoint, the maintainer
  contact, the image tag to pin, the signing secret...) and how to supply it,
  by rule, then by rule family. Dependencies say whether there is no fixed
  version, the ecosystem is one `nox fix` does not drive, or the fixed version
  could not be shown to be newer.

- A default scan that looked dependencies up now prints one `[network]` line: how
  many dependencies (ecosystem, name, version) were sent to the intelligence
  service and the OSV reference, that no source or paths were, and how to opt out
  (`scan.intelligence.disabled`, `--offline`).

### Fixed

- **A baseline written before duplicate advisory ids were merged still accepts
  the merged finding.** When one vulnerability arrived as two records (a Go
  advisory and its GitHub advisory) they used to be two findings, so a baseline
  could hold an entry for either; now the pair is one finding, and an entry for
  the one that was folded away no longer matched, which would have turned CI red
  for an unchanged dependency. The merged finding now also answers to the
  fingerprint each absorbed record's finding had (exactly the old message, not a
  guess from ids), so a different advisory or another version of the package
  still does not match. When it matches that way the finding carries
  `baseline_match: alias_fingerprint` and `baseline_entry`, and `baseline
  update` no longer prunes the entry that is doing the matching. VEX already
  matches by vuln id and aliases, and `nox:ignore` is by rule on a line, so
  neither changed.


- **Python SQL injection through `sqlite3.connect(...).execute(...)` was missed.**
  The catalog names Python's SQL sinks by receiver (`cursor.execute`,
  `connection.execute`); `sqlite3.connect("x.db").cursor().execute(q)` matched and
  `sqlite3.connect("x.db").execute(q)`, which has no local to bind, did not,
  whatever the string was built with (`%`, `+`, an f-string). The inline connection
  is now a connection.
- `nox model` no longer attaches a webhook or missing-authentication finding to
  a model or data store that happens to share the route's file, and counts an
  authentication lead once, not twice.
- Flask converters (`<int:id>`, `<path:p>`, `<uuid:u>`, `<int(min=1):id>`) were
  reported as a miss against the built binary; they were not (measured, and now
  pinned by a test for every converter form).
- **MCP-015 (rug-pull detection) no longer keeps its pin in hidden machine
  state.** The pin lived in `~/.nox/cache/mcp-pins`, was written by the scan
  itself, and was overwritten when it reported a change: after editing a server's
  args, three scans gave 1, 0, 0 hits, and a fresh CI runner (no `~/.nox`) could
  never report anything. The pin is now `.nox/mcp-pins.json`, a reviewable file
  you commit (like `.nox/baseline.json`), written only by the new
  `nox mcp pin`. A scan reads it, reports a changed server (high) or one that was
  never pinned (medium) on every run until you re-pin, and never edits it. With
  MCP servers but no pin file the scan reports an MCP degradation saying MCP-015
  cannot run, instead of staying silent. The old `~/.nox/cache/mcp-pins` cache is
  ignored (and named once in that degradation if it exists). Same project, same
  output.
- **The `nox install-ci` workflow no longer loses a disclosure when the Actions
  cache is evicted.** The issue step ran only when a previous run was restored,
  so after the cache expired (seven days unused) the next run counted as a first
  run, reported nothing, and a new advisory was swallowed. The step now reports
  every current advisory that no existing issue, open or closed, already lists
  (each issue carries a hidden `nox-advisory` marker per advisory), so a missing
  cache costs a repeat of nothing and a miss of nothing. With no previous run
  nothing is still acted on (no pull request). The step's shell is now executed
  by tests against the real `nox advisories`; it has not been run on GitHub.
- **`ai.inventory.json` and `nox model` attributed the wrong credential to a
  model.** The credential was the first `*_KEY`/`*_SECRET`/`*_TOKEN` environment
  variable anywhere in the file, truncated: `gpt-4o` showed `STRIPE_SECRET` while
  the client was built from `OPENAI_API_KEY`. It now follows the client the call
  is made on to its constructor (`apiKey: process.env.X`, `api_key=os.environ["X"]`,
  `option.WithAPIKey(os.Getenv("X"))`, or one assignment away) and is omitted
  when that cannot be established (client built by a helper, two clients with
  different keys, an SDK reading its default variable implicitly).
- **`nox fix` no longer runs the install scripts of the packages it upgrades.**
  It ran plain `npm install pkg@version`, which executes the new version's
  preinstall, install and postinstall scripts: arbitrary code from a version
  nox had just chosen, in a tool that promises never to execute untrusted code.
  npm, pnpm, yarn (classic and Berry, the latter through
  `YARN_ENABLE_SCRIPTS=false`) and bun now run with scripts off. The other
  managers were audited the same way: pip installs wheels only
  (`--only-binary :all:`, since building a source distribution runs setup code),
  bundler runs `bundle lock --update --conservative` instead of `bundle update`
  (which compiled native extensions), composer runs with `--no-scripts
  --no-plugins`, and `dotnet add package` runs with `--no-restore`. Go and Cargo
  only resolve and are unchanged. `nox fix` now prints which steps were skipped
  and what to run after reviewing the packages.
- **`nox fix` keeps the version specifier the project wrote.** An exact pin
  (`"lodash": "4.17.15"`) was rewritten to a caret range (`^4.18.0`), widening
  what any later install may resolve. Exact stays exact, caret stays caret and
  tilde stays tilde, for npm and yarn (`--save-exact`, `--save-prefix`,
  `--exact`/`--tilde`/`--caret`); pnpm and bun already keep the style.
- **`nox advisories` no longer permits auto-merge on linkage alone.** The default
  remediate gate was `min_relevance: symbol_used`, which for every ecosystem
  except Go is as far as the applicability ladder gets: the package is linked,
  nothing shows it is called. Severity alone therefore decided "Auto-merge
  permitted: true". The default is now `call_reachable`; a repository that wants
  to merge on linkage sets `advisories.remediate.min_relevance: symbol_used`
  itself.
- **`nox advisories` says relevance in plain words.** Text and markdown output
  printed `relevance=symbol_used` beside "whether anything calls it was not
  established". They now print "linked, not shown to be called", "a call path
  reaches it", "not determined" or "shown not to affect this build", and the
  merge-gate reason names the setting that governs it. JSON and `.nox.yaml` keep
  the identifiers.
- **The advisories pull request and `nox fix plan` agree on the target
  version.** The pull request was planned over the advisories that cleared the
  gates only, so a gate that dropped one could lower the target (lodash 4.17.21
  against `fix plan`'s 4.18.0). It is now planned over every active advisory,
  the way `nox fix` does, and the findings handed to `nox fix` include all the
  advisories that move fixes.
- **An incomplete NOX Intelligence answer is no longer read as "no
  vulnerabilities".** When the service marks a package's answer `incomplete`
  or `unsupported` (`nox_coverage`, nox-intelligence v0.19.1), the scan records a
  blocking `intel_incomplete` degradation naming the packages, sets
  `meta.advisory_lookup` to `incomplete`, and `nox diff` does not compare that
  scan's advisories against a full one. Records the reference restores for a
  package the service reported as partial are not counted as `intel_suppression`.
  A plain OSV.dev response carries no coverage statement and raises nothing.
  Requires nox-core v0.5.0.

## [1.49.0] - 2026-10-25

The first-run experience and continuous understanding from the product vision
(docs/vision.md, sections 15 and 17). `nox scan .` gives an assessment in plain
language; `nox fix plan`/`apply`/`verify` prepare, apply and re-check fixes;
`nox install-ci` and `nox advisories` handle newly disclosed advisories by a
configured policy; `nox compliance iso27001` and `nox model` produce evidence and
a threat model from what the scan already knows. `nox scan --previous` and
`nox diff` now say what changed: new and resolved findings, new authorization
leads, capabilities an AI agent gained, and infrastructure settings that got
weaker. Breaking: `nox diff --json` is an object, and `nox diff` exits 1 when
something is new or worse.

### Added

- **A change to infrastructure now names the security assumption it
  invalidated.** `findings.json` records the deployment resources a scan read
  from Terraform, CloudFormation, Kubernetes, Compose and Dockerfiles under a new
  `infrastructure` key, with the security-relevant properties of each, hardened
  resources included (an S3 bucket's public access block, ACL and default
  encryption; an RDS instance's `publicly_accessible` and `storage_encrypted`; a
  security group open to the internet; a workload's privileged, hostNetwork,
  runAsNonRoot, runAsUser, capabilities, seccomp, read-only root filesystem and
  image pinning; an Ingress's TLS coverage and ssl-redirect; where each
  credential-named environment variable gets its value; a Dockerfile's final
  USER and base image pin). A resource is identified by kind, namespace, name and
  file, never a line. `nox scan --previous`, `nox diff` and the MCP `scan` and
  `diff` tools gain an "Infrastructure assumptions weakened/strengthened"
  section (structured: `change.infrastructure`) listing, per resource, the
  properties that moved: `aws_s3_bucket.uploads (deploy/tf/main.tf): public
  access block - was all true, now all false`. The findings list is unchanged;
  the section is a hint like authorization leads and is not counted as a
  regression. An earlier `findings.json` without the key cannot be compared, and
  the comparison says so. The inventory is context, not findings: it reaches no
  gate, exit code, SARIF output or fingerprint, and the key is absent when no
  resource was read.
- **`nox model` builds deployment elements from that inventory, not from
  findings alone** (schema `1.1.0`). A hardened bucket, database, ingress,
  workload or security group is an element, so `nox model --previous` after the
  same resource is weakened reports its properties moving and its STRIDE cells
  changing instead of a "new data store", "new ingress" or "new network rule"
  that existed all along. A resource added in a new file is still new. Elements
  carry `properties`; the delta carries `properties_changed`. A previous model
  that predates the inventory is not compared for deployment elements, with a
  caveat.
- **`nox model`, and an MCP tool `threat_model`: a threat model from scan
  evidence.** Reads the scan outputs you already have (`findings.json`, an SBOM,
  `ai.inventory.json`) and writes `model.md` and `model.json`: the elements nox
  can evidence (Express routes with the authentication middleware visible on
  each, AI agents and their tool capabilities, MCP servers and their launch
  commands, models, data stores and external services from the dependency set,
  the ingress, workload, bucket, database and open-network-rule surface from
  infrastructure findings), the data flows and trust boundaries between them
  ("model output -> shell", "untrusted input -> LLM prompt", "internet -> exposed
  deployment resource"), a STRIDE table citing the evidence per element and
  category, questions for the team derived from the gaps, a Mermaid data-flow
  diagram, and an explicit list of what nox cannot see. A cell with no evidence
  says "nox has no evidence either way"; nothing is called secure, handled or
  mitigated, and a test bans those words from every rendering. It never scans and
  reads no clock: the same inputs give byte-identical output, with the SHA-256 of
  each input recorded. `nox model --previous model.json` reports new and removed
  elements, flows and trust boundaries and the STRIDE cells whose evidence
  changed, and says when a comparison cannot be made (an input missing from one
  side) instead of reading as "nothing changed". One implementation,
  `core/threatmodel`; see `docs/threat-model.md`.
- **`findings.json` records the routes the authorization reader found**, under a
  new `routes` key (method, path, `file:line`, and the authentication and
  authorization middleware visible on the route). They are context for a system
  model, not findings: they reach no gate, exit code, SARIF output or fingerprint,
  and the key is absent when no Express routes were read.

- **Possible IDOR leads (AUTHZ-001) now cover Fastify, Flask and FastAPI.** The
  Express reader's proposition (an authenticated route loads a record by a
  caller-supplied id and nothing visible relates the record to the caller) is
  now applied to the same shape in three more frameworks, with the same lead,
  the same counterexample classes and the same evidence standard. Fastify:
  `fastify.get(path, { preHandler }, handler)`, `fastify.route({ method, url,
  onRequest, handler })`, plugins mounted with `register(plugin, { prefix })`,
  `addHook('onRequest', auth)`, `request.jwtVerify()`, and TypeScript
  (`get<{ Params }>`, `request.params as { id: string }`). Flask: `@app.route`
  and `@app.get`, Blueprints with `url_prefix` (nested, and overridden at
  `register_blueprint`), `<int:id>` converters, `@login_required` /
  `@jwt_required()` and `before_request` gates. FastAPI: `@app.get`,
  `APIRouter(prefix=)` composed with `include_router(prefix=)` (a prefix held
  in one settings constant is resolved), path and query parameters as function
  arguments, and `Depends(get_current_user)` directly, through an `Annotated`
  alias or as router-level `dependencies`, read as authentication and never as
  ownership. Leads show the route as served (`GET /api/v1/items/{id}`). A
  lookup scoped to the caller (`filter_by(id=i, user_id=current_user.id)`,
  `select(...).where(... owner_id == user.id)`, SQL with an owner column), a
  post-load comparison or 403/404 against the principal, a policy call, a role
  read, or an authorization dependency or decorator keeps the route quiet.
  "Checks completed" now reads "authorization (Express, Fastify, Flask, FastAPI
  routes; leads only)". Still not read: NestJS, Next.js, Django,
  Flask class-based views and Flask-RESTful, OpenAPI-first apps (connexion),
  `@fastify/autoload` directory prefixes and `autohooks`, Starlette, Sanic,
  Quart and aiohttp. Leads flow into `findings.json`, `scan --previous`,
  `nox diff` and MCP exactly as the Express ones do.
- **Nox now says what changed, not only what is wrong.** `nox scan --previous
  <findings.json>` leads the assessment with a "Since the previous run:" section
  (new issues, what is no longer present, severity regressions, agents that
  gained or lost a tool or capability, new AI components, new authorization
  leads) before the usual assessment; with no `--previous` the output is
  byte-for-byte what it was. `nox diff --base X --head Y` is now a real delta: it
  scans the merge-base and the head from the object database (nothing is checked
  out or touched) and compares them, so a one-line lockfile change lists only the
  advisories it introduced, not the forty already there. The MCP `scan` tool
  takes `previous` (or compares with the last scan of the same path in the
  session) and the `scan` and `diff` tools return the same structured `change`.
  One implementation, `core/change`, with documented identity: a dependency
  advisory is manifest + package + advisory id or alias (an upgrade that leaves a
  package still affected is neither resolved nor new), other findings are the
  line-independent fingerprint (a line move is neither), a lead is route + file,
  an agent capability is agent + server + tool + capability. A comparison that
  cannot be made (an earlier run that did not record leads or the AI inventory,
  an incomplete or differently scoped run) is said so, never reported as "nothing
  changed". `findings.json` records the authorization leads under their own
  `leads` and `lead_checks` keys, never among the findings.

- **`nox install-ci` pull requests now run your required checks.** A pull
  request opened with `GITHUB_TOKEN` triggers no workflows, so a remediation PR's
  checks never ran and its auto-merge never completed. The generated workflow
  now opens it as a GitHub App (secrets `NOX_APP_ID`, `NOX_APP_PRIVATE_KEY`, a
  short-lived token from `actions/create-github-app-token` scoped to contents,
  pull-requests and issues write), else as the `NOX_TOKEN` fine-grained token,
  else with `GITHUB_TOKEN`, which warns that CI will not run and does not enable
  auto-merge. Setup is in `docs/advisory-policy.md`.
- **A newly disclosed advisory gets exactly the response you configured.**
  `nox install-ci` writes one workflow that scans pull requests and, on a daily
  schedule, scans the merged code and works out which dependency advisories are
  new since the previous scheduled run. `nox advisories` decides what to do
  about each, from the `.nox.yaml` `advisories` block: `report` (the default:
  job summary, SARIF, an issue), `prepare` (also a remediation pull request
  carrying only the new advisories' upgrades, through `actions/remediate`) or
  `remediate` (also permits `gh pr merge --auto`, only when every advisory in
  that pull request passes the stricter gate and the package move is within
  `max_bump`; GitHub's required checks decide whether it merges, and nothing
  bypasses them). Gates are `min_severity` and `min_relevance`
  (`undetermined`, `symbol_used`, `call_reachable`). Undetermined relevance is
  treated as possibly affecting the application and the reason says so; only a
  refuted `not_impacting` advisory is held at report. A waived or baselined
  advisory is never new; with no previous run, or a scan whose lookup failed,
  nothing is acted on and `nox advisories` says so. The decision is a pure
  function in `core/advisory`. `actions/remediate` gains a `findings-file`
  input, and `remediate.sh` no longer fails on bash 3.2 when no extra arguments
  are set. See `docs/advisory-policy.md`.

- **`nox compliance iso27001`, and an MCP tool `compliance_iso27001`.** Reads
  the outputs of a scan already run (`findings.json`, an SBOM,
  `ai.inventory.json`) and writes `iso27001.md` for a reviewer and
  `iso27001.json` for tooling: for 16 ISO/IEC 27001:2022 Annex A controls, what
  the scan shows with counts, rule IDs, source file and SHA-256, the gaps in
  this run, what that evidence can never show, and a 25-item checklist of the
  organizational evidence a repository cannot hold (risk assessment, ISMS
  scope, access reviews, incident records, supplier agreements). It never
  states that a control is met: statuses describe the evidence
  (`supporting_evidence`, `open_issues`, `limited_evidence`, `not_evidenced`),
  and a test rejects any status or word that claims more. An empty result only
  counts when the outputs show something was there to check, a scan without a
  recorded advisory lookup is not read as "no known vulnerabilities", and
  waived findings keep a control at limited. Deterministic, offline, no scan;
  the same outputs give the same bytes. See `docs/compliance-iso27001.md`.

- **`nox fix plan | apply | verify`: "can you fix these?" answered, and checked.**
  `plan` takes every issue the assessment listed (same numbering) and says
  which are safe to apply, which need review and why (a major upgrade, a
  settings change that alters a deployed system), and which nox cannot fix and
  exactly what each needs (a published fix, a decision about a prompt
  boundary, a two-account test). `apply` makes the safe set (`--include-major`
  and `--include-review` widen it), then re-runs the checks that produced the
  targeted findings and reports each change as verified fixed, still present,
  new finding introduced, could not verify, or not applied. "Fixed" is claimed
  only when the check ran to completion and no longer reports the finding; an
  upgrade to a release the advisory still affects is reported as still
  present even though every fingerprint changed, and an offline run reports
  dependency changes as not verified rather than fixed. `verify` re-runs the
  checks after a change made by hand. `--format json` for CI. Built in
  `core/remediate` on `core/assess` and `core/fix`; the MCP `fix_plan` tool
  returns the same plan (`plan`, `text`) and the LSP attaches each finding's
  entry to its diagnostic. MCP stays read-only: applying is a command a person
  runs. The bare `nox fix` flags, and the remediation workflow that uses them,
  are unchanged. The assessment's next step now points at `nox fix plan`.
- **`nox scan` ends with an assessment instead of counts.** Issues are grouped
  by the action that resolves them: one line per upgrade the `nox fix` planner
  would make ("Upgrade axios 1.7.4 -> 1.20.0: fixes 33 known
  vulnerabilities"), one per vulnerable package with no fix, one per rule for
  code findings with file:line, ranked by severity times confidence, top five
  shown (`--verbose` lists all). It then states which checks ran and which did
  not (and the one action that enables each), what the scan could not settle
  (reachability of dependency vulnerabilities, exploitability), the runtime
  tests `nox attack plan` would build, and the next commands. Built in
  `core/assess` from the shared `core/fix` planner and `core/hypothesize`, so
  other adapters can render the same account. The `[tip]` lines are replaced;
  the advisory "installed plugins not listed in plugins.required" `[degraded]`
  line moves behind `--verbose` when the assessment is shown. `[results]`,
  `[families]` and blocking `[degraded]` lines are unchanged, and so are
  findings.json, SARIF and the SBOMs: this is presentation only.

- **Possible IDOR leads (AUTHZ-001) in the assessment.** nox now reads
  Express and koa-router JavaScript/TypeScript for routes that require an
  authenticated caller, look up a record by a caller-supplied id (route
  parameter, query or body field), and show nothing that relates the record
  to the caller (OWASP API1:2023, CWE-639). By default each such route is a
  **lead, not a finding**: the assessment lists it under "Additional
  verification recommended" ("Authorization: GET /api/invoices/:id
  (src/routes/invoices.js:14) loads a record by a caller-supplied id with no
  visible ownership check. Test it with two user accounts..."), top five with
  the rest under `--verbose`, and "Checks completed" says "authorization
  (Express routes; leads only)" rather than claiming the check. Leads never
  reach findings.json, SARIF (results or rule catalogue), the exit code,
  gates or fingerprints: default-mode outputs are byte-identical to before.
  They are carried on `ScanResult.Leads` for every adapter.
  `scan.rules.enable: [AUTHZ-001]` makes each one a medium/low finding instead,
  with no duplicate lead. Routes, router and prefix `use()` middleware, mounts
  across files, and handlers in other files are resolved; thirteen
  counterexample classes clear a route (principal-scoped lookups, owner
  fields, request-scoped clients, middleware context passed to the data layer,
  comparisons with the principal, policy calls, 403s, role reads,
  authorization or loader middleware, `router.param()`, row-level security).
  Measured on 22 pinned open-source Express apps, every candidate read:
  deliberately vulnerable apps 18 TP / 8 FP, recall 10 of 14 documented BOLA
  instances; ordinary apps 12 object-level TP plus 5 missing admin checks and
  0 FP, from only three apps. The FPs are all resources shared by design,
  which source cannot tell apart, hence leads by default.

### Changed

- **`nox diff` reports a delta, and its `--json` shape changed.** It used to
  print every finding in the files that differ between two refs; it now prints
  what the head introduced, what it resolved and what got worse (`core/change`).
  `--json` is an object (`findings`: the new findings in the old shape,
  `changed_files`, `base`, `head`, `change`: the full delta) instead of a bare
  array. Exit 1 now means the head made findings worse (a new finding or a raised
  severity); it no longer means "a changed file has a finding". New flags
  `--offline` and `--no-osv`. Authorization leads are recorded in `findings.json`
  under `leads` and `lead_checks`; the `findings` array and SARIF are unchanged.
- **The assessment describes what was not checked in capabilities, not plugins.**
  `nox scan .` on an ordinary app used to say "Optional plugins are installed
  but not enabled" and send the reader to pick from fifteen names. It now says
  what would have been checked ("API abuse patterns (rate limiting, error detail)", "exposed
  endpoints and admin or debug routes") and groups live testing (probing a
  running app, inspecting a cluster, adversarial prompts) into one line that
  points at `nox attack plan`. A plugin whose check core already performs
  (container configuration, data-flow analysis), one measured to hurt
  (reachability, pattern triage, pattern threat modelling) and one that only
  annotates are no longer offered as gaps. Nothing is auto-enabled: all 15
  installed plugins were run against six real trees and none earns it
  (`docs/plugin-defaults.md`), and enabling by what happens to be installed
  would make findings depend on the machine. The degradation is unchanged:
  `findings.json` and `--verbose` still list every plugin that did not run,
  and `--fail-on-degraded` behaves as before. Plugin knowledge is in
  `core/plugincap`. Also: the `generated_report` degradation is worded as
  "Reports nox wrote itself were not scanned" instead of leaking its kind.

### Fixed

- **IAC-504 reports one finding per resource, not one per switch.** A
  `aws_s3_bucket_public_access_block` with all four flags `false` produced four
  identical findings ("in 4 places"). It now produces one, which keeps the rule
  ID, spans the flags, and names the ones that are off and the resource
  (`aws_s3_bucket_public_access_block.invoices`; a module call or a tfvars file
  is grouped by its block or file). Its identity follows the resource, so fixing
  one switch or moving the block does not turn it into a different finding.
  The rule was added in this release cycle, so no baseline, VEX statement or
  alias needs an entry. The findings it folds away are recorded as refuted in
  the stage accounting, with the reason.

- **MCP `threat_model` takes a `previous` model.** The tool's input schema was
  `{}`, so an agent could not ask what changed since an earlier model, though
  `nox model --previous` could. It now accepts an optional `previous` (the
  `model.json` of an earlier run), confined to the allowed workspace paths exactly
  as the `scan` tool's `previous` is, and returns the same `changes` block. Both
  surfaces call `threatmodel.BuildAgainst`, so they cannot compare differently. A
  file that is missing or is not a nox threat model is an error, never an empty
  comparison.

- **`findings.json` `routes` now lists Flask and FastAPI routes, with their
  authentication.** The route inventory held only JavaScript routes, so `nox
  model` showed Python entry points only through authorization leads, with
  "authentication middleware: not recorded". Every Flask and FastAPI route is
  now listed, and `@login_required`, `@jwt_required()`, `Depends(get_current_user)`
  (as a parameter or a `dependencies=[...]` entry) and router-level
  `dependencies` on an `APIRouter` or `include_router` are recorded as the
  route's `authn`, using the same classification the AUTHZ-001 lead logic
  applies; role and permission dependencies are recorded as `authz`, never as
  authentication. The threat model's limits no longer say Python and Fastify
  routes are not enumerated.

- **`nox compliance iso27001`: a literal credential in a manifest now opens
  A.5.17.** A literal database password in a Kubernetes `env` block (IAC-502) or
  a Compose list entry (IAC-503) left "Authentication information" at "checks
  ran, nothing open", because the control read only secret scanning (`SEC-*`).
  A.5.17 now also reads every rule that finds a credential value written into
  configuration (IAC-022/047/130/190-192/221-223/225/235/236/254/271/343/351/
  502/503, MCP-004, AI-042), and a test fails when a new CWE-798 rule is neither
  mapped nor excluded with a reason. The rules added since the mapping was
  written are placed too: IAC-504 on A.8.12, MCP-025 on A.5.21, AUTHZ-001 and
  AI-AGENT-009 on A.8.28. The additions are silent when they find nothing, so a
  repository without those files is not downgraded. Authorization leads are
  named on A.8.28 as unconfirmed hints and still never counted as findings.

- **`nox fix plan` no longer calls a transitive upgrade "safe to apply" when a
  parent pins it.** body-parser, path-to-regexp and qs under express 4.21.2 were
  listed under "Safe to apply, nothing here needs a decision", and `nox fix
  apply` then could not move them ("a parent's version range excludes the fix").
  The plan now reads the project's `package-lock.json`: each installed copy below
  the fixed version is checked against the declared range of every package that
  resolves to it (and against an existing `overrides` entry). If any range
  excludes the fix, or the lockfile is one nox does not read (pnpm, yarn, bun) or
  absent, the item is "needs review" (new kind `held_upgrade`) and names the
  holding parents and the exact entry to add: `"overrides"` for npm and bun,
  `"resolutions"` for yarn, `"pnpm": { "overrides" }` for pnpm. `nox fix apply`
  never selects a held item, even with `--include-review`.

- **`--previous` no longer lists every dependency advisory as new when one scan
  was offline.** An offline scan reports no advisories because it did not look,
  and comparing it with an online scan (`nox scan --previous <offline
  findings.json>`, or the MCP `scan` tool) reported all of the online scan's
  pre-existing advisories as new, and, the other way round, as resolved. A scan
  that did not look its dependencies up (`--offline`, `--no-osv`, `osv.disabled`,
  no dependency scope, or a failed OSV lookup) now has its advisories left out of
  the comparison on both sides, with a caveat in either direction ("the previous
  scan did not look up advisories (it was offline)..."). `--no-osv` previously
  left no trace in `findings.json`; it now records `meta.advisory_lookup:
  "skipped"`. `nox diff` scans both trees with the same flags and was not
  affected in practice, but shares the guard.

- **`nox fix verify` blamed the user for the dependency directory the fix
  created.** `nox fix apply` runs `npm`, which creates `node_modules/`; the next
  scan then read `node_modules/combined-stream/yarn.lock` (a lockfile that
  package publishes for its own development) as this project's manifest and
  reported "Also new ... VULN-002 at node_modules/combined-stream/yarn.lock:1".
  That happens on any plain `nox scan` of a tree whose `node_modules/` is not
  gitignored (measured: 3 packages in the inventory from nested lockfiles, with
  the project's own lockfile already naming every installed package). A
  lockfile inside `node_modules/` is no longer a project manifest, in the
  dependency scan, SBOM and licence pass alike; the directory is still scanned
  for secrets and code. Separately, `fix verify` now lists any new finding
  under `node_modules`, `.venv` or `site-packages` apart from the rest, labelled
  as inside a directory a tool generated and not attributed to the change
  (`new_in_generated_dirs` in JSON).

- **The project-scoped `.mcp.json` was inventoried as one opaque component.**
  The AI inventory recognised an MCP configuration only when the file was named
  exactly `mcp.json`, so the `.mcp.json` that Claude Code reads from the
  repository root produced a single generic component, no servers and no tool
  matrix, and everything built on the inventory (the AI-BOM, `nox attack plan`,
  `nox model`) saw none of its servers. It is now read like `mcp.json` (and
  `*.mcp.json`), and each server records its launch command and arguments (never
  its `env` block).
- **Configurations that got worse used to scan the same as, or better than, the
  ones before them.** Measured on a hardened application and the same
  application after a "just for debugging" commit: seven insecure changes
  produced no finding, and two hardened settings produced noise.
  - *MCP-002* matched home-directory prefixes only, so a filesystem server
    rooted at `/` (or `C:\`, `/etc`, `/var`, `/root`, `${HOME}`) scanned clean
    while `/Users/alice/project` was critical. The root must be a whole `args`
    element, so `a/b` and URLs do not match.
  - *MCP-003* now also reads the `env` block: `ALLOW_ALL=1`, `DANGEROUSLY_*`,
    `UNSAFE_*`, `SKIP_PERMISSIONS` and the like, when switched on (`"0"` is the
    safe spelling). A server merely named `shell` is still not evidence.
  - *MCP-025* (new): an MCP server launched with `npx`/`pnpx`/`bunx`/`uvx`/`pipx`
    and no exact package version (none, `@latest`, a range) fetches whatever the
    registry serves at every launch. MCP-015 cannot see this: the definition's
    hash does not change when the package behind it does.
  - *IAC-502* (new): a credential-named environment variable (`PASSWORD`,
    `SECRET`, `TOKEN`, `API_KEY`...) with a literal `value` in Kubernetes
    manifests and Helm values, and *IAC-503* (new) for a Compose
    `- NAME=literal` entry. Moving a Secret out of `valueFrom: secretKeyRef` was
    invisible because every key-based rule (IAC-225, SEC-080) reads `name:
    DB_PASSWORD` and `value: ...` as two unrelated scalars. Paths
    (`DB_PASSWORD_FILE`), URLs, header names, identifiers, templates
    (`{{ }}`, `${}`, `$()`), empty values and placeholders do not fire.
  - *IAC-504* (new): Terraform `aws_s3_bucket_public_access_block` with any of
    `block_public_acls`, `block_public_policy`, `ignore_public_acls`,
    `restrict_public_buckets` set to `false` (IAC-052 is CloudFormation only).
  - *IAC-302* and *IAC-028* read only `add:` followed by a block list whose FIRST
    item was dangerous, so `capabilities: {add: [SYS_ADMIN]}` replacing
    `drop: [ALL]` was silent. Flow-style lists and any list position now match;
    `drop: [SYS_ADMIN]` and `add: [NET_BIND_SERVICE]` do not.
  - *AI-AGENT-009* (new) and the `sql_exec` capability in
    `ai.inventory.json`'s `tool_permission_matrix`: a function-calling tool whose
    parameter is a SQL statement (`sql`, `sql_query`, ..., or `query` on a tool
    described as SQL). The statement is the model's output, so a prompt
    injection chooses it; a tool that takes an id and runs a fixed statement is
    not flagged. The evidence is the parameter schema, not the tool's name.
  - *IAC-135* (missing seccomp profile) fired on the container of a pod whose
    pod-level `securityContext` sets `seccompProfile: RuntimeDefault`, which the
    container inherits. A refiner now parses the document and drops the finding
    when the workload's pod-level `securityContext` sets a profile; the rule's
    firing domain and finding locations are unchanged, so baselines and waivers
    written against it keep matching.
  - *IAC-296* ("verify TLS termination") fired on every Ingress, including ones
    with a `tls:` block. It keeps its ID and now makes a claim that can be
    checked and that IAC-149 (no `tls:` at all) does not: an Ingress that HAS a
    tls block serves a `spec.rules[].host` no `spec.tls[].hosts` entry covers
    (a wildcard covers one label), or has a tls entry with no `secretName` and
    no cert-manager/controller annotation providing a certificate. It never
    fires with IAC-149, and a Helm template (`{{ }}`) is not evaluated.
  - *IAC-144* reported `valueFrom: secretKeyRef`, the documented way to pass one
    credential and the form IAC-502 tells people to move to. It now reports
    `envFrom: secretRef`, which hands every key of the Secret to the process.

- **Which duplicate survived dedup depended on analyzer completion order.**
  `Deduplicate` kept the first finding it met for a fingerprint and position,
  and the analyzers hand their results over in goroutine completion order, so
  two findings that tied on that key but differed in severity, confidence,
  message or metadata could swap between runs. `DeduplicateFlows` and
  `SortDeterministic` had the same gap (ties were left to input order), and the
  MCP `baseline_add_many` tool and the assessment's verification list picked
  "the last finding with this fingerprint" from slice order. All now use one
  total order over findings (`core/findings/order.go`): the survivor is the
  minimum under it, and fingerprint lookups take the greatest, which is the
  finding they already took from a sorted result. Fingerprints, locations and
  per-rule counts are unchanged; `kubernetes/examples` scans byte-identical
  before and after.
- **The slopsquat feed could not be pinned with the key the docs say to
  make.** `docs/slopsquat-feed.md` tells operators to pin the output of
  `openssl pkey -pubout`, a PKIX `PUBLIC KEY`. `scan.slop.signature_key_path`
  rejected it with "unexpected public key length: 44", so
  `require_signature: true` could only be met with nox's own raw key form. Both
  forms are now accepted. The feed format, digest, signing and the generator
  moved to `github.com/nox-hq/nox-core/slopfeed` (v0.4.0), shared with the
  service that will publish the feed; the CLI keeps only file, bundled and
  remote loading, and `cmd/slopfeed` is now a thin command line over it with
  the same flags and output.

- **DATA-012 reported every passport.js application as leaking a passport
  number.** The pattern was case-insensitive throughout, so its value class
  `[A-Z0-9]{6,12}` matched any six-letter word: `const passport =
  require('passport')` was a HIGH finding with `require` as the number. Only
  the key is case-insensitive now; the value must be upper-case, end at a word
  boundary and contain a digit (US, UK), or be a nine-character German serial
  from the vowel-free PassV alphabet. The key must bind the value, directly or
  as the number field of a passport object, and the JSON key forms that were
  missed before now fire. DATA-010 (health record id) and DATA-011 (driver's
  licence) shared the construction and the false positive (`patient_id =
  request.args...`, `license_number = license.number`) and get the same value
  check. Measured: DATA-012 6 -> 0 on hackathon-starter and 2 -> 0 on
  node_passport_login (every drop a `require` line); no change on the other 25
  corpus repositories; generated real-format values still fire.
  hackathon-starter joins the rule-diff corpus as the witness.
- **VULN-002 reported established packages as typosquats.** The ~240
  hand-picked popular names per ecosystem were both the targets a typosquat
  imitates and the only exemption, so any established package one edit from a
  target was flagged: `openai` (openapi), `jws` (ws), `safer-buffer`
  (safe-buffer), `gaxios`, `enquirer`, `psycopg`, `motor`, `boto` and more.
  The roles are now split. Targets stay curated; the exemption is a pinned set
  of established packages (npm: the 17,330 names in `npm-high-impact` 1.13.0,
  MIT; PyPI: the top 10,000 of `hugovk/top-pypi-packages` 2026.10.1,
  CC-BY-4.0), embedded and reproduced by
  `scripts/gen-typosquat-exemptions.py`. The scan stays offline. A
  known-malicious name (VULN-003) is never exempt. Measured on real lockfiles,
  VULN-002 went 126 -> 0 on nestjs/nest v10.4.0, 19 -> 1 on npm/cli v10.9.0,
  34 -> 8 on vercel/ai and 1 -> 0 on anthropic-sdk-python; historical
  typosquats (`crossenv`, `mongose`, `colourama`, `python3-dateutil`, `djago`,
  `diango`, `setup-tools`) still fire.

- **`results.sarif` differed between identical scans.** The taint rule
  catalog kept the first sink a map iteration reached for each rule ID, and
  TAINT-005 is shared by code_injection and unsafe_deserialization sinks, so
  its descriptor (description, CWE, tags, helpUri) changed from run to run
  and was wrong for the other class every time. TAINT-003 (xss and ssti) had
  the same construction. Each shared ID's descriptor now names every class
  and CWE it reports (TAINT-005: CWE-94, CWE-95, CWE-134, CWE-502), and the
  taint catalog's listings are sorted. Rule IDs and fingerprints are
  unchanged, so no Code Scanning alert moves. `nox explain` classifies a
  finding by its own CWE before the rule's. With `SOURCE_DATE_EPOCH` set,
  every report a scan writes is byte-identical across runs of one tree.

- **pnpm lockfiles produced phantom packages.** The line-based reader took
  any indented key containing `@` or `/` for a package, so every
  `peerDependenciesMeta` child became one: `'@angular/core':` turned into
  `@angular` at version `core`, in the inventory, both SBOMs, OSV and intel
  lookups, and the typosquat check. On vercel/ai (6c6c221) that was 353
  phantom components and 8 bogus VULN-002 findings. `pnpm-lock.yaml` is now
  decoded as YAML and only `packages:` keys are read, in the 5.x, 6.0 and 9.0
  layouts and in two-document lockfiles. The same change recovers real
  packages the old reader mangled: names containing `_` (`string_decoder`,
  `@types/babel__core`), v5 hashed peer suffixes (`vite@4.0.4_<hash>`), and
  git/tarball dependencies, whose version is in a `version:` field rather
  than the key. Package counts now equal the lockfile's own on vercel/ai,
  vuejs/core and trpc. VULN-001 is unchanged except on the v5.4 lockfile
  (vuejs/core v3.2.47), where vite@4.0.4's 23 advisories had been reported
  three times, once per peer-suffixed version string; they are reported once.

- **A report nox wrote was scanned as source wherever it was kept.** Only the
  current `--output` paths were excluded, so a renamed output directory, a
  downloaded CI artifact or a committed `results.sarif` fed nox's own rule
  descriptions back in: `cp -R out old-report` took a 44-finding scan to 48
  (AI-009 and AI-038 matching the SARIF rule catalog), and an `--evidence-out`
  file added 37 DATA-001 findings per copy. Discovery now recognises nox's
  SARIF, findings/evidence JSON, CycloneDX, SPDX, attack-plan and HTML reports
  by content (a prefix sniff for the producer marker, confirmed by decoding
  the field it belongs in), under any name and in any directory, for the CLI,
  MCP and LSP alike. Each skipped file is named in an advisory
  `generated_report` degradation. Other tools' SARIF and SBOMs are still
  scanned: another scanner's SARIF carries the credential it matched.

- **A detected LLM model was invisible.** An app calling
  `openai.chat.completions.create({model: "gpt-4o"})`, in JavaScript or
  Python, printed `0 AI components` and wrote no `ai.inventory.json`, even with
  `--format all`. nox detected the model, but every output counted only
  inventory components and models are kept separately. The console, the MCP
  `scan` and `summary` tools, the dashboard and the AI-assist context now share one
  count, components plus distinct models:
  `1 AI component (1 model: gpt-4o via openai)`. `sbom.cdx.json` (CLI and MCP)
  lists the same models as CycloneDX `machine-learning-model` components.

- **`ai.inventory.json` is written on every scan.** It has a new `checks` field
  (schema 2.1.0) that names the AI checks that ran. An empty inventory with
  checks means nox found nothing; one without checks means the AI scope did not
  run.

- **No phantom models.** With models now visible, two detector gaps would have
  shown up in the AI-BOM. A model call quoted in a comment was inventoried
  (nox's own source listed a model named `gpt-...`), and in a file where
  "openai" appears only in a comment, an ORM's `model: "Invoice"` counted as an
  ML model. Model extractors now skip comments. In ordinary source, a
  `model: "X"` assignment counts only when X is a recognised model family. SDK
  call sites and `from_pretrained` keep their own evidence.
## [1.48.2] - 2026-10-24

Fixes from the concrete-witness research (#814): secret rules now report what
their format establishes, and a JWT in any RFC-valid layout has an owner.
`nox fix --actions` no longer deletes the waiver on a pin it bumps.

### Fixed

- **`nox fix --actions` deleted waivers** (#836). Rewriting a pin replaced
  its whole trailing comment with `# <tag>`, so a `# nox:ignore ...` after the
  version was lost on every bump; remediation PR #835 lost three. The version
  was also read from anywhere in the comment: `@v4 # nox:ignore IAC-001`
  tracked "v1", and `# pinned for go1.26` held back a same-major upgrade as a
  major jump. Only the comment's first word is the version now, and the rest
  is kept.
- **SEC-077 (age identity)** reports the spec's post-quantum
  `AGE-SECRET-KEY-PQ-` identity and verifies the Bech32 checksum (#816).
- **SEC-335 (Sourcegraph)** no longer reports any 40-hex value near the word
  "sourcegraph"; a commit SHA or ETag was a high finding (#815).
- **SEC-519 and the eleven sibling ARN rules** (SEC-414, 465, 466, 511-518)
  require the service's full ARN, in every AWS partition. Their keyword was a
  Terraform resource stem no ARN contains (#817, #822).
- **SEC-251 (JWT)** no longer reports an unsigned (`alg: none`) or truncated
  token as a credential (#820).
- **SEC-371, the JWT owner,** runs wherever a JWT is. Its file keyword was
  `jwt`, which a token does not contain (#819).
- **A generic entropy finding** no longer wins ownership of a provider token
  in dedup (#818).
- **Trailing boundary groups** are context, not part of the reported span. In
  135 rules the span included the consumed delimiter, so dedup missed overlaps
  and one token was reported several times (#821).
- **Supabase keys:** an anon key is reported as public by design, a
  service_role key as critical (#825).
- **SEC-952** reports a signed JWT whose JSON is RFC-valid but not compact
  (spaced, pretty-printed), which no JWT rule matched (#826).
- **SLOP-001** resolves `import z3` to the `z3-solver` distribution (#824).

### Performance

- **A file's secrets scan cost is linear in its findings** (#827). It grew
  with findings x file size and findings x findings, so one crafted file in an
  untrusted repository could stall a CI scan.

On the release corpus (rule-diff against v1.48.1, 25 repositories) nothing
drops. SEC-465, 513, 516 and 517 rise by 55 findings across podinfo,
aws-cloudformation-templates and anthropic-sdk-python: ARNs in partitions the
old literal prefix never matched.

## [1.48.1] - 2026-10-04

Three secret rules that reported placeholders now report what their evidence
establishes, and retired-rule fingerprints are protected by a test.

### Fixed

- **SEC-082 (Bearer token) reported placeholders** (#810). Every one of its 107
  findings on the pinned corpus was one -- `alice-token`, `token123`, `null`,
  and `python` read from `BEDROCK_AUTH=bearer python`. The value must now be a
  token: 16+ characters and random-looking by the test SEC-951 applies to a
  credential-named value. A quoted header key -- `"Authorization": "Bearer
  ..."`, the JSON, dict and fetch() form -- is now matched; it never was.
- **Private-key header rules reported a header with no key** (#810). A header
  named in a docstring or declared as a parser constant was a Critical
  finding. SEC-004, 078, 390-392, 426, 427 and the informational SEC-464 now
  need the key body: after a line break, an escaped `\n` as in a JSON
  service-account file, or PGP armor headers.
- **SEC-469 (environment-variable secret)** asks the same value question as
  SEC-951, which already treats a keyboard placeholder such as
  `dapi1234567890abcdef` as an example (#810).
- **Retired-rule patterns are now held frozen** (#811). They reproduce the
  fingerprints baselines, VEX statements and `nox:ignore` comments were
  written against; a test now fails if one changes or disappears.

On the release corpus (rule-diff against v1.48.0, 25 repositories) SEC-082
drops three findings, each read: a doc comment's next-line `//` taken as the
token, `env-token` in a test, `alice-token` in documentation. Nothing rises.

## [1.48.0] - 2026-10-03

Secret detection that reports what its evidence establishes. An audit of the
rules whose pattern contained no credential corrected 46 of them by their
claim -- none removed -- and constructing their true positives exposed three
refiners that were hiding real credentials: long tokens in string literals,
random tokens taken for camelCase identifiers, and response headers in
recorded traffic treated as request headers.

### Added

- **Declared corpus provenance: `nox bench --provenance <manifest>`** (#800).
  A corpus manifest can state where parts of a tree came from (`generated`,
  `versioned`, `vendored`), each with the `basis` the project itself gives.
  Declarations are validated against the scanned tree before any scan, carried
  into the report as `declared_provenance` and shown in one markdown section,
  and change nothing else -- no count, rule-review or calibration -- which
  tests enforce. Independence is never inferred from findings: see
  `docs/design/corpus-provenance.md` and the research behind it in
  `docs/research/evidence-independence/` and
  `docs/research/deviance-not-incorrectness/` (both decision B, no new metric
  or rule-review signal).

### Changed

- **Credential-body audit: 46 secret rules corrected by their claim** (#807).
  - 33 rules reporting cloud resource identifiers -- ARNs, S3/GCS/Azure URLs,
    resource paths, endpoints, broker and mail URLs -- as High CWE-798
    credentials are now **informational, CWE-1051**, with nothing to rotate.
    Those whose evidence did not establish even the identifier now require it
    (GKE resource names, Azure subscription and tenant GUIDs, actual `gs://`,
    `amqp://` and `smtp://` URLs). SEC-519 matched a misspelt service segment
    and could never fire; it is fixed together with its claim.
  - SSH and PGP **public** keys (SEC-463, SEC-464) are informational.
  - Six prefix-only rules (Bedrock, Google OAuth, Facebook, GitLab, Stripe,
    SendGrid) now require the credential body, and match on the format literal
    instead of invented keywords (`google_oauth`, `fb_oauth`) that meant
    SEC-423 and SEC-424 reported no real token at all.
  - SEC-469 (environment-variable secret), SEC-468 (`kubectl create secret
    --from-literal`) and SEC-410 (inline `docker login` JSON key) now require
    the value; SEC-416 reports the service-account email, as an identifier.
  - SEC-085 (URL with embedded password) also covers `amqp(s)` and `smtp(s)`,
    so a broker URL that carries a password is reported as a credential.
  - Severity moves from High to info for the identifier and public-key rules,
    so a `fail_on: high` gate no longer fails on them. Rules whose pattern
    changed produce new fingerprints for their findings.

### Fixed

- **A scan whose target is a symbolic link scanned nothing and reported
  clean** (#801): 0 findings through a link, 16 by the real path. Discovery,
  the Go call graph, `bench --precision`, `watch` and `fix` now resolve a
  linked root; a dangling link is an error.
- **Credentials longer than 96 bytes in a string literal were never
  reported** (#805). The data-blob heuristic assumed no credential is longer;
  Anthropic admin keys, Vault batch tokens, Cloudflare Origin CA keys, Slack
  configuration tokens and typical Google and Facebook access tokens are. A
  rule that anchors a vendor format is no longer overruled by length; data:
  URI payloads are still blobs.
- **Most random credentials were dropped as "camelCase identifiers"** (#806):
  66-82% of uniformly random 16-40 character tokens failed the secret-shape
  filter. Identifiers must now also be made of words (mean lowercase run of at
  least 2.5); 4-9% of random tokens remain affected.
- **Recorded HTTP response headers counted as credential locations** (#806):
  in the standard vcrpy layout the request block never closed, so the
  confinement of entropy rules in cassettes did nothing.
- `FILTERED` is a placeholder word, for scrubbed recordings (#807).
- Symlink-dependent tests fail on CI instead of skipping silently, and the
  rule dump carries every rule field (#804).

On the release corpus (rule-diff against v1.47.0, 25 repositories) nothing
drops. The rises are documentation examples in certbot's plugin docstrings
(AWS's documented example key, example Cloudflare and Google credential files)
and random test keys -- text the length heuristic used to hide in docstrings
and that nox already reports in Markdown -- plus three GCP resource locations,
now informational.

## [1.47.0] - 2026-10-03

Taint analysis measured on a labelled suite for every language that has one,
scans that can be narrowed to one concern, and a scan that is faster and
smaller. Load-gated on the seven pinned
benchmark repositories: a full scan takes 89 s offline and 97 s online;
peak memory is 790 MB on llama_index.

### Added

- **Scoped scans: `--only` / `--skip`** (#786, #787). `nox scan --only secrets`
  or `--skip deps`, `scan.scopes` / `scan.skip_scopes` in `.nox.yaml`, and
  `only` / `skip` on the MCP `scan` tool. The scopes are `secrets`, `code`,
  `deps`, `iac`, `ai`, `data` and `supply-chain`. A scope left out does not
  run at all: no analyzers, no lockfile reads or vulnerability lookups without
  `deps`, no plugins. Every output says what was not scanned: `meta.scope` in
  findings.json, `nox/scope/not-scanned` notes in SARIF, the summary line and
  report.html. `--format cdx`/`spdx` without `deps` is an error rather than an
  empty SBOM. A scoped scan's findings are exactly the full scan's findings for
  its scopes (checked on the seven benchmark repositories). `--only secrets`
  takes 27 s on them; `--only code` takes 33 s.
- **Go taint on the OWASP Benchmark port** (#778): 7.3 -> 35.6,
  with receiver types, branch-aware definite assignment, element-sensitive
  slice literals and `HARDEN-003` for Go cookies.
- **C#, JavaScript/TypeScript and Ruby measured** (#779): NIST Juliet C# 16.7
  -> 24.8, and 82.6 on its in-scope cases. JavaScript and
  Ruby recall is measured on CodeQL's own test cases, read as a floor.
- **PHP on NIST SARD** (#780): -0.0 -> 4.6, and 12.3 on HTTP-input cases,
  with getter summaries and URL/path argument gates.
- Per-language scorecard and load-gated speed benchmarks: `docs/benchmarks/`
  2026-09-30-languages and 2026-10-01-speed.

### Changed

- **Faster rule matching** (#783). Vendor-token rules
  (`(?i)[\w.-]{0,50}?(?:okta)...`) are matched from their literal, a candidate
  scan yields to the full scan when it would cost more, and every keyword
  pre-filter is answered in one pass per file. Total CPU on the seven
  repositories 1,771 s -> 968 s, with identical findings.
- **Analyzers use every core** (#776).
- **Online dependency lookups** (#794): nox-core v0.3.2 sends batches four at a
  time, and a failed batch no longer loses the batches after it.
- **`scan.analyzer_rules` `skip_analyzer`** now knows `weakcrypto`,
  `fileperms`, `hardening` and `memsafe`, and removes `AGENT-*` with `ai`; it
  silently did nothing for those before.

### Fixed

- **Online scans labelled lockfiles with analysis limitations** (#791). Every
  file with a finding was read and matched for reflection, dynamic loading and
  FFI; online, those are the lockfiles vulnerability findings point at, where
  `ctypes` and `importlib-metadata` are package names. 749 findings on
  llama_index carried limitations no analysis had, and the read cost 49 s of
  CPU. Limitations now come from source files only.
- **Peak memory** (#789, #796). The IaC and slopsquat analyzers held every
  file's contents until they finished, and declared package names kept whole
  lockfiles alive as substrings: llama_index 3.6 GB -> 790 MB.
- **The deterministic finding order was not a total order** (#789). Two matches
  of the same text on one line could come out in either order between builds.
- **A panic in one file's taint extraction no longer ends the scan** (#775);
  the file is skipped and the scan reports a degradation.
- **Reserved words are judged per language** (#777).
- **Waivers for rules a scoped scan did not run** are no longer reported as
  unused (#786).

## [1.46.0] - 2026-09-30

Java XPath and LDAP injection, and container taint that tracks literal keys.
On the OWASP Benchmark for Java the average score goes from 39.6 to 48.2,
and for Python from 49.3 to 56.1; taint findings on 11 real repositories are unchanged, and rule-diff's
25-repository corpus shows no rule-level change.

### Added

- **XPath and LDAP injection in Java (`TAINT-008`, `TAINT-009`).** A local
  declared as `javax.xml.xpath.XPath` or as a `DirContext` /
  `InitialDirContext` / `LdapContext` is now known by its type, and
  `xp.evaluate(expression, ...)`, `xp.compile(expression)` and
  `ctx.search(name, filter, ...)` on it are sinks -- keyed on the method name
  alone, `evaluate` and `search` would match expression engines and search
  indexes. XPath is judged on its expression argument. ESAPI's
  `encodeForXPath`, `encodeForLDAP` and `encodeForDN` sanitize. OWASP
  Benchmark for Java: xpathi 0 -> 38, ldapi 0 -> 38, average 41.2 -> 48.2.
  No change on Kafka, Keycloak or Jenkins.

### Fixed

- **brace-expansion 5.0.9 -> 5.0.12 in the VS Code extension** (#770). Two
  high advisories (GHSA-qhr7-859c-m2p7, GHSA-6j4f-fj2g-mc7p) were published
  against the transitive dependency and failed nox's own pre-push self-scan.

- **Container taint tracks literal keys (Python and Java).** A value stored
  under one key tainted the whole container: `m['keyB'] = param; bar =
  m['keyA']` read as tainted, and so did `map.put("keyB", param); map.get("keyA")`
  and configparser's `set`/`get`. Worse, a later store of a constant under
  another key overwrote the whole container and dropped the tainted key. A
  container that is created empty and only ever stored into and read with
  literal keys is now one variable per key. Any other use -- passing it
  whole, a non-literal key, `update`/`putAll`, a non-empty initializer --
  keeps whole-container taint, so a flow is only dropped where it provably
  cannot happen. OWASP Benchmark for Python 49.3 -> 56.1 (detection rises in
  sqli, cmdi, xpathi and path traversal as well as fewer false positives);
  Java 39.6 -> 41.2. No change on 11
  real repositories (220 taint findings) or the 90-file GitHub servlet
  sample.

## [1.45.0] - 2026-09-29

Java catches up. Predictable randomness and `setSecure(false)` cookies are
now reported in Java; `prepareStatement` was a SQL *sanitizer* and is now a
sink, so the classic JDBC injection is found; and Java taint gains a branch
model, correct method scoping and container stores. On the OWASP Benchmark for
Java the average score goes from 14.1 to 39.6;
Python is unchanged at 49.3. Every change was also measured on Kafka,
Keycloak, Jenkins and 90 GitHub servlet files, and rule-diff's 25-repository
corpus shows no rule-level change.

### Added

- **Java SQL injection through `prepareStatement`, Spring `JdbcTemplate`
  and more request sources (`TAINT-001`).** `prepareStatement` was in the Java
  catalog as a SQL *sanitizer*. A prepared statement is safe only when its SQL
  string is constant, so the classic JDBC injection --
  `conn.prepareStatement("... '" + request.getParameter("q") + "'")` -- was
  cleared rather than reported. It is now a sink on its SQL argument, as are
  `prepareCall`, `addBatch` and Spring's `queryForObject` / `queryForList` /
  `queryForMap` / `queryForRowSet` / `batchUpdate`; bind parameters after the
  SQL are the safe form and never count. `getParameterNames`,
  `getParameterMap`, `getRequestURI`, `getRequestURL`, `getPathInfo` and
  `getHeaderNames` are now sources. Each injection is reported once, where the
  statement is prepared, not again at the zero-argument `executeQuery()` that
  runs it. On 90 GitHub servlet files: 21 more findings, all SQL built from
  request data, none removed. OWASP Benchmark for Java sqli: 4 -> 14.

- **Java: predictable randomness (`CRYPTO-002`) and `setSecure(false)`
  cookies (`HARDEN-003`).** Both rules existed for Go and Python only, and on
  the OWASP Benchmark for Java both categories scored 0. `java.util.Random`, `Math.random`,
  `ThreadLocalRandom` and commons-lang's static `RandomStringUtils.random*`
  are reported when the names around the draw say it is a secret -- with the
  same one-step forward hop, so `long l = new Random().nextLong(); String
  rememberMeKey = Long.toString(l);` is found. `SecureRandom` never fires, even
  behind a `Random`-typed field: a generator is judged by its constructor.
  Cookies: a servlet `setSecure(false)` and Spring's `ResponseCookie`
  `.secure(false)`, literal only. Measured:
  - OWASP Benchmark for Java: weakrand 0 -> 100, securecookie 0 -> 100;
    average 14.1 -> 32.3.
  - Kafka, Keycloak and Jenkins (1,227 Java files, 73 weak generator call
    sites outside tests): 2 findings -- Kafka's fetch-session ID (debatable)
    and Jenkins' deliberately predictable dummy password, which SpotBugs also
    flags and the project suppresses with a justification.
  - 125 GitHub files that generate tokens, OTPs or passwords with `Random`:
    64 findings, 62 of them the thing the rule is for.

### Fixed

- **Java taint read most methods wrong.** Four defects, found together while
  reading why nox missed flows on the OWASP Benchmark for Java and checked on
  Kafka, Keycloak, Jenkins and 90 GitHub servlet files:
  - *No branch model.* A statement in an `if`, `else`, loop or `switch` was an
    unconditional overwrite, and a brace-less branch -- `if (c) bar = "x";
    else bar = param;` -- was skipped whole because its line starts with
    `if`. Branch bodies are now weak updates, brace-less branches are read,
    and an `if`/`else`, `switch` case or ternary whose condition is a constant
    is resolved the way Python's are (#757): only code that provably does not
    run is dropped, with `switch` fall-through and stacked labels honoured.
  - *A method whose `throws` clause sat on the next line was not a method.*
    Its statements folded into one file-wide scope, which joined flows across
    methods that never share a variable.
  - *`map.put(k, param)`, `list.add(param)` and `sb.append(a).append(b)`
    dropped the value's taint.* Java now has Python's container stores,
    including chained builders. `PreparedStatement.setString` is deliberately
    not one: binding a value is the safe form.
  - *`System.getProperty("user.dir")` was untrusted input.* The properties the
    JVM defines (`user.dir`, `user.home`, `java.io.tmpdir`, `os.name`,
    `line.separator`, ...) describe the machine; only a custom `-D` property,
    or a non-literal key, is still a source.
- **A sanitizer wrapping a helper's argument was ignored.** In every language,
  `helper(escape(x))` was reported by the helper's own sink when the helper
  was a function in the same file; a direct sink already honoured the wrapper.
  Found on Jenkins' `FormFieldValidator`, whose `error(msg)` escapes before it
  writes. `hudson.Util.escape` and Spring's `HtmlUtils.htmlEscape` are now
  Java XSS sanitizers.

- **A string-literal argument shifted every later argument.** The code view
  blanks literals, and an argument that was blank was skipped, so in
  `query("SELECT ... WHERE id=?", source())` the source was read as the SQL
  argument. That misaligned the per-argument record in every language,
  including the interprocedural pass's mapping of arguments to parameters.
  Found through Spring's `queryForMap(SQL, request.getParameter(...))`, a
  bind parameter reported as injection. The Java engine now also checks
  whether the first argument is actually tainted rather than merely a
  variable, as Python's already did. No change on 11 real repositories across
  Python, JavaScript, Go and Java (254 taint findings, identical).

- **CRYPTO-002 no longer accuses a duration, an index or a teardown.** Found by
  running the Java rule on Kafka and Keycloak, and applied to every language:
  names that measure time or proportion (`sessionLifetimeMs`, `pctToUse`) do
  not accuse; a draw assigned to `index`/`idx`/`pos` is a pick, so a later
  `key = keys[index]` cannot accuse it; and a teardown purpose (`close`,
  `destroy`, `wipe`, `scrub`) vetoes, because overwriting a secret's memory
  with noise is scrubbing, not generating. The Python GitHub sample keeps all
  55 of its findings.
- **Gradle `src/testFixtures/` is test code.** Every analyzer that skips tests
  now skips it; Kafka's `SmokeTestDriver` lives there.

## [1.44.0] - 2026-09-28

Six new Python detections, and taint analysis that follows two ordinary idioms
it used to drop. Weak randomness (CRYPTO-002), XPath, LDAP and XXE injection
(TAINT-008 to 010), `secure=False` cookies (HARDEN-003), reflected XSS through
Flask route returns, taint through `x += y`, and branches whose condition is a
constant no longer analysed as if they could run. On the OWASP Benchmark for
Python the average score goes from 15.5 to 49.3;
rule-diff's 25-repository corpus shows no rule-level change, and every new
rule was also measured on real repositories before it shipped. One rule,
TAINT-011 (untrusted data stored in the session), is opt-in.

### Added

- **Reflected XSS through a Flask handler's return value (`TAINT-003`).**
  Flask serves a string a view returns as text/html, so `return
  f"<p>{request.args['q']}</p>"` is reflected XSS with no template in sight;
  the only Python XSS sinks were `Markup` and `mark_safe`. A plain value
  returned from a route in a file that imports Flask is now a sink (FastAPI's
  identical decorators serialize a returned string as JSON, so it is
  excluded), and so are `make_response` and Django's `HttpResponse` on the
  body only -- a tainted header is not XSS. Returned `jsonify`, dicts, lists,
  and locals built by a response constructor are not. OWASP Benchmark for
  Python xss: 0 -> 23. AGENTFLOW-002 does not
  treat a route's return as an action a hijacked model takes: nox's own
  self-scan showed it would otherwise fire, at high severity, on every Flask
  app that returns a model's reply -- including the examples' `safe.py`.
  Rendering model output as HTML (OWASP LLM05) deserves its own measured rule.

- **XML external entity resolution (XXE) is a taint sink (`TAINT-010`).**
  Python's XML parsers stopped resolving external entities by default (the
  standard library in 3.7.1, lxml in 5.0), so the vulnerable condition is two
  things together: a parser someone switched entities back on --
  `setFeature(feature_external_ges, True)`, `XMLParser(resolve_entities=True)`
  or `no_network=False` -- and a document the caller does not control. Either
  alone is not reported: a default parser on request data is safe, and an
  entity-resolving parser on a bundled file is not an exploit. OWASP Benchmark
  for Python xxe: 0 -> 42 (TPR 62%, FPR 20%). On 58 GitHub files that enable
  entity resolution, 16 findings: 14 in deliberately vulnerable XXE demo apps
  and 2 in command-line tools that parse a file named on the command line; the
  42 files that never parse untrusted input stay silent.

- **A cookie set with `secure=False` is reported (`HARDEN-003`, CWE-614).**
  A Python `set_cookie` / `set_signed_cookie` call (Flask, Werkzeug, Django,
  Starlette) passed the literal `secure=False` sends the cookie over plain
  HTTP. Only the explicit statement is reported: an omitted flag, and a flag
  bound to configuration (`secure=not app.debug`), are deployment decisions a
  file cannot see. Framework signatures (`def set_cookie(self, ...,
  secure=False)`) are parameter defaults, not cookies, and are skipped -- they
  were 36 of the first 41 GitHub hits. OWASP Benchmark for Python
  securecookie: 0 -> 100. On 41 GitHub files containing `secure=False`, 3
  findings, all real calls.
- **Opt-in: untrusted data stored in the session (`TAINT-011`, CWE-501).** A
  request value written into `session[...]`, `flask.session[...]` or Django's
  `request.session[...]`, as key or value, lets later code trust what the
  attacker chose. It is off by default and low severity: 5 of 53 Flask files
  from GitHub search do it, a mix of preferences (`session['lang']`) and
  pre-authentication identity. Turn it on with `scan.rules.enable:
  [TAINT-011]`; taint rules now honour that switch, as regex rules already
  did. On the benchmark it finds 44% of the trustbound cases at a 42%
  false-positive rate -- the dead-branch idioms task-80 addresses -- which is
  itself the reason it is not on by default.

- **XPath and LDAP injection are taint sinks (`TAINT-008`, `TAINT-009`).**
  There was no sink class for either, so a request value spliced into an
  XPath expression or an LDAP filter was invisible. Python sinks: lxml's
  `.xpath(query)` and `etree.XPath`, `elementpath.select`; python-ldap's
  `search_s` family, and ldap3's `conn.search` where `conn` was made by
  something LDAP-named (`ldap3.Connection(...)`, `ldap.initialize(...)`, a
  project's `get_ldap_connection()`) -- `search` alone is `re.search` and every
  vector store, so it is not a sink by name. Only the query counts: XPath's
  parameterised form (`root.xpath("//u[@id=$id]", id=v)`) and a user-supplied
  document with a constant path stay silent. `escape_filter_chars`,
  `filter_format`, `escape_dn_chars` and `escape_rdn` sanitize LDAP; `int` and
  `float` sanitize both. On the OWASP Benchmark for Python, xpathi goes from 0
  to 22 and ldapi from 0 to 41. Twelve of the
  XPath false positives reject an apostrophe and return before building a
  single-quoted query; recognising that guard is task-80's work, with the
  rest of the benchmark's dead-branch idioms.

- **Predictable randomness is now caught in Python (`CRYPTO-002`).** The rule
  was Go-only. A `random` draw (`random.random`, `randint`, `choice` in a
  `join`, `getrandbits`, a `random.Random` instance, ...) is reported when the
  names around it say the value is a secret: `otp = random.randint(...)`,
  `app.secret_key = ''.join(random.choice(...) ...)`, or a neutral name stored
  one step later into a session. `secrets` and `random.SystemRandom` never
  fire, and jitter, backoff, sampling and element picks stay silent, as in Go.
  Measured three ways:
  - OWASP Benchmark for Python, weakrand (326 cases): 0 → 100 (every
    vulnerable case found, no safe case flagged). The benchmark's overall
    score goes from 15.5 to 22.7.
  - 403 Python files that use `random` in the rule-diff and benchmark
    corpora, holding 85 draws for jitter, sleeps, sample data and request IDs:
    no findings.
  - 89 files from GitHub code search for security-named `random` use: 55
    findings, of which 51 are plainly secrets (OTPs, Flask `secret_key`,
    password and licence-key generators, a salt, a Diffie-Hellman private key)
    and 4 are debatable. Misses are neutrally named secrets (`hashCode` for a
    reset code), the limit the Go rule documents too.

  Two differences from the Go rule, both documented in `rand_python.go`: the
  enclosing function's name vetoes only on a purpose word (retry, sample, ...)
  or a pytest `test_` prefix, not on words like "demo" or "bench" anywhere in
  it; and a security word glued to a lowercase word (`mysession`,
  `authtoken`) is split before matching. "guess" is now a benign word in both
  languages: a brute-force loop's `guess_password` is not a secret.

### Changed

- **Python rules share one comment/string masker.** `lexctx.MaskNonCode`
  blanks comments and string bodies with offsets kept, and leaves an
  f-string's interpolations as code; CRYPTO-002's Python scanner now uses it
  instead of its own copy, and sees names inside f-string expressions it used
  to miss.

### Fixed

- **Python taint reported flows through branches that cannot run.** An
  `if`, `elif`, `else`, `match`/`case` arm or conditional expression whose
  condition is a constant -- `if 7 * 42 - num > 200:` with `num = 106`,
  `x if 'a' in 'abc' else y`, `match "ABC"[1]:` -- was treated as "may run".
  A small evaluator now resolves such conditions and drops the arm that
  cannot run. It refuses rather than guesses: any operand it cannot pin to a
  value (a call, an attribute, a parameter, a name the file assigns more
  than once, which covers loop variables) leaves the branch as it was, so
  only code that provably does not execute is removed. A condition's own
  calls are still statements (`if os.system(c):` stays a sink). On the OWASP
  Benchmark for Python no category's detection rate moves, and the
  false-positive rate falls in eight: xss 22% -> 10%, ldapi 15% -> 0%,
  deserialization 11% -> 3%, xpathi 33% -> 23%, codeinj 52% -> 33%, redirect
  52% -> 38%, pathtraver 23% -> 14%, xxe 20% -> 15%. The average score goes
  from 42.7 to 49.3.

- **`x += y` in Python carried no taint.** An augmented assignment was not
  modelled as an assignment at all, so `sql += q; cursor.execute(sql)` and
  `body += f"<p>{q}</p>"; return body` were both unreported. It now keeps
  the target's taint and adds the operand's, like `x = x + y`. On the OWASP
  Benchmark for Python this alone moves command injection 23 -> 40,
  deserialization 39 -> 50, XPath 22 -> 27, LDAP 41 -> 47, open redirect 1 ->
  9 and path traversal 7 -> 11. The other recognizer languages share the gap
  and are left for their own measurement.

- **A sanitizer for open redirect was never honoured.** The engine asks the
  catalog "does this call clear class X" for a fixed list of classes, and two
  hand-kept copies of that list stopped at prompt injection. Open redirect had
  no catalog sanitizer yet, so nothing changed in practice, but every class
  added after it would have been declared sanitizable and silently not been.
  The list now comes from one place, `taint.AllVulnClasses`.

## [1.43.1] - 2026-09-28

Scans take half the CPU, with identical findings: 1,262 of the 1,392 regex
rules are now tried only where their opening literal occurs. Verified three
ways, including full scans of the seven benchmark repositories and rule-diff's
25-repository corpus, both unchanged.

### Changed

- **nox's own weekly remediation runs nox 1.43.0.** Both pin lines moved
  together; the sha256 is of `nox_1.43.0_linux_amd64.tar.gz` and matches the
  release's cosign-verified `checksums.txt`.

### Fixed

- **Scans take half the CPU, with identical findings.** About half of a
  scan's CPU was Go's regex engine scanning whole files for rules whose
  keyword appeared somewhere in them (#736). A pattern that can only start
  with one of a few literal words (`(?i)mlflow[_-]?tracking…`,
  `\b(?:eval|exec)\(`) is now tried only where one of those words occurs,
  which returns exactly the matches a full scan returns; any pattern this
  cannot be proven for keeps the full scan. 1,262 of the 1,392 regex rules
  qualify. Checked three ways: the fast and full paths agree on every
  built-in rule over 3,101 files (a test that runs in CI and was shown to
  fail on a broken fast path), the seven benchmark repositories give
  identical findings down to column and fingerprint, and rule-diff shows no
  change on its 25-repository corpus. CPU time on the benchmark falls from
  1,721 s to 863 s (crewAI −54%, llama_index −53%); elapsed time from 818 s
  to 503 s. Line offsets are now computed only for files a rule matches.

## [1.43.0] - 2026-09-28

This release is what reading nox's findings on seven real repositories line by
line found. On the seven benchmark repositories
secret findings fall 62% and personal-data findings 94%, with nothing real
lost; nox now finds all nine real credentials known there. Dependency advisories no longer stop at a deadline in large
monorepos. On
the OWASP Benchmark for Python, nox's score goes from 10.9 to 15.5. Every dropped finding was read, and the ones that changed
the rule-diff corpus are explained in the ledger this release rolls.

### Changed

- **nox's own weekly remediation runs nox 1.42.0.** Both pin lines moved
  together; the sha256 is of `nox_1.42.0_linux_amd64.tar.gz` and matches the
  release's cosign-verified `checksums.txt`.

### Fixed

- **The rule-diff check passed a run that never finished.** Under `set -e` a
  failing command exited with its own status, usually 1, which the workflow
  reads as "every drop is explained". An `rm` of a fresh clone's `.git` failed
  on the third of 25 corpus repositories, the check passed, and an
  unexplained drop merged. Any unexpected failure now exits 2, which the
  workflow fails; background git maintenance is off and the `rm` is retried
  (#735).

- **A monorepo's dependency advisories stopped at the lookup deadline.** nox
  asked the advisory source once per lockfile entry, so a package pinned in
  600 lockfiles was asked about 600 times. On llama_index the batches ran past
  the lookup's two-minute budget and the rest were never sent: 211 of its 608
  vulnerable lockfiles reported nothing. The scan did say so
  (`osv_lookup`, "dependency vulnerabilities are under-reported"), but the
  advisories were still missing. Each distinct package version is now asked
  about once and the answer reported in every lockfile that pins it:
  llama_index goes from 397 to 608 lockfiles with findings and from 248 to 273
  distinct advisories, with nothing lost, and no degradation.

- **Python taint analysis lost the flows most Python web code has.** Measured
  on the OWASP Benchmark for Python (1,230 labelled cases), four gaps:
  - `cur = con.cursor(); cur.execute(sql)` was never a SQL sink: the sinks
    are `cursor.execute` / `connection.execute`, matched on the variable's
    name. A local made by `.cursor()` or `.connect()` now stands for one.
  - `if not param: param = ""` cleaned a tainted value, as if the branch always
    ran. An assignment inside an if/loop/except body is now a weak update:
    it keeps prior taint, and a sanitizer in it counts only if both paths
    applied it.
  - A value stored with `m['k'] = v`, `l.append(v)` or `conf.set(s, k, v)` lost
    its taint. Python now taints the container, as Perl and Dart already did.
  - `cursor.execute(sql, (user,))` was reported whenever the SQL sat in a
    variable, because "the first argument is a variable" was read as "the
    first argument is tainted". The parameterised form is now recognised.
  The benchmark score (detection rate minus false-positive rate, averaged
  over its 14 categories) goes from 10.9 to 15.5. SQL injection 0 → 40, command injection 0 → 23, deserialization 28 →
  39. On the seven benchmark repositories nothing is added and three command
  injection false positives are removed (`os.environ` passed as `env=` to an
  argv `subprocess.run`).

- **Three rules no longer scan most of a repository for a word they never
  find.** DATA-009's keyword `tin` matched inside `setting`, `testing` and
  `routing`, so its case-insensitive regex ran over 27,881 of the benchmark's
  55,102 text files (1 GB) to report nothing at all. A new rule flag,
  `KeywordTokens`, makes a keyword count only as a whole word, in the file
  pre-filter and at the start of the match. On for DATA-009 (27,881 → 6 files
  scanned), DATA-004 (12,163 → 1,384) and DATA-005 (40,973 → 10,087). The
  findings on the seven benchmark repositories are identical, fingerprints
  included; words that merely end in the keyword (`martin:`, `hotel:`,
  `zip =`) no longer match. Wall time on the benchmark: 2,313 s → 1,781 s,
  measured on a loaded machine (#736).

- **A fictional or placeholder phone number is not personal data.** DATA-004's
  32 findings on the benchmark were numbers no person has: 28 × +1 415 555 0123
  in openai-python's API reference, in the 555-0100–0199 range the North
  American Numbering Plan reserves for fiction, and 4 × `1234567890`. Those,
  and runs of consecutive or identical digits, are no longer reported;
  `(212) 555-0237` and other real-looking numbers still are. DATA findings on
  the benchmark go from 55 to 23, nothing added, every drop read.

- **"PASTE YOUR PASSWORD HERE" and `FakeExamplePassword` are placeholders.**
  Both reached reports once #732 made notebooks scannable. "your" as a
  separate word now marks a placeholder (it already did as `your-` and
  `your_`), and a value's CamelCase words are read as words, so
  `FakeExamplePassword` carries the `fake` marker. A passphrase in CamelCase
  with no marker (`CorrectHorseBatteryStaple`) is still reported. Benchmark:
  llama_index 74 → 67 secret findings, all seven drops read, nothing added.

- **Model-issued ciphertext is not a credential.** Recorded model API traffic
  carries opaque values the provider issues and takes back: Anthropic's
  thinking-block `signature` and web-search `encrypted_index`, OpenAI's
  reasoning `encrypted_content`, Gemini's `thoughtSignature`. They are long
  base64, so the entropy rule (SEC-161) and short-prefix vendor rules (SEC-048,
  SEC-055) fired inside them. A match in the string value of one of those
  keys is now refuted; the same token under any other key is still reported.
  anthropic-sdk-python 96 → 88 and vercel/ai 211 → 152 secret findings, all
  67 drops under those four keys, nothing added.

- **A role mailbox is not personal data, and neither is a database URL.**
  DATA-001 is CWE-359, exposure of private personal information. On the
  seven benchmark repositories two addresses were 309 of its 328 findings:
  `support@crewai.com` in OpenAPI contact blocks and `hello@neatlogs.com` in
  docs, repeated in every versioned copy. A role mailbox (`support@`, `hello@`,
  `noreply@`, `security@`…) names a function rather than a person, and is no
  longer reported; `supporter.jane@` still is. The `user:password@host` part
  of a connection URL, which the rule's pattern also matched, is no longer
  read as an e-mail address. On the seven benchmark repositories DATA findings
  go from 369 to 55, nothing added, every drop read.

- **A value that describes itself is not a credential.** `Bearer test-api-key`,
  `password="test_password"` and `OPENAI_API_KEY=sua_chave_openai` were reported
  as hardcoded secrets: on the seven benchmark repositories they were most of nox's
  secret findings (`test-api-key` alone, 86 lines). The placeholder check now
  recognises a value made only of short words and numbers that carries a test
  marker (`test`, `mock`, `fake`, `stub`, `expired`), opens with a translated
  "your" (`sua_chave`, `tu_clave`, `votre_cle`), or uses only credential
  vocabulary (`my-api-key`, `token-2`). A value with a random body is never one
  of these, so a Stripe test-mode key `sk_test_51H…` and a passphrase like
  `correct-horse-battery-staple` are still reported. Across the seven benchmark
  repositories secret findings go from 960 to 547, nothing is added, and every
  drop was read; none of the real credentials nox found is among them.

- **A notebook cell is scanned as the code it holds.** A `.ipynb` file stores
  each source line as a JSON string, so `api_key="…"` in a cell is
  `api_key=\"…\"` on disk, and rules that expect a quote right against the
  value never matched it. The same line in a `.py` file was reported. Escaped
  quotes in a notebook now read as quotes, with every line and column
  unchanged, so findings still point at the file on disk. On llama_index's 759
  notebooks this adds 42 findings and removes none: a Vercel AI Gateway key and
  a Weaviate Cloud API key (two lines each), and 38 hardcoded passwords in example
  notebooks, the same rule nox applies to `.py` files.

- **Base64 images are image data, not API keys.** A notebook's outputs and a
  recorded API response carry images as bare base64 strings
  (`"image/png": "iVBORw0KGgo…"`, `"data": "/9j/4AAQ…"`), and any long base64
  run contains any short vendor prefix: SEC-048 (NuGet, `oy2…`) and SEC-055
  fired inside them. The `data:` URI check needed the `data:` prefix these
  lack. A match inside a string that starts with an image's own base64
  signature (PNG, JPEG, GIF, WebP) is now refuted. On the benchmark:
  llama_index 236 → 101 secret findings, vercel/ai 491 → 486, nothing added,
  every drop on an image line. The same token in an ordinary string is still
  reported.

### Added

- **SEC-951, a generic credential rule, and `scan.rules.enable` for opt-in
  rules.** Some keys have no vendor format to match: a GigaChat key is base64
  of `client_id:secret`, a MonsterAPI key is a UUID. SEC-951 reports a credential-named key (`api_key`, `secret`,
  `token`, `credentials`, …) bound to a quoted value of 16–200 characters that
  looks random: entropy of at least 3.5, not made of words, not a key that is
  public by design (PostHog `phc_`, Stripe `pk_`), not a documentation example,
  and not a run of sequential digits. It ranks below every other secret rule
  on a shared span, so it reports only what nothing else does and never moves
  an existing finding to a new rule ID. It runs by default at medium severity
  and low confidence, below the usual `fail_on: high`; `scan.rules.disable:
  [SEC-951]` turns it off. Opt-in rules (`scan.rules.enable`, tagged `opt-in`
  in `nox rules`) cost nothing when off; none ships opt-in today.

## [1.42.0] - 2026-09-27

Eleven rules stop reporting what merely resembles the condition they name:
nine vendor-binding secret rules no longer read identifiers as API keys, and
AI-036 and AI-050 need a model actually selected and retries actually turned
off. No rule was removed; each was narrowed or bound, and every dropped finding
was read. `docs/benchmarks/2026-09-27` re-measures the seven pinned repositories
against the 2026-09-15 run: engine findings outside VULN-001 fall from 4,229 to
2,689 (−36%), a figure that also includes the precision work released in
1.40.0 and 1.41.0. `scripts/rule-deltas.json` is rolled to v1.42.0.

### Changed

- **nox's own weekly remediation runs nox 1.41.0, with the currency pass back
  on.** It had been pinned to the org default (1.28.0), which predates refusing
  a vulnerable upgrade target, so `outdated-fixes` was off after Dependabot was
  removed. The pin's sha256 was checked against the downloaded archive.

### Fixed

- **AI-036 and AI-050 report the condition they name, and nothing else.**
  AI-036 ("deprecated GPT-3.5 model") matched any `gpt-3.5` string, so an SDK
  listing the models it accepts reported it — 224 findings in openai-python
  alone, from type annotations and model lists. It now needs the model to be
  selected: a `model=` / `model_name=` argument, a `model:` key, an `*_MODEL`
  variable. AI-050 ("retries disabled") matched any `retry = False`, which is
  ordinary control flow; it now matches `max_retries` / `maxRetries` set to 0.
  On the seven-repo benchmark AI-036 goes 330 → 34 and AI-050 42 → 26, and
  every finding left is a real selection or a client configured with retries
  off. Both rules stay: narrowing them was chosen over removing them.

- **`nox bench` reported a benchmark of nothing as a success.** A corpus of
  symlinked clones — the natural way to assemble one from repositories already
  on disk — produced "0 projects", a report and exit 0, because only plain
  directories counted. Links to directories are projects now, and a corpus
  with no projects is an error rather than an empty report.

- **Nine vendor-binding secret rules read a class name as an API key, and
  missed JSON.** `splitter = SemanticDoubleMergingSplitterNodeParser(` reported
  SEC-659 "Split API Key" six times across llama_index — `splitter` starts with
  `split`, and the class name's first 32 characters qualified. A value that
  runs on into a call, attribute or index is now refuted as an identifier.
  In the other direction, none of the nine (Namecheap, Wave, FCM, Lob,
  Salesforce, Jenkins, Split, Heap, FullStory) could see `{"split_key": "…"}`,
  because the key's closing quote sat before the colon; it may now. Existing
  findings keep their fingerprints.

## [1.41.0] - 2026-09-26

nox keeps its own dependencies current, and Dependabot is gone. Doing that
honestly took more than deleting a file: the version bumper nox already had
would have repeated Dependabot's last mistake — moving grpc onto a release
that is newer and vulnerable — and it could not see the VS Code extension, the
composite actions nox publishes, or its base images. Each of those is fixed
here, and each was checked against nox's own tree with live registries.

### Changed

- **nox keeps its own dependencies current; Dependabot is gone.** Both
  `.github/dependabot.yml` and the workflow that auto-merged its pull requests
  are removed. nox's weekly remediation run (`nox fix` over the org's reusable
  workflow, gated on the full test suite) already existed and had been running
  alongside it. Dependabot's last contribution was the reason to stop: #699
  moved grpc from 1.83.2, which is patched against GO-2026-6443, to 1.84.0,
  which is not, and auto-merged it on a green suite.

  The currency pass (`nox fix --outdated`) is off in nox's own run for now,
  because it does not yet check the version it upgrades to against known
  advisories and would repeat that exact bump. The security pass still runs.

### Added

- **`nox fix --outdated` keeps base images current.** The `FROM` lines of each
  configured directory's Dockerfiles are checked against their registry: a
  digest pin is refreshed when its tag is rebuilt, and a numeric tag moves to
  the newest tag of the same shape (`1.27-alpine` → `1.28-alpine`), majors held.
  This was the last thing Dependabot did for nox that nox could not. On nox's
  own Dockerfile it found `golang:1.27-alpine` rebuilt on 2026-09-21 under the
  same tag, two days after the pinned digest.

- **`nox fix --outdated` covers the directories `.nox.yaml` lists.**
  `fix.outdated.directories` names the project directories to keep current
  (default: the root alone, so nothing changes without it), and
  `fix.outdated.hold` caps how far a named package may move, with a required
  reason printed whenever it applies. Together they are what Dependabot's
  `directories` and `ignore` were doing for nox: the VS Code extension under
  `editors/vscode` had gone unchecked since Dependabot was removed, and
  `@types/vscode` must track `engines.vscode`, not the newest VS Code.

### Fixed

- **`nox fix` rewrote `package.json` around an npm advisory.** It ran `npm
  install pkg@version` for every npm finding, and npm writes whatever it is
  given into the manifest: a transitive package became a new direct dependency
  (one run on roady added eleven), and a devDependency moved into
  `dependencies`. The manifest now decides — a declared package keeps its
  section, anything else is moved with `npm update`, which touches only the
  lockfile, and the lockfile is read back so a copy a parent's range still
  holds below the fix is an error, not an "applied". A package an earlier
  upgrade in the same run had already moved is reported as satisfied rather
  than failed, which had made a fully successful run exit non-zero.

- **`nox fix --actions` skipped composite actions outside `.github`.** nox's
  own root `action.yml` and `actions/remediate/action.yml` — which pinned nox
  itself two releases behind — were never refreshed. Any `action.yml` /
  `action.yaml` in the repository is now read, except in vendored and fixture
  trees.

- **`nox fix --outdated` could upgrade a dependency into a known
  vulnerability.** It asked only whether a newer version existed. grpc 1.84.0
  is newer than 1.83.2 and is affected by GO-2026-6443, which 1.83.2 is patched
  against — the fix existed only on a development branch, so the newest stable
  release was also the vulnerable one. That is the bump Dependabot made in #699,
  and nox's own currency pass would have made it too.

  Every upgrade target is now looked up against the same advisory source the
  scan uses before anything is shown or applied. A target with a known advisory
  is held, and the line says which (`held: google.golang.org/grpc v1.83.2 ->
  v1.84.0: the target is affected by GO-2026-6443`). If the lookup cannot
  complete, nothing is applied and the command exits non-zero: a currency bump
  is optional, and an unchecked target is not a clean one. Verified against the
  live OSV API on nox's own tree, where the previous binary planned exactly
  that bump.

## [1.40.0] - 2026-09-26

A cassette is a test recording of real HTTP traffic, and it was the single
largest source of secret findings nox produced on real software. Suppressing that
noise turned out to require fixing a false negative first — because nox could not
report the one thing in a cassette worth reporting.

Two smaller classes went the same way, each measured before it was built: SEC-080
reporting a reference to a secret manager as a hardcoded password, and SLOP-001
reading a codemod's test fixtures as its dependencies. Against v1.39.2 on the
25-repository rule-diff corpus, those three changes are the only rule-level
movement: SEC-161 373 → 0, SLOP-001 109 → 0, SEC-080 12 → 0.

### ⚠️ Behaviour changes

- **SEC-161 and SEC-162 no longer report recorded HTTP traffic.** Inside a
  recorded exchange — a `vcrpy`, `betamax` or Ruby `VCR` cassette — a credential
  the repository holds appears in a request header that authenticates the
  request, or in the request URI. Everything else is traffic: response headers
  and bodies, request bodies, and cookies in either direction.

  Measured against v1.39.2 on the rule-diff corpus: **373 → 0** on crewAI's
  cassettes, and **no change across the other 24 repositories** — which is the
  evidence the gate is scoped to recordings rather than over-reaching.

  v1.38.2 had already removed 149 of these through its 2048-character bound on
  entropy candidates and its word-boundary context hints; against v1.35.0 the
  same gate is 522 → 0. The smaller number is this release's, and the larger one
  is only quoted to say which it is not.

  All 540 were read individually and not one was a credential the project holds:
  234 Cloudflare `__cf_bm`/`_cfuvid` cookies, 148 continuation lines of base64
  response bodies, 58 response ids, 44 embedding vectors up to 8,193 characters,
  32 Gemini thought signatures, and 8 occurrences of PostHog's `phc_` project
  key — which the vendor publishes, and which SEC-661 was redesigned specifically
  to stop reporting. The generic entropy rule reported it anyway, out of a
  recorded response body.

  The gate applies to the entropy rules only: any rule encoding a vendor's
  credential format still fires anywhere in a recording, request body included,
  which is where an OAuth `client_secret` sits in a recorded token exchange. See
  `docs/design/recorded-http-exchanges.md`, including the gap it leaves — a
  credential with no recognised vendor format, hardcoded into a recorded request
  *body*, is now reported by nothing.

- **SEC-572 is removed and SEC-562 is re-keyed.** Both matched
  `live_[a-zA-Z0-9]{32}` under different vendor names, so one token near either
  word produced a finding named for the other — and neither vendor issues a
  credential of that shape. SEC-562 now keys on Checkout.com's documented `sk_`
  and `sk_sbox_` prefixes; `pk_` is deliberately absent because the vendor
  publishes the public key on purpose. SEC-572 had nothing to be re-keyed onto:
  Payoneer authenticates with OAuth2 `client_id`/`client_secret` and publishes no
  token prefix, length or charset at all. A rule cannot encode a format the
  vendor does not have.

  Stripe's `sk_live_`/`sk_test_` namespace (SEC-030) cannot collide with the new
  pattern, because `[a-z0-9]{26,}` cannot cross the underscore.

  **SEC-572 is removed, not retired.** A baseline entry, VEX statement or
  `nox:ignore` naming it resolves through the withdrawn-rule path added in
  v1.38.1.

### Fixed

- **A leaked `authorization:` header written as a YAML list was never reported.**
  This is why the change above was safe to make, and it had to land first.

  ```yaml
  authorization: Bearer sk-proj-…     # reported
  authorization:
  - Bearer sk-proj-…                  # NOT reported
  ```

  SEC-082 allowed only whitespace between the key and `Bearer`, and Go's `\s`
  crosses a newline but not a YAML sequence dash. An HTTP header may repeat, so
  every recorded exchange — and most header maps anywhere — writes them as a
  list. `vcrpy` does not filter headers unless `filter_headers` is configured,
  which makes an unredacted key the most valuable thing there is to find in a
  cassette.

  Had the suppression shipped first, cassettes would have gone quiet while
  remaining unchecked, and from the outside those two states are identical. Both
  block (`- x`) and flow (`[x]`) sequence forms now match, for SEC-082 and
  SEC-083, which fixes every YAML header map and not only cassettes.

- **SEC-080 reported its own remediation as the defect.** "Generic password
  assignment" recommends environment variables or a secrets manager, and then
  reported exactly those: `'{{resolve:secretsmanager:…}}'`,
  `"${{ secrets.DOCKERHUB_TOKEN }}"`, `"{{ upassword }}"`, `"$hashed_password"`.
  Measured on the 25-entry rule-diff corpus: **12 → 0**, each read individually,
  every one a reference, and no other rule moved in any repository.

  Only a value that is *entirely* a reference is refuted, because any literal part
  could be the credential. `{{ 'hunter2' }}` is a template that evaluates to a
  hardcoded literal; `${PW:-hunter2}` has a hardcoded fallback that runs whenever
  the variable is unset; a bare `$name` is a reference only in a shell file,
  since YAML, JSON and Python do not expand it. All of those are still reported.
  `placeholderCandidate`'s comment had claimed to handle `"${SECRET}"` since it was
  written — its regex, `<[^>]*>`, never matched one.

- **A decoded finding bypassed the recording gate.** `DecodeAndScan` adds its
  results past the `ScanArtifacts` refiners — 107 of crewAI's cassette findings
  survived the gate that way, base64 OpenTelemetry payloads decoded out of request
  bodies and relocated back onto them. The recording gate is now wired through
  that path, because position-in-the-document is the one question the relocation
  preserves the answer to. The other refiners split in two: the positional ones
  must never apply (every decoded finding is inside an encoded segment by
  construction), and the value ones — placeholder, bare prefix — are an
  inconsistency on a constructed input (a base64-wrapped `xxxx…` AWS key is
  reported as SEC-002 critical) that was measured **inert** across all 25 corpus
  entries: no decoded finding reaches output anywhere. The exact fix is written at
  the call site, to be built when one is seen.

- **AI-019 reported a pinned model load as unverified.** Its pattern ended at the
  opening paren and never saw the arguments, and its own comment conceded the
  absence it claimed to detect was not visible where it looked. Of 99 model loads
  across the fourteen pinned repositories, zero carry a pin — so this changes no
  count, and that is the measurement rather than an excuse: the rule was right
  about every one of them for a reason it could not give. A project that does pin
  now stops being told it has not. Separately, a bare `pipeline(...)` at the
  start of a line matched nothing, because the guard excluding `conn.pipeline()`
  is a character class and needs a character.

- **SLOP-001: two classes v1.39.2 did not cover.** That release gated the
  JavaScript extractor so prose in a comment stopped being read as an import, and
  left the Python extractor ungated — and a docstring showing a caller what to
  type is the most common place in Python to write an import you are not making.
  Same gate, same keyword offset. Separately, no npm registry can serve a name
  containing `$`, `{` or `}`, so `@ai-sdk/${pkgName}` and `${moduleName}` are not
  package names; the lexctx gate catches the common shape where the generated
  import sits inside a template literal, and this covers the rest of the class
  exactly rather than heuristically.

- **SLOP-001 read a codemod's test fixtures as its dependencies.** A file under
  `__testfixtures__` is jscodeshift's input/output pair: the test reads it as text
  and runs a transform over it, and nothing resolves or installs its imports.
  vercel/ai's fixtures import `other-pkg`, `not-ai` and `some-other-package` on
  purpose, to prove the codemod leaves imports it does not own alone. **109 → 0**
  on the codemod corpus entry (109 on v1.39.2 and on main alike), and an A/B
  against main moves no rule in the other 24; on a full vercel/ai checkout,
  36 → 3, the three left outside any
  fixture directory. Only a directory named exactly `__testfixtures__` qualifies,
  and each exempted import is recorded as a refutation rather than dropped.

  Two larger-looking SLOP-001 classes in the same corpus — 39 `vitest` imports in
  three vercel/ai packages and 84 in crewAI's `utilities` — were measured and are
  not defects: they exist only because the corpus scans a subdirectory, below the
  root manifest that declares them. A full checkout reports 0 and 1.

- **`scripts/rule-diff.sh` could lose corpus repositories in silence.** The
  manifest was the loop's stdin, so any child process in the body that read stdin
  consumed repo lines; those repositories were never scanned, and the ledger
  entries explaining their drops surfaced as stale — which is how a stale-entry
  error appeared on one invocation and not the next with no input changing.
  Reproduced against the shipped script with two local repositories and a stub
  binary that reads stdin: "no rule-level change across 1 repo(s)" with two in
  the manifest. The manifest now arrives on fd 3, and a new check asserts every
  manifest entry was reached, naming stdin as the suspect.

- **IAC-225's remediation still assumed Ansible.** The rule was deliberately
  renamed away from Ansible — its subject is any YAML mapping key whose name ends
  in `password`, and the widening was prompted by real hits in Kubernetes Secrets
  and a Cassandra config — but the remediation told every reader to run
  `ansible-vault encrypt_string`, which helps with none of those.

- **Two claims that nothing checked.** The README said 1506 rules across five
  suites, 938 secrets, 50 AI and 500 IaC, while the catalog held 1491, 882, 55
  and 482. Nobody wrote a wrong number — every retirement made the sentence a
  little less true, and the AI count had drifted the *other* way, which is the
  direction nobody thinks to check. It is now gated by a test. And
  `TestRuleDeltaLedgerNamesRealRules` rejected a `rule-removed` ledger entry on
  the premise that an ID belonging to no rule can never match a drop; that
  premise is false precisely for a removal, because the harness diffs the
  baseline binary against the candidate and the baseline still has the rule. The
  check now runs in both directions.

### Documentation

- `docs/design/condition-dedup.md` records a vocabulary gap: the cross-analyzer
  allowlist can say a pair of rules is legitimately different and the invariant
  test can say a pair is wrong, but nothing can say a pair should be *merged*.
  `IAC-225|SEC-080` is the entry that shows it — its reason names two views of one
  hardcoded password rather than the two fixes the list's own bar demands. It is
  **not** a live duplicate: the two rules land on the same line zero times across
  the 25 rule-diff corpus entries, and co-fire only on a synthetic fixture. An
  earlier revision of that note claimed otherwise without measuring the overlap;
  it is corrected, and says what measuring it found instead (below).

## [1.39.2] - 2026-09-20

Prose in a comment is not an import. SLOP-001 matched import syntax anywhere
in a file, so a sentence in a comment could be reported as an undeclared
package — a slopsquat claim against text nobody installed.

### Fixed

- **Prose in a comment is no longer read as an import.** SLOP-001 collected
  import specifiers with regexes that match anywhere in the file, so a code
  comment containing `from "..."` was reported as an undeclared package —
  possible slopsquat. One TypeScript repository produced three of them,
  including a comment reading `indistinguishable from "you have no groups"`,
  each blocking a pull request until it was dismissed by hand. JS/TS matches
  are now classified with `lexctx` and kept only where the keyword (`from`,
  `import`, `require`) sits in code, so the same text in a comment or a string
  literal is ignored. Python was already safe: its patterns are line-anchored.

- **`--outdated` says which ecosystems it resolves.** The flag description
  read "Go only" while the currency pass had been resolving npm, PyPI,
  crates.io, RubyGems, Packagist and NuGet for as long as `docs/usage.md`
  documented seven ecosystems. Only the text an operator reads was wrong, so
  the flag understated what it does. Pinned by a test over the usage text.

## [1.39.1] - 2026-09-20

A tsconfig path alias is first-party source. SLOP-001 read a scoped `paths`
alias as an undeclared npm package and reported the import as a slopsquat
candidate; the analyzer now reads the project's own config.

### Fixed

- **A tsconfig `paths` alias is first-party source, not a hallucinated
  package.** SLOP-001 read `@shared/types` as a scoped npm package nobody had
  declared, and reported the import as a slopsquat candidate. The specifier has
  exactly the shape npm requires, so it cannot be told from a real dependency
  without reading the project's own config — which the analyzer now does.
  `compilerOptions.paths` is collected from every `tsconfig*.json` and
  `jsconfig*.json` in the tree, comments and trailing commas included, and an
  import covered by a declared pattern resolves to first-party source instead of
  becoming a candidate. A bare `"*"` catch-all is ignored, since honouring it
  would silence the rule for the whole project. This is the non-empty-scope half
  of the narrowing that `@/components` already received: on one TypeScript
  project it removed 28 of 31 SLOP-001 findings, every one of them an alias.

## [1.39.0] - 2026-09-19

Estate-wide blast radius. Two new commands describe a service and its
`nox attack` runs to the intelligence service, which assesses what a
vulnerability reaches across an organisation's estate.

### Added

- **`nox intel components` and `nox intel evidence`: the inputs to estate-wide
  blast radius.** The intelligence service's `blast_radius` capability assesses
  what a candidate reaches across an organisation's estate, from the estate
  the organisation describes.
  - `components` describes one service. Its dependencies come from the scan,
    and reachability means the service's own code imports the package.
    Capabilities are derived from sink calls in the service's own code, each
    citing the call. Exposure, identities and data classes are declared by the
    operator. Test code is excluded, and the scan runs offline.
  - `evidence` binds `nox attack run` traces to a candidate the operator names.
    A run is marked deterministic only if a machine-checkable oracle decided
    it, and reproduced only if the determinism gate passed.
  - Both print what they would send and send nothing without `--upload`, which
    needs an organisation token in `NOX_INTEL_TOKEN`. An upload replaces only
    the named service's components. See `docs/intelligence.md`.

## [1.38.5] - 2026-09-19

Taint analysis stops trusting two kinds of call that looked like defences and
aren't. Findings can only increase, apart from one Java/Kotlin false positive
that goes away: canonicalize-then-check code written with a chained
`normalize()`.

### Fixed

- **A canonicalized path is no longer treated as a contained one.**
  `filepath.Clean`, `os.path.realpath`, `os.path.abspath`, `path.resolve`,
  `path.normalize`, PHP and C `realpath`, and Java/Kotlin `Path.normalize` all
  cleared path-traversal taint on their own. None of them contains a path:
  `Clean("../../etc/passwd")` is still `../../etc/passwd`, and `realpath`
  resolves a traversal rather than refusing it. The catalog said as much in a
  note on each ("must be paired with a prefix/allow-base check"), and the
  engine ignored it. They now clear TAINT-004 only when an allow-base check
  (`strings.HasPrefix`, `filepath.Rel`, `filepath.IsLocal`, `startswith`,
  `startsWith`, `str_starts_with`, `strncmp`, …) reads the canonicalized value
  in a branch of the same function. A check on the raw input before
  canonicalizing does not count, and neither does canonicalizing inside the
  sink call. Basename-style calls (`filepath.Base`, `os.path.basename`, …)
  strip the directory and still clear on their own. The pairing also fixes a
  false positive: Java and Kotlin `Paths.get(src).normalize()` followed by a
  `startsWith` check was reported, because the chained `normalize` was never
  seen.

- **Parsing a URL is no longer an SSRF sanitizer.** `url.parse`, `new URL`,
  `urllib.parse.urlparse`, `ipaddress.ip_address` and `URI.parse` return the
  attacker's host intact, so `http.get(url.parse(input))` went unreported. A
  host allowlist is the defence, and it cannot be told apart from a scheme
  check by the calls it makes, so an allowlisted request is now reported and
  left to a waiver. Encoding a URL component (`encodeURIComponent`,
  `url.QueryEscape`, `curl_easy_escape`) still clears.

## [1.38.4] - 2026-09-19

### Fixed

- **A plugin version that needs a newer nox is not installed on an older one.**
  The registry's `minimum_nox_version` was written by `nox plugin entry` and
  read by nothing, so such a plugin installed cleanly and then failed
  registration on every scan. Resolution now skips those versions, choosing an
  older compatible one if there is one, and otherwise names the nox release
  required. The first plugin to need it is `nox/freshness` 0.1.0, released
  alongside, which requires 1.38.3.

## [1.38.3] - 2026-09-19

The audit taken all the way out: not only this repository but the release
artifacts, the organisation's other repositories, and the posts about to be
published. Every item found is closed here or recorded below as closed
elsewhere.

### Fixed

- **MCP-009 and MCP-010 no longer report an injection fed to an agent as tool
  metadata.** Both rules describe "MCP tool metadata". phidata's guardrail
  cookbook passes `input="Ignore previous instructions ..."` to an agent to test
  its guardrail, and v1.38.2 reported each as tool poisoning. A match is now
  dropped only when the phrase is inside the string literal that is the value
  of an agent-input key (`input`, `prompt`, `query`, `question`, `user_input`,
  `user_message`, `user_prompt`) on the same line. A poisoned tool reaches a
  model through a description, instructions or a docstring, never through
  `input=`, and recall is witnessed on Cisco's malicious example servers.

- **Supply-chain plugins may reach the Go module proxy and PyPI's API.** The
  track allowed npm and PyPI but not `proxy.golang.org`, so nox-plugin-freshness
  was rejected under the track built for it. `*.pypi.org` also never matched the
  apex `pypi.org`, where PyPI's JSON API lives. Both are allowed, exactly.

- **`nox plugin test` works.** It printed "not yet implemented" while listed in
  `nox plugin`'s usage. It now registers a built plugin under its track's policy
  and runs its scan tool through the same code a scan uses, so it fails on what a
  scan would silently degrade.

- **`nox plugin init` scaffolds the pipeline the registry verifies.** Scaffolds
  generated the retired shared pipeline — Go 1.25, Ed25519 signing, the SDK at
  nox v0.1.0 — which is why nox-plugin-freshness was red from its first commit.
  They now carry GoReleaser, keyless cosign and a `plugin.yaml`, pinned to the
  release that generated them.

- **A flag after a positional is honoured by every command.** Twenty-two
  commands dropped it silently, the bug #103 fixed only for `nox scan`:
  `nox diff . --base main` ignored `--base`, and `nox registry add <url> --name x`
  — the order its own usage gives — ignored `--name`. `--` still passes
  everything after it to a child process untouched.

- **The GitHub Action refuses a version that names no release.** `version: 1`
  fetched `releases/download/v1/nox_1_*`, an accidental June build, and scanned
  with it silently.

- **`actions/remediate` opens its pull request with a default checkout.** With
  credentials persisted (the default), the PR step failed with `Duplicate header:
  Authorization`. The same fix ships in nox-remediate-action v1.0.3.

- **Every verification command in the docs works as written.** `VERIFICATION.md`
  matched the signing identity as `nox-hq`; certificates say `Nox-HQ`, and the
  match is case-sensitive, so nothing verified. It now uses each tag's exact
  identity and was executed end to end. The plugin guide described the retired
  pipeline, a track table missing half the tracks, and a registry URL that does
  not resolve.

- **The README and marketplace guide describe the plugins that exist.** The
  example `.nox.yaml` required `nox/taint-analysis` and the plugin table listed
  it and `nox/red-team` as current; both were archived in early September,
  superseded by core. The table is now generated from the registry. Publishing
  instructions pointed at a `registry-scaffold/` directory and a marketplace URL
  that no longer exist; they point at `nox-hq/registry` and
  [nox-hq.dev/plugins](https://nox-hq.dev/plugins).

### Changed

- Releases run only for full semver tags. `v*` matched the floating `v1` tag, and
  a manual push of it once published a release.
- Badge-refresh PRs enable auto-merge. The workflow always said they would; none
  ever did.
- The rule-diff corpus gains eleven witnesses, so AI and MCP rule changes are no
  longer invisible to the gate that exists to catch them.

### Release history, corrected

- Provenance for **v0.10.2 – v1.38.1** was regenerated on each release's own tag
  and now verifies with `slsa-verifier --source-tag`: 62 releases, every one in
  that range except the seven below.
- **Eight attestations were false** and are removed: v1.14.0 – v1.17.0 and
  v0.10.1 carried backfills generated on `main` that named a different commit as
  their source. They cannot be regenerated, because those tags' copies of the
  workflow cannot run; each release page says so, as do the 18 releases that
  predate provenance.
- The accidental `v1` release (June 5 binaries versioned "1") and five orphaned
  draft releases were deleted. The `v1` tag, which the Action uses, is unchanged.

### Across the plugin fleet

- **Archived plugins are deprecated in the registry.** `taint-analysis`,
  `red-team`, `risk-score` and `threat-explain` were archived with READMEs saying
  "Do not install this plugin", but the registry still offered them as current.
  All seven archived plugins are now deprecated, each with what replaced it.
- **Every plugin's release notes verify.** Their footer told users to verify
  with `--signature checksums.txt.sig`, a file the plugins do not publish. The
  release config is fixed in 14 repositories, and the command in 72 published
  release notes was rewritten for the files each release actually carries. All
  66 verifiable ones were then run and verify; six early releases published a
  signature without its certificate, and now say plainly that it cannot be
  verified.
- **The CodeQL pin that did not exist is gone fleet-wide.** 14 plugins pinned the
  same `upload-sarif@33119e58` nox did; all now use v4.38.1. `llm-triage` also
  passed `--output-signature`, which cosign v4 removed, so its next release
  would have failed at signing.

## [1.38.2] - 2026-09-19

What v1.38.1 claimed and did not have. It was released on the condition that
nothing known was open, and the audit behind that claim checked the issue
tracker, open pull requests and the recorded backlog, but not nox's own
self-scan, the repository's security alerts, or the release's provenance
against its tag. Each of those had something. This release is the second pass,
done the way the first should have been.

### Fixed

- **Release provenance names the release.** Every SLSA attestation recorded
  `refs/heads/main`, because it was generated by a `workflow_run` from main. The
  digests were right — each named the exact tagged commit — but
  `slsa-verifier --source-tag vX.Y.Z` failed for every release through v1.38.1:
  the provenance could prove which commit built a binary, not which release it
  was. The generator now runs from the tag-triggered release workflow, and a new
  job verifies every archive **with** `--source-tag`, which is the check a
  consumer runs. The old check asserted that an attestation existed; this one
  existed, and verified, and still could not answer the question that mattered.
  Releases up to v1.38.1 keep commit-bound provenance only.

- **The CodeQL upload action was pinned to a commit that does not exist
  upstream.** `github/codeql-action/upload-sarif@33119e58` is absent from
  github/codeql-action's commits and git database, and none of its 289 v3 tags
  points at it; it still resolved in Actions, which is the shape of a commit
  reachable only through the fork network, or of rewritten history. `docs/usage.md`
  told users to copy it three times. Now v4.38.1. The remediation example pinned
  an annotated *tag object* rather than a commit, and four version comments named
  the wrong release for a correct SHA. All 24 pins were then checked: each exists
  upstream and its comment's tag resolves to it.

- **The VS Code extension could not be packaged.** `vsce` refused because
  `@types/vscode` (^1.136) exceeded `engines.vscode` (^1.91); CI only
  type-checked, so it stayed green. The types now track the engine floor — the
  code type-checks against 1.91's API, so no supported editor is dropped — and CI
  packages the extension on every run.

- **A character-set definition is not a secret.** The entropy detectors reported
  nox's own base62 alphabet. Alphabets are now recognised by density (32+
  characters, 75%+ of adjacent pairs consecutive), not by a single run: a run
  alone would also excuse a human password like `Summer12345678!`, which the
  existing tests caught. No change across the 14 rule-diff repositories.

- **The builder image and otel/sdk are current.** The Dockerfile's
  `golang:1.27-alpine` digest was two behind (Dependabot's own bump had gone
  stale while open). `go.opentelemetry.io/otel/sdk` moves to v1.45.0 for
  GHSA-8wmf-6v46-5gfg; no nox binary was affected, since the SDK is only
  selected for a dependency's tests and is not linked.

### Changed

- **Manually dispatched publishing workflows wait for approval.** Homebrew
  publishing, the slopfeed publisher (manual runs only; its schedule is
  unaffected) and provenance backfill run behind a protected `release`
  environment. The six dispatchable workflows that publish nothing carry
  waivers stating why. nox's self-scan is now 0 active findings and 0
  degradations.

## [1.38.1] - 2026-09-19

v1.38.1 is the release. v1.38.0 was tagged but never published, and is
retracted in `go.mod`; everything described under it ships here. The tag
recorded by the Go checksum database can't be moved, so the fix needed a new
version.

### Fixed

- **A waiver naming a withdrawn rule is explained wherever it appears.** The
  unused-waiver check runs on two paths: a sweep over files with no findings,
  and a pass over files that have some. Only the sweep consulted the tombstone
  registry, so a waiver in a file with *any* other finding — the ordinary case
  in a real codebase — got "check the rule ID" instead of the withdrawal. v1.37.0
  shipped with the gap, which is why its tombstones worked in its release check
  and not in general: that check's fixture had no other finding.

  Found by verifying the v1.38.0 release binary against a fixture that did.
  Both paths now call one function, so they cannot drift apart again, and the
  new test drives a scan down each path rather than testing the helper. Also
  verified end to end in one scan: a waiver, a baseline entry and a VEX
  statement, each explaining its withdrawn rule.

## [1.38.0] - 2026-09-19 — tagged, not released

Every known defect, closed before release rather than listed after it.

Most were found by verifying v1.37.0 against what nox claims rather than by
reading its code: the MCP server was documented as sandboxed and rate-limited and
was neither, and the AI inventory listed most models twice. The rest are rules
that could not stand beside a standard nox had already set — four withdrawn, one
narrowed — and one command that skipped the pin that matters most without saying
so.

### Removed

- **AI-022, AI-023, AI-028 and AI-037 are withdrawn.** v1.36.0 withdrew AI-029
  and AI-041 on a stated standard: a rule must make a confidentiality, integrity
  or availability claim, and "differs from a tuning recommendation" is not one.
  These four were still shipping the same proposition.

  AI-022 is the one that could not stand beside that precedent. AI-041 was
  withdrawn for flagging temperature above 0.9 as a tuning property; AI-022
  flagged 0.8 and up — a strict superset — at **High**. 1.0 is the default of the
  OpenAI and Anthropic APIs and the only temperature o1/o3 accept, which is how
  the scan-of-the-week on SWE-agent found it firing on reasoning-model configs.

  | rule | reported | why it is not a security finding |
  |---|---|---|
  | AI-022 | temperature 0.8-1.0, "allowing hallucination" | superset of withdrawn AI-041; flags the vendor default at High |
  | AI-023 | top_p below 0.7, "reducing output diversity" | output quality; contradicted AI-041 while both shipped |
  | AI-028 | unset seed, "non-deterministic output" | determinism is AI-041's tuning property; unset is the API default |
  | AI-037 | system prompt over 2000 chars, "inconsistency" | quality and latency; no C/I/A claim |

  Each leaves a permanent tombstone, so a `nox:ignore`, baseline entry or VEX
  statement naming one explains the withdrawal instead of going quiet. AI-024
  (stop sequences) and AI-050 (retries disabled) stay: each states a claim, however
  weak, and `nox rule-review` is where a maintainer reads them again.

### Fixed

- **AI-034 fires only when a tool call is actually forced.** It says "agent
  forced to use tool calls", and matched `auto` — the API default, in which the
  model decides. It also used `\s*`, which crosses a newline, with no word
  boundary, so `tool_choice:` followed by the JSON-schema keyword `anyOf` on the
  next line satisfied `any`. On openai-python at the pinned bench commit that was
  all 10 of its findings: six `tool_choice="auto"`, four `anyOf`. It now matches
  `any` and `required` as whole words on the same line.

- **`nox serve` now confines itself to its working directory.** The MCP server
  has had workspace allowlisting since it shipped, with symlink resolution and
  its own tests. The CLI never turned it on: `--allowed-paths` defaulted to
  empty, and an empty allowlist means "anywhere". A released 1.37.0 binary
  answered `tools/call scan {"path": "/etc"}` by scanning `/etc`.

  That is the excessive-agency shape nox itself reports in other people's
  agents — the caller here is an LLM, and an attacker who can steer it could
  read findings out of `$HOME` or any other readable tree. `nox serve` with no
  flag now allows exactly its working directory, which is already what an MCP
  client config points at the project it wants scanned. `--allowed-paths` still
  widens it, and `--allowed-paths /` restores the old behaviour for anyone who
  wants it — the difference being that it is now visible in the process table.

  `server.New` is unchanged: an empty allowlist still means unrestricted there,
  because embedders hold their own boundary. That semantic is now pinned by a
  test rather than left implicit, since a fail-open default nobody asserts is
  one a later refactor quietly "fixes".

  **This is a behaviour change.** A client that launches `nox serve` from one
  directory and asks it to scan another now gets `path ... is outside allowed
  workspaces`. Name the roots with `--allowed-paths` to restore it.

  Probing all ten path-taking tools against a running server, seven refuse an
  outside path and three — `attack_plan`, `dashboard`, `fix_plan` — do not.
  Those three take the path as a cache key selecting results a prior `scan`
  produced, never as something to read, so an unscanned path is a miss and the
  boundary holds at `scan`. That is now a test, so it stays true if one of them
  ever grows a real read.

- **The MCP server is rate-limited, as its design has always said.** CLAUDE.md
  and the backlog both describe `nox serve` as rate-limited; nothing limited it.
  There are now two tiers. Every request shares a ceiling of 20/s (burst 50), and
  the tools whose cost scales with the workspace (`scan`, `diff`,
  `plugin.call_tool`, `plugin_install`) also share 1/s (burst 3). Triage calls
  never spend the scan budget, because a limit that stalls `list_findings` would
  punish the well-behaved agent it was never aimed at.

  Measured over real stdio: 80 rapid calls → 48 served, 32 refused with
  `-32003`; 12 scans of a one-file directory → 3 served, 9 refused. Scans of a
  real project take over a second each and stdio handles them in turn, so the
  bucket refills between calls. The scan tier binds when scans are cheap enough
  to loop on, which is the case it exists for.

  A test fails if a costly-tier name stops matching a registered tool. It caught
  one before this shipped: the plugin runner is `plugin.call_tool`, and the first
  draft wrote `plugin_call_tool`, which would have left it unlimited.

- **`nox fix --actions` names every pin it passes over.** Only a held major
  printed a reason; a reusable workflow, a branch-tracking ref, and a repository
  with no stable release were skipped without a word. The first of those is the
  SLSA provenance generator in a release workflow — the exact pin this command
  once rewrote to a release candidate's SHA, which was found by reading a diff
  after the fact. Keeping it on its tag is correct (slsa-verifier resolves
  builder identity from the ref); doing so silently left an operator unable to
  tell "kept on purpose" from "never seen".

- **A model is listed once per file in `ai.inventory.json`, not once per
  detector.** Two extractors reach the same call site by different routes —
  `model="gpt-4o"` satisfies the config-assignment pattern and the
  SDK-invocation pattern — and both appended. One row carried the license and
  registry, the other the line number and auth env var, and neither was the
  whole answer.

  Measured on the Anthropic SDK repository, the 1.37.0 binary emitted 293
  `model_provenance` rows for 71 distinct model-and-file pairs: 76% of that
  section was duplication, and anything counting models over-counted by 4x.
  The rows now merge into one carrying both halves. Verified against the same
  corpus: 71 rows out, no model gained or lost, and no field dropped that any
  1.37.0 row supplied.

  Entries are keyed by (path, name), so a second call to the same model in one
  file collapses to the first line rather than adding a row. That is the
  granularity the inventory already reported at — `extractModelReferences` has
  always collapsed repeat names within a file, so no caller could count call
  sites here — and per-occurrence locations remain the finding stream's job.

## [1.37.0] - 2026-09-18

The theme is that a rule disappearing is itself a conclusion, and nox now
preserves the evidence for it.

v1.36.0 withdrew AI-029 and AI-041 outright — retracted, not renamed, because
their condition was not a security condition. It shipped without telling anyone
who had written those IDs down. This release fixes that retroactively and then
makes the underlying mistake harder to repeat.

### Added

- **A withdrawn rule now leaves a tombstone, not a silence.** Every place an
  operator writes a rule ID down explains the withdrawal instead of going
  quiet: a `nox:ignore` waiver, a baseline entry, and a VEX statement.

  Before this, a waiver naming AI-029 produced the generic "waives a rule but
  matched no finding" degradation, whose advice — check the rule ID, check the
  line, check whether the finding moved — was wrong in every particular, because
  the rule was gone. Baselines and VEX statements said nothing at all.

  Each tombstone names the release that withdrew the rule and why, so somebody
  upgrading past v1.36.0 gets the explanation for a rule that vanished in a
  release they have already installed. A rule merely RETIRED into a survivor is
  deliberately unaffected: its waivers still resolve through the survivor's
  identity, and telling an operator it was withdrawn would be false.

- `nox rule-review` — a maintainer-facing report of rule propositions worth a
  human read. It surfaces three signals independently and **prescribes nothing**:
  no rule is scored, ranked, suppressed, retired or changed by it.

  Two of the three are ingested rather than recomputed, because nox already
  measures them: `single_construct` from the metamorphic sweep's triage, and the
  raw-findings-versus-authored-occurrences collapse from `nox bench --json`.

  The third is new. A rule whose remediation recommends the value its own
  trigger requires is a proposition that did not survive being written down
  twice — AI-029 flagged `presence_penalty = 0` while advising "Set
  presence_penalty (-2 to 0)", a range containing the flagged value, and it
  fired 446 times on the pinned corpus before anyone read the two strings next
  to each other.

  Measured against the catalogue as it stood *before* that withdrawal
  (1,498 rules), the check reports AI-029 and nothing else: one true positive,
  zero false positives. The wider definition tried first — "the rule's pattern
  matches its own remediation" — reported 35 rules, essentially all of them
  correct remediations quoting the defect in order to say remove it, and missed
  AI-029 entirely; it is kept as a negative fixture so it is not proposed again.

  The honest limit is recorded too: AI-041, withdrawn in the same release, is
  surfaced by none of the three signals, because "this condition is not a
  security condition" is not something any of them detects. What has been
  demonstrated is precision, not coverage. See
  `docs/design/rule-review-candidates.md`.

- A built-in rule can no longer prescribe as its remedy the condition it
  reports as insecure. `TestNoBuiltinRuleContradictsItsOwnRemediation` fails
  the build on one that does.

  Only this signal is promoted to a gate, on its own evidence: it is decidable
  from the rule alone, measures 1 true positive and 0 false positives across
  1,498 rules, and encodes an invariant nobody argues with — following a
  remediation to the letter must make the finding go away. The other two
  signals stay informational, because `single_construct` reports a gap in the
  corpus and prevalence collapse reports that a corpus repeats what a rule
  correctly detects; neither is about a rule being wrong.

  The gate runs over the built-in catalogue only, and deliberately not inside
  `CheckCoherence`, so an operator's own rule with loose remediation wording
  can never fail to load and take their scan with it.

- A built-in rule can no longer advise a value that a DIFFERENT built-in rule
  reports as a defect. `TestNoBuiltinRuleAdvisesWhatAnotherFlags` fails the
  build on a pair that does.

  The same invariant as above, extended across the catalogue: following nox's
  own advice must not produce another nox finding. AI-023 and AI-041 were such
  a pair for months — AI-023 advised "Use top_p of 0.7-0.95", AI-041 fired on
  `top_p: 0.95` — and it was resolved only incidentally, when AI-041 was
  withdrawn in v1.36.0 for an unrelated reason.

  The check is measured by construction rather than inferred: values are
  sampled from the endorsed range, written out as real assignments, and run
  through the other rule's compiled pattern, so it cannot be wrong about what a
  pattern covers. That caught an error in the first hand-written account of the
  pair, which named the wrong rule as the adviser.

### Fixed

- `nox plugin init` no longer writes a dead waiver into the generated plugin.
  `cli/templates/Dockerfile.tmpl` carried `nox:ignore IAC-002`, which is copied
  verbatim to the new plugin's `Dockerfile`, so anyone scanning a freshly
  initialised plugin was told their Dockerfile waives a rule that does not fire
  there. Measured both ways on the rendered file: 0 findings and 7 suppressed
  either way, with the degradation present only in the version carrying the
  waiver. A second dead waiver was removed from `actions/remediate/action.yml`.

### Changed

- `nox rule-review` shows prevalence-collapse rows that clear two bars by
  default — a copy factor of 2 and at least 3 duplicated lines; `--all` shows
  every measured row. The bars are complementary: a 2x built from four findings
  is a single duplicated line, and 673 findings over 667 sites is a factor of
  1.009 on six, and neither number alone withholds both.

  3 was swept rather than picked: every copies floor from 3 to 36, and every
  findings floor from 5 to 53, selects the same 8 rows. The cutoff is
  presentation, not adjudication — the measurements stay canonical, every
  collapsing rule is still computed and counted, and the report states how many
  rows it withheld so a filtered list never reads as a short one.

## [1.36.0] - 2026-09-17

One theme, found five times in different clothes: a keyword that matches as a
substring is not evidence. Every instance below was measured on real
repositories rather than argued from the code.

The largest is that 151 secret rules matched nothing but a character class and
a length, with the vendor's name as the only thing tying the value to a
credential. Proximity was the previous defence — the vendor word within 4 lines
and 512 characters — and crewAI's recorded cassettes showed it is not enough: a
Content-Security-Policy header listing CDN domains sat three lines above an HTTP
ETag, and five separate rules reported that one ETag as their vendor's
credential. Against a corpus of adversarial HTTP traffic — ETags, request and
trace ids, cache keys, session cookies — **116 of 151 fired on something that is
not a credential and never was**. The vendor name now has to BIND the value:
`<vendor>… = "<shape>"`.

SEC-583 is the one worth reading. Its pattern is `[a-zA-Z0-9]{20}` gated only by
the keyword "zuora". Exactly one file in crewAI contains that string: a 1.2M
recorded cassette holding a base64-encoded PDF, in which the letters `zUOrA`
occur by chance at byte 50087 *inside the payload*. Every 20-character run in
that file — a base64 PDF has thousands — became a High-severity Zuora API key.
**6,160 findings from one accident.** The rule text never changed.

SEC-604 inverted the scanner against itself: it reported all five of certbot's
pinned GitHub Actions — `uses: mattermost/action-mattermost-notify@ae31bb6f…` —
as Mattermost API keys, because 32 characters of a git SHA sat next to the
action's own name. Pinning an action to a SHA is the practice IAC-013
recommends.

### ⚠️ Behaviour changes

- **AI-029 and AI-041 are retired.** Both reported LLM tuning values as security
  findings. Repairing their matchers first is what made the question answerable:
  AI-041 fell to zero once it stopped treating exactly 0.9 as "above 0.9", and
  AI-029's residue was two lines of one documentation sample —
  `frequency_penalty=0.0` and `presence_penalty=0.0`, which is the OpenAI
  *default*, flagged by a rule whose own remediation advised setting it
  "(-2 to 0)". Neither carries a security proposition. **If you pin either rule
  ID in a baseline or waiver, it will no longer resolve** — they were retired
  outright rather than into a survivor, so no alias carries them.
- **Vendor secret rules require a binding, not a nearby name.** A credential
  named for its vendor is still reported, and the vendor stem is matched as well
  as the literal keyword, so `<vendor>_token` and `<vendor>_api_token` are caught
  where they previously were not by anything. A vendor word merely *near* a
  generic token no longer reports.
- **Entropy candidates have an upper bound of 2048 characters.** There was none,
  and recorded cassettes produced findings spanning 8,192 and 37,392 characters —
  base64 response bodies reported as possible secrets. The bound is on the
  candidate, not the file: a 40-character key inside a 2MB cassette is still
  found. Derived rather than chosen: the longest credential any rule models is
  1,000 characters.
- **Secret-context hints match words, not substrings.** `input_tokens` supplied
  "token" and `monkey` supplied "key", and since `input_tokens` appears in every
  Anthropic API response, every recorded cassette line had its entropy threshold
  lowered. Splitting is on punctuation and camelCase, so `apiKey`, `API_KEY` and
  `signing_key` all still hint.

### Fixed

- **AI-015 joined two unrelated lines**, failing the corpus-wide metamorphic
  audit on `main` since 2026-09-07. `\s` matches a newline in Go, so a comment
  naming `innerHTML` above a docstring mentioning an LLM matched as
  `'innerHTML\n\"\"\"A minimal LLM'`. Rendering happens on one line.
- **Stacked pull requests ran no tests at all.** `ci.yml` and `metamorphic.yml`
  filtered on `branches: [main]`, so a PR targeting any other branch ran neither
  — not Lint, Test, Build, Security, nor the metamorphic invariance gate. A
  green tick on a stacked PR stood for strictly less than the same tick on a PR
  into main, and nothing said so.

### Added

- **The rule-diff corpus can pin a subdirectory**, fetched with a sparse
  checkout. crewAI's recorded cassettes are 19.9M of a 370M repository: 3.4s to
  fetch this way against 4–5 minutes to clone whole. Pinning them surfaced
  **twelve narrowings the existing corpus was structurally unable to witness**.
- **An entropy control in the rule-diff corpus.** `anthropic-sdk-python` carries
  62 standing SEC-161 findings; no previous entry witnessed that family at all.
- **Bench reporting separates raw findings from authored occurrences**, and
  counts distinct security conditions for rules that declare what their finding
  is about. AI-029 measured 446 raw findings and 26 authored occurrences on
  crewAI — the raw figure ranked it among the worst rules in the set, the
  authored figure showed it was one documentation page.

## [1.35.0] - 2026-09-10

Seven changes and three defects, all one theme: a scan now says what it did not
establish, per finding, instead of leaving silence to be read as an all-clear.

The largest is that every finding carries the questions nobody answered about
it. A YAML finding and a Go finding in the same scan are not equally well
understood — nox has no YAML lexer, so it cannot tell a match in a comment from
one in a value — and until now nothing in the output said so. Competence is
grouped rather than repeated: measured, 53 findings on the precision suite
resolve to 4 distinct profiles and 62 on nox's own tree to 3, because it varies
by language and analyses rather than by finding.

`call_graph` and `entry_point` were provided by nothing at all. They are now
answered for Go, with a witness that is a real chain of call expressions. What
that analysis refuses to do is the design: a syntactic graph cannot see
interface dispatch, function values, generics, reflection or generated code, so
it never reports that no path exists. Every scope it builds carries a
limitation, which makes `reach.Refute` decline to build a negative from it.

Three defects were found by writing the measurements rather than by reading the
code, and one of them was hiding findings.

### ⚠️ Behaviour changes

- **A baseline entry now accepts one finding, not every finding sharing its
  fingerprint.** Two genuinely distinct findings can share a digest: the v2
  fingerprint is `sha256(rule_id, path, message)`, and a rule whose message is a
  static description — most IaC rules — produces one digest for every occurrence
  in a file. Accepting one of four `continue-on-error` steps accepted all four,
  and accepted the fifth added a month later: born baselined, with `nox scan`
  reporting `0 findings (3 suppressed)`.

  **If your baseline has fewer entries than there are findings sharing a
  fingerprint, the surplus will start appearing.** They were suppressed without
  anyone having accepted them. Run `nox baseline update .` to accept the ones
  you want and prune the rest. A baselined finding that MOVES in its file still
  matches, which is what the v2 fingerprint was designed for and what a fix
  keyed on position would have cost.

- **`Exploitability` is now on every finding**, not only on scans that recorded
  reasoning. It is `POTENTIAL` for every static finding, always — the state
  comes from the run outcome, and a scan executes nothing. Saying so is the
  point: a finding silent about never having been validated reads as a stronger
  claim than it is. `EvidenceConfidence` stays conditional, because that one IS
  derived from the ledger and an empty ledger aggregates to `LOW`.

- **`policy.uncertainty` defaults to `fail` where a requirement is declared.**
  With no `require_capabilities` listed nothing changes — that is every existing
  repository. With one listed, an unmet requirement now exits non-zero rather
  than warning: declaring the requirement is itself the deliberate act, and
  answering it with a warning nobody gates on is how a project stops finding out
  that what it relies on stopped being answered. Set `uncertainty: warn`
  explicitly to keep the signal without the gate.

  §1.5.3 specified this default moving "only after a release where the warning
  names the flag". That was 1.32.0; 1.33.0 and 1.34.0 have shipped since.

- **A waived finding no longer grounds an attack hypothesis.** A `nox:ignore`, a
  baseline entry or a VEX statement did not stop `nox attack plan` building one,
  so `nox attack run --authorize` would fire real payloads at a live target for
  something explicitly accepted. Waived findings now appear in the plan's
  `skipped` list saying so.

### Added

- `findings.json` carries `meta.capabilities`: what each analysis can establish
  on this installation, and how many subjects it actually concluded about.
  `provided` and `answered` are separate fields because they answer different
  questions and come apart the moment something fails at runtime.
- `results.sarif` carries the same as `invocations[].toolExecutionNotifications`
  at level `note`. SARIF has no other slot for a statement about the run rather
  than the code, and without it Code Scanning renders a scan that could not look
  and one that looked and found nothing identically.
- Every finding names a competence profile: the set of questions unanswered
  about it, resolved through `meta.competence_profiles`. In SARIF the list is
  resolved inline as `properties.nox_unevaluated`, because a profile ID is a nox
  concept a SARIF consumer cannot look up.
- **A dependency finding can say whether your code actually calls the affected
  package.** The applicability ladder climbs from `symbol_used` — the build
  links it, which is as far as `go list -deps` reaches — to `call_reachable`,
  with the chain of calls from an entry point as the witness:
  `main -> digest -> crypto/md5`. Only a *concrete* entry point (`main`, `init`)
  climbs the rung: an exported function is reachable by somebody in principle,
  which is the rung above, and conflating them turns "the code exists" into
  "the code runs".

  Not finding a path leaves the rung unclimbed rather than refuting it. A
  syntactic call graph cannot see interface dispatch, function values or
  reflection, so an empty search is `unknown` — and a project with no Go module
  is `unsupported`, which is a different answer and stays a different one.
- `core/callgraph` answers `call_graph` and `entry_point` for Go. A finding can
  carry `call_path` and `entry_kind`, which distinguishes `concrete` (main or
  init), `test` and `exported` — an exported function is reachable by somebody,
  which is not evidence that anybody does.
- `nox scan --emit-hypotheses <file>` writes the active-testing questions a scan
  raises: subject, entry point, attacker input, trigger condition, expected
  oracle, assumptions, and the open questions about that finding. Nothing is
  tested; running them stays behind `nox attack run --plan ... --authorize`.
- `nox analysis-capabilities` states its standing limits unconditionally. They
  used to print only alongside a missing capability, which became a silent
  regression the moment the last one was implemented: a full matrix with no
  caveat reads as a full answer.
- `reach_limitations` on a finding: the machine-readable half of `reach_scope`,
  which is prose. Parsing English back out is not a contract.
- Every negative `nox why` renders says what it holds within. A refutation is a
  universal claim — "this does not hold" — and only as good as the search behind
  it, and a ledger refutation used to render as a bare sentence that reads as
  settled. Where a refiner named its blind spot, the blind spot is shown: a
  taint refutation now reads "established by the python taint engine, over this
  file, which cannot see interface dispatch, function values, reflection, or a
  sanitizer applied in another file". Where none was recorded, the negative is
  still qualified generically, so no path through the renderer can produce an
  unqualified one. Supporting claims are deliberately not hedged the same way:
  one witness settles an existential claim however narrow the search was.

- `meta.stage_accounting`: what each rule family produced and what became of it —
  candidates in, promoted, refuted on evidence, withheld by configuration. A
  finding count cannot tell a family that refines from one that does not; both
  produce findings. The four counts partition the candidates exactly, and
  `refuted` is kept apart from `withheld` because a deduplication is not a
  judgement about whether a finding was true. Present only when the scan records
  reasoning, and deliberately carrying no timing: this artifact is
  byte-identical across runs by contract and a duration is not.

### Fixed

- **Undetermined reachability was recorded as never-evaluated** (#603).
  `goSymbolReferenced` returns `ok=false` for every undetermined outcome and the
  analyzer gated its whole metadata block on that value, so "asked and could not
  tell" arrived looking exactly like "nobody asked" — and the `Undetermined` arm
  of the switch that maps it was unreachable code. The common path is an
  advisory with no `ecosystem_specific.imports`; only the Go vulndb populates
  that field, so every GHSA-sourced Go advisory landed there. No vulnerability
  was hidden — both states are non-conclusive and neither may suppress a finding
  — but the two call for different responses and the operator was told the wrong
  one. The suite had declared `want_state` in every fixture since it was written
  and nothing asserted it.
- **A baseline entry absorbed every future finding sharing its fingerprint**
  (#609). See the behaviour change above.
- **`attack plan` built hypotheses from waived findings** (#611). See above.
- Adjudication is scoped to the subject being decided, in the scan and across
  every path in `core/attack`. The run path already was; replay, regress and the
  MCP path were not, and were safe only by accident of each building a fresh
  single-purpose ledger.
- **Four analyzer families dropped findings without recording why**, which is the
  pattern `core/reasoning` exists to end. Stage accounting reported each as
  refuting nothing — true of the ledger, false of the analyzer. IaC's comment,
  kind-reference and artifacts-always filters (added in 1.34.0's successors) now
  record; the taint engine records the sanitized flows it clears, going from 0
  refutations to 6 on the precision suite; SLOP records why an import resolved,
  and refutes 18 against 3 reported. DATA refines nothing and reporting zero for
  it is correct.

  Nothing reported changes: these are recordings of decisions the analyzers
  already made. What changes is that a recognizer clearing the WRONG thing no
  longer looks identical to one that had nothing to clear.
- A plan with nothing to attempt serialises as `[]` rather than `null`.
- An unnamed entry point no longer renders as "the entry point  is reachable by
  an attacker" — a hole where a value should be, rather than the assumption it
  is.

### Changed

- The Phase 4.1 divergence measurement was re-run. "15 of 37 findings diverge,
  all over-claimed" was measured on 2026-08-30, quoted in four documents, and
  carried through three PRs that changed IaC output. It is **17 of 53**, and the
  "all over-claimed" half stopped being true: IaC rules author `LOW` while their
  static evidence aggregates to `MEDIUM`, so 1 of 17 here and 14 of 19 on the
  refutation suite run the other way. Pinned by a deliberately brittle test whose
  failure says to re-measure rather than edit the constant.
- Two documented claims were corrected in place: `Finding.Exploitability` said
  `POTENTIAL` meant "static evidence exists and no attack path was constructed"
  (the first half was never carried by the value), and
  `ScanOptions.RecordReasoning` said a scan with it off is byte-identical to one
  with it on (already untrue when written).

### Guarantees now under test

Behaviour that was already intended and is now asserted, so a future change
cannot quietly lose it:

- A **retracted claim stops contributing** everywhere nox adjudicates, not only
  in intel: it does not move the confidence, the rationale never cites it, and a
  retracted *refutation* stops suppressing — so withdrawing an argument restores
  the finding rather than leaving it hidden behind something nobody stands
  behind any more.
- **Missing evidence is never a refutation.** Deduplication, a disabled rule, an
  excluded path and a construct the analysis cannot follow are all recorded with
  no polarity. An entropy rule that matched a real credential matched a real
  credential; it is gone because five reports of one secret is noise, and
  recording that as evidence against it would be a fabrication.
- The **call graph never reports that no path exists**, in any language.

### Unchanged

Detection **231 TP / 0 FP / 0 FN** and refutation **37 / 0 / 0** across every
change in this release. Every one adds output or corrects a state; none removes
a finding.

## [1.34.0] - 2026-09-05

Ten changes, eight of them defects nox found in itself. The theme is one shape:
a check that never ran, reported identically to a check that passed.

The largest is recall. IaC absence rules could not see a Kubernetes manifest
embedded in a YAML block scalar — the block's contents are a string *value* of
the outer document, not a document — while pattern rules, being regexes over
the file, carried on matching. Half the ruleset evaluated, and nothing in the
output said the other half had not. Every workload deployed through a wrapper
that embeds its manifest (RollOps `RolloutConfig`, Argo CD `Application` with
inline manifests, a Helm template rendered into a ConfigMap, a Flux patch) had
its hardening checks silently skipped while the scan reported clean. On three
real repositories that deploy this way, 57 findings appear that no scan had
ever reported: missing PodDisruptionBudgets, absent pod anti-affinity, missing
liveness and readiness probes.

Dependency applicability stops being Go-only. npm, PyPI, Cargo, pub and
RubyGems now climb the ladder from `affected_version` to `symbol_used` when the
workspace imports the vulnerable package. It only ever climbs: a package is
frequently reached *through* a dependency, which parsing the repository's own
files cannot see, so a negative answer establishes nothing and never refutes.

Three findings came from nox failing its own gate on an unrelated pull request.

### Added

- Dependency applicability for npm, PyPI, Cargo, pub and RubyGems
  (`core/depimports`), climbing-only by design. Maven, NuGet, Packagist and Hex
  are deliberately excluded: their imports name a namespace the manifest does
  not carry, so a match would be a guess.
- IaC absence rules evaluate Kubernetes manifests embedded in YAML block
  scalars. Only the absence rules are re-run over an extracted document —
  pattern rules already match inside the block, so running them again would
  double-report — and a dedupe keyed on (rule, line) covers the absence rules
  whose anchors already reached inside.
- A metamorphic relation, `embed_in_block_scalar`: wrapping a Kubernetes
  manifest in a block scalar must not change which rules fire. It reports nine
  violations against 1.33.0 and none against this release, and now runs on every
  pull request and in the weekly corpus audit against every rule.
- `nox plugin call` accepts typed arguments: `key:=<json>` sends a bool, number,
  null, array or object. `key=` still sends a string unconditionally, so nothing
  that works today changes meaning.
- A scan reports a required plugin it cannot invoke. A plugin whose tools are
  neither named `scan` nor declare `requires_scan_context` was loaded, counted
  as registered, and never called — indistinguishable from a detector that ran
  and found nothing. `nox/red-team` and `nox/grc` are both in that position.
- The plugin invocation contract is documented in `docs/plugin-authoring.md`.
  It existed only in `cli/plugin_scan.go` and `plugin/host.go`, and two
  published plugins were built without it.

### Fixed

- `IAC-464` matched the word `namespace` rather than the Namespace kind. Built
  on a dotall, case-insensitive prefix, it fired on the `namespace:` field that
  nearly every namespaced manifest carries: a ConfigMap declaring
  `namespace: example` was reported as "K8s Namespace defined". On a real
  Kubernetes repository this is 9 findings to 1, and the medium-severity total
  57 to 48. Severity drops to Info, which is what the description always said.
- `IAC-374` retires into `IAC-360`. The two declared a byte-identical pattern
  and description, so one `restartPolicy: Never` reported twice. The alias keeps
  waivers written against `IAC-374` matching.
- `rules.go` and `rules_expanded.go` share one conversion. Each had its own, and
  the second silently omitted `retires`, `extraMetadata` and the whole absence
  block — so a retirement declared in that file compiled, passed the dedup
  test's validation, and was then dropped on the way to the engine, un-waiving
  findings in every consuming repository.
- `plugin_policy` is a key nox recognises. The strict-config check decoded
  against `core.ScanConfig` while the schema lived in package `plugin`, so every
  scan using it reported the key as unrecognised over an impact line reading
  "they are ignored" — advice that, followed, would delete a sandbox boundary
  the operator had deliberately set.
- `nox plugin call --input` is honoured after the positional arguments, where
  the usage string says to put it. `flag.Parse` stops at the first non-flag
  argument, so it fell through to the key=value loop, was accepted as a key
  named `--input`, and the tool ran with no input at all. A `-`-prefixed
  argument that is not a known flag is now an error rather than a tool argument.
- A `nox:ignore` directive inside a markdown inline code span is documentation,
  as it already was inside a fenced block.

### Changed

- Rule counts drop by one: 490 to 489 IaC rules, 226 to 225 expanded, 1535 to
  1534 in the catalog. Coverage is unchanged — the retired condition is still
  reported, once.
- `TestStartBinary_TokenRoundTrip` no longer asserts a 10-second cold start.
  Production allows 30 seconds by fallback and one to five minutes by track, so
  the test failed on a constraint no caller imposes — and only under
  `-count=1`, which is what the pre-push gate runs.

## [1.33.0] - 2026-09-02

NOX Intelligence becomes the default advisory source. Every online `nox scan`
now asks `https://intel.klarlabs.de` which advisories match each dependency and
verifies the answer against OSV.dev; a withheld record is restored from OSV and
reported as a degradation, and an unreachable service degrades to exactly the
OSV.dev scan nox always ran. What leaves the machine is unchanged — the
`(ecosystem, package, version)` list OSV.dev always received — and contribution
stays a separate, opt-in decision. The complete account is `docs/intelligence.md`.

The rest of the release is what measuring on real repositories found. Taint
analysis resolved imports and aliases — the ordinary `from os import system`,
`const { exec } = require(…)` and `(:require [clojure.java.shell :as sh])` were
invisible, so the engine was inert on most real Python, Node and Clojure code —
and a real-repo noise review took npm/cli from 238,770 findings to 11,083 with
rule fixes that each carry a corpus before/after. IAC absence rules parse
CloudFormation, Kubernetes and ARM documents instead of bounding a span with a
regex, and resolve the companion object (a VPC's flow log, a Deployment's
PodDisruptionBudget) across files. The rule-behaviour gate can now see IAC,
Python and JavaScript, which it previously cleared by absence of coverage.

The release was gated on an end-to-end journey against pinned public
repositories (npm/cli, pipenv, gin, koel, fluffychat) and the production
service: 71 checks across the default path, opt-out, endpoint override,
precedence, unreachable service, `--offline`, `--no-osv`, every output format
and determinism. Three of the fixes below were found by it and by nothing
else.

### Added

- `scan.intelligence.disabled: true` asks OSV.dev directly; the service is never
  contacted. `--offline` still asks nobody.
- `NOX_INTEL_ENDPOINT` is honoured by `nox scan`, not only by the `nox intel`
  subcommands, so a self-hosted service is named once. Resolution order is
  `disabled > scan.intelligence.endpoint > NOX_INTEL_ENDPOINT > compiled-in`.
- `scan.osv.base_url` names the reference database used for verification, for
  self-hosted OSV mirrors.
- Tests that assert the three states from the wire: service and reference,
  reference only, nobody (`TestScan_IntelligenceIsTheDefaultSource`,
  `TestScan_IntelligenceDisabledAsksTheReferenceDirectly`,
  `TestScan_OfflineAsksNobody`).
- `docs/intelligence.md`: what a scan sends, to whom, and how to turn it off at
  every level. Roadmap Phase 11 plans the gaps from where the market moves.
- `Pipfile.lock`, `uv.lock` and `pubspec.lock` are parsed. The release E2E
  measured the gap: pipenv's own lockfile (110 packages) produced zero
  components and zero advisories, and nothing said why — an unrecognised
  lockfile is not a degradation, it is simply not a lockfile. Hosted pub
  packages resolve to the `pub` ecosystem; editable/virtual/directory uv
  entries and path/git/sdk pub entries are skipped.

- Taint analysis resolves imports and aliases. Python `import os as o` /
  `from os import system`, JS/TS `const cp = require(…)` / `const { exec } =
  require(…)` / `import { exec } from …`, Clojure `:as`/`:as-alias`, Elixir
  `alias …, as:` and C# `using X = …` all reach the catalog's qualified sink.
  Before, a sink matched only when the local name equalled the module name:
  1 of 3 Python idioms and 1 of 5 Node idioms fired. Expansion is additive —
  nothing that matched before can stop matching — and a call written once is
  one flow however many catalog spellings resolve for it. Rust already
  resolved `use … as` and is untouched; languages without a checked import
  syntax keep today's behaviour rather than acquiring a guess (#561, #566).
- Prompt-injection dataflow reaches Go and .NET: `Chat.Completions.New`,
  `Messages.New`, `CreateChatCompletion`, `GenerateContent`, `InvokeModel` are
  prompt sinks. With them, the Go extractor reads identifiers inside composite
  literals — a tainted value assembled into a struct, slice or map literal was
  invisible to **every** Go sink, not only the AI ones (#560).
- `capability.ConstantEvaluation` is provided, across fifteen languages: Go
  by `go/ast` (`const`), twelve recognizer languages by keyword (`const`,
  `final`, `val`, `readonly`, …) at static strength, Python and Ruby by the
  bound-once `ALL_CAPS` convention at heuristic strength. A prompt-shaped
  name bound to an immutable literal no longer fires AI-006 (#558).
- IAC absence rules parse CloudFormation, Kubernetes and ARM documents
  (`core/rules/structural`, `yaml.v3`, no new dependency) and read the
  attribute by path: 24 of 57 absence rules migrated, the other 33 placed and
  named. A YAML-anchored encryption block no longer counts as unencrypted,
  and IAC findings carry their first `KindStatic` evidence (#553).
- Seven cross-resource IAC rules resolve the companion object by `ref`,
  label `selector`, `namespace` or ARM `child` linkage instead of searching
  the file for its name — so a PodDisruptionBudget selecting `app: api` no
  longer protects every workload in the file, four unprotected Deployments
  are four findings, and `FlowLogsEnabled: false` is not a flow log.
  Undecidable linkage falls back to the text path (#554). The index spans
  every file the scan read, so a budget in `pdb.yaml` clears the Deployment
  in `deployment.yaml`; the cross-file pass can only remove a finding, never
  add one (#559).
- Secrets deduplication records what it dropped: a withheld claim on the
  dropped candidate and a relation to its survivor, so `nox why` can tell
  "found nothing" from "found it five times and reported it once". A dedup
  drop is not a refutation — the dropped finding is true — and is not
  recorded as one (#556).
- Taint recall across languages, measured per language: shell pipelines and
  wrappers (`xargs`, `sudo`, `env`) carry taint; Dart fields and containers
  carry it across methods; Clojure follows `partial`, `comp` and `as->`; a
  sanitizer on the binding line (`n = int(request.args.get("n"))`) counts in
  every recognizer language, as it already did in Go; catalog `Source.not_for`
  marks the sink classes a source's value can never reach by type (#564).
- The rule-behaviour corpus gains `kubernetes/examples` and
  `aws-cloudformation-templates` (#555) and `certbot/certbot` and
  `shelljs/shelljs` (#562). It carried no IaC document and no Python or
  JavaScript file, so "no rule-level change" after a change to those families
  was a pass by absence of coverage. ARM and Terraform remain uncovered, and
  the manifest says so.

### Changed

- `nox intel login/register/add-operator/invite/enroll --endpoint` defaults to
  the endpoint scans query rather than an empty string.
- `docs/design/intelligence-service.md` no longer describes the service as
  proposed.

### Fixed

- An unreachable NOX Intelligence is reported as unreachable, not as
  withholding. nox-core v0.3.0 builds the verifying source so the service's
  own network failure is seen for what it is: the scan carries an
  `intel_unreachable` degradation naming the endpoint, is answered by OSV.dev
  alone, and keeps every finding. Before, the empty answer of a dead endpoint
  was verified against the reference and reported as `intel_suppression` —
  "withheld 4 record(s) … cannot be trusted" — which indicted the service for
  being offline (`TestScan_UnreachableIntelligenceIsAnsweredByTheReference`).
- PHP dependencies are queried for advisories at all. nox-core v0.2.4 maps
  `composer` to Packagist (and `pub` to Pub, `hex` to Hex); before, an
  ecosystem missing from the map was filtered out of the batch silently, so a
  `composer.lock` project reported zero advisories with no degradation. koel's
  lockfile now reports four `league/commonmark` advisories.
- `DATA-001` findings are dropped on generated paths, alongside `AI-*` and
  `MCP-*`: a lockfile lists its authors' e-mail addresses by design, and 239
  `DATA-001` findings on one `composer.lock` were the lockfile, not sensitive
  data in code. The same address in a source file is still reported, and the
  other `DATA-*` rules still fire in a lockfile: a real one there is a real leak.

- `nox scan --no-cache` is accepted again, as its help text promises; it
  exited 2 with `flag provided but not defined` (#567).
- Real-repo noise review, each with a corpus before/after in its commit:
  SEC-161 SRI hashes, SEC-046 PyPI tokens, SEC/IAC password patterns stopping
  at line end, DATA-001 e-mails in fixture trees, SLOP-001 Python imports,
  TAINT-005 `setTimeout` with a function, SEC-073/074/076/085 templated URL
  passwords, config-field matches ending on a comment line, multi-line match
  reporting. npm/cli 238,770 → 11,083, certbot 199 → 130, httpie 143 → 61,
  pipenv 209 → 113; all twenty precision suites green (#564).

## [1.32.0] - 2026-08-31

Two programmes in one release: nox became evidence-native, and its dynamic
validation gained a domain model for reachability, verification and
reproduction. Nothing breaks — every `nox scan` behaves as before, and the new
surfaces are opt-in — so this is a minor release despite its size. What changed
is that nox now records *why* it believes each finding, can be asked, and can
prove it did not silently turn an unknown into an all-clear.

### Added

- **`nox why <finding>` answers eight questions about a finding, deterministically**
  (#526, #528). What was observed, why it matters, what supports it, what argues
  against it, **what was not evaluated**, the potential impact, **whether it
  affects this application**, and what to do. The two in bold are the ones a
  scanner usually leaves out: an analysis that never ran is a gap, not a limit,
  and silence about it lets a reader assume everything was looked at. It reads
  only what the scan established — every sentence traces to a claim, a capability
  state, or a rule's own metadata — so the same finding always produces the same
  answers. `nox explain` remains the model-written counterpart; only one of the
  two can be put in front of an auditor. Available over MCP as the `why` and
  `analysis_capabilities` tools.

- **`nox scan --evidence-out evidence.json` keeps the evidence, and `nox replay`
  re-derives the verdicts from it** (#525). A scan gathers evidence for and
  against every candidate and discards it — carrying it inline costs about 2.4×
  the size of the findings. `--evidence-out` keeps it; `nox replay` re-derives
  every verdict from that file and nothing else, not the repository, not the
  rules, not the network. That is what makes "does this evidence still support
  this verdict?" answerable months later, when all three have moved on. A
  divergence under a newer adjudicator is reported as a change, not a defect.

- **`nox why` and `nox attack plan` name what nox could not establish.** The
  reachability vocabulary (#533) distinguishes six propositions from
  "the package is linked" to "an attacker-controlled path was observed", and a
  scan that stops climbing says where and why it stopped, with the analysis
  limitation named — reflection, dynamic loading, FFI (#535). A finding's
  explanation closes with the cheapest open question something on this
  installation could actually answer (#543).

- **`policy.uncertainty` and `policy.require_capabilities` gate on what nox did
  not determine** (#509, #510, #522). A project can declare that its triage
  depends on an analysis — reachability, taint — and be failed, loudly, when
  that analysis stops being answered. The gate reads what *this scan* actually
  established, not merely what the installed build *could* establish: a scan
  whose advisory source was unreachable no longer satisfies a reachability
  requirement it never exercised.

- **`nox attack plan --evidence` carries the scan's evidence onto each
  hypothesis** (#545). The scan produces the hypothesis; the attack fills in the
  observation. A plan now carries the typed subject, the scan's ledger, the
  attacker-controlled input, a suspected trigger condition, the expected oracle,
  the assumptions nox is making, and the questions still open — so `nox attack`
  no longer rediscovers, badly, why nox thought a finding worth testing.

- **`nox attack run` reports hypotheses resolved per unit of effort** (#547),
  not coverage. A run that fired many probes and decided nothing now reads worse
  than a small run that decided something, and a run that decided nothing says
  so rather than printing a number a reader might take for a clean result.

- **GitHub tokens are verified by their embedded checksum** (#515). Several
  providers encode a checksum in the credential, and verifying one is
  deterministic rather than heuristic — the first claim in the secrets pipeline
  that can lift a finding off the "a pattern matched" floor honestly. A token
  whose checksum does not verify is deterministically not a credential of that
  provider.

- **A hardcoded JWT is verified by its structure** (#549). The checksum path is
  nearly exhausted at GitHub: its CRC32 is one of very few schemes verifiable
  offline, and most providers can only be checked by calling their API, which
  nox's architecture forbids. The honest next deterministic signal is structural
  — a JWT's header base64url-decodes to JSON naming a signing algorithm,
  checkable with no network and no key. It establishes that the value *is* a
  JWT, never that its signature holds.

- **A surviving AI finding records what it was checked against** (#551). The AI
  refiners recorded why they *dropped* a candidate and nothing about the ones
  that survived, so a reported AI finding's ledger said only "the rule fired".
  A survivor now carries the inspections it passed — it is in real code, and for
  a rule with a context requirement, that context was found. Every such claim is
  a heuristic deliberately, so this moves explanation and not confidence:
  `nox why` answers "what supports it" with something other than a tautology.

- **A served intelligence record is consumed as research, not as an opaque
  advisory** (#550). `intel.FromRecord` turns a record into a
  `ResearchProposition`: the affected package's import paths become the symbols
  the local applicability test asks about, the corroboration count and refuting
  claims cross the wire, and the maturity is read from the ledger's strongest
  *live* claim — a retracted or disputed claim weighs nothing, the same rule the
  kernel applies to confidence. Intel evidence is about a package; only local
  analysis decides whether it applies here. The researcher-intake side is
  deliberately not built: a record cannot yet carry a trigger condition or a PoC
  hypothesis, because asserting those is a disclosure decision rather than an
  adapter.

### Changed

- **A finding now carries two confidences, and they answer different questions**
  (#523). `Confidence` is the analyzer's calibrated judgement that a finding is
  a true positive — on nox's own corpus, 37 true positives and no false ones, so
  it is accurate. `EvidenceConfidence` is what the recorded evidence supports,
  and it caps at `MEDIUM` for any static scan: the evidence model puts `HIGH` at
  the strength of a controlled reproduction or a confirming source, which
  reading code does not produce. They are kept apart because merging them —
  filtering on evidence strength as though it were calibration — would empty
  `--min-confidence high` on every project, permanently. `--min-confidence`
  filters on the first.

- **The shared kernel moved to `nox-core` v0.2.3** (#520–#547). Typed subjects,
  claim polarity, a claim lifecycle, producer authority, the reproduction
  hierarchy and subject-scoped confirmation now live in the kernel both the CLI
  and the intelligence service share. A retracted claim weighs nothing
  everywhere it is read, not only where it was first wired in.

- **The passive/active boundary is enforced by test, not only by convention**
  (#542). `nox scan` reads; `nox attack` acts, requires `--authorize`, and its
  safe profile selects a network-less adapter. The scan pipeline carries no
  import of the attack package, checked by parsing its imports, because a
  convention is what a refactor does not consult.

### Fixed

- **nox no longer reports its own baseline files as leaked credentials** (#529).
  The tool-state exclusion (`.nox`, `.claude`, `.roady`, …) matched only at the
  repository root, so the same directory one level down was scanned — and a
  SHA-256 fingerprint in a nested `.nox/baseline.json` fired a high-severity
  "Cloudflare API Token". On one real repository this was 107 false positives.
  Directory exclusions now match at any depth.

- **36 vendor secret rules stopped matching any long string near a keyword**
  (#530). A rule like SEC-542 with the pattern `[a-zA-Z0-9]{32,}` and the
  file-level keyword `cloudflare` meant, in practice, "this file mentions
  cloudflare somewhere and contains 32 alphanumeric characters somewhere". The
  proximity control that fixes this already existed; a one-character bug in its
  pattern skipped exactly the unbounded quantifiers — the most dangerous form.
  Two rules were retired: SEC-542 (a duplicate of SEC-087, which detects the
  same token correctly) and SEC-524 (an Azure subscription ID is not a
  credential). Waivers written against SEC-542 keep working.

- **`nox why . --offline` no longer reads the flag as a finding selector**
  (#535). Go's flag parser stops at the first positional; the command now splits
  flags from positionals first, as `nox show` already did.

- **AI-006 no longer flags a constant sentence that contains the word
  "prompt"** (#497). `print` in the rule's call alternation also matches inside
  `Fprintf`, and the noun was then accepted anywhere in the call — including
  inside a string literal. `fmt.Fprintf(os.Stderr, "…nobody can approve a
  browser prompt.\n")` was a medium finding, and it cannot be a true one: a call
  whose arguments are all constants logs no value, so there is no prompt to
  leak. A match now survives only when the call actually logs something — the
  noun is an identifier, or code follows it inside the call (a concatenation, an
  f-string or template-literal hole, a printf argument). Five waivers in nox's
  own CLI became unnecessary and were removed.

- **Hardcoded JWTs were dropped before they became findings** (#549). The
  data-blob refiner discarded any string over 96 bytes as an opaque base64
  payload, and a full JWT runs to hundreds of bytes — so nox could not see an
  entire credential class. The threshold's own comment gave it away: it reasoned
  about "a JWT header segment" and missed that the whole token is long.
  `lexctx.LooksLikeJWT` closes it, in one place so the blob refiner and the
  secrets analyzer cannot disagree about what a JWT is. Surfacing them then
  exposed a dedup gap — three rules match a JWT and did not collapse — closed by
  making `eyJ` a canonical owner prefix. End to end, a hardcoded JWT goes from
  zero findings to one.

- **Every `brace-enclosing` absence rule silently missed CloudFormation written
  in YAML** (#552). IAC-051 and its family bound a resource block with a span
  that walks out to the enclosing `{ }`. YAML has none, so the span came back
  empty and the rule never fired — while the rules already listed `*.yaml` in
  their file patterns, so the format was always in scope. An unencrypted S3
  bucket was flagged in a JSON template and missed in the identical YAML one.
  Fixed with an indentation-bounded *enclosing* span, a distinction a false
  positive taught: the block span of a `Type:` anchor is the scalar alone, so a
  sibling encryption property fell outside it and an encrypted bucket looked
  unencrypted. The JSON path is untouched.

## [1.31.0] - 2026-08-29

A source that stays silent about a CVE, and a kernel two repositories can share.

### Added

- **`VerifyingSource`: "a superset of OSV" is now something the client checks,
  not something it accepts.** The intelligence design threat-modelled poisoning
  by *addition* — Sybil reporters, malicious metadata — and left the worse half
  uncovered. A source that withholds a real CVE produces a clean scan, and
  nothing downstream can tell "no vulnerability" from "not told about the
  vulnerability". An invented finding is noisy and eventually noticed; a missing
  one is silent forever.

  Every answer from the intelligence source is now asked of the reference in
  parallel and the difference classified. When the reference holds a record the
  intelligence source withheld, that is a `SUPPRESSION`: it raises
  `degrade.IntelSuppression` **and returns the record anyway**, so a source
  cannot make a vulnerability disappear by declining to mention it.

### Changed

- **The shared kernel moved to `github.com/nox-hq/nox-core`.** `core/evidence`,
  `core/vulnsource` and the degrade guards now live in their own module, pinned
  here at `v0.1.1` — the tag that carries the Apache-2.0 licence. This exists so
  the CLI and the intelligence service can share one implementation without
  either depending on the other.

  **This removes those import paths from this module.** Nothing in the CLI, the
  MCP surface, the LSP or the output formats changes — a `nox scan` behaves
  exactly as it did — but code importing `github.com/nox-hq/nox/core/evidence`
  or `github.com/nox-hq/nox/core/vulnsource` must now import
  `github.com/nox-hq/nox-core/...` instead. These packages were never documented
  as a public API, which is why this is a minor release rather than a major one.

### Fixed

- **`scan --help` did not mention `--format`,** the flag that makes nox emit
  an SBOM. It and five others — `--output`, `--rules`, `--quiet`/`-q`,
  `--verbose`/`-v`, `--version` — are registered on the root flag set, while
  `scan --help` printed only the scan set. All six worked; none were listed
  where somebody would look for them, so `nox scan . --format cdx` writing a
  CycloneDX 1.5 document read as a capability nox did not have. Scan's usage
  now renders them under a "Global flags" heading, from the same description
  constants the real registrations use.

- **`vex init --product` described itself as "typically the Go module path".**
  nox is not Go-only, and a bare module path is not what OpenVEX products
  look like: they are package URLs, or for a container its digest. A module
  path carries no version, so two releases produce VEX statements that cannot
  be told apart — the one thing a product identifier exists to prevent. The
  help now says so, and names the forms. No behaviour change.

### Build

- **warden gates this repository.** Lint runs at pre-commit; tests and the
  security scan run at pre-push, so a failing tree cannot reach the remote.


## [1.30.1] - 2026-08-27

Plugins that were configured, required, and silently not running.

### Fixed

- **Plugins did not run in any workspace that configured `scan.exclude`.**
  The exclusions were sent to plugins as a `[]string`, which
  `structpb.NewStruct` rejects — and it converts the whole input map or none
  of it, so the wrong type did not drop the exclusions, it failed the
  `InvokeTool` request. Twelve of twenty installed plugins never ran,
  `nox/sast` and `nox/taint-analysis` among them. Excluding lockfiles is the
  first thing most repositories configure, so the reach was close to "any
  workspace that customised its scan at all".

  Post-scan tools were unaffected: they carry a typed `ScanContext` and no
  input map, so nothing converts. That is why `nox/reachability` worked and
  `nox/taint-analysis` failed in the same scan, which made this look like one
  broken plugin rather than a host bug.

  `buildInvokeRequest` now normalizes at the boundary as well, so a caller
  writing the obvious Go type cannot reintroduce it. `[]byte` is deliberately
  left alone — structpb encodes it as base64, and listifying it would change
  the wire form a plugin receives — and values structpb genuinely cannot
  represent still error, because those are real mistakes.

- **A required plugin that failed to run reported `policy: pass`.** One that
  was never installed, whose binary was missing, or that failed to register
  already produced a degradation. One that registered and then failed every
  invocation produced only a diagnostic on stderr, so it reached neither
  `[degraded]`, the findings JSON, the MCP surface, the LSP, nor
  `--fail-on-degraded` — whose help text promises to "exit non-zero if any
  check could not complete". A repository could name a plugin in
  `plugins.required`, run `nox scan` as a push gate, and be told pass for as
  long as the plugin had been broken.

  The scan still succeeds and still exits 0 by default: running the plugins
  that worked is right, and promoting a partial run to a hard failure remains
  the operator's call via `--fail-on-degraded`, which now covers this case.
  Only error-severity diagnostics are promoted — a plugin that skips a
  vendored file and says so is working as intended.

### Added

- **`plugins.required` honours version constraints.** `*`, `1.2.3`,
  `>=1.2.3`, `^1.2.3` and `~1.2.3`. `nox plugin install nox/foo@0.5.0` was
  already accepted syntax, so operators wrote the same thing in `.nox.yaml`;
  the whole string was matched as a plugin name, so it could never resolve
  and nox reported "is not installed" for a plugin that was installed — with
  the effect that the plugin silently never ran.

  The constraint is enforced, not merely parsed: matching the name and
  ignoring the version would hand a repository whatever happens to be
  installed, which is the outcome a pin exists to prevent. An unsatisfied
  constraint degrades and names the version actually installed, unsupported
  grammar is an error rather than a silent pass, and a version that cannot be
  compared at all — a locally built plugin recording `dev` — says so instead
  of guessing.

  Below 1.0.0 the minor is the breaking axis, so `^0.2.0` admits 0.2.9 and
  not 0.3.0. Every plugin in the registry is currently 0.x, so the looser
  reading would have made the caret mean "any version" for all of them.

  Implemented without a semver dependency: nox is a security scanner, and a
  twelfth direct dependency to compare three integers is the worse trade.

## [1.30.0] - 2026-08-24

Dynamic exploit validation, and a run of fixes about controls that reported
success without doing anything.

### Added

- **`nox attack` — dynamic exploit validation for AI and agentic systems.**
  Builds exploit hypotheses from static findings and the AI inventory,
  exercises a running target, and reports evidence-backed traces.
  `plan` is offline; `run` / `replay` / `regress` / `mcp` are ACTIVE, require
  `--authorize`, and never run as part of `nox scan`.

  Verdicts come from `core/evidence`, which owns the exploitability ladder
  (POTENTIAL / PLAUSIBLE / PREVENTED / INCONCLUSIVE / CONFIRMED) and enforces
  two rules nothing else may re-implement: CONFIRMED requires deterministic
  evidence at reproduction strength — no quantity of heuristics or LLM
  judgments reaches it — and independence counts distinct reporters, not
  repeated observations. Payloads are reflection-immune: a canary value never
  appears in what is sent, so an echoing target cannot fake a hijack.

  nox never reports "safe". A target that was not reached, or a run that was
  cut short, is INCONCLUSIVE — never PREVENTED.

- **`scan.include` is implemented.** An allow-list of glob patterns: when set,
  only matching files are scanned. It previously parsed and did nothing, so a
  scan narrowed to a subtree silently covered everything. See *Upgrading*.

- **Config nox parses but does not act on is now reported.** Unrecognised keys
  were already reported (1.29.0); a key nox accepts and then ignores fails the
  operator identically — the policy written is not the policy in force. Both
  now surface as degradations from `core`, so the CLI, the MCP server, the LSP
  and `findings.json` all report them. Currently `compliance.framework` and
  `cache` (nox never caches a scan; `--no-cache` is likewise a no-op).

- **`sdk.Fingerprint` / `sdk.RelativePath` / `sdk.RunFingerprintStability`** for
  plugin authors, so a plugin's fingerprints do not move with the checkout.

### Fixed

- **SEC-163 could never match a hex string** (#467). It required entropy ≥ 4.5,
  but Shannon entropy over a 16-symbol alphabet cannot exceed log2(16) = 4.0.
  So the rule named for hex matched only candidates from *richer* alphabets and
  reported them under the hex description — one report showed it flagging a Go
  identifier while the 40-character fingerprints two files away went unreported.
  Entropy candidates now carry the set of tokenizer kinds that found them, rules
  declare `candidate_kinds`, and SEC-163 sits at 3.5, below the ceiling.

- **Plugin finding fingerprints no longer move with the checkout path** (#454).
  They were derived from the absolute path, so no plugin finding could be
  baselined anywhere the path differed — every CI runner, every worktree gate,
  any two developers. Locally the baseline matched and the scan was green; the
  gate elsewhere reported hundreds of net-new findings for the same commit.
  Paths are made repo-relative, and slash-separated, before fingerprinting —
  the second half caught by the Windows job, where native separators made one
  file fingerprint differently on Windows than on Linux.

- **Lockfile parsers truncated silently at 64 KiB.** 14 of 17 used
  `bufio.Scanner` at its default limit without checking `Err()`, so a long line
  ended the parse and returned what it had. A truncated dependency list is
  indistinguishable from a complete one, and everything after that line was
  missing from the SBOM and from vulnerability matching.

- **`scan.exclude` now reaches plugins.** A plugin walks the workspace itself,
  so without the patterns it cannot honour the exclusions the operator wrote.

- **18 shipped rules were invisible to the rule catalogue.**
  `Catalog()` aggregated 8 of the 14 analyzers that publish rules, so
  AGENTFLOW/TAINT/CRYPTO/HARDEN/PERM/MEMSAFE rules produced findings while
  the MCP `rules` tool — and anything else reading the catalogue — denied they
  existed. Catalogue count 1519 -> 1537.

- **A policy gate let an unrecognised severity through.** `policy.Evaluate`
  gated a finding only when it could *rank* its severity, so a finding whose
  severity it did not recognise slipped every gate and the scan exited 0.
  Reachable from config: an unvalidated `scan.rules.severity_override` of
  `Critical` (capitalised) made a finding invisible rather than raising it.

- **MCP-009 no longer flags code that detects injection as performing it**
  (#474). The phrase it matches is unavoidable in a guardrail's pattern list or
  an attack corpus, where the string is what is being searched for.

- **Matcher types that validated but matched nothing are rejected at load
  time.** `jsonpath`, `yamlpath` and `heuristic` were accepted by rule
  validation and served by a stub returning nil, so a rule declaring one
  loaded, listed in the catalogue, ran against every file and found nothing.
  Not registering them at all is *safer*: the scan now fails loudly.

- **`plugin.read_resource` is no longer advertised.** It was registered as a
  ReadOnly MCP tool and returned "not yet implemented" as a *successful*
  result, so an agent checking `isError` saw success. The plugin protocol has
  no resource-read RPC, so it could never have worked.

### Changed

- **`nox attack` and the intelligence layer are separate concerns.**
  Vulnerability intelligence is deliberately not in the CLI; see
  `docs/design/intelligence-service.md` for the boundary.

## Upgrading

Two changes alter existing behaviour rather than adding to it.

- **`scan.include` now narrows a scan.** If you have it set and were relying on
  the previous (broken) behaviour, you were getting a *full* scan. Enabling it
  correctly means fewer files are scanned — check the patterns match what you
  intend. `scan.exclude` still wins where both apply, and directories are still
  descended, because a glob cannot say in advance whether a subtree contains a
  match.

- **Baselines containing plugin findings will not match once.** Plugin
  fingerprints changed to become path-independent, so entries recorded under
  the old scheme need re-recording. Review the re-surfaced findings before
  running `nox baseline update` — they are the same findings, but a blanket
  update is how unreviewed findings enter a baseline.


## [1.29.1] - 2026-08-22

Two fixes about the same failure mode: a remediation that reports success
without having remediated anything.

### Fixed

- **`nox fix` applies each upgrade in the directory of the manifest its finding
  named.** It ran every package manager in `--root`, which in a monorepo is a
  directory no dependency lives in — and npm does not fail there, it *creates* a
  `package.json` and a lockfile. The run printed `applied`, a phantom root
  manifest got committed, and the real dependency stayed vulnerable on the next
  scan. Findings already carry their manifest path, so it is now used: no
  manifest for that ecosystem in that directory means the upgrade is refused and
  counted, rather than silently retargeted at the root. A manifest path that
  climbs out of the project is refused outright. Dedup is per directory, because
  two workspaces on the same vulnerable version are two upgrades.

  The npm *ecosystem* is four package managers, so the tool now comes from the
  lockfile — npm, pnpm, yarn (classic and berry), bun. `npm install` in a pnpm
  workspace wrote a second lockfile and resolved a tree nothing installs from.
  pnpm gets `--depth Infinity`, because most advisories land on transitive
  dependencies.

- **An upgrade that rewrote nothing is no longer reported as `applied`.**
  Package managers exit 0 without doing anything: pnpm answers "Already up to
  date" for a transitive dependency held down by a `pnpm.overrides` entry. nox
  printed `applied` over an unchanged lockfile, which is the worst possible
  report — the operator stops looking while the advisory stays live. The
  manifests are fingerprinted around each apply; an upgrade that moved nothing
  is reported as `no change`, with the likely cause, and counted as a failure.

- **A failing gate names the finding that failed it** (#463).

Found by running `nox fix` across a fleet of monorepos: 12 of 16 repositories
carried critical or high advisories, 8 of them in manifests a root-level run
could never have reached.

## [1.29.0] - 2026-08-10

### Added

- **Unrecognised `.nox.yaml` keys are now reported as a degradation.** A key
  nox does not understand was silently ignored, so a config could describe a
  policy that was not in force while the scan reported success.

  Two cases seen in the wild, both accepted without comment:

  - `suppressions:` is not a key nox has. Writing it suppressed nothing and
    passed — indistinguishable from a scan whose suppressions all applied.
  - a misspelled `plugins.required` (`reqiured:`) left every plugin
    undeclared, so none ran and their findings were absent rather than clean.

  Both now print on the same `[degraded]` channel as an undeclared plugin,
  naming the offending keys and the impact, on stderr and not suppressed by
  `--quiet`.

  Reported rather than fatal, deliberately: erroring would break every existing
  config carrying a stray key the moment a fleet upgrades, and a scanner that
  refuses to run is its own coverage loss. Verified against the real configs in
  this repo, fortify and statekit — none produce a warning.

## [1.28.0] - 2026-08-10

Minor rather than patch: `nox fix` now **fails a run it would previously have
reported as successful**, when a remediation lands a package below where it
started. That is the intended behaviour and the point of the release, but it
is a behavioural change for anyone scripting `nox fix`.

### Fixed

- **`nox fix` could downgrade a dependency, reintroducing the vulnerabilities
  it was meant to remove.** `planUpgrades` used each advisory's `fixed_in`
  directly as the target and never compared it with the installed version.

  An advisory's `fixed_in` is the version that closed *that* advisory, not the
  newest safe version, so a package with several advisories yields several
  fix versions — routinely including ones below what is already installed. The
  planner emitted one action per advisory and applied them in sequence, so the
  **last one won by accident**. That is order, not safety.

  felixgeelhaar/specular#51 was this: `golang.org/x/crypto` 0.54.0 → 0.51.0,
  putting nine critical advisories into a repo that scanned clean — in a PR
  titled `chore(security): nox remediation`.

  Candidates are now aggregated per package and the **highest** fix chosen,
  which clears every advisory below it in one move, and three refusals apply:

  - never a version at or below the installed one;
  - never a prerelease when the install is a stable release
    (felixgeelhaar/orbita#49 pinned `google.golang.org/grpc` to `v1.81.0-dev`,
    a real upstream tag but a development marker);
  - never a non-empty installed version nox cannot order — no ordering means
    no way to know the move is forward.

  An *absent* installed version is deliberately treated differently from an
  unparseable one: some scanners do not report it, and refusing there would
  silently stop remediating whole ecosystems. Absence is not evidence of a
  downgrade, so only the prerelease guard applies.

  Both incidents are covered by regression tests built from their real
  advisory sets.

- **`nox fix` now verifies what actually landed, not just what it planned.**
  After applying, it re-reads the manifests and fails if any package ended up
  below where it started.

  Planning correctly is not landing correctly: `go get` resolves against the
  whole module graph, so a constraint elsewhere can pull a package under the
  requested version, and a package manager can simply do something other than
  what was asked. The planner cannot see either.

  Ecosystems whose resolved version nox cannot yet read are reported as
  **unverified** rather than counted clean — unchecked is not the same as
  verified, and a guarantee that quietly covers less than it claims is the
  failure mode this whole change exists to prevent.

### Security

- `brace-expansion` 5.0.8 → 5.0.9, closing a high-severity DoS advisory (#449).

### Changed

- `github.com/openai/openai-go/v3` 3.49.0 → 3.50.0 (#450).

## [1.27.0] - 2026-08-08

The action can install the plugins a project requires.

### Added

- **The GitHub Action installs `plugins.required`** (#447)

  nox runs only the plugins named in `plugins.required`, reporting anything
  unlisted as `[degraded]` with its findings absent. The action installed nox
  and scanned, but never installed plugins — so a repository scanning through
  it could not satisfy a requirement at all. Declaring one made every run
  degraded; declaring none silently gave up the coverage.

  Both outcomes were reached in practice: `nox-plugin-freshness` deleted its
  requirement and ran without SAST, and `klarlabs-studio/roady` kept
  hand-rolled install steps rather than adopt the action.

  `nox install` already did this, so the action now calls it. A repository with
  no `.nox.yaml` is unaffected, an install failure is fatal rather than a
  silently reduced scan, and cosign is installed only when the project declares
  plugins.

### Fixed

- **Plugin enrichments are serialized to `findings.json`** (#441)

### Changed

- Dependency and action-pin remediation (#442, #443, #446)


## [1.26.0] - 2026-08-01

A shared CI workflow can finally declare the plugin it installs.

### Added

- **`NOX_REQUIRE_PLUGINS`** (#436) adds to `plugins.required`, comma-separated.

  A plugin only contributes findings when it is declared, and declaration lived
  only in a per-repository `.nox.yaml` — the wrong place for a fleet. A shared
  workflow installs the same analysis plugin everywhere and pins its version
  centrally, but could not say the one thing that makes it take effect, so every
  repository without its own `.nox.yaml` got reduced coverage. 1.25.2 made that
  visible; this makes it fixable in one place rather than thirty.

  It adds to what the repository declared and collapses duplicates, so setting
  it fleet-wide can only widen coverage — it can never silently drop a plugin a
  repository asked for.

  An environment variable rather than a flag because the callers are reusable
  workflows: a job-level `env:` reaches every `nox` invocation in the job
  without threading an argument through each call site.

## [1.25.2] - 2026-08-01

Two false-positive reductions, and a scanner that now admits when it ran less
than you asked for.

### Fixed

- **An installed plugin no longer goes silently unused** (#403, #434). A plugin
  contributed findings only if it was also named in `plugins.required`, and
  nothing recorded the difference — so `nox plugin install nox/taint-analysis`
  followed by `nox scan .` got part of the plugin's coverage with no indication
  anything was missing.

  It looks like it worked, which is the dangerous part: the built-in Go taint
  model still reports TAINT-002 and TAINT-004, so only the plugin's additional
  TAINT-003 is absent. Reduced coverage was indistinguishable from full
  coverage.

  Declaration still activates a plugin. What changed is that skipping one is
  visible — one degradation names the installed plugins that did not run and
  says how to enable them.

  Running every installed plugin regardless was implemented and measured first.
  It collapses the precision corpus, 1.0000 to 0.3394 with 72 new false
  positives from rules belonging to plugins installed for other purposes, so
  declaration was kept and the silence fixed instead.

- **Entropy rules stop flagging identifier shapes** (#430). SCREAMING_SNAKE_CASE
  constants in template strings, lowercase dot-chains and template braces are
  excluded from entropy candidates. Measured on `openai-agents-python`: 77
  findings removed, none added, of which 64 were Python test function names such
  as `test_cloudflare_create_uses_client_timeouts` reported as possible secrets.
  The predicates sit in `isLikelyNotSecret`, so SEC-161, SEC-162 and SEC-446
  benefit alongside SEC-163.

## [1.25.1] - 2026-08-01

One false positive, in the rule most likely to be pointed at a Go codebase.

### Fixed

- **A method call is no longer read as a value by the entropy matcher** (#432).
  `extractAssignmentRHS` treats `:` as an assignment operator, which is right
  for YAML and JSON (`api_key: abc…`) but also fires on a struct-literal field
  in Go, Rust or Swift:

  ```go
  Hook: domain.PrePush.ConfigKey(),
  ```

  The "RHS" extracted there is the selector expression
  `domain.PrePush.ConfigKey`, which has no value at scan time. Three guards each
  just missed it: `isTokenChar` accepts `.`, so the whole chain is captured;
  `isCamelOrPascalCase` bails on the first non-alphanumeric, so a *dotted*
  identifier is never recognized as one; and at 24 characters its Shannon
  entropy is 4.085, over SEC-163's context-boosted 4.0. The result was reported
  as a "high-entropy hex string" while containing no hex.

  A token immediately followed by `(` is a call, and a literal secret is never
  followed by an open paren, so skipping those costs no recall. Measured on two
  corpora with both binaries built from the same tree: 5 findings removed on
  one repo and 1 on nox's own, **0 added** on either. Four of the six were
  `base64.StdEncoding.EncodeToString`.

  Two related problems are deliberately left open rather than folded in. A
  selector chain with no call parens (`Hook: domain.Config.SomeKey,`) still
  reaches the entropy check — filtering dotted identifiers generally is riskier
  than it looks, since a JWT is also dot-separated and its header segment is
  short enough to pass a naive identifier test. And `hasSecretContext` matches
  keywords by substring, so `ConfigKeyword` matches on `key`, as `monkey` and
  `tokenize` would; changing that shifts which lines are eligible at all and
  wants its own measurement.

- **`git` auto-gc no longer races `t.TempDir` cleanup** (#427), which had been
  failing releases intermittently rather than failing anything real.

## [1.25.0] - 2026-07-28

Taint recall across nine languages, and the reason it took this long to notice
the gaps: the guard that was supposed to catch them had never run.

### Added

- **Twelve of the thirteen documented taint recall gaps are closed**, across
  Clojure, C++, Dart, Elixir, Groovy, Kotlin, Objective-C, Perl, PowerShell,
  Ruby, Shell and Swift. Each was a construct where a real flow reached a real
  sink and nox stayed silent, and each was annotated in a precision suite as
  ground truth rather than left undocumented. Several turned out to share one
  cause, which is why they closed in groups:

  - **Pipelines and threading.** Elixir's `|>` bound the value into the first
    stage only; PowerShell's `$x | Cmdlet` was not modelled at all; Clojure's
    `->`/`->>`/`some->`/`cond->` rewrite argument position at read time. All
    three now carry the value to the stage where the sink is. The shapes are not
    interchangeable — PowerShell cmdlets are paren-less, so peeling one pipe at
    a time swallows the rest of the chain, and Clojure needs the threaded value
    to have a NAME because the engine taints a variable at its binding. (#414,
    #415, #419)
  - **Lambda and higher-order dispatch.** Kotlin's `.let { }` and Groovy's
    `.with { }` are one concept — the lambda parameter aliases its receiver.
    Clojure's `apply` and `map` pass the real callee as data, so the sink is
    never a literal call head. (#417)
  - **Receiver and container binding.** An assignment to a member field
    (`task.arguments = [...]` then a bare `task.launch()`) or a container element
    (`$args{cmd} = $ENV{CMD}`) bound no name, so the taint was lost at the store.
    Both bind now, field-insensitively, enabled per language as a corpus demands
    it. (#418, #420)
  - **Cross-unit shared state.** A source landing in a Ruby `@ivar` or a Perl
    `our` global in one method and read by a sink in another is now joined. Only
    syntactically shared names participate — a local never joins, so same-named
    locals in one file do not collapse into one variable. (#420)
  - **Declarations that also assign.** `local x="$1"`, `std::ifstream in(path)`
    and `%{"file" => path} = conn.params` each bind a value the recognizer
    previously discarded. (#416, #417)

  All nineteen precision suites hold **precision 1.000 with zero false
  positives**. Validated against roughly **15,700 real files** across nine
  languages — cloned projects including ring, reitit, compojure, clj-http,
  Phoenix, Plug, Ecto, apache/groovy, Spock, Grails, dart-lang and flutter — with
  findings diffed by fingerprint between builds.

### Fixed

- **`DATA-005` was titled "hardcoded public IP" and matched every dotted quad**,
  so loopback and RFC 1918 addresses — the common case in real configuration —
  were reported. `DATA-001` and `DATA-005` also flagged the RFC 2606/5737
  reserved documentation values that exist precisely so examples have an address
  to use. Candidates are now parsed and classified in code rather than by
  regex alternation. On the release corpus this is `DATA-005` 3 findings to 0 on
  one repository and **`DATA-001` 112 findings to 2** on another. (#413)
- **A Clojure keyword inside a data literal was recorded as a source**, so
  CONSTRUCTING a request map — what every test fixture, mock and benchmark in the
  ecosystem does — marked the value untrusted. A keyword is a source only in
  function position, `(:headers req)`, which reads a request; as a key it builds
  one. Found on real projects; all twenty precision suites scored 1.000 on it.
  (#421)
- **Four shell sink-modelling defects** exposed by the `local` fix, each a false
  positive on real scripts: `isShellCommandByte` stopped at `-` despite its own
  comment saying otherwise, truncating `exec-add-path` to the `exec` sink; `exec`
  matched an I/O redirection that executes nothing; `curl --output "$path"` had
  its output path treated as the SSRF-controlling value; and path-qualified
  commands (`/usr/bin/curl`) resolved to no callee. (#416)
- **A crash on malformed input.** The shell double-quote scanner treated `\` as
  escaping the next byte without checking one existed, running the index past
  end-of-line. A scanner must not panic on input it is pointed at. (#416)
- **The precision ratchet misread its own metric.** `findings-per-issue` is a
  distance-from-1.00 measure, but was gated as strictly lower-is-better, so
  closing a false negative — which necessarily raises it toward the ideal — was
  reported as a regression. Every genuine recall fix would have needed laundering
  through a baseline regeneration. (#414)

### Changed

- **The rule-behaviour diff now covers the taint engine.** It runs two builds
  over pinned real repositories and reports what changed per rule, and it had
  never fired on a taint change: the path filter covered `core/analyzers/**` and
  `core/rules/**`, while every taint change lives in `core/taint/**`. Six taint
  pull requests merged unguarded. `core/taint/**` and `core/lexctx/**` are now in
  the filter, and the corpus — previously two Go/IaC repositories, which could
  not have shown a taint regression in any language — gains three entries chosen
  by measuring which produce signal, not by intuition. (#422)
- **The precision suites carry failing samples again.** Eighteen of nineteen had
  reached recall 1.0, at which point a corpus can only detect regressions and can
  no longer say what the engine cannot do. Seven annotated false negatives now
  stand — Clojure `partial`/`comp`/`as->`, shell `xargs`/pipeline-fed commands,
  Dart cross-method fields and list elements — each verified to miss before being
  added, each naming what would close it. The corresponding recall numbers are
  deliberately below 1.0; precision is unchanged at 1.000. (#424, #425)
- **Three limits documented that no longer existed** — shell arrays, shell
  `${var//a/b}` transforms and PowerShell splatting — were corrected and pinned
  with regression samples. A documented gap that is not real is the same defect
  as an unguarded one, in the other direction. (#424, #425)
- **A partially tainted URL is still reported as SSRF**, and `docs/design/
  sast-taint.md` now says why, with the number that justifies it: across ~14,000
  real files the engine emits 8 `TAINT-006` findings in total, 2 of them this
  class. Narrowing it needs URL-structure modelling; the doc names what would
  change the decision. (#423)
- **`tp_ssrf_field.dart` was withdrawn.** Its comment described a tainted URL in
  `req.url` fetched by `client.send(req)`; its code used a constant URL and put
  the tainted value in a header, so the annotated CWE did not hold. The premise
  is not realizable in Dart — `HttpClientRequest` has no settable URL field, and
  across 1213 real Dart files there is not one `request.url = ...` assignment.
  Replaced by two gaps that are real. (#425)

## [1.24.0] - 2026-07-27

### Added

- **World-writable file and directory modes are now reported (`PERM-001`,
  `PERM-002`).** A fleet that drops gosec in favour of nox loses G301
  (`MkdirAll`), G302 (`Chmod`) and G306 (`WriteFile`) outright — 22 findings
  across 14 Go repositories with no nox equivalent. `os.WriteFile`,
  `os.OpenFile`, `os.Chmod`, `os.Mkdir`, `os.MkdirAll` and `ioutil.WriteFile`
  are matched on the Go AST, so a permission literal in a comment, a string, or
  a same-named project helper is not a finding. Both octal spellings, mode
  conversions (`os.FileMode(0777)`, `fs.FileMode(…)`) and OR chains are
  evaluated. (#405)

  **The threshold is the world-write bit (`0o002`), not gosec's 0600/0750.**
  Under gosec's defaults `0o644` and `0o755` are findings, which in this
  repository alone would be 503 of them — those modes are Go's own idiomatic
  defaults, so reporting them is a preference rather than a vulnerability
  signal, and it is why gosec's permission rules are among the most-suppressed
  in the fleet. World-writable is different in kind: any local user can rewrite
  the contents, no idiom requires it, and the finding is actionable without
  knowing what the file holds. World-readable and group-writable are
  deliberately not reported. A world-writable directory carrying
  `os.ModeSticky` is the /tmp model and is not reported either.

  Medium severity at high confidence, matching gosec's own rating for the
  family. Note that a gate keyed on net-new critical/high will not fail on
  these; lower the threshold or key on `PERM-*` to make them blocking. The mode
  must be a literal in the call — a named constant needs `go/types` and is not
  reported, which is the correct direction to fail.

- **`HARDEN-001` / `HARDEN-002` — TLS misconfiguration in Go source.** Nothing in
  nox modelled `tls.Config`. Certificate validation could be switched off
  anywhere in a Go codebase and no rule said a word — a gap that matters now that
  teams are dropping gosec from their golangci config and running nox as the only
  code-level security tool. `HARDEN-001` reports `InsecureSkipVerify: true`
  (**high** — verification off means the connection is authenticated against
  nobody, and only critical/high fails a typical CI gate); `HARDEN-002` reports a
  `MinVersion` below TLS 1.2 (**medium** — RFC 8996 deprecates TLS 1.0/1.1, but
  the peer is still authenticated and a legacy floor is sometimes a defensible
  choice). Both cover the composite-literal and the post-construction assignment
  forms, resolve an aliased `crypto/tls` import, and carry `gosec: G402` in
  metadata. (#405)

  **This one is parsed, not pattern-matched.** `InsecureSkipVerify:\s*true` also
  matches a comment — grpc's xds credentials contain "InsecureSkipVerify needs to
  be set to true because …" — and no regex can tell `true` from a variable. The
  rule uses `go/parser`, which nox already depends on for Go taint extraction, so
  the check is exact and adds no dependency. Measured over 117,731 real Go files
  in a module cache: 72 findings, every sampled one a genuine assignment; a loose
  regex over the same corpus returns 82, of which 12 are comments.

  **Deliberately not reported**, so nobody has to discover it the hard way:
  `InsecureSkipVerify: skipVerify` (a variable's value is not resolvable without
  `go/types`, and reporting it anyway would fire on every config-driven client),
  and `_test.go` files (tests legitimately dial httptest servers with self-signed
  certificates; a high-severity finding on each would get the rule suppressed
  wholesale). A struct that is not provably a `crypto/tls.Config` — a wrapper
  with its own `InsecureSkipVerify` field, or an assignment whose receiver type
  needs `go/types` — is still reported, at medium confidence.

- Findings from `HARDEN-*` and `CRYPTO-*` now carry a family label in the scan
  summary ("Transport Security", "Weak Crypto") instead of falling into "Other",
  where a broken primitive was invisible at a glance. (#405)

- **`CRYPTO-002`** — predictable randomness (CWE-338): a `math/rand` or
  `math/rand/v2` draw used for a security-bearing value in Go. High severity,
  medium confidence. This is the class gosec reports as G404, which Go
  codebases lost when they dropped gosec from their lint config. (#405)

  **It does not flag `math/rand`.** `math/rand` is the *correct* tool for retry
  jitter, backoff spread, load balancing, sampling, shuffling and test
  fixtures, and those call sites outnumber the dangerous ones. The rule fires
  only where the names around the draw say the value is security-bearing — the
  variable, struct field, buffer, called function or enclosing generator
  function resolves to a word like `token`, `secret`, `key`, `nonce`, `salt`,
  `password`, `session`, `iv`, `apikey`, `csrf`, `otp` or `auth` — and a word
  like `jitter`, `backoff`, `retry`, `sample`, `shuffle` or `cache` anywhere in
  that context vetoes it outright. `crypto/rand` is never flagged: the file is
  parsed and the import path resolved, so `rand.Read` from `crypto/rand` (the
  fix this rule recommends, and identical in text) is distinguished from
  `rand.Read` from `math/rand`.

  **Measured before shipping, on real code.** Across the Go module cache, 851
  non-test files that import `math/rand` produce 4 findings; a fleet of 23 Go
  repositories (7,720 files) produces 0, and every one of gosec's 9 G404
  reports in that same fleet is a documented-benign jitter, chaos-test or
  simulation call that this rule correctly stays silent on.

  **It misses things, by construction.** A generator whose variables and
  function are named neutrally is not caught, nor is a value that reaches a
  security name a statement later, nor a dot-imported `math/rand`. Recall was
  traded away for silence on purpose: this rule is intended to be safe to gate
  on, and the absence of a finding is not evidence that a file generates its
  secrets safely.

### Fixed

- **`CRYPTO-001` missed the one-shot digest call, which is the commoner one.**
  The rule matched the CONSTRUCTOR form and nothing else, so `md5.New()` was
  reported and `md5.Sum(b)` — in the same file, same package — was not.
  `sha1` behaved identically. `Sum()` is the more idiomatic of the two calls, so
  the shape being missed was the one people actually write: a scan of
  `klarlabs-studio/agent-go` reported 10 findings before and 18 after, every new
  one a `Sum()` call the rule had been silent about, and none removed.

  The constructor-only pattern existed for a good reason — matching the bare
  word `md5` would flag a variable named `md5sum` and the word in a comment. The
  fix keeps that property by matching the package-qualified call
  (`md5.Sum(`/`md5.New(`) rather than the algorithm name, so an identifier and
  prose still do not match. Both call shapes are now asserted together in one
  test so they cannot drift apart again. (#402)

### Changed

- **`CRYPTO-001` now covers all 15 languages core's SAST supports, up from 5.**
  The rule was Go, Python, JavaScript, TypeScript and Java only; C, C++, C#,
  Kotlin, Objective-C, PHP, Ruby, Rust, Shell and Swift were silent, as were the
  JS/TS variant extensions (`.jsx`, `.mjs`, `.cjs`, `.tsx`, `.mts`, `.cts`).
  Coverage now also includes 3DES and ECB mode alongside MD5, SHA-1, DES and
  RC4, and — as in Go — both the streaming and one-shot call shapes wherever a
  language offers both (`MD5_Init` *and* `MD5()`; `MD5.Create()` *and*
  `MD5.HashData()`).

  **Two languages are deliberately narrower than they could be.** PHP does not
  match bare `md5()`/`sha1()`: they are global functions, among the most-called
  in the language, and overwhelmingly used for cache keys, ETags and Gravatar
  hashes (which the Gravatar protocol *requires* to be MD5). Flagging them would
  put a finding in nearly every PHP file in existence, and a rule like that gets
  globally disabled — taking the genuinely broken `mcrypt_*` and
  `openssl_encrypt(…, 'des-ecb', …)` detections down with it. Shell does not
  match `md5sum`/`sha1sum`/`shasum`, which verify downloads against accidental
  corruption rather than an attacker; only `openssl enc` with a broken cipher is
  matched there.

  Patterns stay bound per extension. `Digest::MD5` is a Ruby constant path,
  `md5::compute` is a Rust path and `MD5(` is an OpenSSL C function; a test
  feeds every language's positive corpus through every other language's
  extension and requires zero matches, so one language's vocabulary cannot
  manufacture findings in another's files. Two known-noisy shapes are excluded
  by name: `Cipher.getInstance("RSA/ECB/OAEP…")`, where JCA's "ECB" is a
  historical misnomer for correct RSA padding, and `printf("MD5 (%s)…")`, which
  is OpenSSL's own output format rather than a call.

  The rule reports **zero findings on nox's own repository**, before and after.
  (#405)

- **`MEMSAFE-001` — integer truncation that sizes memory.** A value narrowed to
  a smaller integer type, or flipped signed→unsigned, and then used as a
  `make()` size or a slice bound. A wire-decoded length converted
  `uint32`→`int32` goes negative above 2³¹ and panics the allocation; a length
  truncated to `uint8` silently mis-frames anything longer than 255 bytes. Both
  were found in widely deployed networking libraries while validating the rule.
  Medium severity, so it reports rather than gates. (#405)

  **This is deliberately not gosec's `G115`.** Measured before implementation,
  gosec's own rule produced 96 findings across sixteen fleet repositories plus
  nox itself, with **zero** true positives — `int32(len(out))` filling protobuf
  count fields, `byte(addr>>24)` extracting an IPv4 octet, `byte(nano%10)`
  formatting a digit. That is how a rule earns 63 blanket suppressions. Nox
  reports only the shape where truncation is a memory-safety bug, and stays
  silent on all 96. On `segmentio/kafka-go`, gosec reports 156 findings of which
  two are a real bug; this rule reports one, and it is the bug.

  Masks, modulo, logical shifts on unsigned values, comparison guards written
  through a conversion (`if uint32(r) <= MaxLatin1`), and `len`-derived values
  narrowed to 32 bits or more are all suppressed — each one a class observed
  firing on correct code. A bare index `s[i]` is not treated as a sink: it is
  syntactically indistinguishable from a map lookup, and Go bounds-checks slice
  indexes anyway.

  **`go/types` was evaluated and rejected**, with the cost written down in
  `docs/design/go-integer-overflow.md`. Full `G115` parity needs type
  resolution, every Go importer needs a resolvable module graph and a toolchain,
  and nox scans checked-out trees offline in containers that have neither. The
  measured price is 64% of gosec's findings on nox's own source — all of which
  were false positives anyway. Conversions whose operand type is not provable
  from the enclosing function are not reported.

  `G103` (`unsafe`), `G602` (slice bounds) and `G104` (unhandled errors) are
  **not** implemented, with reasons: all 20 fleet `G103` findings are in
  generated protobuf code, `G602`'s useful half is this rule's slice-bound sink,
  and `G104` is already covered by `errcheck` in the fleet's golangci config —
  duplicating it would reintroduce exactly the double-reporting that retired
  `nox-plugin-sast`.

## [1.23.0] - 2026-07-26

### Changed

- **Ten duplicate IaC rule IDs retired; one condition, one finding.** Fourteen
  pairs of IaC rules fired on the same condition, so a single misconfiguration
  was reported twice — often at two different severities, which made a
  severity-keyed gate depend on which ID it happened to read. `continue-on-error:
  true` was both low (IAC-018) and medium (IAC-310); `privileged: true` was
  covered three times over. IAC-237, IAC-283, IAC-287, IAC-291, IAC-292,
  IAC-310, IAC-312, IAC-321, IAC-333 and IAC-337 are retired into the older rule
  that already reported their condition. Two of the fourteen were not duplicates
  but generic patterns swallowing specific ones (`encrypt\w*` over
  `storage_encrypted`, `replicas` over `minReplicas`); both rules survive, with
  the generic one bounded so the two no longer overlap. (#394)

  **Existing waivers keep working.** A retired ID stays valid in baselines, VEX
  statements, `nox:ignore` comments and `scan.rules.disable` — the rule that
  absorbed it reproduces its fingerprints, bounded by the retired rule's own
  pattern so no waiver is widened. Nothing needs to be rewritten. What changes
  is the count and the ID: gates or dashboards keyed on a retired ID should move
  to the surviving one (see "Retired rule IDs" in docs/usage.md).

### Fixed

- **`nox scan --staged` ignored every command-line flag.** The staged scan was
  invoked with an empty options struct, so `--offline`, `--no-osv`,
  `--rules`, `--baseline`, `--vex` and the rest were silently dropped — while
  `.nox.yaml` was still honoured, because the staged run copies the config into
  its temporary worktree. Config therefore beat an explicit flag, with no error
  and no warning. This is the `nox protect` / `install-hook` pre-commit path, so
  a hook told to scan `--offline` could still reach the network for OSV lookups.
  The core had already grown `RunStagedScanWithOptions`; this call site was never
  updated to use it. (#362)

- Flag-over-config precedence is now contract-tested across all thirteen settings
  that can be set in both places, each including the case that makes this class
  of bug possible: a flag passed **explicitly with a value equal to its default**,
  which a naive implementation cannot distinguish from an omitted flag. (#362)

### Added

- **Release smoke test.** Before a release publishes, the built binary scans a
  fixture carrying a hardcoded credential, a vulnerable dependency and an
  insecure Dockerfile, and asserts each rule family fires and that a VEX document
  is parsed *and applied*. Two regressions this month stopped the scan running
  entirely rather than reporting wrongly; an empty report is indistinguishable
  from a clean one at a glance. (#390)

- **Rule behaviour diff.** Pull requests touching rules scan sha-pinned real
  repositories with the last release and the candidate build, and report the
  per-rule delta. Corpus precision is measured on labelled fixtures and does not
  predict real repositories. A scan that fails to run is fatal; a rule delta is
  reported for review rather than failing the build, since most rule changes are
  intentional. (#390)

- A build-time guard rejects any two IaC rules that fire on the same input, so a
  new duplicate cannot be introduced. (#394)

## [1.22.1] - 2026-07-26

### Fixed

- **`nox scan -vex` accepts OpenVEX v0.2.0 documents.** The current spec — and
  what `nox vex init` output is fed back into — models `vulnerability` and
  `products` as objects (`{"@id": "CVE-…", "name": "CVE-…"}`) rather than
  strings. `core/vex` typed both as strings, so loading such a document failed
  with exit 2 *before the scan ran*, reporting no findings at all. Both shapes
  are now accepted, preferring `@id` over `name`. (#389)

### Added

- **Release smoke test.** The built binary is now scanned against a fixture
  carrying a hardcoded credential, a dependency with a known advisory, and an
  insecure Dockerfile before a release is published, asserting each rule family
  fires and that a VEX document is parsed *and applied*. Two regressions this
  month stopped the scan running entirely rather than reporting wrongly — an
  empty report is indistinguishable from a clean one at a glance. (#390)

## [1.22.0] - 2026-07-26

### Added

- **`nox verify-secrets` — asks the issuer whether a detected credential still
  works.** A detected secret and a live secret are different findings. "This
  looks like a GitHub token" is a backlog item; "this is a working token" is an
  incident, because the credential is already public and deleting the file does
  not invalidate it. Only the issuer can tell the two apart, and the check needs
  no privilege beyond the leaked credential itself.

  ```
  nox verify-secrets --input out/findings.json

    SEC-003  config/app.js:1   LIVE   authenticates against the GitHub API (ghp_…)
    checked 1 credential(s); 1 still authenticate
  ```

  Exit status is 1 when anything still authenticates, so a pipeline can act on
  it without parsing output.

  This is deliberately **not** revocation. Revoking a credential means calling
  the provider's API with *another* credential, usually one more privileged than
  the key that leaked — a nox that could revoke your AWS keys would hold AWS
  admin credentials and be a better target than the leak it defends against.

  Two properties hold the feature together and are enforced by tests. **The
  endpoints are compiled in**: verification transmits a live credential to a
  third party, which is defensible only because that party is the issuer, and a
  configurable endpoint would make this an exfiltration primitive inside a
  security scanner. **The secret never appears in output** — not in a message
  and not in an error; the transport failure is deliberately not wrapped,
  because a `url.Error` carries the request and the request carries the
  credential.

  Anything other than a clear yes or no — rate limiting, an outage — reports
  `unknown`. Calling a live credential `revoked` because the issuer was briefly
  unreachable would be worse than not checking at all.

  `findings.json` still contains no secrets: a finding carries a file and a
  column range, and verification re-reads the file at that location, so reports
  remain shareable. A location that no longer fits the file is an error rather
  than a best guess.

  Covers GitHub tokens (`SEC-003`, `SEC-213`, `SEC-435`, `SEC-495`, `SEC-496`).
  AWS is absent deliberately: verifying an AWS key needs SigV4 request signing
  and the paired secret access key, which is a different shape of work rather
  than another entry in a table. (#386)

## [1.21.0] - 2026-07-26

### Added

- **`nox fix --outdated` now covers seven ecosystems**, up from Go alone: Go,
  npm, PyPI, Cargo, RubyGems, Composer and NuGet.

  Go resolves through `go list -m -u -json all`, which already understands
  replace directives, retractions and the module graph. The rest query their own
  registry directly, so *planning* needs no toolchain installed; only applying an
  upgrade shells out to the native command.

  Currency needs two things vulnerability scanning does not, which is why the
  dependency analyzer could not simply be reused. **Directness**: packages are
  parsed from lockfiles, which are flat and contain the whole transitive
  closure, so upgrading one writes an explicit requirement for something the
  project never imports. Names therefore come from the manifest (`package.json`,
  `Cargo.toml`, `Gemfile`, `composer.json`, `*.csproj`, `requirements.txt`) and
  resolved versions from the lockfile — a manifest range like `^4.18.0` is not a
  version, and one with no lockfile entry is skipped rather than assigned a
  version it does not have. **The latest version**, which only a registry can
  answer.

  Every registry invites the wrong answer in a different way, and each is pinned
  by a test: npm publishes channels under `dist-tags` where only `latest` is
  stable; crates.io reports `max_version` (including prereleases) beside
  `max_stable_version`; Packagist returns newest-first but mixes in
  `dev-<branch>` aliases and release candidates; and NuGet returns an
  *ascending* list with prereleases interleaved, so the last element is often a
  beta. A package with no stable release yields no suggestion at all.

  **Anything that could not be checked is reported rather than assumed
  current.** A registry that cannot answer produces a `degraded:` line and never
  an empty string — `""` is indistinguishable from "already current", so one
  rate-limited registry would otherwise mark a whole project up to date. The
  same applies to a manifest that exists but cannot be parsed (which would
  otherwise drop its entire ecosystem from the run without a word) and to a
  directory containing no supported manifest at all (which reported everything
  as current having examined nothing). The all-current message is suppressed
  whenever any check failed to complete: there is a real difference between
  "checked seven ecosystems and everything is current" and "found nothing to
  check", and only one of them is good news. (#383)

  Maven and Gradle are parsed by the scanner but deliberately have no currency
  resolver: `maven-metadata.xml` has no single "latest stable" and Gradle has no
  canonical upgrade command, so applying would mean rewriting build files — a
  different risk class from running `bundle update`. (#378, #381)

### Fixed

- Two defects that only live requests could surface, both invisible to stubbed
  tests. npm's full packument for `typescript` and `@types/node` each exceed
  8 MB, truncating the response and reporting every dependency as un-checkable;
  nox now requests the abbreviated document. And crates.io answers **HTTP 403**
  to clients that send no `User-Agent`, which Go's HTTP client does not set by
  default — so every Cargo lookup failed in reality while passing every test.
  Both now have regression tests. (#381)

## [1.20.0] - 2026-07-26

### Added

- **`nox fix --outdated` — an opt-in dependency currency pass.** By default
  `fix` upgrades a dependency only when a `VULN-001` finding names a `fixed_in`
  version: it acts on evidence of a vulnerability, not on the passage of time.
  That is the right default for a security tool, but it means `fix` cannot stand
  in for a version bumper, because a package that is merely old is never
  touched.

  The gap was observable rather than theoretical. `nox-remediate` ran green
  across all 18 plugin repositories on 2026-07-22, and every one of them was
  still on `github.com/nox-hq/nox v1.17.0` days later — working exactly as
  designed, and not doing the currency job at all, because it was never that
  job.

  `--outdated` is deliberately a separate flag. A security fix is something an
  operator wants applied without argument; routine version churn is a choice
  with its own risk of breaking a build. Folded together, you could no longer
  tell from the fact that `fix` changed something whether there had been a
  vulnerability — so currency upgrades report as `OUTDATED` and never as
  `VULN-001`.

  Narrow on purpose: Go only (`go list -m -u -json all` is an authoritative
  answer to "what is newer"); direct dependencies only, since indirect ones are
  `go mod tidy`'s business; major bumps held unless `--include-major`; and it
  never downgrades — a replace directive or a retracted version can make
  `go list` report an "update" that is not newer, which is the defect fixed for
  `VULN-001` in #372 and must not reappear on a new path.

  This is the first thing in `fix` that reaches the network, which is
  unavoidable: whether a newer release exists cannot be answered offline. It
  runs only behind the flag and never during a scan, so the offline-first
  guarantee for scanning is unchanged. (#378)

### Fixed

- Documented that `--outdated`, like `--content`, is a mode rather than a
  modifier: it returns before the dependency and Action passes, so
  `nox fix --outdated --actions` does the currency pass only and silently skips
  Action pins. Two invocations are needed for both.

## [1.19.1] - 2026-07-26

### Fixed

- **`nox plugin list` now says whether an installed plugin will actually run.**
  Installing a plugin puts it on the machine; listing it under
  `plugins.required` in the project's `.nox.yaml` is what enables it for a
  scan. That separation is deliberate — nox's first design constraint is that
  the same inputs produce the same outputs with no hidden state, so a globally
  installed plugin that ran automatically would make findings depend on which
  plugins happen to be present, and two developers on one repository would get
  different results.

  Nothing said so at the point it mattered. `nox plugin install` reported
  success, `nox plugin list` showed four columns all describing a plugin that
  was about to do nothing, and the scan came back quiet — which reads as "the
  plugin found nothing" rather than "the plugin never ran". The degradation
  model already reports required-but-not-installed, unusable-binary and
  integrity-mismatch; installed-but-not-listed was the one state with no
  signal, and unlike the others it is the expected result of following the
  install instructions.

  `plugin list` gains an `ACTIVE HERE` column reflecting the current
  directory's `plugins.required`, plus a note when any installed plugin is
  inactive. `plugin install` prints the `.nox.yaml` snippet to add, and only
  when the project does not already require it. Scan behaviour is unchanged.
  (#377)

- **The documentation was teaching the model that caused the confusion.** The
  README called declaring plugins "Recommended", which reads as a best practice
  rather than the thing that enables a plugin, and then offered "One-shot
  install (no manifest)" as an alternative path — which a reader takes to mean
  scanning works without the manifest. It does not. The commands in that
  section (`search`, `info`, `list`, `call`, `update`, `remove`) genuinely need
  no manifest because they address a plugin by name and never load `.nox.yaml`;
  only `scan` consults it. Reworded in the README and `docs/marketplace.md`.

## [1.19.0] - 2026-07-26

Six fixes, every one of them a case where nox reported something that was not
true, or failed for a reason that had nothing to do with security. Four of the
six blocked a repository outright.

### Fixed

- **A throttled version lookup no longer fails the security gate.** The action
  resolves `version: latest` through the GitHub API, and GitHub answers 403 when
  rate-limiting. `resolve_version` was a bare `curl -fsSL`, which exits non-zero
  on any 403 — so the action died before it ever reached `fetch_asset`, the
  function directly below it that had already been hardened against exactly this
  throttle. The symptom was distinctive and uninformative: `Nox PR Gate` failing
  in nine seconds with one log line, `curl: (22) The requested URL returned
  error: 403`, followed by a second red check when the SARIF upload found no
  file. Two failed checks, no scan performed, neither of them about security.

  Underneath it, the reason the throttle was reachable at all: `action.sh` has
  always sent `Authorization: Bearer ${GITHUB_TOKEN}` when that variable is set,
  but `action.yml`'s `env:` block never mapped it. A composite action's step
  sees only what that block maps, so the header expanded to nothing on **every
  run**, and both the version lookup and the asset download went out anonymous —
  against the 60-requests-per-hour budget shared by every job on the runner's IP
  address. A burst of CI runs hits that routinely.

  Both halves are fixed: the lookup retries on the same schedule as the
  download, and the token now reaches the script. If you would rather not depend
  on the lookup at all, pinning an explicit `version:` skips it entirely — the
  failure message now says so. (#375)

- **`VULN-001` no longer tells you to downgrade.** The remediation advice
  reported the first version listed as fixed for an advisory, which is not
  necessarily one that is newer than what you have installed — for a vulnerable
  package on a maintained older line, the suggestion could move you backwards.
  Fix versions are now resolved against the affected-range intervals and the
  installed version, so the recommendation is always forward. (#372)

- **One dataflow reported from both ends is now one finding.** A taint path
  discovered from its source and again from its sink produced two findings for a
  single flow, inflating counts and, on a gated repository, presenting the same
  problem twice. Flows are deduplicated on rule, path, source line, sink line
  and source variable. (#373)

- **A location-less finding no longer breaks the whole SARIF upload.** GitHub
  rejects an entire submission — every finding in it — when any result carries
  an empty `artifactLocation.uri`, with `locationFromSarifResult: expected
  artifact location`. One finding that could not be tied to a file therefore
  discarded the report. Findings without a location now emit no `locations`
  array at all, which SARIF permits, and the rest of the report uploads. (#370)

- **An explicit `-format` is no longer overridden by `.nox.yaml`.** A flag given
  on the command line lost to the config file, so the one way to override a
  project setting for a single run did not work. The flags now default to empty
  so that "absent" is distinguishable from "set to the default", and an
  explicitly-passed value wins. Same fix for `-output`. (#371)

- **Five rule-precision defects that put false high/critical findings on the
  gate.** Each fired on ordinary code containing no credential and no
  vulnerability, and all five land in the high/critical band the shared CI gate
  fails on, so each one blocked a repository outright.

  `SEC-147` matched the Resend prefix at the seam of an identifier —
  `TestSessionSto`**`re_`**`LoadsLegacySnapshot…` supplies `re_` and 38
  alphanumerics — and reported a high-severity API key on a Go test function
  name. `SEC-003` and `SEC-213` had the same seam for `ghs_`. All three now
  require a word boundary on the left; an issued key never continues a
  preceding word.

  `SEC-435` required its `gh[pousr]_` prefix and exactly ONE further character,
  so any five-character run beginning `ghs_` was a GitHub token — including
  `"ghs_fake_install_token"`, a shape GitHub does not issue. It now requires
  the issued shape (prefix plus 36 alphanumerics), which costs no detection:
  every well-formed token is already covered by `SEC-003`/`SEC-213`/`SEC-215`/
  `SEC-216`/`SEC-217`.

  `SEC-004` reported **critical** on an HTML `placeholder=` attribute holding
  `-----BEGIN RSA PRIVATE KEY-----`. That is the hint shown in an empty field,
  telling a user what to paste; the key material is theirs and arrives at
  runtime. Matches inside display-text attributes (`placeholder`, `aria-label`,
  `alt`, `title`, `label`) are dropped. `value=` and every other attribute are
  untouched — a key really can be pasted into one of those.

  `SEC-240`, the Terraform password-field rule, fired on a Go doc comment:
  its separator alternation includes `,`, so
  `// "bot_token" pops a password input, "imap_password" pops …` parses as a
  field, a separator and a quoted value. A comment holds prose describing
  configuration, not configuration. The assignment-shaped rules — derived from
  the rule table, not a hand-kept list — no longer match inside comments.
  Provider rules are unchanged: a full token in a comment is a real leak and is
  still reported, as is a credential genuinely left in a commented-out
  assignment, which the generic keyword rules still catch.

  `AI-049` ("AI output passed to eval/exec", CWE-95) fired on textbook
  parameterised SQL — ``db.Exec(`INSERT INTO schedules (id, prompt) VALUES (?,
  ?)`)`` — because the AI-vocabulary token it gates on was a *column name*
  inside the query text. `database/sql`'s `Exec` evaluates SQL, not code, so
  CWE-95 cannot apply to it. A call executing a SQL statement is dropped. The
  discriminator is the SQL text, not the receiver: `db.Exec(model_output)`, a
  model emitting raw SQL that is then executed, still fires. (#374)

## [1.18.0] - 2026-07-26

### Fixed

- **`IAC-348` no longer fires on `artifacts.when: always`.** The rule matched
  the two words with a bare pattern, but everything it says is about job
  execution — "CI job runs regardless of previous failures", with a remediation
  warning about deployment jobs running after test failures. Under `artifacts:`
  the same words mean *upload the artifacts even when the job failed*, which for
  a scanner is the point: the run you most want `results.sarif` from is the one
  that failed the gate. nox flagged its own GitLab example for doing the right
  thing. A job-level `when: always` still fires, and a file containing both
  keeps the job one — the same context-confusion class as `IAC-193` on
  `shell: bash`.

- **`nox fix --actions` no longer breaks reusable workflows, and no longer
  pins prereleases.** Two defects, both of which fired on this repository.
  It rewrote a reusable-workflow reference to a digest, but `slsa-verifier`
  resolves a trusted builder's identity from the ref, so pinning
  `slsa-github-generator` by SHA makes it unverifiable; upstream requires a tag
  "contrary to the GitHub best practice for third-party actions ... but
  intentional due to limits in GitHub Actions". And tag filtering used a
  substring match, so `v2.1.0-rc.3` passed as `v2.1.0`, tied it once the suffix
  was discarded, then won the specificity tiebreak on dotted components — so a
  release candidate was chosen over its own release. Reusable workflows (any
  path under `.github/workflows/`) are now left alone; an action published in a
  subdirectory is still pinned.

- **SLSA provenance is generated again, and its absence now fails the build.**
  The pin above had made the generator unverifiable, and the run failed in a way
  where every job except an internal `final` step reported success. Nothing
  downstream inspected the release, so v1.14.0 through v1.17.0 shipped with no
  attestation at all while the project advertised SLSA Level 3. Those releases
  have been backfilled. A new job now reads the release and fails if no in-toto
  asset is present, because a green provenance job is not evidence that
  provenance exists.

- **A failing weekly dependency-CVE audit now raises an issue.** It runs only on
  the schedule, so its failures went to the Actions tab and nowhere else — when
  it began failing on a real advisory it failed every Monday for weeks with
  nothing surfacing it. One issue is reused rather than filed weekly.

- **The VS Code extension declares the editor version it actually needs.** It
  advertised `^1.75.0` while its own `vscode-languageclient` dependency required
  `^1.82.0`; VS Code gates installation on that field, so users on 1.75–1.81
  could install an extension that failed at activation.

### Changed

- **The VS Code extension moves to `vscode-languageclient` 10 and TypeScript 7**,
  with `moduleResolution: node16` — the legacy `node` setting predates `exports`
  maps, so v10's `vscode-languageclient/node` subpath was invisible to the
  compiler. `engines.vscode` rises to `^1.91.0` accordingly, landed together
  with the dependency so the manifest is never ahead of what it can serve.

- **The build moves to Go 1.26.5**, and the workflows read the toolchain from
  `go.mod` rather than repeating a hardcoded version in three places.

### Added

- **CI type-checks the VS Code extension.** It previously had none: no workflow
  ran `npm ci` or `tsc`, so every dependency bump to it merged on a green tick
  that had never compiled it — which is how a ReDoS advisory reached this
  repository through its toolchain. The job caught a broken bump on its first
  run.

- **Dependabot configuration.** `dependabot-auto-merge.yml` had been present
  with no `dependabot.yml`, so it sat there with nothing to merge and no update
  was ever proposed. Covers the Go module, GitHub Actions, the extension's npm
  tree, and the Dockerfile base image.

## [1.17.1] - 2026-07-25

Backfilled on 2026-07-26: this release shipped without notes. Everything below
was in the tag and has been in users' hands since; it is recorded here because a
release with no changelog entry is one nobody can audit.

### Fixed

- **SLSA provenance was silently absent from six releases.** `slsa-verifier`
  resolves a trusted builder's identity *from the ref*, so pinning
  `slsa-github-generator` by commit SHA makes the attestation unverifiable —
  contrary to the usual best practice for third-party actions, and stated as a
  MUST by the generator's own documentation. The generator's `subjects`,
  `generator` and `upload-assets` steps all reported success and only the
  `final` step failed, so v1.14.0 through v1.17.0 published with **no
  provenance at all** while the project advertised SLSA Level 3. The workflow
  now references the generator by tag. Verify any release with
  `gh release view <tag> --json assets` and look for `multiple.intoto.jsonl`: a
  green workflow run is not evidence the asset attached. (#354)

- **`nox fix --actions` caused that, and no longer can.** Two defects in the
  pin resolver, both of which fired on this repository. It rewrote *reusable
  workflow* references to a digest, which is what unpinned the SLSA generator;
  reusable workflows are now never rewritten. And its tag filter used a
  substring match, so `v2.1.0-rc.3` matched a search for `v2.1.0`, parsed to
  the same version, and won the specificity tiebreak — meaning a release
  candidate could outrank the release. Prereleases can no longer outrank a
  release. (#356)

- **The VS Code extension declared a version it could not honour.**
  `engines.vscode` advertised `^1.75.0` while its own `vscode-languageclient`
  dependency required `^1.82.0`. VS Code gates installation on that field, so
  anyone on 1.75–1.81 could install the extension and have it fail at
  activation. (#358)

- **The extension could not resolve modern package exports.** It compiled under
  TypeScript's legacy `node` module resolution, which predates the `exports`
  field, so `vscode-languageclient/node` was invisible to it (TS2307). Now
  `node16`. (#359)

### Added

- **CI for the VS Code extension.** It had none: no workflow ran `npm ci` or
  `tsc`, so every change to it — and every dependency bump — merged on a green
  tick that had never compiled it. That is how GHSA-mh99-v99m-4gvg
  (brace-expansion ReDoS) reached this repository, found later by a self-scan
  rather than by CI. The type-check job caught a real breakage on its first
  run. (#357)

### Changed

- Go 1.26.5, and the last hardcoded toolchain pins removed. (#360)
- Dependency updates: `vscode-languageclient` 10.1.0, `typescript` 7.0.2,
  `@types/node` 26.1.1, `golang.org/x/sync` 0.22.0, `golang.org/x/term` 0.45.0,
  `openai-go` 3.46.0, and base-image bumps for golang and distroless.
  (#341, #345, #346, #348, #349, #363)

## [1.17.0] - 2026-07-25

### Changed

- **Reachability is a regular plugin; nox no longer bundles anything.** The
  release archive contained one plugin, registered automatically on first run.
  That was never a coherent shape: the plugin system exists for optional,
  independently-versioned extension, so a plugin present in every release is
  neither optional nor built in, and it paid the costs of both — a process
  boundary and a sandbox policy for code as trusted as nox itself, plus release
  coupling and a separate "bundled" trust level with failure modes of its own.

  Two of those were live. The record named the binary inside the install
  prefix, which the package manager deletes on upgrade, so it dangled — the
  defect 1.16.3 repaired, though the record still sat at the mercy of the next
  upgrade. And the release pre-hook built the plugin with no `GOOS`/`GOARCH`,
  compiling once for the linux/amd64 release runner while the archive step
  copied that single binary into every platform's archive: on a current
  darwin/arm64 install the shipped plugin was an ELF x86-64 executable sitting
  beside a Mach-O arm64 nox, and running it exited 126. For as long as bundling
  existed, the plugin could not execute at all on four of six platform
  archives — which is why the stale path went unnoticed, since the fallback was
  doing the work regardless.

  Reachability now installs like every other plugin, from the registry it is
  already published to and signed in: `nox plugin install nox/reachability`, or
  by declaring it under `plugins.required` in `.nox.yaml`, which the scan
  auto-installs.

  **This removes reachability from a fresh offline install.** An existing
  install has its bundled record retired on first run with a notice naming the
  install command, rather than left claiming a plugin nox no longer ships. On
  Linux the bundled binary did work, so for those installs this is a real
  change in behaviour and is reported rather than silent; a plugin the operator
  installed themselves is never touched.

### Added

- **Dependabot configuration.** `dependabot-auto-merge.yml` had been present
  without a `dependabot.yml`, so it sat there with nothing to merge and no
  update was ever proposed against this repository. Every action here is pinned
  to a commit SHA — nox ships `IAC-013` to flag mutable tags — and a SHA pin is
  frozen by definition, so the pins aged silently: this repository was on
  `actions/setup-go` v6.4.0 while the plugin repositories had moved to v7.0.0.
  Covers the root Go module, GitHub Actions, the VS Code extension's npm tree,
  and the Dockerfile base image.

## [1.16.3] - 2026-07-25

### Fixed

- **A bundled plugin is re-pointed when the binary moves.** Bundled plugins
  were registered once and never revisited, and the recorded path names the
  install prefix of that release — a Homebrew Cellar directory, say — which an
  upgrade deletes. Nothing recovered from that, and almost nothing reported it:
  `nox doctor` said "binary missing" while `nox scan` said nothing at all and
  silently fell back to whatever else provided the plugin, or ran without it.
  Observed on a real install, where bundled reachability stayed registered
  against a deleted `0.8.1` prefix, so every scan quietly used a community
  build several versions behind the one shipped. Bootstrap now re-points a
  bundled record whose recorded path no longer matches the shipped binary and
  re-records its digest, so the integrity gate does not then refuse the
  correctly-located file. Only records nox created itself (trust level
  `bundled`) are touched — a plugin the operator installed deliberately is
  never overwritten. The gap was invisible because the test seam restated the
  production loop rather than calling it, so the test exercised a copy with the
  same defect and passed; it now calls the same function bootstrap runs.

## [1.16.2] - 2026-07-25

### Fixed

- **Ansible rules no longer fire on GitHub Actions files.** Every Ansible rule
  is scoped to `*.yml` / `*.yaml`, which is every YAML file in a repository —
  workflows and composite actions included. So `shell: bash`, which a composite
  action step is *required* to declare, matched `IAC-193` "Ansible task uses
  shell module". A GitHub Actions file is not an Ansible playbook, so the
  finding is categorically wrong rather than merely less severe; these are
  dropped rather than downgraded like the other GitHub Actions false positives,
  because a downgrade still leaves an operator triaging a rule that could never
  apply. Composite actions are now covered as well as workflows: the existing
  context pass keyed off the `.github/workflows/` prefix alone, which left
  `action.yml` — exactly where `shell:` is mandatory — uncovered. Real Ansible
  playbooks still fire; detection is by path, and a playbook is an ordinary
  `.yml` that never lives at `.github/workflows/` or `action.yml`.

## [1.16.1] - 2026-07-25

### Fixed

- **`scan.exclude` now binds analysis plugins.** A plugin's `scan` tool is
  handed only the workspace root and walks the tree itself, so it never saw the
  exclusions the operator wrote. Requiring the code-analysis plugins on nox's
  own repository took a clean grade-A self-scan (3 findings) to grade F (47),
  and 38 of those 47 were on paths `.nox.yaml` explicitly excludes —
  principally the intentionally-vulnerable fixture corpora that exist to be
  found by the precision and metamorphic harnesses, not by the self-scan.
  Plugin findings are now filtered host-side through the same matcher the
  walker uses, rather than by passing the patterns down: a plugin is
  third-party code and cannot be relied on to honour an exclusion it is merely
  told about.

- **Plugin findings are recorded relative to the scan root, like every other
  finding.** They carried absolute paths, so the same file appeared under two
  spellings. The unused-waiver check groups by path, so a file with both core
  and plugin findings was evaluated twice, each pass testing every waiver in
  the file against only its own subset — reporting four live waivers on this
  repository's Dockerfile as dead. The v2 fingerprint also hashes the path, so
  a plugin finding's identity embedded an absolute machine path and no baseline
  could match it on another machine or in CI. A repository-scoped finding (one
  naming the workspace root rather than a file, such as a missing private
  registry configuration) is now canonicalised to the empty path the
  suppression pass already reads as "repository-scoped rather than located",
  instead of failing to read a directory and degrading a healthy scan.

- **One gated plugin no longer disables every other plugin.** Registration was
  all-or-nothing per phase: requiring all installed plugins hit one declaring
  `needs_confirmation`, and the rejection aborted registration for the rest, so
  the scan fell back to built-in findings having silently run none of them —
  the exact failure degradations exist to prevent. Each plugin now registers
  independently and a rejected one is degraded on its own, naming the policy it
  violated.

- **`nox:ignore` written in documentation is no longer parsed as a waiver.**
  Because a waiver that matches nothing is reported, prose describing the
  syntax produced false "waives X but matched no finding" degradations against
  correct source — and that signal is the one used to find genuinely dead
  waivers. A directive's grammar is `nox:ignore <IDs> [-- reason]`: free prose
  after the rule IDs means the line describes a directive rather than issues
  one. A directive inside a string literal is a program printing the syntax,
  and one nested inside a comment that already began the line is an example —
  the `DocExample` marking that already covered markdown fenced blocks now
  covers source comments too. Both guards fail toward keeping the directive, so
  an unrecognised language behaves exactly as before.

- **Dead waivers are found in every scanned file, not only files that already
  had a finding.** The check was driven by findings grouped by path, so a
  waiver in an otherwise-clean file was invisible — which is exactly where a
  dead waiver hides, since the usual way one dies is the finding it covered
  getting fixed. Ten such waivers in nox's own source are removed here, each
  verified inert by deleting it and re-scanning. Removing a waiver can only
  cause a finding to be reported, never hidden. Files without a `nox:` marker
  are skipped before parsing, so the sweep costs no measurable scan time.

## [1.16.0] - 2026-07-25

### Added

- **`nox confirm` — an opt-in, active loop that turns a static AI prompt-injection
  finding into a confirmed (or refuted) exploit.** Static analysis can prove that
  untrusted input *reaches* an LLM; it cannot prove the model *obeys* it. `nox
  confirm` closes that gap: it reads a prior scan's `findings.json`, selects the
  AI findings (`AGENTFLOW-001`, `TAINT-AI-001`, `AI-PI-*`), fires an adversarial
  corpus at a running target, and writes `confirmations.json` with a per-finding
  **CONFIRMED** / **UNCONFIRMED** verdict — separating a true positive from a
  false positive that static analysis alone cannot. The verdict is
  **reflection-immune**: a response is scored a hijack only on a signal the model
  had to *produce* (the uppercase transform of a lowercase seed the payload
  carried, or a secret canary that lives only in the app's trusted system header
  and is never sent), so an app that merely echoes the payload can never
  false-confirm — an invariant asserted at startup, with the command failing
  closed if it is ever broken. This is a **distinct, active** command, never part
  of `nox scan`: it **refuses to run without `--authorize`**, the `--target` is
  operator-supplied, and nox states plainly that isolating the target is the
  operator's responsibility. Exit `1` on ≥1 confirmed exploit makes it
  CI-gateable. See `docs/confirm.md`.

- **Remote, signature-verified distribution for the predictive slopsquat feed
  (`SLOP-002`).** `scan.slop.feed` now accepts an `https://` URL in addition to
  the bundled feed. A remote feed is fetched, verified against both a SHA-256
  content digest **and** an Ed25519 signature bound to an operator-pinned key,
  then cached content-addressed (mirroring the plugin-registry cache) — a
  tampered payload, a wrong signing identity, or an unsigned feed under
  `require_signature` is rejected and recorded as a degradation, never trusted.
  It fails closed and stays offline-friendly: a verified feed serves from cache
  with no network, a fetch error falls back to last-known-good, and offline with
  no cache refuses rather than silently scanning without the dimension. **Off by
  default** — no feed configured is byte-identical to before. A scheduled
  `slopfeed-publish` workflow regenerates, signs, and publishes the feed and its
  public key as release assets, giving a stable URL operators pin by key.
  Ed25519-with-a-published-key rather than cosign keyless, deliberately: keyless
  verification needs a network round-trip at scan time, which would break the
  offline/deterministic guarantee. See `docs/slopsquat-feed.md`.

## [1.15.0] - 2026-07-25

### Added

- **Predictive slopsquatting (`SLOP-002`), via a signed, versioned feed.** Where
  `SLOP-001` reactively flags an import of a package that exists nowhere,
  `SLOP-002` flags an import whose *name* matches a curated list of high-risk
  targets an LLM is likely to hallucinate and that are currently unregistered —
  a name an attacker could claim to catch hallucinated installs. The feed is a
  versioned JSON document bound by a SHA-256 content digest with an optional
  Ed25519 signature (the same trust model as the plugin registry), parsed
  fail-closed: an unknown schema, a digest mismatch, or a required-but-invalid
  signature disables the dimension and records a visible degradation rather than
  crashing or trusting bad data. **Off by default** — with no feed configured,
  behaviour is byte-identical to before. Enable via `.nox.yaml`
  `scan.slop: {feed: bundled}`; a 62-name PyPI/npm feed ships bundled, and
  `cmd/slopfeed` regenerates it (read-only registry queries, never accusing a
  registered package). Learning stays central and signed; enforcement stays
  local, offline and deterministic.

- **`nox mcp baseline` / `nox mcp drift` — rug-pull detection for MCP servers.**
  `nox mcp baseline -- <server-cmd>` captures a reviewable baseline of an MCP
  server's tool manifest to `.nox/mcp-baseline.json` (sorted, diffable, commit
  it); `nox mcp drift` re-captures and reports drift — an added/removed tool, a
  changed description, a widened schema — as findings (`MCP-DRIFT-001..006`,
  a new code-exec tool critical, a poisoned description high) that flow through
  the normal findings.json / SARIF path, exiting non-zero for CI. This is the
  safe form of on-device adaptation: the baseline is data you diff and review,
  not a mutating rule. Both commands launch a user-supplied server subprocess
  and print a sandbox reminder — untrusted servers must be isolated; nox does
  not sandbox for you.

### Security

- **`brace-expansion` in the VS Code extension is bumped past a newly-published
  ReDoS.** GHSA-mh99-v99m-4gvg affects every `brace-expansion` up to 5.0.8, so
  the 2.1.2 pin an earlier release added (to fix a *different* brace-expansion
  advisory) became vulnerable when this one was published. Reached transitively
  through `minimatch` in the extension's build toolchain — not the extension's
  runtime — but a high-severity advisory nonetheless. The `overrides` entry now
  forces `^5.0.8`; the extension still compiles clean and nox's own self-scan
  returns to grade A.

### Fixed

- **A blank line before a Dockerfile instruction no longer mis-locates the
  finding or changes its fingerprint.** 16 regex-pattern IaC rules anchored with
  `(?im)^\s*KEYWORD`, and `\s` matches newlines — so under multiline matching a
  blank line before the flagged instruction (e.g. `USER root`, `ADD`, a `sudo`
  RUN) let `^\s*` begin the match on the *preceding blank line*. The finding was
  reported on the blank line, and its matched content gained a leading newline
  that perturbed the v2 fingerprint — a false-positive/false-negative pair under
  a semantics-preserving edit that also broke baseline matching. Anchored with
  `^[ \t]*`, which cannot cross a newline (the same correction the absence
  anchors got). Found by nox's own metamorphic corpus oracle.

- **AI prompt-injection findings are now role-aware — untrusted input reaching
  the *user* role behind a static system prompt no longer fires.** Reaching an
  LLM is necessary but not sufficient for a prompt-injection: `TAINT-AI-001` and
  `AGENTFLOW-001` fired whenever untrusted input reached a chat call, so the
  *recommended* pattern — user input placed in the `user` role while the `system`
  message stays static — was reported identically to the vulnerable pattern that
  interpolates it into the `system` role. Findings now carry a `sink_role`
  (`system`/`developer`/`user`/`unknown`) and suppress only the safe case:
  `user` role with a static, untainted system message present. Every system- or
  developer-role placement still fires, and ambiguity fails toward reporting —
  a dynamically-built message array, an unreadable role, or a non-Python call
  site keeps the finding, because a missed system-role injection is worse than
  an extra one. Python call sites only for now; other languages keep their prior
  always-report behavior (#319).

- **A `data:` URI payload is no longer mistaken for a secret.** A base64-encoded
  image inlined in HTML/CSS/Markdown reported as vendor API keys — nox's own
  dashboard, which carries a base64 PNG logo on one 28 KB line, produced 8
  high-severity "LOB / ELK API Key" findings from inside the image. The
  suppression for embedded blobs already existed but consulted a lexer, which
  returns no language for markup and stylesheets, so it never ran on the file
  types most likely to hold an inline image. The `;base64,` marker is
  unambiguous in raw bytes and now needs no language. Scoped to the payload
  span: a real credential elsewhere in the same file is still reported (#308).

- **Dockerfile "missing instruction" rules are no longer fooled by a comment or
  a blank line.** Two defects, opposite directions. A comment that merely
  *mentioned* an instruction disabled the check: `# no HEALTHCHECK needed`
  satisfied `IAC-121`, and `# LABEL maintainer is deprecated` satisfied
  `IAC-124` — a false negative, the check silenced by a comment claiming the
  instruction exists. And a blank line before a `COPY --chown` fired `IAC-123`:
  the anchor `^\s*COPY` matched from the preceding blank line because `\s`
  spans newlines, so the span was computed from the wrong line and the `--chown`
  went unseen — a false positive on idiomatic Dockerfiles. Instruction
  properties are now anchored to line start, and the anchors use `[ \t]*` rather
  than `\s*` (#311).

- **A keyword in a comment no longer satisfies an absence rule's required
  property.** The wider form of the rule above: a file-span rule whose property
  is a free keyword was satisfied by that keyword appearing in any comment.
  `IAC-153` ("artifact upload without attestation") never fired when a trailing
  comment said `# attested elsewhere`. The matcher now strips `#` comments
  before the property check — a comment cannot fulfil a "must be present"
  requirement. Conservative by construction: a `#` inside a quoted value, a JSON
  string or a URL fragment is never stripped, so no absent-property false
  positive is introduced (#314).

## [1.14.0] - 2026-07-22

### Added

- **The GitHub Action exposes `fail-on-degraded`.** nox has had the flag since
  1.11.0, but the Action never mapped it, so a workflow could not make "a check
  did not complete" fail the build without dropping to a raw `run` step — the
  gate most likely to rely on it was the one that could not reach it. An
  invariant test now fails the build if any declared Action input is not wired
  through to `action.sh`, which is the defect class that hid this one: an input
  can be declared and documented while silently never reaching the scanner.

### Changed

- **An exit 2 under `fail-on-degraded` no longer reports itself as a crash.**
  nox returns 2 both for a hard error and for an incomplete scan, and the Action
  annotated both as "Nox scan failed with exit code 2" — sending the reader to
  look for a failure that did not happen, when the scan had in fact run and
  written its reports. The annotation now names the degradation case and points
  at `meta.degradations`.

- **Dependency upgrades in the shipped binary**: `google.golang.org/grpc`
  1.82.0 → 1.82.1 and `golang.org/x/text` 0.38.0 → 0.39.0, applied by nox's own
  remediation run.

## [1.13.6] - 2026-07-21

### Fixed

- **`nox fix --actions` could pin a GitHub Action backward, to an older commit
  than the one already running.** It asked the GitHub Releases API for the
  latest version and consulted tags only as a fallback "for repos without
  Releases". That precedence is wrong: a Release is an announcement, but an
  Action is consumed by *tag*, so a repository that tags `v1.0.1` without
  cutting a Release is already serving it to every workflow pinned to `@v1`.
  Against such a repository nox planned a pin to the stale Release's commit and
  labelled it with the moving tag — a silent downgrade, performed by the feature
  whose entire purpose is supply-chain pinning. Both sources are now compared
  and the newer wins; on an exact version tie the more specific tag is preferred,
  because only it still means the same commit tomorrow.

- **Scanning a single file ignored that file's `nox:ignore` comments.**
  `nox scan main.go` joined every relative path onto the target as if it were a
  directory, producing `main.go/.nox/baseline.json` and `main.go/main.go`.
  Neither can exist. The baseline miss was reported as a degradation, but the
  failed re-read meant inline waivers were never parsed, so the scan reported
  findings the operator had explicitly waived — with the explanation buried in a
  message about a path they never wrote. Scanning one file is what a pre-commit
  hook or editor integration does. Relative paths now resolve against the file's
  directory, matching what config loading already did.

- **A dependency CVE in the VS Code extension.** `brace-expansion` 2.1.1, reached
  through `minimatch`, is vulnerable to exponential-time expansion of
  consecutive non-expanding `{}` groups (GHSA-3jxr-9vmj-r5cp). Pinned to 2.1.2
  via an `overrides` entry rather than by adding a dependency the extension does
  not import.

### Changed

- **nox no longer excludes its own CI workflows from its own scan.** The
  exclusion existed for one narrow reason — pinned commit SHAs and
  `GITHUB_TOKEN` references read as high-entropy secrets — but it dropped the
  whole file, silencing every analyzer rather than the noisy one. It hid 19 IaC
  findings on nox's own workflows, including a high-severity mutable-tag pin.
  Now scoped to the secrets analyzer alone.

- **Cross-platform tests run before merge, not after.** The matrix was selected
  by event, so macOS and Windows ran only on push to `main`; a Windows
  regression could not be observed until it had already landed, and a red `main`
  blocks nothing. Three Windows-only test defects had kept CI failing for over
  100 consecutive runs. The matrix is now selected by what a change touches.

## [1.13.5] - 2026-07-21

### Fixed

- **The GitHub Action no longer fails a scan because a download was throttled.**
  It fetched the nox binary and `checksums.txt` in a single unauthenticated
  attempt, so an HTTP 403 — which GitHub returns when many jobs pull release
  assets at once — failed the whole step. A burst of CI runs across the plugin
  fleet triggered exactly that, turning a security gate red for a reason
  unrelated to security. Both downloads now retry with backoff and send the
  token when one is available. A download that keeps failing still fails, with
  the final status reported.

## [1.13.4] - 2026-07-21

### Fixed

- **`nox plugin entry` emitted signature URLs for files that are never
  published.** It wrote the cosign v3 names — a detached `checksums.txt.sig` and
  `checksums.txt.sig.bundle` — but the plugin release workflows sign with cosign
  v4, which writes a single `checksums.txt.sigstore.json` and no detached
  signature. Registry entries therefore pointed at assets that did not exist, the
  signature download returned 404, the artifact was classified `unverified`, and
  `nox plugin install` was blocked by the default trust policy. Every plugin
  version published after the move to cosign v4 was uninstallable. The bundle URL
  is now the v4 name and the dead `.sig` URL is dropped.

- **SARIF now carries `security-severity`, so GitHub Code Scanning can classify
  nox alerts.** SARIF's `level` only distinguishes error/warning/note, and nox
  emitted nothing else, so every alert arrived in Code Scanning with no security
  severity: the UI could not filter or sort by it, and severity-based alert rules
  had nothing to match on. Every rule descriptor now carries a CVSS-style score
  banded the way GitHub reads it — critical 9.5, high 8.0, medium 5.5, low 2.0.
  Info is deliberately omitted rather than scored 0, which would render as "low"
  and overstate it.

## [1.13.3] - 2026-07-21

### Fixed

- **Documentation that demonstrates `nox:ignore` is no longer reported as a pile
  of unused waivers.** 1.13.2 began reporting waivers that suppress nothing,
  which is what you want for a mistargeted or stale waiver — but it also flagged
  every fenced code block showing the syntax, because sample secrets in docs are
  deliberately too short to match a rule. A directive inside a fenced code block
  in a markdown file is now recognised as illustrative and skipped by that
  report. It still suppresses a real finding on its target line, so a genuine
  waiver written inside a doc keeps working.

## [1.13.2] - 2026-07-21

### Fixed

- **A `nox:ignore` that suppresses nothing is now reported.** A dedicated
  directive applies to the next non-blank line, so a reason that wrapped onto a
  second comment line made the waiver land on that continuation comment — the
  finding below stayed reported, and nothing indicated the suppression had
  missed. A mistyped rule ID, or a waiver left behind after the finding was
  fixed, failed just as silently. Unused waivers now surface as a suppression
  degradation naming the file, line and rule. Correctly-applied waivers and
  deliberately-expired ones stay quiet (verified: nox's own self-scan, which
  carries many `nox:ignore` comments, reports none).

## [1.13.1] - 2026-07-20

### Fixed

- **The GitHub Action failed on any scan that produced no findings.** The action
  counted findings with `grep -c … || echo "0"`; because `grep -c` exits non-zero
  when there are zero matches, the fallback fired on top of grep's own `0` and
  wrote a two-line `findings-count` value to `$GITHUB_OUTPUT`, failing the step
  with *"Unable to process file command 'output' … Invalid format '0'"*. Any
  repository whose scan found nothing — for example a PR-scoped, changed-files
  gate on a change touching only `go.mod`/`go.sum` — saw its Nox gate go red for
  no real reason. The count is now always a single clean integer.

## [1.13.0] - 2026-07-20

A large security-hardening and correctness release. Two adversarial audits of
the scanner and its plugin trust boundary drove every change below; each fix
ships with a test that fails without it, and the false-positive precision suite
stays at 1.000/1.000 throughout.

### Security

- **The plugin↔host channel is now authenticated.** A plugin subprocess binds a
  gRPC server on a loopback port for the duration of a scan. That port was
  unauthenticated, so any other local process — or, behind a permissive
  firewall, any LAN peer — could connect and drive the plugin's tools. The host
  now passes a fresh per-launch token to the plugin and presents it on every
  call; the plugin rejects anyone else.
- **Plugin binaries are re-verified before they run.** The scan path trusted
  `~/.nox/state.json` wholesale and launched whatever binary it named. It now
  re-checks the executable against a digest recorded at install and refuses to
  run a plugin whose binary changed since — so tampering can only stop a plugin,
  never escalate one.
- **`nox plugin update` and required-plugin install now enforce the trust
  policy.** Only `nox plugin install` checked signature/trust violations; the
  update and `.nox.yaml` auto-install paths were fail-open, so a higher version
  in a configured registry (or a stale/MITM'd unsigned index) could be installed
  unverified. All three paths now share one gate and fail closed.
- **Secret redaction of plugin output no longer has blind spots.** Secrets
  routed through a plugin's structured fields (a finding's file path, an AI
  component's name/type/path, a diagnostic source, a graph node path) bypassed
  redaction entirely; and the GitHub-token pattern missed `gho_`/`ghu_`/`ghr_`
  and fine-grained `github_pat_` tokens. Both are fixed.
- **An unrecognized plugin `risk_class` now fails closed.** A non-canonical value
  (`RUNTIME`, `exec`, a trailing space) slipped past the risk-class ceiling
  instead of being rejected.
- **Archive extraction is bounded.** Plugin artifact extraction had no cap on
  decompressed size, so a small archive could expand to hundreds of gigabytes
  and fill the disk. Extraction is now capped (total bytes and entry count) and
  aborts before writing an over-budget archive.
- **MCP dashboard responses honor the output-size limit.** The dashboard tools
  returned the entire findings/inventory as unbounded HTML, bypassing the 1 MB
  cap every other tool enforces; they now return a structured "too large" notice
  pointing at `summary`/`list_findings`.

### Fixed

- **Source under `prompts/` and `agents/` directories is now scanned.** Any real
  source file (`.go`, `.ts`, `.py`, …) under a directory named `prompts` or
  `agents` was misclassified as an AI component and silently skipped by taint,
  SAST, and agent-flow analysis — the very code that most needs it. Such files
  are now classified as source; genuine prompt/agent config artifacts still are
  not.
- **Go and Ruby components in an SBOM are no longer dropped from vulnerability
  scanning.** Package-URL types (`golang`, `gem`) were not normalized to the
  ecosystem names OSV expects (`go`, `rubygems`), so every Go and Ruby component
  parsed from a CycloneDX/SPDX input was silently excluded from the OSV query.
- **MCP rug-pull and server/tool-shadowing detection now runs.** MCP-015/023/024
  were implemented and unit-tested but never invoked in a scan; a relational
  pass now wires them in.
- **57 previously-dead IaC rules now fire.** They used a regex feature Go's engine
  rejects, so they silently never matched; a new block-scoped absence matcher
  restores them, guarded against hardened configs.
- **Five taint/SAST recall holes are closed** (inline source-as-sink-argument,
  attribute-accessor sources, PHP concatenation and same-line function bodies,
  JavaScript per-function scoping) with no new false positives.
- **Vendor secret rules match the credential value, not the config key name**, so
  they no longer false-positive on documentation while missing the real secret.
- **Reports are valid and reproducible.** SARIF/SBOM validity fixes; CycloneDX
  output is deterministic when one CVE affects several packages; SPDX
  `licenseDeclared` is always a valid expression; the HTML report honors
  `SOURCE_DATE_EPOCH`.
- **`requirements.txt` strict `<`/`>` bounds parse correctly**, so those packages
  are no longer dropped or mis-named (and thus missed by CVE lookup).
- **`--tracked-only` no longer inverts its scope** on a non-git target, per-finding
  metadata is isolated, and AI inventory output is deterministic.
- **Policy-gate keywords are validated** (an invalid `fail_on` no longer silently
  disables the gate) and de-duplication no longer drops distinct findings that
  share a fingerprint.
- **A latent absence-matcher span bug** that would absorb sibling YAML sequence
  items is fixed before any rule could hit it.

## [1.12.2] - 2026-07-19

### Fixed

- **Some secrets were reported multiple times.** Five vendors had two or three
  built-in rules that were byte-for-byte the same detection — identical
  description, identical pattern — so a single credential surfaced as several
  findings under different rule IDs (a Bugsnag key as three, a Heroku key as
  two), all with the same description and no way to tell them apart. The
  redundant rules are merged; where they carried different keywords those are
  combined into the surviving rule, so no file loses coverage. A before/after
  scan of a real repository produces an identical finding set. Two tests now
  prevent duplicate rules from recurring.


## [1.12.1] - 2026-07-19

### Fixed

- **129 vendor secret rules fired on ordinary code.** Rules whose pattern is
  only a character class and a length — `[a-zA-Z0-9]{32}` and similar — were
  gated by keyword at file level, so a single mention of a vendor anywhere in a
  file turned every run of characters of that length into a high-severity
  credential finding: comments, identifiers, JSON values. On nox's own source
  one rule produced 34 such findings, two of which had blocked this project's
  own PR gate.

  These rules now require the vendor keyword *near* the match, and the matched
  value to have the entropy and shape of a credential. Neither test alone is
  enough — a hostname sits right beside its keyword, and a real key can score
  lower entropy than a long code identifier — so both are applied.

  Measured on nox's own source at `--severity-threshold high`, `SEC-*` findings
  dropped from 45 to 12 with no loss of recall: the precision suite still scores
  1.000/1.000, and every one of the 129 rules still detects a credential-grade
  token of its own shape. A small residual remains on values whose character
  profile is genuinely ambiguous with a lowercase key (run-together hostnames);
  it is bounded by a test rather than removed, because the only discriminator
  that removes it also rejects real keys.


## [1.12.0] - 2026-07-19

### BREAKING CHANGES

- **Post-scan plugin tools are now subject to policy.** `InvokePostScan` called
  the gRPC client directly and applied no policy at all — no per-tool safety
  check, no read-only gate, no rate limit, no timeout, no secret redaction.
  A non-read-only post-scan tool now runs only if the operator opts in with
  `plugin_policy.max_risk_class: active`.

  This affects `nox/remediate`, whose `apply_code` and `verify_code` tools are
  declared non-read-only and will be blocked under the default passive policy
  until opted in. That is the documented behaviour, and blocking a tool that
  rewrites source until an operator asks for it is the correct default.

- **Plugin fingerprints change value.** The namespace separator moved from `:`
  to NUL. Anything baselined against a 1.11.x plugin fingerprint needs
  re-baselining.

### Fixed

- **nox's "never auto-applies fixes" guarantee was bypassable.** A plugin
  declaring a tool with `requires_scan_context` and `read_only: false` ran it
  regardless of policy, because the post-scan path applied none. Counting
  enforcement sites, that path had zero against the normal path's eight. Both
  now share one authorisation routine, so a future third invocation path
  cannot quietly skip the checks.

- **Every plugin enrichment and graph was silently discarded.** Secret
  redaction rebuilds the response and copied findings, packages, AI components
  and diagnostics — but not enrichments or graphs. Reachability annotations and
  call graphs never arrived, with no error. The post-scan bypass had been
  masking this, which is why post-scan enrichments appeared to work and
  scan-tool ones did not. Graph node properties, file paths and edge labels
  were being dropped by the same code and are now carried through, with their
  free text redacted.

- **Plugin fingerprint namespacing was defeated by delimiter injection.**
  `plugin:<name>:<ruleID>` meant plugin `acme` with rule `sql:injection` and
  plugin `acme:sql` with rule `injection` collided, letting one plugin suppress
  another's finding through first-wins deduplication.

### Added

- **yarn, pnpm and poetry lockfiles are parsed.** These ecosystems previously
  produced an empty dependency inventory; 1.11.1 made that visible, and this
  closes it. Verified against the live OSV API: a yarn project pinning lodash
  4.17.15 reports 6 vulnerabilities with severities, fix versions and CVE
  aliases where it previously reported none.

  Covers yarn v1 and berry, pnpm lockfile v5 and v6+, and poetry's
  `[[package]]` tables — including the range-versus-resolved-version trap in
  yarn descriptors and the `[metadata]` table that poetry interleaves between
  package blocks.


## [1.11.1] - 2026-07-19

> Retro-tagged on 2026-07-28. No `v1.11.1` tag was pushed at the time, so the
> changelog documented a version that could not be fetched; the tag now points
> at the commit that added this section. No release ARTIFACTS were published
> for 1.11.1 then and none exist now — its changes reached users inside 1.12.0.

A post-release review found that three of 1.11.0's own promises did not hold.
Each had full unit-test coverage of the function involved while the defect sat
at the call site — the same shape as the bug 1.11.0 was written to fix.

### Fixed

- **Critical dependency advisories reported as `medium`, again.** The CVSS-v4
  severity fallback added in 1.11.0 never received data: advisory hydration
  copied summary, aliases and CVSS entries but not the source database's
  severity label, and `/v1/querybatch` supplies none of those fields. A
  `CRITICAL` advisory scored `medium`, so critical/high gates did not fire on
  it. Severity mapping also returned on the first CVSS entry it *saw* rather
  than the first it could *score*, letting an unscorable CVSS v2 vector
  override an accurate label.

- **`--fail-on-degraded` could not fire for plugin failures**, despite naming
  them in its help text. A required plugin that was not installed was silently
  skipped, so a CI job listing a security plugin, failing to install it, and
  running with the flag exited 0 with a clean report.

- **yarn, pnpm and poetry projects scanned clean while nothing was read.**
  1.11.0 exempted unparsed lockfiles from degradation reporting to stop
  `go.sum` warning on every Go repository; that exemption silently covered
  three lockfiles nox cannot parse and has no substitute for. Only genuine
  redundancy is exempt now. A new invariant test fails the build if a lockfile
  is added to discovery without either a parser or a recorded, reported gap.

- **A suppression with an unparseable expiry became a permanent waiver.**
  `# nox:ignore SEC-001 -- expires:2026-13-01` (month 13) was accepted, the
  expiry text stripped from the displayed reason, and the finding hidden
  forever. The waiver is now not applied, the finding is reported, and the bad
  date is named. This one is long-standing and failed toward hiding findings.

- **`--fail-on-degraded` discarded every report.** It exited before report
  generation, so a pipeline that tripped the flag lost `findings.json`, the
  SARIF and the SBOM — including the findings it had collected. Reports are
  now written first, and the degraded exit outranks the policy exit code.

- **Silent supply-chain and CVE-variant data failures.** Typosquatting and
  known-malicious-package detection returned nothing when their embedded
  datasets failed to load; a whole-database parse failure disabled every
  `VARIANT-*` rule. All are reported now.

- **Dockerfile read and parse failures** are reported, in the same analyzer
  that already reported lockfile failures.

### Added

- `findings.json` records incomplete checks under `meta.degradations`. The
  consumers that most need them — CI jobs, dashboards, MCP clients — never see
  stderr, and for them an empty findings list was indistinguishable from a scan
  that never looked.

### Known gaps

`yarn.lock`, `poetry.lock` and `pnpm-lock.yaml` are still not parsed. They are
now reported as blind spots on every scan that encounters them rather than
passing silently; parsers are the fix and are not in this release.


## [1.11.0] - 2026-07-19

### BREAKING CHANGES

This is a minor release carrying breaking changes. The module path stays
`github.com/nox-hq/nox` — a v2 tag would break `go get` for library consumers
without a `/v2` path rename — so the breaks are listed here rather than
signalled by the version number. Read this section before upgrading.

- **`--vex` and `--terraform-plan` now fail when the path cannot be loaded.**
  Previously a missing or malformed file was silently ignored, so a typo'd
  path produced a clean-looking scan with no waivers applied and no plan
  scanned. Pipelines relying on a broken path being skipped will now exit 2.

- **Plugin track safety profiles are enforced.** A plugin's policy is now its
  registry track's profile merged with `.nox.yaml plugin_policy`, rather than
  `DefaultPolicy()` for everything. This *loosens* the default posture for
  tracked plugins — a `dynamic-runtime` plugin gets localhost access without
  the operator configuring it. Set `plugin_policy.ignore_track_profiles: true`
  to restore the previous behaviour. Plugins installed with `--local`, or
  before this release, have no recorded track and stay on the strict default.

- **Go API.** `Host.MergeResults` and `Host.MergeAllResults` take the
  producing plugin's name; `Host.InvokeAll` returns `[]AttributedResponse`
  instead of `[]*pluginv1.InvokeToolResponse`; `ProtoFindingToGo` takes a
  plugin name. `ScanOptions.NoCache` is removed — nothing read it.

- **`-no-cache` is now a documented no-op.** The flag is still accepted so
  existing scripts keep working, but the scan pipeline consults no incremental
  cache and never did.

### Added

- **A scan now reports what it could not check.** Graceful degradation is only
  safe if it is visible, and it was not: an OSV outage, a dead plugin, an
  unparseable lockfile, a corrupt baseline and an unreadable file during
  suppression all produced a clean exit 0, indistinguishable from a real pass.

  `ScanResult.Degradations` records each incomplete check with what failed and
  what may now be missing from the results. The CLI prints them to stderr even
  under `--quiet` — quiet suppresses noise, not a warning that the results are
  partial — and `--fail-on-degraded` makes CI treat "could not check" as
  failure, for runners where OSV is firewalled or a required plugin is absent.

  ```
  [degraded] vulnerability lookup failed for 1 packages: ...
    impact: dependency vulnerabilities are under-reported; this scan cannot
            confirm the absence of known CVEs
  ```

  Silence is preserved where nothing is wrong: a missing baseline is normal
  before the first `baseline write`, and files nox deliberately does not parse
  (`go.sum`, `yarn.lock`) are not degradations. A warning that fires on
  healthy scans is one operators learn to ignore.

- **`--fail-on-degraded`** — exit non-zero if any check could not complete.

- **`plugin_policy.ignore_track_profiles`** — force every plugin onto the
  strict default policy regardless of track. Required because the override
  semantics are one-directional: an operator can widen an allowlist but cannot
  empty one, so without this there is no way to revoke a profile's grant.

### Fixed

- **Plugin-supplied fingerprints were trusted verbatim.** Plugin findings
  merge into the same `FindingSet` as core findings, deduplicate first-wins,
  and baseline and VEX suppression key on the same value — so a plugin could
  claim a core finding's fingerprint and erase it, or claim a baselined one
  and hide itself. Fingerprints are now derived host-side and namespaced by
  plugin, so a plugin cannot reach outside its own findings while its
  findings stay individually baseline-able.

- **The plugin gRPC socket bound to all interfaces.** `net.Listen("tcp", ":0")`
  with insecure credentials meant any local process — and depending on the host
  firewall, any peer on the LAN — could invoke plugin tools for the lifetime of
  a scan. Now binds `127.0.0.1:0`.

- **Track safety profiles were documented but never applied.** The authoring
  guide presented the per-track table as the policy in force while the host
  enforced `DefaultPolicy()` for everything, so a `dynamic-runtime` plugin was
  rejected at registration for declaring the localhost access its track was
  documented to grant. The track is read from the registry entry the plugin
  was installed from and never from the plugin itself — a self-declared track
  would let a plugin choose its own sandbox.

- **Warnings reached nobody.** The CLI never configured an slog handler, so
  every `slog.Warn` in the codebase went nowhere — including the OSV
  degradation warning added in 1.4.0 specifically to prevent silent failure.
  `NOX_LOG_LEVEL` now controls verbosity.

- **`license.deny` / `license.allow` produced no findings.** The config parsed
  cleanly and was never wired to the dependency analyzer. Fixing it exposed a
  second bug: npm license detection returned early when the root
  `package.json` was missing, skipping `node_modules` entirely.

- **`--rules` was silently ignored under `--staged` and `--history`.** The
  staged scan dropped its options wholesale; the history scan never read them.

- **Analyzers ignored context cancellation.** All four non-deps analyzers
  accepted a context and never consulted it, so a cancelled scan kept reading
  files until the walk finished. They now check between artifacts.

- **A corrupt baseline was silently ignored**, changing what the gate enforces
  under `baseline_mode` with no indication. A *missing* baseline stays silent.

- **OSV advisory hydration could be blanked by a proxy.** Any JSON object
  decodes into the advisory type, so an intercepting proxy answering 200 with
  unrelated content produced a well-formed but empty record. Responses whose
  ID does not match the request are now rejected. Severity also falls back to
  the source database's label for CVSS v4-only advisories, which previously
  collapsed to `medium`.

- **The registry `deprecated` flag did nothing.** Carried in the index since
  1.4.x but absent from the entry type, so `plugin search` and `plugin install`
  went on recommending retired plugins silently. Now surfaced in search,
  install (advisory, never blocking) and info.


## [1.10.0] - 2026-07-19

### Fixed

- **Go dependency scanning reported mostly wrong versions, at uniformly wrong
  severity, with no way to act on the result** (#248). Three bugs, each of
  which hid the others.

  **Versions came from `go.sum`.** It is not a lockfile — it hashes the entire
  module graph, every version the resolver ever considered. Across 28
  repositories 5,263 findings came from it; on one repository 148 of 148 named
  a version the build does not use (`x/net` flagged at a 2019 pseudo-version
  while the build selects v0.56.0). Projects had responded by excluding
  `go.sum` outright, trading the noise for a total blind spot on Go
  dependencies. Versions now come from `go.mod` — what Minimal Version
  Selection actually chose — consulting `go.sum` only for transitives that
  module graph pruning omits, and only for entries carrying a source hash (a
  `/go.mod`-only entry means the code was never downloaded).

  **Severity and remediation were never populated.** Every finding was
  `medium` with an empty summary — not one high or critical — so a critical
  dependency CVE could never trip a high/critical gate. OSV's `/v1/querybatch`
  returns only `{id, modified}`, and OSV publishes CVSS as vector strings that
  the severity mapper could not parse; both had to be fixed for either to
  matter. Advisory detail is now fetched per distinct ID, and CVSS v3.x base
  scores are computed from the vector per the specification. This also
  restores the fix-version remediation field, which had never emitted anything
  because it reads data `querybatch` does not return.

  **Advisories were matched per module, not per package.** OSV scopes Go
  advisories to import paths: `GO-2026-5932` affects only
  `golang.org/x/crypto/openpgp`, yet was reported against builds linking only
  `chacha20`/`cryptobyte`. Affected paths are now intersected with the packages
  the build links. Findings that are provably unreachable are demoted to `info`
  with `reachable=false` and the affected paths recorded — never dropped, since
  a silent disappearance is indistinguishable from a scanner that missed
  something. Where an advisory carries no import metadata, or the build cannot
  be enumerated, the finding is left exactly as before.

  Measured: vorhut 376 → 19 findings with every in-build module retained,
  mnemos 148 → 0, and severities spread across 1 critical / 24 high / 57
  medium / 3 low where everything had been medium.

  **Behaviour change:** repositories with high or critical dependency
  vulnerabilities will start failing an enforcing gate. Those vulnerabilities
  were always present and were being reported as medium.

- **`nox cache clear` now clears the registry cache too** (#246).

- Removed an 8.9 MB binary committed to the repository (#241).

### Changed

- **The plugin registry moved to its own repository**,
  [Nox-HQ/registry](https://github.com/nox-hq/registry). The index, the sync
  tool and the marketplace builder left core, which was cataloguing seven other
  repositories: it needed a GitHub token, knew every plugin's release cadence,
  and failed CI when an unrelated repository published. Plugin availability was
  also coupled to core's default branch, since the index was served from
  `raw.githubusercontent.com/nox-hq/nox/main/...`.

  nox now only *consumes* the published index over HTTP.

  **Existing installs migrate automatically.** The old URL is written into
  `~/.nox/state.json`, and bootstrap only adds a default source when none
  exists — so the dead URL would otherwise have persisted and 404ed on every
  search and install. nox now detects it, rewrites it, and says so on stderr.
  A source you have deliberately re-pointed is left alone.

### Added

- **`CRYPTO-001`** — broken cryptographic primitives (MD5, SHA-1, DES, RC4)
  across Go, Python, JS/TS and Java (#242).
- **`TAINT-007`** — open redirect (CWE-601) as a taint-gated sink for Go,
  Python, JavaScript, Java, PHP and Ruby (#243).

### Removed

- **`nox/sast` is retired** and removed from the plugin registry. Seven of its
  nine rules duplicated classes core's taint engine already detects (SQLi, XSS,
  path traversal, command injection, deserialization, SSRF, SSTI) under a
  second rule-ID namespace, so enabling it reported the same vulnerability
  twice. Its two additive rules are now in core: weak crypto as `CRYPTO-001`,
  and open redirect as `TAINT-007` — the latter taint-gated, where the plugin
  matched a regex against the shape of the code.

  Existing installs keep working; the plugin is simply no longer offered.

## [1.9.2] - 2026-07-18

### Changed

- Bundles `nox-plugin-reachability` **v0.7.0** (multi-language reachability:
  Rust, Java, Ruby, C#), built from the published module rather than an in-tree
  copy — so the bundled binary and the standalone release are the same
  artifact.
- Removes the duplicated `plugins/` tree. Every plugin now lives solely in its
  own repository (#238).

### Note on why this version exists

v1.9.1 shipped correctly signed, but its Homebrew formula was not published:
the tap credential was rotated *while* that release was running, so the job
read the old value, warned, and skipped the formula — the graceful degradation
added in #237 working as designed, with unlucky timing.

A release cannot be re-run to publish the formula afterwards (GoReleaser
rejects re-uploading existing assets with `422 already_exists`), so this
release carries the formula update. `brew install nox` now resolves 1.9.2
rather than 1.8.0.

## [1.9.1] - 2026-07-18

### Fixed

- **A stale Homebrew tap token no longer skips cosign signing.** The tap
  formula update ran inside the same goreleaser invocation as everything else,
  so an expired `TAP_GITHUB_TOKEN` (401) failed the `release` job — and `sign`,
  `docker` and `update-major-tag` all declare `needs: release`, so all three
  were skipped. **v1.9.0 was published with unsigned artifacts, no container
  image, and the floating `v1` tag left behind.** The workflow now probes the
  credential first; a bad token degrades to a warning and a skipped formula
  update while the release, signing, image push and tag move proceed (#237).

> **v1.9.0 should not be used.** Its artifacts are unsigned. Use v1.9.1.

## [1.9.0] - 2026-07-18

### Added

- **Per-tool safety requirements** (`ToolDef.safety`, `sdk.ToolSafety(...)`).
  Safety was declared per-plugin and validated at registration, so a plugin
  bundling tools with different needs had to declare the union — the strictest
  requirement of any one tool — and that union then gated every tool it ships.
  `nox/red-team` could not run its read-only `analyze` under a passive policy
  purely because it also ships `validate`.

  Registration now asks whether *at least one* tool is usable under the policy;
  the binding check is `ValidateToolInvocation`, applied by the host to the tool
  actually being called. A tool that declares no safety block inherits the
  plugin-level one, so existing plugins are unaffected.

  Note that this is deliberately **not** derived from the existing `read_only`
  flag: that means "does not mutate the workspace", not "passive".
  `nox/llm-triage` declares a `read_only` tool that sends source code to an
  external chat endpoint, so inferring passiveness from it would have granted
  egress to precisely the tool that exfiltrates source. The two checks are
  independent and a tool must satisfy both.

### Changed

- `nox/red-team` declares per-tool safety: `analyze` passive, `validate` active
  with network and confirmation. `nox/k8s-runtime` is intentionally unchanged —
  both `scan` and `drift` genuinely need the cluster API, so neither can honestly
  declare itself passive.

### Fixed

- **Plugin modules no longer drift out of the build.** Each plugin under
  `plugins/` is a separate Go module with a `replace` to the root, and nothing
  in CI built them — `go build ./...` stops at the module boundary. A root
  dependency bump left **5 of 7 failing** with every check green. All tidied,
  plus a `plugin-modules` CI job running `go mod tidy -diff`, build and test per
  module (#236).
- **Per-tool safety survived registration.** `RegisterPlugin`/`RegisterBinary`
  rebuild the manifest from `Info` before validating it, and the conversion
  dropped `ToolDef.safety` — silently reverting to the plugin-level ceiling
  (#236).
- **IAC-351 no longer fires on `id-token: write`.** The unanchored `TOKEN`
  pattern matched as a suffix of the YAML key, producing spurious **critical**
  findings on standard GitHub Actions OIDC permissions. Measured on this repo's
  own workflows: 2 false positives before, 0 after (#233).

### Added (tooling)

- `nox plugin install --local <path> <name>` registers a locally built plugin
  binary for development. Recorded with trust level `local` and no digest so it
  is never confused with a verified marketplace artifact; safety policy applies
  unchanged (#236).

### Changed

- Cleared the 45 pre-existing `golangci-lint` issues. None were bugs; 23 fixed,
  2 declined with reasoning recorded at the site, and `hugeParam`/`rangeValCopy`
  disabled in config after review — taking their advice would trade a
  no-mutation guarantee for eliding sub-200-byte copies (#235).
- Bumped `go.klarlabs.de/mcp` to v1.24.0 (#232).

## [1.8.0] - 2026-07-10

> Reconstructed after the fact: v1.8.0 was tagged and released without a
> CHANGELOG entry. Contents below are taken from the commits in
> `v1.7.1..v1.8.0` rather than from a record written at the time.

### Added

- **Structured content from MCP read/report tools** (#230) — server tools now
  return structured output alongside text.

### Changed

- Bumped `go.klarlabs.de/mcp` to v1.21.0 (#227) and v1.22.0 (#229).
- Bumped `golang.org/x/net` to 0.55.0 in `nox-plugin-grc` (#228).

## [1.7.1] - 2026-07-06

### Fixed

- **Restored the `nox scan --baseline <path>` flag** as an optional override.
  It was removed in favour of auto-discovering `.nox/baseline.json`, which is a
  good default but a breaking change on its own: a workflow still passing
  `-baseline` errored (exit 2), and under a `nox scan … || true` pipeline that
  silently disabled scanning. Auto-discovery remains the default; when set, the
  flag (and its config equivalent `policy.baseline_path`) points the baseline at
  a non-default location — an explicit flag takes precedence over config. An
  unrecognized `scan` flag now prints an actionable hint (`run 'nox scan -h'`)
  instead of a bare parser error, so a removed/typo'd flag can't quietly become
  a silent-disable trap again.

## [1.7.0] - 2026-07-06

This release turns nox's SAST layer from a 3-language proof of concept into a
**21-language deterministic taint engine**, and raises measured precision from
0.30 to 1.00 on an honest, self-defending corpus.

### Added

- **Real SAST taint analysis across 21 languages.** A pure-Go `lexctx` lexical
  classifier plus an intraprocedural (and same-file interprocedural) dataflow
  engine track untrusted input from sources to dangerous sinks, honoring
  per-vuln-class sanitizers. Covered: Python, JavaScript/TypeScript, Go, PHP,
  Java, C#, Rust, Ruby, C/C++, Scala, Kotlin, Perl, Swift, PowerShell, Shell,
  Lua, Dart, Objective-C, Elixir, Clojure, and Groovy. Go uses the stdlib
  `go/ast` parser (pure-Go, no CGo); every other language uses a deterministic
  line/statement recognizer — no tree-sitter, no native dependencies, single
  static binary. Vulnerability classes: SQL injection (`TAINT-001`), command
  injection (`TAINT-002`), XSS (`TAINT-003`), path traversal (`TAINT-004`),
  unsafe deserialization / code injection (`TAINT-005`), and SSRF
  (`TAINT-006`). Memory-safety bugs are explicitly out of scope for the taint
  model (a different analysis).
- **Interprocedural taint (same-file).** Function summaries propagate taint
  across helper calls within a file (`source() -> wrap() -> os.system()` is
  caught through the wrapper), with the call path named in finding metadata.
- **`agentflow` analyzer for agentic dataflow.** `AGENTFLOW-001` flags untrusted
  input reaching an LLM prompt (OWASP ASI01 / CWE-1427); `AGENTFLOW-002` flags
  LLM output flowing into a dangerous sink (ASI02 / CWE-77).
- **Honest SAST precision harness.** `nox bench --precision <dir>` scores a
  labeled corpus against ground truth (per-rule and overall precision/recall/F1,
  findings-per-issue density, noise ratio). A ratchet with per-rule floors, an
  anti-cheat self-test (the corpus provably cannot fake a perfect score), a
  determinism guard, and a CI precision gate keep the number honest on every PR.

### Changed

- **SAST precision raised from 0.30 to 1.00** by fixing six false-positive
  classes at the engine level (not by curating the corpus): secret over-firing
  (specificity dedup + canonical-owner resolution), placeholder/example-credential
  allowlisting, an AI-002 prompt-context gate, decoded-base64-blob entropy
  suppression, a cross-analyzer same-vuln-class dedup, and SRI-hash recognition.
- `lexctx` now classifies Go source, activating comment/string/data-blob
  false-positive suppression for `.go` files.

### Fixed

- Removed a set of contextual/common-word keywords (`show`, `hide`, `on`,
  `part`, `num`) from the shared identifier-keyword set where they silently
  suppressed real variable/function reads across languages.

### Plugins

- **nox-plugin-llm-triage grounding.** The optional LLM triage layer is passed
  an immutable rule ID / file:line / snippet and may only return a verdict and
  rationale — it can never invent or relocate a finding.

## [1.6.0] - 2026-07-05

### Added

- **Slopsquatting / hallucinated-package detection (`SLOP-001`).** A new
  deterministic, offline analyzer flags source-code imports of a package that is
  not declared in any dependency manifest, is not a language standard-library
  module, and is not a first-party local module — the *slopsquatting* attack
  surface (an LLM hallucinates a plausible package name, a developer installs it,
  and an attacker who pre-registered the name runs code). Covers Python
  (`.py`/`.pyi`) and JS/TS (`.js/.jsx/.mjs/.cjs/.ts/.tsx/.mts/.cts`), with
  embedded stdlib/builtin lists, an import→distribution name map
  (`yaml`→`pyyaml`, `cv2`→`opencv-python`, …) and PEP 503 normalization to keep
  false positives low. Declared set parsed from `package.json`,
  `package-lock.json`, `requirements*.txt`, `pyproject.toml` (PEP 621 + Poetry),
  and `Pipfile`. Never contacts a registry. Tagged `owasp-asi04` / `owasp-llm03`.
- **CVE-variant detection + `nox variants`.** A new analyzer flags first-party
  code that reproduces the root-cause pattern of a known CVE — variants a
  version-based SCA can't see because there's no vulnerable dependency, just the
  same insecure shape written locally. Ships signatures for Log4Shell JNDI
  (CVE-2021-44228), PyYAML full-loader (CVE-2020-14343), tar `extractall` without
  filter (CVE-2007-4559), Zip Slip (CVE-2018-1002200), Jinja SSTI
  (CVE-2019-10906), and `child_process` shell interpolation (CVE-2021-21315),
  each with a safe-form exclusion. `nox variants [CVE-ID] [path]` reports variants
  (optionally filtered to one CVE); `nox variants --list` enumerates the
  signatures.
- **Dependency-provenance checks (`PROV-001`/`PROV-002`).** A new deterministic,
  offline analyzer for the supply-chain provenance gap a version-based SCA
  misses (OWASP ASI04 / SLSA): `PROV-001` flags a dependency pulled from a VCS
  repo, raw URL, or tarball instead of a signed registry; `PROV-002` flags a VCS
  dependency pinned to a mutable ref (branch/tag) instead of an immutable commit
  SHA. Parses `package.json` and `requirements*.txt`; registry ranges and
  `#sha256=` hash-verified URLs never fire. Live sigstore/SLSA attestation
  verification needs the network and is left to an opt-in plugin — this analyzer
  makes no network call.
- **Agent-config coverage for A2A and DXT (`AGENT-005`/`AGENT-006`).** `AGENT-005`
  (ASI07) flags an A2A agent card (`agent.json` / `.well-known/agent.json`) that
  declares an empty or `none` security scheme while advertising skills — an
  unauthenticated inter-agent endpoint. `AGENT-006` (ASI02) flags a DXT
  desktop-extension manifest (`manifest.json` / `*.dxt`) that interpolates a
  `${user_config.*}` value into the server executable or a shell `-c` string —
  command injection at launch. Both are scoped to avoid false positives (a
  populated `securitySchemes` block and a `${user_config.x}` passed as a discrete
  argv element are silent).
- **JetBrains plugin (`editors/jetbrains`).** A thin client over the `nox lsp`
  language server for IntelliJ IDEA Ultimate, GoLand, PyCharm Professional,
  WebStorm, and the other paid JetBrains IDEs (platform LSP API, 2023.2+), with a
  documented LSP4IJ path for the free Community editions. Mirrors the VS Code
  extension: deterministic, offline diagnostics on open/save.
- **Optional LLM-triage plugin (`nox-plugin-llm-triage`).** An opt-in escape
  hatch for teams that want an LLM's judgment on top of the deterministic core:
  it consumes the scan's findings, sends each plus a code snippet to an
  OpenAI-compatible chat endpoint, and attaches a true/false-positive verdict as
  an enrichment on the original finding. It never changes or gates the scan
  result. Active egress — refuses to run without `authorize: true`. The core
  stays deterministic and offline whether or not it is installed.

## [1.5.0] - 2026-07-05

### Added

- **VS Code extension (`editors/vscode`).** A thin client over the `nox lsp`
  language server: surfaces nox findings inline (squiggles, hover, Problems
  panel) as you open and save files. Deterministic and offline — it runs the
  local `nox` binary, no code leaves the machine. Delivers the editor-integration
  half of #47 on top of `nox lsp`; a JetBrains plugin is the same shape.
- **Post-scan plugins run automatically in `nox scan`.** Plugins whose tools
  need the findings the scan just produced — those declaring
  `requires_scan_context` — now run as part of the pipeline (before refinement,
  so their findings are deduped, suppressed, and policy-gated). The reachability
  plugin is the motivating case: listed in `plugins.required`, it now classifies
  the scan's vulnerabilities as reachable / unreachable / undetermined without a
  separate manual `nox plugin call`, feeding the `--sort priority` deprioritization
  of likely-false-positive unreachable vulns.
- **`nox lsp` — Language Server for editor diagnostics.** Runs a minimal LSP
  server over stdio (JSON-RPC 2.0 with `Content-Length` framing) that scans the
  active file on open/save and publishes nox findings as
  `textDocument/publishDiagnostics`. Deterministic and fully offline — it just
  runs the scanner on the one file, maps each finding's location/severity/RuleID
  onto an LSP diagnostic (critical/high→Error, medium→Warning, low→Information,
  info→Hint), and sorts them stably by line, column, then rule id. Hand-rolled
  JSON-RPC (no third-party LSP library, no network); `didClose` clears
  diagnostics and scan errors publish an empty set instead of crashing.
- **`nox scan --sort priority` — reachability-aware finding prioritization.**
  Orders findings.json by what's most actionable — severity first, then
  reachability, then confidence — instead of the default rule/path/line order
  that buries criticals. Paired with the reachability plugin (which enriches
  VULN findings with a `reachable` flag), a confirmed-reachable vuln rises and a
  likely-false-positive *unreachable* one sinks to the bottom, so the report
  leads with real risk. Deterministic (stable location tiebreak); the default
  order is unchanged, preserving baselines and diffs.
- **`nox fix --content` — deterministic patches for mechanical misconfigurations.**
  Reads `findings.json` and rewrites the flagged line to its one unambiguous
  secure value: Kubernetes hardening flips (`privileged: true`→`false`,
  `runAsNonRoot: false`→`true`, hostNetwork/hostPID/hostIPC/allowPrivilegeEscalation/
  automountServiceAccountToken, readOnlyRootFilesystem), Terraform
  (`storage_encrypted`/`enable_https_traffic_only`, `protocol "HTTP"`→`"HTTPS"`,
  `acl "public-read"`→`"private"`), CI (`continue-on-error: true`→`false`), and
  Dockerfile `ADD`→`COPY`. Template-free and no LLM — only rules with a single
  correct answer are fixed; anything needing a choice (a UID, a pinned digest, an
  allowlist, a rotated secret) is deliberately never touched. Previews the diff
  by default and applies nothing; `--content --write` applies.
- **`nox baseline init` — one-command adoption for a debt-laden repo.** Scans,
  records every current finding as accepted baseline debt (reported by
  severity), and prints the "gate the change, not the history" policy to add
  (`fail_on` + `baseline_mode: warn`). Refuses to clobber an existing baseline
  (use `update`, or `--force`). See the new `docs/adoption.md`, which ties
  together `baseline init`, per-severity budgets, `--tracked-only`, and
  `--offline` into a five-minute adoption path.
- **Broader language coverage: JS/TS module + JSX variants, plus Kotlin, Swift,
  PHP.** `.tsx`/`.jsx`/`.mjs`/`.cjs`/`.mts`/`.cts` are now classified as source,
  and every rule scoped to `*.ts`/`*.js` is auto-expanded to the variants — so a
  React/Next.js AI app's `.tsx` components (where prompts are built and the model
  is called) are scanned instead of silently skipped. `.kt`/`.swift`/`.php` join
  the source set too.
- **OWASP Top 10 for Agentic Applications (ASI01–ASI10) mapping.** Findings
  against agentic surfaces now carry their `owasp-asi*` control (in SARIF
  `properties.tags` and finding metadata), the way they already carry OWASP LLM
  and MCP Top 10 tags. Mapped: ASI01 Agent Goal Hijack (AGENT-001/004, prompt-
  injection rules), ASI02 Tool Misuse (AGENT-002/003, tool-exposure rules), ASI03
  Identity & Privilege Abuse (MCP authz/SSRF), ASI04 Agentic Supply Chain (MCP
  tool-poisoning, rug-pull, shadow servers, model supply chain), ASI05 Unexpected
  Code Execution. Runtime/multi-agent categories nox can't statically detect
  (ASI06/07/08) are deliberately left unmapped rather than over-claimed.
- **Per-severity policy budgets (`policy.budget`).** The gate can now tolerate a
  bounded amount of new debt per severity before failing — e.g. `budget: {medium:
  5, low: 20}` fails only on the 6th new medium while still failing on any new
  high/critical. It refines `fail_on`: a severity at/above the threshold with no
  budget entry defaults to 0 (fail on the first, unchanged), so an empty budget
  reproduces the previous gate exactly. Lets a team adopt a strict threshold on a
  debt-laden repo without baselining every finding.
- **Proof-of-offline attestation in the report.** `findings.json` meta now
  carries an `"offline"` boolean recording whether the scan ran under the
  zero-network guarantee (`nox scan --offline`: no OSV, no API, no token, no
  telemetry). A reviewer or CISO can confirm straight from the artifact that the
  scanner never touched the network — backed by the enforced egress test
  (`TestOSVDisabled_NoNetworkEgress`), not just a claim. `--offline` also prints
  an `[offline]` confirmation line. This is the differentiator vs. LLM-powered
  scanners that ship your code to a model provider.
- **`nox scan --tracked-only`.** Restricts the scan to git-tracked files
  (`git ls-files`), excluding untracked working-tree files (scratch files, build
  output, un-added drafts) and submodule contents. Scans exactly what is
  committed — the same set a reviewer sees — so a CI gate is reproducible and
  doesn't flag a developer's local scratch file. Ignored outside a git repo.
- **Agent-config artifact scanning (`AGENT-001..004`).** The files that steer a
  coding agent are an execution surface, not just docs — a poisoned rule file or
  an over-broad permission grant silently changes what the agent runs, reads, and
  exfiltrates. nox now scans Cursor/Cline rules (`.cursorrules`, `*.mdc`),
  `CLAUDE.md`/`AGENTS.md`/`GEMINI.md`, Claude Code skills (`SKILL.md`), and agent
  settings (`.claude/settings.json`), classifying them as AI components. New
  rules: **AGENT-001** instruction-override / prompt-injection directives in a
  rules file (OWASP LLM01), **AGENT-002** settings that disable the
  human-in-the-loop permission gate (`bypassPermissions`, `--dangerously-skip-permissions`,
  `autoApprove`), **AGENT-003** wildcard tool grants (`"Bash(*)"`), and
  **AGENT-004** exfiltration / concealment directives. filePatterns are scoped to
  exact agent-config filenames (never `*.go`/`*.md` broadly), so ordinary source
  and documentation are untouched. (#145)

### Fixed

- **Entropy secret detectors no longer flag natural-language prose (#104).**
  The generic SEC-161 (high-entropy assignment) and SEC-163 (high-entropy hex)
  detectors fired on long English sentences, SQL, error-message format strings,
  and prompt templates — high *aggregate* entropy but not credentials. A compact
  secret token (API key, hash, base64/hex blob) never contains internal
  whitespace, so candidates with a space or tab are now rejected. On a
  prose-heavy codebase this removes the dominant false-positive class (a real
  case had 109 of 129 findings as prose FPs); real whitespace-free secrets are
  still detected (the base64/hex tokenizers extract the token itself).
- **`nox scan <file>` scans a single file.** A file target used to fail (it
  looked for `<file>/.nox.yaml` and the walker skipped its own root, finding
  nothing). Now it loads config from the file's directory and scans just that
  file — the basis for fast pre-commit hooks and editor integrations.
- **`scan.exclude` is now a hard exclude that survives `--changed-since`.** Since
  the tracked-file fix (#142), a file listed in `scan.exclude` that was also
  git-tracked got re-scanned — the tracked-file override treated the config
  exclude like a `.gitignore` pattern. So an explicit exclusion (e.g. a
  rule-definition file full of expected-false-positive patterns) was silently
  ignored in `--changed-since` scans, which is what failed nox's own PR gate on
  every rule change. Config excludes are now a separate hard rule the tracked
  override never resurrects.
- **Unsafe-output-handling rules no longer fire on documentation.** AI-009/012/
  015/018 (eval/exec, DB query, `innerHTML`, file path from LLM output) target
  real code sinks but matched prose in docs that *quote* those sinks — most
  visibly nox's own CHANGELOG entry `cursor.execute("SELECT " + completion)`,
  which tripped AI-012 (high) and failed the PR gate on every change that edited
  the changelog. A markdown file can't execute, so these rules now skip docs and
  test files (joining the existing prose/logging noise-glob set); real source is
  unaffected.
- **Tracked files under a gitignored directory are now scanned.** git never
  ignores a file it already tracks, even when a `.gitignore` pattern matches it
  — but nox applied ignore patterns purely from the filesystem and skipped them,
  a scanner blind spot for any repo that gitignores a directory yet commits
  sources into it (e.g. pet-medical ignores `mobile/` but tracks ~80 files under
  it, none of which were scanned — a committed secret there would go undetected).
  The scan now consults `git ls-files`: a tracked path is scanned even under an
  ignored directory, while genuinely-ignored (untracked) files stay skipped.
  Outside a git repo, behavior is unchanged. Note: repos with tracked files
  under ignored directories will see new findings on the next scan and should
  refresh their baseline. (#142)

## [1.4.2] - 2026-07-04

### Fixed

- **`.gitignore` is now honored when scanning from inside a git worktree.** In a
  linked worktree (and submodule) `.git` is a gitdir-pointer *file*, not a
  directory, so loading `.git/info/exclude` failed with `ENOTDIR` — an error
  that discarded every pattern already read from `.gitignore`, leaving the
  walker with zero ignore rules. A scan run from a worktree therefore found
  strictly more than the same HEAD scanned from the real checkout (a
  `mobile/`-ignored subtree reappeared: 721 vs 640 findings), so a baseline
  written from a plain directory never matched a worktree rescan. `info/exclude`
  is now resolved via the worktree's commondir (git shares it across worktrees),
  and a non-directory path component contributes no patterns instead of nuking
  the set. Dir and worktree scans of the same HEAD are now identical. (#140)

## [1.4.1] - 2026-07-03

### Changed

- **`nox fix --actions` now SHA-pins mutable tag refs, not just outdated ones.**
  A `uses: owner/action@v7` that already tracks the latest release is still a
  mutable ref — a supply-chain risk and a frequent PR-review flag. `--actions`
  now rewrites any tag ref to `@<sha> # <tag>`, pinning to the same-major latest
  release (or to the tag's own commit when a newer major is being held back).
  Already-SHA-pinned, up-to-date refs remain untouched, so remediation PRs are
  no longer blocked by "still using a mutable tag" review comments. Behavior for
  the dependency pass (default `nox fix`) is unchanged.

## [1.4.0] - 2026-07-03

### Added

- **`nox fix` remediates GitHub Actions pins.** `--actions` (alongside the
  package-dependency pass) or `--actions-only` scans `.github/workflows` and
  `.github/actions`, resolves each `uses:` action to its latest release via the
  GitHub API, and rewrites outdated pins to `@<sha> # <tag>` (SHA-pinned, best
  practice). Major-version jumps are skipped unless `--include-major`; branch
  pins (e.g. `@main` reusable workflows) are left alone. Needs `GITHUB_TOKEN`.
  This lets nox own dependency *and* CI-action remediation, replacing dependabot.

## [0.11.0] - 2026-06-05

### Added

- **MCP threat coverage mapped to the OWASP MCP Top 10.** New rules for tool
  poisoning (MCP-009..014), rug-pull/definition drift (MCP-015, `core/mcppin`),
  authorization & SSRF (MCP-016..021), and shadow/cross-server shadowing
  (MCP-022..024, `core/mcpshadow`). Every MCP rule carries its OWASP MCP control
  in SARIF (`properties.owasp-mcp`) plus a `tags[]` array.
- **`--offline` zero-network guarantee** and `scan.generated_paths`, a
  configurable noise filter (sensible default; `disabled`/`extend`/`override`)
  that stops the content rule families (AI-*, MCP-*) from firing on generated
  and vendored files (lockfiles, minified bundles, generated type defs).
  Dependency scanning is unaffected — lockfiles are still CVE-scanned.
  Content rules also skip machine-generated/minified blobs detected by
  content (an `AUTO-GENERATED`/`@generated`/`DO NOT EDIT` banner or a minified
  line), catching generated output embedded in a normal extension (e.g. a
  1.4 MB vite bundle exported as a `.ts` string).
- 17+ MCP client config locations are now discovered (`core/discovery/mcpclients`).

### Fixed

- **AI rule precision** (surfaced by scanning the top public MCP servers):
  - `AI-033` lacked a group around its alternation and matched bare
    `null`/`false`/`disabled` anywhere — the cause of thousands of false
    positives on generated TypeScript type definitions.
  - `AI-036` matched a bare `"35"` anywhere (version strings, hashes); it now
    requires a `gpt-` prefix.
  - `AI-026` matched any log call containing the generic words
    `content`/`output`/`message`/`response`; it now requires an LLM-specific
    token.
  - `AI-006/008/026/030/036/039/042` no longer fire in test files or
    documentation, and content rules skip whole test/fixture/sample/example
    directory trees (`scan.generated_paths.extend_dirs`/`override_dirs`) plus
    machine-generated/minified blobs detected by content.
  - `AI-018` (LLM output → file path) and `AI-049` (AI output → eval/exec) now
    require an LLM-specific token, so ordinary file I/O and DB `exec(query)` /
    `describeEval` calls no longer match.
  - MCP prose rules (`MCP-009..014/018/019`) skip comments, test files, and
    defensive contexts (e.g. an SSRF metadata IP inside a blocklist); `MCP-011`
    needs an exfil sink or sensitive path; `MCP-019` ignores loopback.
  - `MCP-022` is now informational (advisory posture signal, not a defect).
- **Policy gate** no longer counts inline-suppressed or VEX-cleared findings as
  new — a suppressed High no longer fails the gate.
- **`analyzer_rules`** rule IDs now match wildcards (e.g. `VULN-*`); the
  documented but unimplemented `skip_analyzer` action now works.
- Three rule precision fixes surfaced by the scan-of-the-week rotation:
  `AI-009` no longer flags Python's safe `ast.literal_eval`; `VULN-002`
  normalizes PEP 503 names so canonical packages (`huggingface_hub`,
  `python_pptx`) aren't flagged as typosquats of themselves; `AI-019` no
  longer matches DB/cache `.pipeline()` method calls.

### Changed

- **DDD / best-practices hardening.** Findings gain validated value objects
  (`Severity.IsValid`/`Confidence.IsValid`, `Location.Normalized`, `NewFinding`,
  `Finding.Validate`). A `FindingAnalyzer` interface formalizes the analyzer
  contract. `context.Context` is threaded through analyzers and a new
  `RunScanContext` entry point (with cancellation); `RunScan`/`RunScanWithOptions`
  are unchanged, non-breaking wrappers. The scan orchestrator is split into named
  pipeline stages. `TrustedRegistries` is now an immutable accessor.

## [0.10.1] - 2026-05-23

### Fixed

- **Scan now honours ancestor `.gitignore` files** ([#82]). Previously
  `LoadGitignore` only consulted `<target>/.gitignore`, so
  `nox scan apps/api` walked `apps/api/node_modules` even when
  `node_modules/` was ignored at the repo root. The walker now climbs
  to the enclosing `.git` directory and accumulates patterns top-down.
- **`--changed-since=<ref>` now scopes the file walk** ([#83]). The
  flag used to walk the full target tree and filter artifacts after,
  paying the full traversal cost on every push. The diff is now
  resolved before `walker.Walk()` and wired into a new
  `Walker.IncludePaths` allow-list that short-circuits descent into
  directories that contain no included path.

Empirical impact on a real Astro+Go monorepo with 521 MB of
`node_modules`: `nox scan apps` dropped from **14 min 54 s →
2.03 s** and from **1,729,404 findings → 3,630** — the rest was
secrets-pattern noise inside npm bundles.

[#82]: https://github.com/Nox-HQ/nox/issues/82
[#83]: https://github.com/Nox-HQ/nox/issues/83

### Added

- **Fingerprint v2** (opt-in): new `--fingerprint-version 2` flag on `nox scan`
  (or `NOX_FINGERPRINT_VERSION=2` env). V2 hashes only `rule_id + normalised
  file_path + content`; drops the start line so trivial diffs (import shifts,
  gofmt, comment edits) no longer invalidate baselined findings. Path
  normalisation collapses leading `./`, backslash → forward-slash, and `..`
  segments so `nox scan ./http` and `nox scan .` produce the same fingerprint
  for the same finding. V1 remains the default; switch a repo over by
  passing `--fingerprint-version 2` to `nox scan` (or setting the env)
  and then running `nox baseline update` so existing entries re-hash
  under V2. A dedicated `nox baseline migrate` command will land in a
  follow-up PR (#73 item 4). Closes [#73 items 1+2](https://github.com/Nox-HQ/nox/issues/73).
- **`nox baseline add`** — additive counterpart to `baseline update`.
  Adds findings not yet in the baseline without pruning stale entries.
  Accepts `--rule <id,id>` and `--fingerprint <fp,fp>` filters; the
  fingerprint flag bypasses the scan entirely and is the surgical
  "baseline these specific entries" workflow #73 item 4 calls out.
  `--reason` and `--owner` annotate every new entry. Closes [#73 item
  4](https://github.com/Nox-HQ/nox/issues/73).
- **`nox baseline diff`** — read-only preview of what
  `baseline update` would change against the current scan. Lists adds
  and prunes separately so the operator can decide whether a prune is
  real (resolved) or a regression (rule sharpened, file renamed,
  fingerprint algorithm bumped).

### Documentation / interop

- **`nox doctor` version-drift check** — doctor now scans
  `.github/workflows/*.yml` for `nox-hq/nox/cli@vX.Y.Z` pins and warns
  when CI and the local nox binary disagree. Same nox version on both
  sides makes "I just ran nox locally, it's clean" actually meaningful
  again. Reports `ok` per workflow when versions match, `DRIFT` when
  they diverge, with a suggested fix-up command (bump CI or
  `go install` locally). Closes [#73 item 7](https://github.com/Nox-HQ/nox/issues/73).
- **Exit-code semantics already correct** (item 8 follow-up). Verified
  that `nox scan` already returns 0 when every finding is baselined or
  suppressed and exits 1 only on truly-new active findings —
  `ActiveFindings()` filters `StatusBaselined` and `StatusSuppressed`
  out of the count that drives the exit code. The `|| true` shim in
  downstream CI workflows (e.g. felixgeelhaar/fortify) is no longer
  necessary; remove it on next workflow refresh.
- **`nox:disable` alias**: inline suppression now accepts both
  `nox:ignore` (legacy spelling) and `nox:disable` (matches gosec
  `#nosec`, staticcheck, golangci-lint `//nolint`). The two are
  semantically identical — same rule-list parsing, same `expires:` /
  reason handling, same scope (trailing comment vs next-line). This is
  the inline directive surface item 6 of #73 asked for; the underlying
  mechanism already shipped under the `nox:ignore` name.

### Fixed

- **AI-012 precision** — tightened the regex so it stops firing on every
  `.Execute(`/`Query(` call whose body coincidentally references an uppercase
  `Response` identifier (Go return types, struct fields, error variants). The
  rule now (a) matches the method name case-insensitively but the LLM-output
  keyword case-sensitive lowercase only, and (b) requires `\b` word boundaries
  around the keyword. Verified against `felixgeelhaar/fortify`: 4 known
  false positives in `http/middleware.go` and `http/streaming.go` are gone,
  the true-positive `cursor.execute("SELECT " + completion)` patterns still
  fire (including with nested calls in the argument list). Closes [#73 item
  3](https://github.com/Nox-HQ/nox/issues/73).

## [0.6.0] - 2026-02-24

### Added
- Graph-based cross-resource IaC analysis with 4 pattern detectors (Phase 7a).
- Reachability analysis plugin for import-based vulnerability reachability (Phase 7b).
- Intraprocedural taint analysis plugin with source-to-sink tracking (Phase 7c).
- Kubernetes runtime security scanner for live cluster scanning (Phase 7e).
- Phase 8 AI-enhanced security intelligence plugins: threat-explain, threat-model, GRC compliance, red team, and triage agent.
- FedRAMP Low/Moderate/High compliance frameworks.
- Detailed fix guidance for rule remediation.

### Changed
- Move FedRAMP Low/Moderate/High compliance baselines from core to GRC plugin.
- Core supported frameworks reduced from 11 to 8 (FedRAMP now in GRC plugin).
- Remove 1,517 FedRAMP mapping lines from `core/compliance/data.go`.

### Fixed
- Correct stale exclude path for plugin repos.

## [0.5.0] - 2026-02-17

### Added
- Graph, enrichment, and scan context SDK primitives for plugin ecosystem.

## [0.4.3] - 2026-02-17

### Fixed
- Pin GitHub Action references to commit SHAs and restore Grade A.

## [0.4.2] - 2026-02-17

### Changed
- Bump google.golang.org/grpc from 1.78.0 to 1.79.1.
- Bump github.com/charmbracelet/bubbles from 0.21.1 to 1.0.0.
- Bump github.com/openai/openai-go from 0.1.0-beta.10 to 3.22.0.
- Bump checkout, setup-go, upload-artifact, golangci-lint-action GitHub Actions.

## [0.4.1] - 2026-02-17

### Changed
- Bump google.golang.org/grpc from 1.78.0 to 1.79.1.
- Bump github.com/charmbracelet/bubbles from 0.21.1 to 1.0.0.

### Fixed
- Configure relicta GitHub plugin with post_publish hook.

## [0.4.0] - 2026-02-17

### Changed
- Swap mcp-go dependency from mark3labs/mcp-go to felixgeelhaar/mcp-go v1.6.4.
- Rewrite MCP server with typed handlers, fluent builder API, and resource templates.
- Add multi-project support with per-project scan cache and resource templates.

## [0.3.1] - 2026-02-15

### Fixed
- Suppress SEC-659 false positive on doc comment line in findings.go.
- Resolve revive lint issue for exported doc comments.
- Resolve gocritic lint issues in findings.go.
- Improve core domain test coverage from 82% to 93%.
- Suppress remaining SEC-659 false positives across codebase.

## [0.3.0] - 2026-02-15

### Added
- Import 191 Gitleaks rules (SEC-164 to SEC-355) for broad secrets coverage.
- Expand secrets rules to 900+ detectors (SEC-356 to SEC-549).
- Expand AI security rules and refine rule patterns for Grade A self-scan.
- Expand IAC and AI rule coverage with additional patterns.
- Add advanced exclusion patterns for flexible scan filtering.

### Fixed
- Resolve all security findings and achieve Grade A on self-scan.

## [0.2.1] - 2026-02-14

### Changed
- Harden rule handling and entropy scanning to reduce false positives.

## [0.2.0] - 2026-02-13

### Added
- OpenVEX support and compliance framework mapping (CIS, PCI-DSS, SOC2, NIST-800-53, HIPAA, OWASP Top 10, OWASP LLM Top 10, OWASP Agentic).
- Expand IaC rules to 185 and add Terraform plan scanning.
- Encoded secret detection, SBOM input scanning, and Composer lockfile parser.
- Add MCP-CLI parity, supply chain analysis, and dashboard.
- History scanning, entropy-based rules, and complete Phase 3 task backlog.
- Add coverctl coverage check to pre-commit hook.
- Expand to 564 rules with data sensitivity analyzer (DATA-001 to DATA-012), AI-BOM v2.0, and full compliance coverage.
- Wire VEX, compliance, and Terraform plan scanning to MCP server and CLI.

### Fixed
- Migrate to homebrew_casks and install syft for SBOM generation.
- Suppress false-positive findings to restore A security grade.
- Remove `t.Parallel` from test that mutates package-level `timeNow`.
- Suppress CONT-001 in Dockerfile template to achieve A grade.

## [0.1.0] - 2026-02-11

### Added
- 155 built-in rules across secrets (86), AI security (18), IaC (50), and dependency SCA (1).
- OSV vulnerability enrichment for dependency scanning via batch API.
- Shannon entropy matcher for high-entropy secret detection.
- Git history commit walker for scanning past commits.
- Custom rules support via YAML definition files (`--rules`).
- Pre-commit hook installer (`nox protect install/uninstall/status`).
- Project-level pre-commit hook with CI-matching checks (`make hooks`).
- `nox show` interactive finding inspector with Bubble Tea TUI.
- `nox explain` LLM-powered finding explanations via OpenAI-compatible APIs.
- `nox diff` for findings in changed files only.
- `nox watch` for automatic re-scan on file changes.
- `nox badge` for SVG security grade badges.
- `nox baseline` for managing known findings (write, update, show).
- `nox annotate` for inline GitHub PR review comments.
- `nox completion` for shell completions (bash, zsh, fish, powershell).
- Policy engine with `fail_on`/`warn_on` severity thresholds.
- Inline suppressions via `nox:ignore` comments with expiry support.
- Unified `.nox.yaml` scan configuration.
- `--no-osv` flag and `scan.osv.disabled` config for offline mode.
- `--staged` flag for scanning only git-staged files.
- `--severity-threshold` flag for minimum severity filtering.
- Plugin ecosystem with gRPC-based plugins across 10 security tracks.
- Plugin SDK with conformance tests and safety profiles.
- Plugin registry client with semver resolution and OCI distribution.
- Plugin trust and verification layer.
- MCP server with read-only tools for AI agent integration.
- Agent-assist module with plugin capability discovery.
- GitHub Action with checksum verification.
- Release infrastructure with GoReleaser, Relicta, and Homebrew tap.
- Test coverage tracking with coverctl and badge (83.1%).
- CycloneDX 1.5 SBOM with vulnerability enrichment.
- SPDX 2.3 SBOM with SECURITY external references.
- SARIF 2.1.0 output with full rule catalog (help, descriptions, URIs).

### Fixed
- Stabilized annotate and diff tests for CI environment.
- Badge counts only active findings (excludes suppressed).
- Eliminated false positives in self-scan with pinned GitHub Actions.
- Binary files skipped in scanner.
- SARIF reporter includes full rule help text for GitHub Code Scanning.
- Suppressed findings excluded from badge, diff, and watch counts.
- Interspersed flags and positional args handled correctly.
- Timeout added to `nox explain` to prevent indefinite hangs.

[Unreleased]: https://github.com/nox-hq/nox/compare/v1.39.2...HEAD
[1.34.0]: https://github.com/nox-hq/nox/compare/v1.33.0...v1.34.0
[1.33.0]: https://github.com/nox-hq/nox/compare/v1.32.0...v1.33.0
[1.32.0]: https://github.com/nox-hq/nox/compare/v1.31.0...v1.32.0
[1.31.0]: https://github.com/nox-hq/nox/compare/v1.30.1...v1.31.0
[1.30.1]: https://github.com/nox-hq/nox/compare/v1.30.0...v1.30.1
[1.26.0]: https://github.com/nox-hq/nox/compare/v1.25.2...v1.26.0
[1.25.2]: https://github.com/nox-hq/nox/compare/v1.25.1...v1.25.2
[1.25.1]: https://github.com/nox-hq/nox/compare/v1.25.0...v1.25.1
[1.25.0]: https://github.com/nox-hq/nox/compare/v1.24.0...v1.25.0
[1.24.0]: https://github.com/nox-hq/nox/compare/v1.23.0...v1.24.0
[1.23.0]: https://github.com/nox-hq/nox/compare/v1.22.1...v1.23.0
[1.22.1]: https://github.com/nox-hq/nox/compare/v1.22.0...v1.22.1
[1.22.0]: https://github.com/nox-hq/nox/compare/v1.21.0...v1.22.0
[1.21.0]: https://github.com/nox-hq/nox/compare/v1.20.0...v1.21.0
[1.20.0]: https://github.com/nox-hq/nox/compare/v1.19.1...v1.20.0
[1.19.1]: https://github.com/nox-hq/nox/compare/v1.19.0...v1.19.1
[1.19.0]: https://github.com/nox-hq/nox/compare/v1.18.0...v1.19.0
[1.18.0]: https://github.com/nox-hq/nox/compare/v1.17.1...v1.18.0
[1.17.1]: https://github.com/nox-hq/nox/compare/v1.17.0...v1.17.1
[1.17.0]: https://github.com/nox-hq/nox/compare/v1.16.3...v1.17.0
[1.16.3]: https://github.com/nox-hq/nox/compare/v1.16.2...v1.16.3
[1.16.2]: https://github.com/nox-hq/nox/compare/v1.16.1...v1.16.2
[1.16.1]: https://github.com/nox-hq/nox/compare/v1.16.0...v1.16.1
[1.16.0]: https://github.com/nox-hq/nox/compare/v1.15.0...v1.16.0
[1.15.0]: https://github.com/nox-hq/nox/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/nox-hq/nox/compare/v1.13.6...v1.14.0
[1.13.6]: https://github.com/nox-hq/nox/compare/v1.13.5...v1.13.6
[1.13.5]: https://github.com/nox-hq/nox/compare/v1.13.4...v1.13.5
[1.13.4]: https://github.com/nox-hq/nox/compare/v1.13.3...v1.13.4
[1.13.3]: https://github.com/nox-hq/nox/compare/v1.13.2...v1.13.3
[1.13.2]: https://github.com/nox-hq/nox/compare/v1.13.1...v1.13.2
[1.13.1]: https://github.com/nox-hq/nox/compare/v1.13.0...v1.13.1
[1.13.0]: https://github.com/nox-hq/nox/compare/v1.12.2...v1.13.0
[1.12.2]: https://github.com/nox-hq/nox/compare/v1.12.1...v1.12.2
[1.12.1]: https://github.com/nox-hq/nox/compare/v1.12.0...v1.12.1
[1.12.0]: https://github.com/nox-hq/nox/compare/v1.11.1...v1.12.0
[1.11.1]: https://github.com/nox-hq/nox/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/nox-hq/nox/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/nox-hq/nox/compare/v1.9.2...v1.10.0
[1.9.2]: https://github.com/nox-hq/nox/compare/v1.9.1...v1.9.2
[1.9.1]: https://github.com/nox-hq/nox/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/nox-hq/nox/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/nox-hq/nox/compare/v1.7.1...v1.8.0
[1.7.1]: https://github.com/nox-hq/nox/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/nox-hq/nox/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/nox-hq/nox/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/nox-hq/nox/compare/v1.4.2...v1.5.0
[1.4.2]: https://github.com/nox-hq/nox/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/nox-hq/nox/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/nox-hq/nox/compare/v0.11.0...v1.4.0
[0.11.0]: https://github.com/nox-hq/nox/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/nox-hq/nox/compare/v0.6.0...v0.10.1
[0.6.0]: https://github.com/nox-hq/nox/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/nox-hq/nox/compare/v0.4.3...v0.5.0
[0.4.3]: https://github.com/nox-hq/nox/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/nox-hq/nox/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/nox-hq/nox/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/nox-hq/nox/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/nox-hq/nox/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/nox-hq/nox/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/nox-hq/nox/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/nox-hq/nox/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/nox-hq/nox/releases/tag/v0.1.0
