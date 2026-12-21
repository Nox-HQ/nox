package archiveextract

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

func lexHits(path string, lang lexctx.Lang, src string) []hit {
	var out []hit
	for _, f := range ScanFile(path, lang, []byte(src)) {
		out = append(out, hit{f.RuleID, f.Location.StartLine})
	}
	return out
}

func TestArchiveExtractionOtherLanguages(t *testing.T) {
	py, java, kt, js := lexctx.LangPython, lexctx.LangJava, lexctx.LangKotlin, lexctx.LangJavaScript
	ts := js
	cs, php, rb := lexctx.LangCSharp, lexctx.LangPHP, lexctx.LangRuby
	for _, c := range []struct {
		name, path string
		lang       lexctx.Lang
		src        string
		want       []hit
	}{
		// Python.
		{"py tar extractall, no filter", "unpack.py", py,
			"import tarfile\n\ndef unpack(src, dst):\n    with tarfile.open(src) as tar:\n        tar.extractall(dst)\n",
			[]hit{{RuleNoContainment, 5}}},
		{"py tar extractall, fully_trusted", "unpack.py", py,
			"import tarfile\ntarfile.open(src).extractall(dst, filter='fully_trusted')\n",
			[]hit{{RuleNoContainment, 2}}},
		{"py tar member loop, no check", "unpack.py", py,
			"import os, tarfile\n\ndef unpack(tar, dst):\n    for m in tar.getmembers():\n        p = os.path.join(dst, m.name)\n        with open(p, 'wb') as fh:\n            fh.write(tar.extractfile(m).read())\n",
			[]hit{{RuleNoContainment, 6}}},
		{"py zip infolist, no check", "unzip.py", py,
			"import os, zipfile\n\ndef unzip(zf, dst):\n    for info in zf.infolist():\n        target = os.path.join(dst, info.filename)\n        os.makedirs(os.path.dirname(target), exist_ok=True)\n        with open(target, 'wb') as out:\n            out.write(zf.read(info))\n",
			[]hit{{RuleNoContainment, 6}}},
		{"py textual check and links", "unpack.py", py,
			"import os, tarfile\n\ndef unpack(tar, dst):\n    for m in tar.getmembers():\n        p = os.path.abspath(os.path.join(dst, m.name))\n        if not p.startswith(os.path.abspath(dst) + os.sep):\n            continue\n        if m.issym():\n            os.symlink(m.linkname, p)\n        else:\n            with open(p, 'wb') as fh:\n                fh.write(tar.extractfile(m).read())\n",
			[]hit{{RuleTextualWithLinks, 9}}},
		// Not reported.
		{"py tar extractall with data filter", "unpack.py", py,
			"import tarfile\nwith tarfile.open(src) as tar:\n    tar.extractall(dst, filter='data')\n", nil},
		{"py zipfile extractall sanitizes names", "unzip.py", py,
			"import zipfile\nwith zipfile.ZipFile(src) as zf:\n    zf.extractall(dst)\n", nil},
		{"py textual check, no links", "unzip.py", py,
			"import os, zipfile\n\ndef unzip(zf, dst):\n    for info in zf.infolist():\n        target = os.path.join(dst, info.filename)\n        if os.path.commonpath([dst, os.path.abspath(target)]) != dst:\n            raise ValueError(info.filename)\n        with open(target, 'wb') as out:\n            out.write(zf.read(info))\n", nil},
		{"py realpath check with links", "unpack.py", py,
			"import os, tarfile\n\ndef unpack(tar, dst):\n    for m in tar.getmembers():\n        p = os.path.join(dst, m.name)\n        if not os.path.realpath(p).startswith(os.path.realpath(dst) + os.sep):\n            continue\n        if m.issym():\n            os.symlink(m.linkname, p)\n", nil},
		{"py basename", "unzip.py", py,
			"import os, zipfile\nfor info in zf.infolist():\n    target = os.path.join(dst, os.path.basename(info.filename))\n    with open(target, 'wb') as out:\n        out.write(zf.read(info))\n", nil},
		{"py names compared with files already on disk", "verify.py", py,
			"import os, zipfile\n\ndef verify(zf, dst):\n    for info in zf.infolist():\n        p = os.path.join(dst, info.filename)\n        with open(p, 'rb') as fh:\n            assert fh.read() == zf.read(info)\n", nil},
		{"py write only in a comment", "unpack.py", py,
			"import os, tarfile\n\ndef names(tar, dst):\n    for m in tar.getmembers():\n        p = os.path.join(dst, m.name)\n        # open(p, 'wb').write(tar.extractfile(m).read())\n        print(p)\n", nil},
		{"py name variable reused by another function", "hooks.py", py,
			"import zipfile\n\ndef write_json(obj, path):\n    with open(path, 'w') as f:\n        f.write(obj)\n\ndef names(whl_zip):\n    for path in whl_zip.namelist():\n        print(path)\n", nil},
		{"py write after the loop's function", "hooks.py", py,
			"import zipfile, os\n\ndef names(zf, dst):\n    for info in zf.infolist():\n        target = os.path.join(dst, info.filename)\n    return target\n\ndef save(target):\n    with open(target, 'wb') as f:\n        f.write(b'')\n", nil},
		{"py path from an imported helper", "unzip.py", py,
			"import os, zipfile\nfrom .paths import safe_join\n\ndef unzip(zf, dst):\n    for n in zf.namelist():\n        p = safe_join(dst, n)\n        with open(p, 'wb') as out:\n            out.write(zf.read(n))\n", nil},
		{"py path from a helper in this file", "unzip.py", py,
			"import os, zipfile\n\ndef make_target(a, b):\n    return os.path.join(a, b)\n\ndef unzip(zf, dst):\n    for n in zf.namelist():\n        p = make_target(dst, n)\n        with open(p, 'wb') as out:\n            out.write(zf.read(n))\n", []hit{{RuleNoContainment, 9}}},
		{"py test file", "tests/test_unpack.py", py,
			"import tarfile\nwith tarfile.open(src) as tar:\n    tar.extractall(dst)\n", nil},

		// Java and Kotlin.
		{"java zip no check", "Unzip.java", java,
			"import java.util.zip.*;\nclass Unzip {\n  void unzip(ZipInputStream zis, File dest) throws IOException {\n    ZipEntry entry;\n    while ((entry = zis.getNextEntry()) != null) {\n      File out = new File(dest, entry.getName());\n      try (FileOutputStream fos = new FileOutputStream(out)) {\n        zis.transferTo(fos);\n      }\n    }\n  }\n}\n",
			[]hit{{RuleNoContainment, 7}}},
		{"java nio no check", "Unzip.java", java,
			"import java.util.zip.*;\nclass Unzip {\n  void unzip(ZipFile zf, Path dest) throws IOException {\n    for (ZipEntry e : Collections.list(zf.entries())) {\n      Path target = dest.resolve(e.getName());\n      Files.copy(zf.getInputStream(e), target);\n    }\n  }\n}\n",
			[]hit{{RuleNoContainment, 6}}},
		{"java normalize check and links", "Untar.java", java,
			"import org.apache.commons.compress.archivers.tar.*;\nclass Untar {\n  void untar(TarArchiveInputStream in, Path dest) throws IOException {\n    TarArchiveEntry e;\n    while ((e = in.getNextTarEntry()) != null) {\n      Path target = dest.resolve(e.getName()).normalize();\n      if (!target.startsWith(dest)) throw new IOException(\"bad entry\");\n      if (e.isSymbolicLink()) {\n        Files.createSymbolicLink(target, Paths.get(e.getLinkName()));\n      } else {\n        Files.copy(in, target);\n      }\n    }\n  }\n}\n",
			[]hit{{RuleTextualWithLinks, 9}}},
		{"java name reused in another method", "Unzip.java", java,
			"import java.util.zip.*;\nclass Unzip {\n  void list(ZipFile zf) {\n    for (ZipEntry e : Collections.list(zf.entries())) {\n      String out = e.getName();\n      System.out.println(out);\n    }\n  }\n  void save(String out) throws IOException {\n    new FileOutputStream(out).close();\n  }\n}\n", nil},
		{"java canonical check", "Unzip.java", java,
			"import java.util.zip.*;\nclass Unzip {\n  void unzip(ZipInputStream zis, File dest) throws IOException {\n    ZipEntry entry;\n    while ((entry = zis.getNextEntry()) != null) {\n      File out = new File(dest, entry.getName());\n      if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) throw new IOException();\n      try (FileOutputStream fos = new FileOutputStream(out)) {\n        zis.transferTo(fos);\n      }\n    }\n  }\n}\n", nil},
		{"java normalize check, no links", "Unzip.java", java,
			"import java.util.zip.*;\nclass Unzip {\n  void unzip(ZipFile zf, Path dest) throws IOException {\n    for (ZipEntry e : Collections.list(zf.entries())) {\n      Path target = dest.resolve(e.getName()).normalize();\n      if (!target.startsWith(dest)) throw new IOException();\n      Files.copy(zf.getInputStream(e), target);\n    }\n  }\n}\n", nil},
		{"kotlin zip no check", "Unzip.kt", kt,
			"import java.util.zip.ZipInputStream\nfun unzip(zis: ZipInputStream, dest: File) {\n    var entry = zis.nextEntry\n    while (entry != null) {\n        val out = File(dest, entry.name)\n        out.outputStream().use { zis.copyTo(it) }\n        entry = zis.nextEntry\n    }\n}\n",
			[]hit{{RuleNoContainment, 6}}},

		// JavaScript and TypeScript.
		{"js unzipper entry no check", "unzip.js", js,
			"const unzipper = require('unzipper');\nfs.createReadStream(src).pipe(unzipper.Parse()).on('entry', (entry) => {\n  const target = path.join(dest, entry.path);\n  entry.pipe(fs.createWriteStream(target));\n});\n",
			[]hit{{RuleNoContainment, 4}}},
		{"ts adm-zip getEntries no check", "unzip.ts", ts,
			"import AdmZip from 'adm-zip';\nconst zip = new AdmZip(buf);\nfor (const e of zip.getEntries()) {\n  const target = path.resolve(dest, e.entryName);\n  fs.writeFileSync(target, e.getData());\n}\n",
			[]hit{{RuleNoContainment, 5}}},
		{"js tar-stream textual check and links", "untar.js", js,
			"const tar = require('tar-stream');\nconst extract = tar.extract();\nextract.on('entry', (header, stream, next) => {\n  const target = path.resolve(dest, header.name);\n  if (!target.startsWith(path.resolve(dest) + path.sep)) return next();\n  if (header.type === 'symlink') {\n    fs.symlinkSync(header.linkname, target);\n    return next();\n  }\n  stream.pipe(fs.createWriteStream(target));\n});\n",
			[]hit{{RuleTextualWithLinks, 7}}},
		{"js textual check, no links", "unzip.js", js,
			"const unzipper = require('unzipper');\nzip.on('entry', (entry) => {\n  const target = path.resolve(dest, entry.path);\n  if (!target.startsWith(path.resolve(dest) + path.sep)) return entry.autodrain();\n  entry.pipe(fs.createWriteStream(target));\n});\n", nil},
		{"js no archive library", "copy.js", js,
			"emitter.on('entry', (entry) => {\n  fs.writeFileSync(path.join(dest, entry.path), entry.body);\n});\n", nil},

		// C#.
		{"cs zip entry no check", "Unzip.cs", cs,
			"using System.IO.Compression;\nclass U {\n  void Unzip(ZipArchive archive, string dest) {\n    foreach (ZipArchiveEntry entry in archive.Entries) {\n      string path = Path.Combine(dest, entry.FullName);\n      entry.ExtractToFile(path, true);\n    }\n  }\n}\n",
			[]hit{{RuleNoContainment, 6}}},
		{"cs zip entry with full-path check", "Unzip.cs", cs,
			"using System.IO.Compression;\nclass U {\n  void Unzip(ZipArchive archive, string dest) {\n    foreach (ZipArchiveEntry entry in archive.Entries) {\n      string path = Path.GetFullPath(Path.Combine(dest, entry.FullName));\n      if (!path.StartsWith(Path.GetFullPath(dest) + Path.DirectorySeparatorChar)) throw new IOException();\n      entry.ExtractToFile(path, true);\n    }\n  }\n}\n", nil},

		// PHP.
		{"php zip name no check", "unzip.php", php,
			"<?php\n$zip = new ZipArchive();\nfor ($i = 0; $i < $zip->numFiles; $i++) {\n    $name = $zip->getNameIndex($i);\n    $target = $dest . '/' . $name;\n    file_put_contents($target, $zip->getFromIndex($i));\n}\n",
			[]hit{{RuleNoContainment, 6}}},
		{"php zip name with realpath check", "unzip.php", php,
			"<?php\n$zip = new ZipArchive();\nfor ($i = 0; $i < $zip->numFiles; $i++) {\n    $name = $zip->getNameIndex($i);\n    if (strpos($name, '..') !== false) { continue; }\n    $target = $dest . '/' . $name;\n    file_put_contents($target, $zip->getFromIndex($i));\n}\n", nil},

		// Ruby.
		{"rb rubyzip no check", "unzip.rb", rb,
			"require 'zip'\nZip::File.open(src) do |zip|\n  zip.each do |entry|\n    target = File.join(dest, entry.name)\n    File.open(target, 'wb') { |f| f.write(entry.get_input_stream.read) }\n  end\nend\n",
			[]hit{{RuleNoContainment, 5}}},
		{"rb tar reader textual check and links", "untar.rb", rb,
			"require 'rubygems/package'\nGem::Package::TarReader.new(io) do |tar|\n  tar.each do |entry|\n    target = File.expand_path(File.join(dest, entry.full_name))\n    next unless target.start_with?(File.expand_path(dest) + '/')\n    if entry.symlink?\n      File.symlink(entry.header.linkname, target)\n    else\n      File.open(target, 'wb') { |f| f.write(entry.read) }\n    end\n  end\nend\n",
			[]hit{{RuleTextualWithLinks, 7}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := lexHits(c.path, c.lang, c.src); !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
