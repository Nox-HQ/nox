package engine

import (
	"slices"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// NoSQL injection (TAINT-015, CWE-943) is a client-built object reaching a
// MongoDB filter: a JSON body is a mapping, so `{"$ne": null}` or `{"$where":
// ...}` arrives as a query operator. Each vulnerable case has a clean twin
// that differs in the one thing that makes it safe: a value that can only be
// a string, a receiver that is not a Mongo collection, or the value in a
// slot that is not the filter.
const pyJSONHead = "from flask import request\nfrom pymongo import MongoClient\n\n" +
	"client = MongoClient(uri)\n\ndef h():\n    body = request.get_json()\n"

func TestNoSQLInjectionPython(t *testing.T) {
	for name, body := range map[string]string{
		"collection off a bound client": "    client.shop.users.find_one(body)\n",
		"database local":                "    db = client.shop\n    db.users.find(body)\n",
		"subscripted collection":        "    users = client['shop']['users']\n    users.delete_many(body)\n",
		"inline MongoClient chain":      "    doc = MongoClient(os.environ.get('MONGO_URL')).ops.records.find_one(body)\n",
		"field of the JSON body":        "    query = body.get('filter', body)\n    client.ops.records.find_one(query)\n",
		"get_json inline":               "    client.shop.users.count_documents(request.get_json())\n",
		"montydb client":                "    from montydb import MontyClient\n    mc = MontyClient(':memory:')\n    mc.app.users.find(body)\n",
	} {
		if got := analyzeRuleIDs(t, "t.py", lexctx.LangPython, pyJSONHead+body); !slices.Contains(got, "TAINT-015") {
			t.Errorf("%s: NoSQL injection not reported (got %v)", name, got)
		}
	}

	for name, body := range map[string]string{
		// A query-string value is a str; pymongo reads a non-mapping filter as
		// an _id, so it cannot carry an operator.
		"query-string value": "    name = request.args.get('name')\n    client.shop.users.find_one(name)\n",
		// The JSON value is one field of a filter the code builds.
		"value inside a literal filter": "    client.shop.users.find_one({'name': body['name']})\n",
		// str.find, a list's find: not a collection.
		"str.find":            "    text = 'abc'\n    i = text.find(body)\n",
		"other object's find": "    index = SearchIndex()\n    hits = index.find(body)\n",
		// The update document, not the filter.
		"update document only": "    client.shop.users.update_one({'_id': oid}, {'$set': body})\n",
		"constant filter":      "    client.shop.users.find_one({'active': True})\n",
		"JSON from a file":     "    import json\n    cfg = json.load(open('seed.json'))\n    client.shop.users.find_one(cfg)\n",
	} {
		if got := analyzeRuleIDs(t, "t.py", lexctx.LangPython, pyJSONHead+body); slices.Contains(got, "TAINT-015") {
			t.Errorf("%s: safe query reported (got %v)", name, got)
		}
	}
}

func TestNoSQLInjectionPythonFlaskPyMongo(t *testing.T) {
	src := "from flask import request\nfrom flask_pymongo import PyMongo\n\nmongo = PyMongo(app)\n\n" +
		"def h():\n    q = request.json\n    return mongo.db.users.find_one(q)\n"
	if got := analyzeRuleIDs(t, "t.py", lexctx.LangPython, src); !slices.Contains(got, "TAINT-015") {
		t.Errorf("Flask-PyMongo handle was not bound (got %v)", got)
	}
}

const jsMongooseHead = "const express = require('express');\nconst mongoose = require('mongoose');\n" +
	"const User = mongoose.model('User');\nconst Post = require('../models/post');\nconst router = express.Router();\n"

func TestNoSQLInjectionJavaScript(t *testing.T) {
	for name, body := range map[string]string{
		"mongoose.model property value": "router.post('/login', (req, res) => {\n" +
			"  User.findOne({ username: req.body.username, password: req.body.password }, cb);\n});\n",
		"multi-line filter": "router.post('/login', (req, res) => {\n  User.findOne({\n" +
			"    username: req.body.username,\n    password: req.body.password\n  }, cb);\n});\n",
		"model required from models/": "router.get('/p', (req, res) => {\n  Post.find({ author: req.query.user });\n});\n",
		"destructured body": "router.post('/login', async (req, res) => {\n  const { username, password } = req.body;\n" +
			"  const user = await User.findOne({ username, password });\n});\n",
		"driver collection": "router.post('/q', async (req, res) => {\n" +
			"  await db.collection('users').findOne({ name: req.body.name });\n});\n",
	} {
		if got := analyzeRuleIDs(t, "r.js", lexctx.LangJavaScript, jsMongooseHead+body); !slices.Contains(got, "TAINT-015") {
			t.Errorf("%s: NoSQL injection not reported (got %v)", name, got)
		}
	}

	for name, body := range map[string]string{
		// A route parameter is always a string.
		"route parameter": "router.get('/u/:id', (req, res) => {\n  User.findOne({ _id: req.params.id });\n});\n",
		// Coerced to a string before the query.
		"String() coercion": "router.post('/login', (req, res) => {\n" +
			"  User.findOne({ username: String(req.body.username) });\n});\n",
		// A string method's result is a string (an object would throw).
		"lower-cased value": "router.post('/f', (req, res) => {\n  const e = req.body.email;\n" +
			"  const email = e.toLowerCase();\n  User.findOne({ email });\n});\n",
		// A file's contents are not something the client sent.
		"file read": "router.post('/ingest', async (req, res) => {\n  const buf = fs.readFileSync(p);\n" +
			"  await db.collection('chunks').countDocuments({ fileHash: buf });\n});\n",
		// Array.prototype.find takes a callback.
		"array find": "router.post('/x', (req, res) => {\n  const hit = items.find((i) => i.id === req.body.id);\n});\n",
		// The update, not the filter.
		"update slot": "router.post('/x', (req, res) => {\n" +
			"  User.updateOne({ _id: id }, { $set: { bio: req.body.bio } });\n});\n",
	} {
		if got := analyzeRuleIDs(t, "r.js", lexctx.LangJavaScript, jsMongooseHead+body); slices.Contains(got, "TAINT-015") {
			t.Errorf("%s: safe query reported (got %v)", name, got)
		}
	}
}

func TestNoSQLInjectionNeedsAMongoFile(t *testing.T) {
	// A Sequelize model required from models/ in a file with no Mongo import
	// is a SQL ORM whose operators are symbols a JSON body cannot spell.
	src := "const express = require('express');\nconst User = require('../models/user');\n" +
		"const router = express.Router();\nrouter.post('/login', (req, res) => {\n" +
		"  User.findOne({ where: { username: req.body.username } });\n});\n"
	if got := analyzeRuleIDs(t, "r.js", lexctx.LangJavaScript, src); slices.Contains(got, "TAINT-015") {
		t.Errorf("model in a file without mongoose reported (got %v)", got)
	}
}

func TestNoSQLInjectionTypeScriptReceivers(t *testing.T) {
	for name, src := range map[string]string{
		"named import from models": "import express from 'express';\nimport mongoose from 'mongoose';\n" +
			"import { User, Post } from '../models';\nconst router = express.Router();\n" +
			"router.post('/l', async (req, res) => {\n  await User.findOne({ email: req.body.email });\n});\n",
		"injected Model field": "import { Model } from 'mongoose';\nimport { Request } from 'express';\n" +
			"export class UsersService {\n  constructor(private readonly userModel: Model<UserDocument>) {}\n" +
			"  find(req: Request) {\n    return this.userModel.findOne({ email: req.body.email });\n  }\n}\n",
	} {
		if got := analyzeRuleIDs(t, "s.ts", lexctx.LangJavaScript, src); !slices.Contains(got, "TAINT-015") {
			t.Errorf("%s: NoSQL injection not reported (got %v)", name, got)
		}
	}
}

func TestNoSQLInjectionParsedBody(t *testing.T) {
	head := "import json\nfrom pymongo import MongoClient\n\ndef h(request):\n"
	vuln := head + "    payload = json.loads(request.body.decode('utf-8') or '{}')\n" +
		"    query = payload.get('filter', payload)\n" +
		"    return MongoClient(uri).ops.records.find_one(query)\n"
	if got := analyzeRuleIDs(t, "v.py", lexctx.LangPython, vuln); !slices.Contains(got, "TAINT-015") {
		t.Errorf("json.loads of the request body not reported (got %v)", got)
	}
	// json.loads is a source whatever it parses; a file's JSON is not the client's.
	clean := head + "    payload = json.loads(open('seed.json').read())\n" +
		"    return MongoClient(uri).ops.records.find_one(payload)\n"
	if got := analyzeRuleIDs(t, "v.py", lexctx.LangPython, clean); slices.Contains(got, "TAINT-015") {
		t.Errorf("json.loads of a file reported (got %v)", got)
	}
}

func TestNoSQLInjectionThroughAHelper(t *testing.T) {
	helper := "from flask import request\nfrom pymongo import MongoClient\nimport os\n\nclient = MongoClient(uri)\n\n" +
		"def lookup(q):\n    return client.shop.users.find_one(q)\n\n"
	vuln := helper + "def h():\n    return lookup(request.get_json())\n"
	if got := analyzeRuleIDs(t, "v.py", lexctx.LangPython, vuln); !slices.Contains(got, "TAINT-015") {
		t.Errorf("request body through a helper not reported (got %v)", got)
	}
	clean := helper + "def h():\n    return lookup(os.environ.get('Q'))\n"
	if got := analyzeRuleIDs(t, "v.py", lexctx.LangPython, clean); slices.Contains(got, "TAINT-015") {
		t.Errorf("environment value through a helper reported (got %v)", got)
	}
}
