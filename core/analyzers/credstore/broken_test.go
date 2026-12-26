package credstore

import "testing"

// A file may be cut off anywhere (#1515).
func TestCutOffCode(t *testing.T) {
	for path, src := range map[string]string{
		"user.entity.ts": "@Entity()\nexport class User {\n  @Column({ type: 'varchar' })\n  password: string;\n}\n",
		"user.js":        "const s = new mongoose.Schema({ password: { type: String } });\n",
		"models.py":      "class User(Base):\n    password = Column(String(80))\n",
		"User.java":      "@Entity\nclass User {\n  @Column(name = \"pw\")\n  private String password;\n}\n",
		"user.go":        "package a\n\ntype User struct {\n\tPassword string `db:\"password\"`\n}\n",
		"schema.sql":     "CREATE TABLE users (\n  id int,\n  password varchar(80)\n);\n",
	} {
		for i := range src {
			scan(t, map[string]string{path: src[:i]})
			scan(t, map[string]string{path: src[:i] + src[i+1:]})
		}
	}
}
