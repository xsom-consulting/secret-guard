// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"strings"
	"testing"
)

// Règles ajoutées en v0.17.0 (relevé du 2026-12-14 sur un corpus de fausses clés) : mot de passe en option d'une
// commande, mot de passe d'URL qui contient « / », mot de passe entre guillemets qui commence par « $ », mot de passe
// tout en lettres annoncé en français. Les valeurs sont construites à l'exécution.

// maskFindings rend content où la partie secrète de chaque constat est remplacée par « █ ».
func maskFindings(t *testing.T, rules *Rules, content string) string {
	t.Helper()
	result := Scan([]byte(content), rules, Options{})
	if !result.Complete {
		t.Fatalf("analyse incomplète : %v", result.Failure)
	}
	out := []byte(content)
	for i := len(result.Findings) - 1; i >= 0; i-- {
		start, end := SecretRange([]byte(content), result.Findings[i])
		out = append(out[:start], append([]byte("█"), out[end:]...)...)
	}
	return string(out)
}

func TestCommandPasswordOptions(t *testing.T) {
	rules := loadInitialRules(t)
	p := "Bq" + "FHju" + "jnVyhhY4"
	cases := []struct{ content, want string }{
		{"mysql -u root -p" + p + " mabase", "mysql -u root -p█ mabase"},
		{"mysqldump --user=root --password=" + p + " base > f.sql", "mysqldump --user=root --password=█ base > f.sql"},
		{"sudo mariadb -uroot -p'" + p + "' -e 'select 1'", "sudo mariadb -uroot -p'█' -e 'select 1'"},
		{"sshpass -p " + p + " ssh admin@hote", "sshpass -p █ ssh admin@hote"},
		{"sshpass -p'" + p + "' scp f hote:", "sshpass -p'█' scp f hote:"},
		{"docker login -u jean -p " + p + " registre.exemple.fr", "docker login -u jean -p █ registre.exemple.fr"},
		{"echo ok && docker login --username jean --password \"" + p + "\"", "echo ok && docker login --username jean --password \"█\""},
		{"podman login --password=" + p + " quay.io", "podman login --password=█ quay.io"},
		// La suite porte une valeur à la forme d'un secret : étendue entière, rien n'est laissé au hasard.
		{"mysqldump --password=" + p + " " + p + "Z9 base", "mysqldump --password=█"},
		{"$ sshpass -p " + p + " ssh hote\nligne suivante", "$ sshpass -p █ ssh hote\nligne suivante"},
	}
	for _, c := range cases {
		if got := maskFindings(t, rules, c.content); got != c.want {
			t.Errorf("%q, attendu %q", strings.ReplaceAll(got, p, "<valeur>"), c.want)
		}
	}
	// Ce qui n'est pas un mot de passe en option : rien n'est relevé.
	for _, content := range []string{
		"mysql -u root -p mabase",                    // -p seul : mot de passe demandé à l'écran, « mabase » est la base
		"mysql -u root -P 3306 -h hote",              // -P : port
		"sshpass -p $SSHPASS ssh hote",               // référence d'environnement
		"sshpass -p \"$MOT_DE_PASSE\" ssh hote",      // référence d'environnement
		"docker login -u jean -p $(cat jeton.txt)",   // substitution de commande
		"docker login -u jean --password-stdin",      // lu sur l'entrée standard
		"docker run -p 8080:80 image",                // -p de docker run : ports
		"ssh -p 2222 hote",                           // port
		"psql -p 5432 -U admin base",                 // port
		"mkdir -p " + p + "/dossier",                 // -p d'une autre commande
		"sshpass -p <mot-de-passe> ssh hote",         // valeur fictive
		"le client mysql accepte -pVALEUR en option", // prose : la commande n'ouvre pas la ligne
	} {
		if got := maskFindings(t, rules, content); got != content {
			t.Errorf("%q : constat inattendu, %q", content, strings.ReplaceAll(got, p, "<valeur>"))
		}
	}
}

func TestURLPasswordWithSlash(t *testing.T) {
	rules := loadInitialRules(t)
	p := "Bfn" + "b8K/u" + "zZspt"
	cases := []struct{ content, want string }{
		{"postgres://admin:" + p + "@db.exemple.fr/prod", "postgres://admin:█@db.exemple.fr/prod"},
		{"DATABASE_URL=mongodb://app:" + p + "@hote:27017/base?x=1 fin", "DATABASE_URL=mongodb://app:█@hote:27017/base?x=1 fin"},
		{"https://jean:" + p + "@depot.exemple.fr/chemin", "https://jean:█@depot.exemple.fr/chemin"},
	}
	for _, c := range cases {
		if got := maskFindings(t, rules, c.content); got != c.want {
			t.Errorf("%q, attendu %q", strings.ReplaceAll(got, p, "<valeur>"), c.want)
		}
	}
	for _, content := range []string{
		"https://exemple.fr:8443/chemin@2x/image.png",    // port puis chemin
		"https://registre.exemple.fr:4873/@scope/paquet", // port puis chemin
		"ssh://depot.exemple.fr:org/projet@v1.2.3",       // forme scp : ni port ni mot de passe
		"https://exemple.fr/utilisateur:nom/page@site",   // « : » après la première barre
		"git+https://hote:chemin/depot@branche",          // deux classes de caractères
	} {
		if got := maskFindings(t, rules, content); got != content {
			t.Errorf("%q : constat inattendu, %q", content, got)
		}
	}
}

func TestDollarPasswordIsNotAReference(t *testing.T) {
	rules := loadInitialRules(t)
	p := "$aB" + "3xK9m" + "Q2pL7"
	cases := []struct{ content, want string }{
		{`password: "` + p + `"`, `password: "█"`},
		{`"password": "` + p + `"`, `"password": "█"`},
		{`password='` + p + `'`, `password='█'`},
		{`mot de passe : "` + p + `"`, `mot de passe : "█"`},
		{`export DB_PASSWORD="` + p + `!"`, `export DB_PASSWORD="█"`},
		{`password: "$Xq7Lm2Pz9Wr4"`, `password: "█"`},
	}
	for _, c := range cases {
		if got := maskFindings(t, rules, c.content); got != c.want {
			t.Errorf("%q, attendu %q", strings.ReplaceAll(got, p, "<valeur>"), c.want)
		}
	}
	// Une variable garde la forme d'un nom : référence, jamais un constat.
	for _, content := range []string{
		`password: "$DB_PASSWORD"`, `password: "$dbPassword"`, `password="$MYSQL_ROOT_PASSWORD_2"`, `password: "$oauth2Token"`,
		`export DB_PASSWORD="$K8S_SECRET_DB1"`, `password='$sha256Sum'`, `mot de passe : "$motDePasse1"`, `password: "$1"`,
		`PASSWORD="$PGPASSWORD!"`, `password: "$base64Value"`, `password: "$s3BucketV2Name"`, `password: "$k8sV1Beta2"`,
		`password: "$ipv4Addr2"`, `password: "$md5Sha1Sum"`, `password: "$utf8ToUtf16"`, `password: "$oauth2ClientV1"`,
		`password: "$pgsqlHost"`, `password: "$tlsCrtPath"`, `password: "$getXYZValue"`, `password: "$gpt4oMini"`,
	} {
		if got := maskFindings(t, rules, content); got != content {
			t.Errorf("%q : constat inattendu, %q", content, got)
		}
	}
}

func TestLettersOnlyPasswordPhrase(t *testing.T) {
	rules := loadInitialRules(t)
	p := "bjg" + "xsdtx" + "iaik"
	cases := []struct{ content, want string }{
		{"mot de passe : " + p, "mot de passe : █"},
		{"Le mdp = " + p + ".", "Le mdp = █."},
		{"mot de passe de la base : " + p, "mot de passe de la base : █"},
	}
	for _, c := range cases {
		if got := maskFindings(t, rules, c.content); got != c.want {
			t.Errorf("%q, attendu %q", strings.ReplaceAll(got, p, "<valeur>"), c.want)
		}
	}
	// Un mot de la langue après l'annonce n'est pas un mot de passe ; sans signe de liaison, rien n'est lu.
	for _, content := range []string{
		"mot de passe : obligatoire", "mot de passe : incorrect", "mot de passe : confidentiel", "mdp : administrateur",
		"mot de passe : provisoirement", "mot de passe : reinitialisation", "mot de passe : authentification",
		"mot de passe : undefined", "mot de passe : " + p[:9], "le mot de passe " + p + " est refusé",
		"mot de passe : configuration", "mot de passe : PostgreSQL", "mot de passe : utilisateurs",
	} {
		if got := maskFindings(t, rules, content); got != content {
			t.Errorf("%q : constat inattendu, %q", content, got)
		}
	}
}
