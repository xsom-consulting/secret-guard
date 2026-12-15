// SPDX-License-Identifier: Apache-2.0

// Mot de passe en option d'une commande (écart d'analyse ajouté en v0.17.0, absent de Secret Guard) : « mysql
// -p<valeur> », « sshpass -p <valeur> », « docker login -p <valeur> ». Constat de la règle contextual_password,
// étendue réduite à la valeur.
//
// Relevé le 2026-12-14 sur un corpus de fausses clés (expurgation de transcriptions avant indexation) : ces trois
// formes passaient sans constat. L'affectation ordinaire ne connaît que « nom = valeur », et « -u nom:valeur »
// (scanBasicAuthArguments) que la forme de curl.
//
//   - Commande : en tête de ligne (après des espaces, une invite « $ » ou « # », « sudo ») ou après « | », « ; »,
//     « & », « ( », un accent grave. Clients MySQL (mysql, mariadb, mysqldump, mariadb-dump, mysqladmin, mysqlimport,
//     mysqlshow, mysqlcheck) : « -p<valeur> » collé (« -p » seul demande le mot de passe à l'écran, le mot suivant est
//     la base) ou « --password=<valeur> ». sshpass : « -p <valeur> » ou « -p<valeur> ». Connexion à un registre
//     (docker, podman, nerdctl, buildah, suivis de « login ») : « -p <valeur> », « -p<valeur> », « --password
//     <valeur> », « --password=<valeur> ».
//   - La commande et son option sont sur la même ligne, à commandPasswordWindow octets au plus ; la lecture s'arrête au
//     premier « | », « ; », « & » ou « > » hors guillemets.
//   - Valeur : un mot, guillemets droits assortis retirés ; de 4 à 256 points de code ; ni valeur fictive, ni Substitut,
//     ni référence (« $NOM », « ${…} »), ni substitution de commande, ni chemin de fichier.
//   - Un constat qui chevauche un constat de l'affectation ordinaire, des cookies ou de « -u » dans la même vue n'est pas
//     ajouté (comme une annonce de mot de passe, passwordphrase.go).
//
// Linéaire : une seule recherche RE2 des commandes ; chaque commande lit au plus commandPasswordWindow octets.

package detect

import (
	"bytes"
	"regexp"
	"unicode/utf8"
)

// reCommandPassword : commande qui prend un mot de passe en option, en tête de ligne ou après un séparateur de
// commandes. Groupes : 1 client MySQL, 2 sshpass, 3 connexion à un registre.
const reCommandPassword = "(?m)(?:^[ \\t]*(?:[$#][ \\t]+)?(?:sudo[ \\t]+)?|[|;&(`][ \\t]*(?:sudo[ \\t]+)?)" +
	"(?:(mysql|mariadb|mysqldump|mariadb-dump|mysqladmin|mysqlimport|mysqlshow|mysqlcheck)|(sshpass)|((?:docker|podman|nerdctl|buildah)[ \\t]+login))[ \\t]"

var commandPassword = regexp.MustCompile(reCommandPassword)

const (
	// commandPasswordWindow : octets lus après la commande, sur sa ligne.
	commandPasswordWindow = 1_024
	// Bornes de la valeur, en points de code.
	commandPasswordMinRunes = 4
	commandPasswordMaxRunes = 256
)

// Familles de commandes (groupes de reCommandPassword).
const (
	commandMySQL = iota
	commandSSHPass
	commandRegistryLogin
)

// scanCommandPasswords ajoute à findings les mots de passe passés en option d'une commande dans la vue v, sauf ceux
// qui chevauchent un constat de others.
func (r *Rules) scanCommandPasswords(v *view, others []finding, findings []finding) []finding {
	password := r.contextualRuleFor("password")
	if password == nil {
		return findings
	}
	text := v.text
	for _, m := range commandPassword.FindAllSubmatchIndex(text, -1) {
		kind := commandMySQL
		switch {
		case m[4] >= 0:
			kind = commandSSHPass
		case m[6] >= 0:
			kind = commandRegistryLogin
		}
		start, end, ok := commandPasswordValue(text, m[1], kind)
		if !ok {
			continue
		}
		f := contextualFinding(v, password, start, end, "password_command_option")
		if overlapsAny(f, others) {
			continue
		}
		findings = append(findings, f)
	}
	return findings
}

// commandPasswordValue lit les arguments de la commande à partir de from et rend l'étendue de la valeur de son option
// de mot de passe, si elle en a une de la forme attendue.
func commandPasswordValue(text []byte, from, kind int) (int, int, bool) {
	limit := min(len(text), from+commandPasswordWindow)
	expectValue := false
	for i := from; i < limit; {
		for i < limit && (text[i] == ' ' || text[i] == '\t') {
			i++
		}
		if i >= limit {
			break
		}
		switch text[i] {
		case '\r', '\n', '|', ';', '&', '>', '<':
			return 0, 0, false
		}
		wordStart := i
		// Mot : jusqu'au blanc ou au séparateur de commandes, guillemets droits fermés compris.
		for i < limit {
			c := text[i]
			if c == '"' || c == '\'' {
				closing := bytes.IndexByte(text[i+1:limit], c)
				if closing < 0 || bytes.ContainsAny(text[i+1:i+1+closing], "\r\n") {
					return 0, 0, false
				}
				i += closing + 2
				continue
			}
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '|' || c == ';' || c == '&' {
				break
			}
			i++
		}
		word := text[wordStart:i]
		if expectValue {
			return commandPasswordSpan(text, wordStart, i)
		}
		switch {
		case bytes.HasPrefix(word, []byte("--password=")):
			return commandPasswordSpan(text, wordStart+len("--password="), i)
		case kind == commandRegistryLogin && bytes.Equal(word, []byte("--password")):
			expectValue = true
		case bytes.HasPrefix(word, []byte("--")):
		case bytes.Equal(word, []byte("-p")):
			if kind == commandMySQL {
				// « -p » seul : mot de passe demandé à l'écran.
				return 0, 0, false
			}
			expectValue = true
		case len(word) > 2 && word[0] == '-' && word[1] == 'p':
			return commandPasswordSpan(text, wordStart+2, i)
		}
	}
	return 0, 0, false
}

// commandPasswordSpan rend l'étendue de la valeur text[start:end], guillemets droits assortis retirés, si elle a la
// forme d'un mot de passe passé en option.
func commandPasswordSpan(text []byte, start, end int) (int, int, bool) {
	if end-start >= 2 && (text[start] == '"' || text[start] == '\'') && text[end-1] == text[start] {
		start, end = start+1, end-1
	}
	value := text[start:end]
	if !utf8.Valid(value) || bytes.ContainsAny(value, "\"'`") {
		return 0, 0, false
	}
	if runes := utf8.RuneCount(value); runes < commandPasswordMinRunes || runes > commandPasswordMaxRunes {
		return 0, 0, false
	}
	if value[0] == '$' && !isSecretShapedName(value[1:]) {
		// Référence d'environnement ou substitution de commande.
		return 0, 0, false
	}
	if value[0] == '-' || bytes.Contains(value, []byte("${")) || bytes.Contains(value, []byte("$(")) ||
		bytes.HasPrefix(value, []byte("{{")) || isFilePath(value) {
		return 0, 0, false
	}
	if safeLiteral(value) || isSubstituteFragment(text, start, end) || isShellCommandSubstitution(value) {
		return 0, 0, false
	}
	return start, end, true
}

// isSecretShapedName dit si name, écrit après un « $ », est un mot de passe qui commence par « $ » plutôt qu'un nom de
// variable. Un nom de variable à chiffres est fait de mots (« k8sV1Beta2 », « md5Sha1Sum », « oauth2Token ») ; une
// valeur tirée au hasard mêle les casses entre ses chiffres (« aB3xK9mQ2pL7 »). Vrai si name n'est fait que de lettres
// et de chiffres, sur 8 caractères au moins, avec des chiffres en deux endroits au moins, et si deux au moins de ses
// suites de lettres, toutes de 3 lettres au plus, ne sont pas des mots (ni minuscules, ni majuscules, ni majuscule
// initiale). Un mot de passe fait de mots et de chiffres (« tr0ngPassw0rd ») reste lu comme une référence : prix
// accepté pour ne prendre aucun nom de variable.
func isSecretShapedName(name []byte) bool {
	if len(name) < 8 {
		return false
	}
	digitRuns, odd := 0, 0
	for i := 0; i < len(name); {
		c := name[i]
		switch {
		case isASCIIDigit(c):
			digitRuns++
			for i < len(name) && isASCIIDigit(name[i]) {
				i++
			}
		case isASCIILower(c) || isASCIIUpper(c):
			start := i
			for i < len(name) && (isASCIILower(name[i]) || isASCIIUpper(name[i])) {
				i++
			}
			segment := name[start:i]
			if len(segment) > 3 {
				return false
			}
			upperAfterFirst := false
			for _, l := range segment[1:] {
				upperAfterFirst = upperAfterFirst || isASCIIUpper(l)
			}
			if upperAfterFirst && !isSingleCaseWord(segment) {
				odd++
			}
		default:
			return false
		}
	}
	return digitRuns >= 2 && odd >= 2
}
