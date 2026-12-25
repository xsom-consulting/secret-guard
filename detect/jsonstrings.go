// SPDX-License-Identifier: Apache-2.0

// Chaînes JSON lues comme le texte qu'elles représentent (v0.18.0).
//
// Extension propre à ce module, sans origine dans Secret Guard (avis dans UPSTREAM.md). Le résultat d'un outil est
// souvent un objet JSON d'une seule ligne, dont une chaîne porte un fichier, une page ou un autre JSON. Lue telle
// quelle, cette ligne trompait les règles de deux façons :
//   - le « n » de « \n » se collait au mot suivant : un nom de variable, un identifiant ou une URL posés en début de
//     ligne n'étaient pas reconnus, pas plus qu'un nom entre guillemets échappés (« {\"password\":\"…\"} ») ;
//   - une valeur sans guillemets allait jusqu'à la vraie fin de ligne, donc jusqu'au bout du JSON : l'expurgation
//     retirait tout ce qui suivait le secret.
//
// Dans une chaîne JSON, les échappements de fin de ligne, de tabulation et de guillemet sont donc lus comme les signes
// qu'ils représentent, et une valeur ne sort jamais de sa chaîne. La relecture a la longueur du texte reçu : les
// positions ne changent pas, et aucune vue n'est ajoutée. « \\ », « \/ » et « \uXXXX » restent tels quels
// (jsonEscapedView lit les deux derniers).
//
// Une chaîne est reconnue à ses deux guillemets : l'ouvrant suit « : », « , », « [ » ou le début du texte, le fermant
// précède « : », « , », « } », « ] » ou la fin du texte, et tout ce qu'ils encadrent est permis par JSON (échappements
// valides, aucun caractère de contrôle). Hors d'une telle chaîne, « \n » reste deux caractères : ils peuvent
// appartenir à une valeur. L'appelant peut couper un long texte en fenêtres : la chaîne que coupe le début ou la fin du
// texte est reconnue au guillemet qui reste (closesCutString) ou, sans aucun guillemet, à plusieurs fins de ligne échappées.
// Un texte dans un langage de programmation déclaré n'est pas relu.

package detect

import (
	"regexp"
	"sort"
)

const (
	// minCutBreaks : fins de ligne échappées qui font reconnaître un texte d'une ligne, sans aucun guillemet, comme le
	// milieu d'une chaîne JSON. Une seule peut appartenir à une valeur.
	minCutBreaks = 3
	// maxSensitiveName : longueur la plus grande d'un nom de variable (ASSIGNMENT, « {0,80} » après le premier signe).
	maxSensitiveName = 81
)

// jsonString est le contenu [start, end) d'une chaîne JSON du texte reçu.
type jsonString struct{ start, end int32 }

// jsonStrings est ce que les vues d'un même texte partagent de sa relecture. nil : aucune chaîne JSON à relire ni à
// borner ; sinon texts n'est jamais vide.
type jsonStrings struct {
	// raw est le texte reçu ; reread, sa relecture de même longueur, raw lui-même si aucun signe ne change.
	raw, reread []byte
	// texts : chaînes faites d'autre chose que d'un seul mot, dans l'ordre du texte.
	texts []jsonString
}

// readJSONStrings relit les chaînes JSON de la vue d'identité v. À appeler avant d'en tirer d'autres vues. La copie est
// relevée par le budget de vues, qui l'efface à la fin de l'analyse, sans être débitée (sans table de correspondance).
func (v *view) readJSONStrings(budget *viewBudget) {
	r := jsonReader{raw: v.text, budget: budget, found: jsonStrings{raw: v.text, reread: v.text}}
	r.read()
	if len(r.found.texts) > 0 {
		v.json = &r.found
		v.text = r.found.reread
	}
}

// jsonReader parcourt le texte une fois, d'un guillemet non échappé au suivant.
type jsonReader struct {
	raw    []byte
	budget *viewBudget
	found  jsonStrings
	copied bool
}

func (r *jsonReader) read() {
	text := r.raw
	// opening : guillemet qui précède sur la même ligne, -1 sans guillemet. valid : tout ce qui le suit est permis dans
	// une chaîne JSON. escapes : la suite porte un échappement à relire ; words : elle porte autre chose qu'un seul mot.
	opening, start := -1, 0
	valid, firstLine := true, true
	escapes, words, breaks := false, false, 0
	restart := func(quote, next int) {
		opening, start, valid, escapes, words, breaks = quote, next, true, false, false, 0
	}
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '"':
			known := valid && (opening >= 0 && opensJSONString(text, opening) && closesJSONString(text, i) ||
				opening < 0 && firstLine && closesCutString(text, i))
			if known && (escapes || words) {
				r.add(opening, start, i, escapes)
			}
			restart(i, i+1)
		case c == '\\':
			width := jsonEscapeWidth(text, i)
			switch {
			case width > 0:
				if isRereadEscape(text[i+1]) {
					escapes = true
				}
				if text[i+1] == 'n' {
					breaks++
				}
				i += width - 1
			case isCutEscape(text, i):
			default:
				valid = false
				if text[i+1] != '\n' {
					// Le signe qui suit une barre n'ouvre ni ne ferme une chaîne, même hors de JSON.
					i++
				}
			}
		case c == '\n':
			restart(-1, i+1)
			firstLine = false
		case c < ' ':
			valid = false
		case c == ' ' || c == ':' || c == '=':
			words = true
		}
	}
	// Chaîne que coupe la fin du texte.
	if valid && (escapes || words) &&
		(opening >= 0 && opensJSONString(text, opening) || opening < 0 && firstLine && breaks >= minCutBreaks) {
		r.add(opening, start, len(text), escapes)
	}
}

// add retient la chaîne [start, end), ouverte par le guillemet opening (-1 : coupé), et relit ses échappements.
func (r *jsonReader) add(opening, start, end int, escapes bool) {
	r.found.texts = append(r.found.texts, jsonString{int32(start), int32(end)})
	if opening >= 0 && followsSensitiveKey(r.raw, opening) {
		// Valeur d'un nom sensible : gardée telle quelle. Ce guillemet la délimite, et ses échappements sont à elle
		// (« "password":"a\",b" » est une seule valeur).
		return
	}
	// Le début d'une chaîne est un début de ligne : le guillemet ouvrant se lit comme une fin de ligne quand la chaîne
	// porte un texte de plusieurs lignes, un autre JSON, ou commence par un nom sensible.
	if opening >= 0 && (escapes || beginsWithSensitiveName(r.raw[start:end])) {
		r.write(opening, '\n')
	}
	if !escapes {
		return
	}
	// opened : le dernier guillemet échappé relu ouvre un texte. after : un guillemet qui suit le signe lu peut en ouvrir un.
	opened, after := false, true
	// prefix : lettres lues depuis un tel signe ; Python en accole une ou deux au guillemet ouvrant (« f"…" », « rb"…" »).
	prefix := 0
	for i := start; i < end; {
		if c := r.raw[i]; c != '\\' {
			switch {
			case precedesQuotedText(c):
				after, prefix = true, 0
			case after && prefix < 2 && isStringPrefix(c):
				prefix++
			default:
				after = false
			}
			i++
			continue
		}
		width := jsonEscapeWidth(r.raw, i)
		if width == 0 {
			return // coupé par la fin du texte
		}
		if r.raw[i+1] == '\\' && i+3 < end && r.raw[i+2] == '\\' && r.raw[i+3] == '"' {
			// « \\\" » : guillemet que le texte de la chaîne échappe lui-même. Il est dans une valeur, il n'en délimite pas.
			i += len(`\\\"`)
			after, prefix = false, 0
			continue
		}
		switch r.raw[i+1] {
		case 'n', 'r':
			r.write(i, '\r')
			r.write(i+1, '\n')
			after = true
		case 't':
			r.write(i, ' ')
			r.write(i+1, '\t')
			after = true
		case '"':
			width = quoteRun(r.raw[i:end])
			opened = r.readQuotes(i, width, opened, after, followsQuotedText(r.raw[i+width:end]), prefix > 0)
			after = false
		default:
			after = false
		}
		prefix = 0
		i += width
	}
}

// readQuotes relit la suite de guillemets échappés [i, i+width) et dit si elle ouvre un texte. Les espaces qui la
// complètent restent hors du texte qu'elle délimite. after, before : ce qui l'entoure permet qu'elle ouvre un texte,
// qu'elle en ferme un ; si les deux, elle ferme celui qui est ouvert (opened). Si aucun, elle est au milieu d'un mot, une
// valeur peut-être : elle reste telle quelle. prefixed : un préfixe de Python la précède, et y reste collé.
func (r *jsonReader) readQuotes(i, width int, opened, after, before, prefixed bool) bool {
	if !after && !before {
		return opened
	}
	if width == len(`\"\"`) {
		// Texte vide.
		copy(r.writable()[i:], ` "" `)
		return opened
	}
	opens := after && (!before || !opened)
	reread := r.writable()[i : i+width]
	for k := range reread {
		if (k >= width/2) == (opens && !prefixed) {
			reread[k] = '"'
		} else {
			reread[k] = ' '
		}
	}
	return opens
}

// quoteRun rend la longueur de la suite de guillemets échappés qui commence text.
func quoteRun(text []byte) int {
	width := 0
	for width+1 < len(text) && text[width] == '\\' && text[width+1] == '"' {
		width += 2
	}
	return width
}

// write change un signe de la relecture.
func (r *jsonReader) write(i int, c byte) { r.writable()[i] = c }

// writable rend la relecture, copiée au premier changement.
func (r *jsonReader) writable() []byte {
	if !r.copied {
		r.copied = true
		r.found.reread = make([]byte, len(r.raw))
		copy(r.found.reread, r.raw)
		r.budget.own(r.found.reread)
	}
	return r.found.reread
}

// jsonEscapeWidth rend la longueur de l'échappement JSON qui commence à la barre oblique inversée i, 0 s'il n'est pas
// valide.
func jsonEscapeWidth(text []byte, i int) int {
	if i+1 >= len(text) {
		return 0
	}
	switch text[i+1] {
	case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		return 2
	case 'u':
		if _, ok := jsonUnicodeEscapeAt(text, i); ok {
			return 6
		}
	}
	return 0
}

// isCutEscape dit si la fin du texte coupe l'échappement qui commence à la barre i.
func isCutEscape(text []byte, i int) bool {
	return i+1 >= len(text) || text[i+1] == 'u' && len(text)-i < len(`\u0000`)
}

// isRereadEscape dit si l'échappement « \c » est relu.
func isRereadEscape(c byte) bool { return c == 'n' || c == 'r' || c == 't' || c == '"' }

// precedesQuotedText dit si un guillemet qui suit c peut ouvrir un texte.
func precedesQuotedText(c byte) bool {
	switch c {
	case ' ', ':', ',', '=', '{', '[', '(':
		return true
	}
	return false
}

// isStringPrefix dit si c est une lettre des préfixes de chaîne de Python (f, r, b, u).
func isStringPrefix(c byte) bool {
	switch c {
	case 'f', 'F', 'r', 'R', 'b', 'B', 'u', 'U':
		return true
	}
	return false
}

// followsQuotedText dit si rest, ce qui suit un guillemet dans sa chaîne, peut suivre un texte entre guillemets : la fin
// de la chaîne ou de la ligne, une espace, un signe de structure. Tout autre signe peut appartenir à une valeur.
func followsQuotedText(rest []byte) bool {
	if len(rest) == 0 {
		return true
	}
	switch rest[0] {
	case ' ', ',', ':', ';', '}', ']', ')', '>':
		return true
	case '\\':
		return len(rest) > 1 && (rest[1] == 'n' || rest[1] == 'r' || rest[1] == 't')
	}
	return false
}

func isJSONSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// opensJSONString dit si le guillemet quote peut ouvrir une chaîne JSON : valeur d'un objet, élément d'un tableau, ou
// texte entier.
func opensJSONString(text []byte, quote int) bool {
	i := previousSign(text, quote)
	return i < 0 || text[i] == ':' || text[i] == ',' || text[i] == '['
}

// closesJSONString dit si le guillemet quote peut fermer une chaîne JSON.
func closesJSONString(text []byte, quote int) bool {
	i := skipJSONSpace(text, quote+1)
	return i >= len(text) || text[i] == ',' || text[i] == '}' || text[i] == ']' || text[i] == ':'
}

// closesCutString dit si le guillemet quote ferme une chaîne dont le début du texte a coupé l'ouverture. Rien ne dit
// alors ce qu'il ferme : il faut que la suite soit celle d'un JSON, un nom ou une valeur entre guillemets, ou la fin
// d'un objet ou d'un tableau.
func closesCutString(text []byte, quote int) bool {
	i := skipJSONSpace(text, quote+1)
	if i >= len(text) {
		return false
	}
	next := skipJSONSpace(text, i+1)
	switch text[i] {
	case ',':
		return next < len(text) && text[next] == '"'
	case '}', ']':
		return next >= len(text) || text[next] == ',' || text[next] == '}' || text[next] == ']'
	}
	return false
}

func skipJSONSpace(text []byte, i int) int {
	for i < len(text) && isJSONSpace(text[i]) {
		i++
	}
	return i
}

// beginsWithSensitiveName dit si le contenu d'une chaîne commence par l'affectation d'un nom sensible ou par un en-tête
// de cookies.
func beginsWithSensitiveName(content []byte) bool {
	for _, word := range []string{"export ", "set "} {
		if len(content) > len(word) && string(content[:len(word)]) == word {
			content = content[len(word):]
			break
		}
	}
	end := 0
	for end < len(content) && end <= maxSensitiveName && (isWordByte(content[end]) || content[end] == '.' || content[end] == '-') {
		end++
	}
	separator := skipSpacesAndTabs(content, end)
	if end == 0 || end > maxSensitiveName || !isAt(content, separator, ':') && !isAt(content, separator, '=') {
		return false
	}
	_, sensitive := typeForSensitiveKey(content[:end])
	return sensitive || cookieHeaderName.Match(content[:end])
}

// cookieHeaderName : nom d'un en-tête de cookies (COOKIE_HEADER).
var cookieHeaderName = regexp.MustCompile(`^(?i:set-)?(?i:cookie)$`)

// followsSensitiveKey dit si la chaîne ouverte par le guillemet opening est la valeur d'un nom sensible, entre guillemets
// ou non, dans un objet (« "password": "…" », « password: "…" ») ou dans une paire (« ["DB_PASSWORD", "…"] »).
func followsSensitiveKey(text []byte, opening int) bool {
	i := previousSign(text, opening)
	if i < 0 || text[i] != ':' && text[i] != ',' {
		return false
	}
	end := previousSign(text, i) + 1
	if end == 0 {
		return false
	}
	start := end
	if quote := text[end-1]; quote == '"' || quote == '\'' || quote == '`' {
		end--
		for start = end; start > 0 && end-start <= maxSensitiveName && text[start-1] != quote && text[start-1] != '\n'; start-- {
		}
	} else {
		for start > 0 && end-start <= maxSensitiveName && (isWordByte(text[start-1]) || text[start-1] == '.' || text[start-1] == '-') {
			start--
		}
	}
	_, sensitive := typeForSensitiveKey(text[start:end])
	return sensitive
}

// previousSign rend la position du premier signe avant i qui n'est pas une espace, -1 s'il n'y en a pas.
func previousSign(text []byte, i int) int {
	for i--; i >= 0 && isJSONSpace(text[i]); i-- {
	}
	return i
}

// stringEnd rend la fin, dans la vue, de la chaîne JSON qui porte la position at, len(v.text) s'il n'y en a pas.
func (v *view) stringEnd(at int) int {
	if v.json == nil || at >= len(v.text) {
		return len(v.text)
	}
	source := at
	if v.starts != nil {
		source = int(v.starts[at])
	}
	found := v.json.texts
	k := sort.Search(len(found), func(k int) bool { return int(found[k].end) > source })
	if k == len(found) || int(found[k].start) > source {
		return len(v.text)
	}
	end := int(found[k].end)
	if v.starts == nil {
		return end
	}
	return sort.Search(len(v.starts), func(i int) bool { return int(v.starts[i]) >= end })
}

// sameString dit si les positions at et end de la vue sont dans la même chaîne JSON, ou toutes deux hors de ces chaînes.
// Le guillemet ouvrant relu comme une fin de ligne est à la chaîne qu'il ouvre.
func (v *view) sameString(at, end int) bool {
	if v.json == nil {
		return true
	}
	source := end
	if v.starts != nil && end < len(v.starts) {
		source = int(v.starts[end])
	}
	if source < len(v.json.raw) && v.json.raw[source] == '"' && v.json.reread[source] == '\n' {
		return false
	}
	return v.stringEnd(at) == v.stringEnd(end)
}

// wholeEscapes ramène l'étendue [start, end) d'un constat aux bords des échappements relus : elle n'en garde jamais une
// seule moitié, que le remplacement laisserait dans le texte. Un guillemet échappé qui est dans l'étendue y est en
// entier ; l'espace ou la fin de ligne d'un autre échappement n'y est pas.
func (s *jsonStrings) wholeEscapes(start, end int) (int, int) {
	if s == nil || start >= end {
		return start, end
	}
	if s.insideEscape(start) {
		if s.reread[start] == '"' {
			start--
		} else if start+1 < end {
			start++
		}
	}
	if s.insideEscape(end) {
		if s.reread[end-1] == '"' {
			end++
		} else if end-1 > start {
			end--
		}
	}
	return start, end
}

// insideEscape dit si la position p du texte reçu est entre les deux signes d'un échappement relu.
func (s *jsonStrings) insideEscape(p int) bool {
	return p > 0 && p < len(s.raw) && s.raw[p-1] == '\\' && s.reread[p-1] != '\\'
}
