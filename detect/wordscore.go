// SPDX-License-Identifier: Apache-2.0

// Score de mot (Story 40.4) : un candidat d'entropie fait de mots (identifiant de code, nom en tirets ou à soulignés,
// chemin) est écarté par un test de vraisemblance. Il remplace les règles de forme des noms, écrites une par faux
// positif relevé (isEntropyName, isGeneratedIdentifier, isWordSlug jusqu'à la v0.14.0) ; pour les chemins, il s'ajoute
// aux règles de entropypath.go, qui restent (UPSTREAM.md).
//
// Écart avec Secret Guard (UPSTREAM.md) : la suite de caractères de scanEntropy prend tout mot de 20 caractères de
// l'alphabet base64, donc un identifiant de code (« SubscriptionOverviewLinesElemVerificationsElem »), un chemin
// relatif (« DEV/site/frontend/public ») ou un dossier de projet en tirets. Le moteur les écarte : moins de constats
// d'entropie, jamais moins de constats d'une règle ancrée.
//
// Le candidat reçoit deux coûts, en bits :
//
//   - sous un modèle de nom : une suite de morceaux, chacun un mot (en minuscules, avec une majuscule initiale ou en
//     majuscules), une suite de chiffres, un mot hexadécimal court ou un séparateur (« / », « - », « _ ») ; les lettres
//     d'un mot suivent les suites de trois lettres apprises sur les mots du code et des chemins des dépôts du banc de
//     bruit (wordscore_table.go, « go run ./tools/bruit motscore ») ;
//   - sous le modèle aléatoire du plus petit alphabet qui contient le candidat : log2 de sa taille par caractère
//     (26 lettres d'une casse, 52 lettres, 62 caractères alphanumériques, plus chaque séparateur présent).
//
// Il a la forme d'un nom si le premier coût est plus bas que le second d'au moins wordNameMargin (4 bits). Le modèle
// de nom est une distribution (somme des probabilités au plus 1 : coûts de la table arrondis au huitième de bit
// supérieur, coûts de structure, longueurs en code gamma d'Elias ; TestWordScoreTableIsADistribution) ; par
// l'inégalité de Markov, une suite tirée au hasard dans l'un de ces alphabets passe pour un nom avec une probabilité
// d'au plus 2^-4, quelle que soit sa longueur. Le taux mesuré est bien plus bas (4 décembre 2026, un million de suites
// par alphabet et par longueur : alphanumérique, base64, base64url, base32, lettres en casse mêlée, minuscules seules,
// minuscules et chiffres) : au plus 1 sur un million à 16 caractères, aucune à 20, 24 et 32. Les règles de forme
// qu'il remplace en laissaient passer 1,4 sur 10 000 à 20 caractères (jeton alphanumérique), 3 sur 10 000 à 32
// (lettres seules), et toutes les suites de minuscules seules. TestEntropyNameRarelyMatches* gardent la borne. Tout
// est compté en entiers (huitièmes de bit) : le moteur natif et le WebAssembly décident pareil.
//
// Ce qui n'est plus signalé : une phrase de passe faite de mots ordinaires accolés ou en tirets, sans nom sensible
// devant elle (les règles de forme l'écartaient déjà) ; affectée à un nom sensible, la règle contextuelle la garde.

package detect

import "math/bits"

const (
	// wordScoreSymbols : début ou fin de mot, puis les 26 lettres.
	wordScoreSymbols = 27
	// wordNameMargin : écart au moins entre le modèle aléatoire et le modèle de nom, en huitièmes de bit (4 bits). Le
	// nom le plus serré des essais (« UsageBatchRecordsElemSizeBucketA2K ») l'a de 4,1 bits.
	wordNameMargin = 4 * 8
	// entropyHexWordMax : longueur la plus grande d'un mot hexadécimal court (96 bits). Un identifiant de dossier
	// (« a1b2c3d4e5f6 », 12 à 20 chiffres) est plus court qu'un secret hexadécimal (32 chiffres et plus), qui reste
	// détecté.
	entropyHexWordMax = 24
	// wordFloorMin : longueur à partir de laquelle chaque mot d'un nom doit coûter moins sous le modèle de nom que sous
	// le modèle aléatoire (un jeton accolé à un long identifiant n'est pas porté par lui).
	wordFloorMin = 8
	// wordFloorSlack : ce qu'un tel mot peut coûter de plus que sous le modèle aléatoire, en huitièmes de bit (1 bit).
	// Deux mots accolés sans changement de casse (« ghidramcp », « openwebui ») paient la suite de trois lettres de
	// leur jointure ; un jeton coûte bien plus que sa longueur fois log2 de l'alphabet.
	wordFloorSlack = 1 * 8
)

// Coûts de structure du modèle de nom, en huitièmes de bit. Probabilités : 1/4 + 1/4 + 1/8 + 1/16 + 1/32 + 3 × 1/16 +
// 1/16 = 31/32 (TestWordScoreTableIsADistribution). Fixés, et non appris comme les suites de lettres : appris sur les
// suites des dépôts du banc (jetons et empreintes compris), ils mesuraient moins bien (4 décembre 2026 :
// « UsageBatchRecordsElemSizeBucketA2K » passait de 4,1 bits d'écart à -0,4, et la queue des suites aléatoires
// s'alourdissait).
const (
	costLowerWord = 2 * 8 // « frontend », « x » de « xSOM »
	costTitleWord = 2 * 8 // « Documents », « Elem »
	costUpperWord = 3 * 8 // « DEV », « HTTPS »
	costDigitRun  = 4 * 8 // « 64 » de « arm64 »
	costHexWord   = 5 * 8 // « a1b2c3d4e5f6 »
	costSeparator = 4 * 8 // chacun de « / », « - », « _ »
	costNameEnd   = 4 * 8
	// costDigit : log2(10) arrondi au huitième supérieur.
	costDigit = 27
	// costHexDigit : 4 bits, plus la casse du mot (1 bit) comptée une fois.
	costHexDigit = 4 * 8
	costHexCase  = 1 * 8
)

// isWordName dit si value, candidat d'entropie, a la forme d'un nom (wordName, sans identifiant public).
func isWordName(value []byte) bool {
	return wordName(value, false, value)
}

// wordName dit si value a la forme d'un nom :
//
//   - un jeu de caractères écrit en clair (isCharacterSet : « ABC…XYZabc…xyz0123456789 ») ; sinon :
//   - lettres, chiffres et séparateurs seulement, et une lettre au moins hors des chiffres hexadécimaux (une valeur
//     hexadécimale garde son seuil, hasStrongEntropy) ;
//   - un coût sous le modèle de nom plus bas que sous le modèle aléatoire d'au moins wordNameMargin ;
//   - chaque mot de wordFloorMin caractères ou plus, hors mot hexadécimal court et identifiant public (isPublicID),
//     moins coûteux sous le modèle de nom que sous le modèle aléatoire et que sous le modèle par blocs (blockCost), à
//     wordFloorSlack près :
//     un jeton de 40 caractères accolé à un identifiant généré (« …CurrencyEUR_<jeton> ») reste un candidat, même si
//     l'identifiant fait plus que compenser son coût, et un jeton fait de blocs (16 minuscules, 10 chiffres,
//     6 majuscules) aussi ;
//   - dans un chemin relatif (une barre oblique, sans publicIDs), aucun mot qui mêle un sigle et des minuscules
//     (hasAcronymHump).
//
// Le modèle aléatoire est celui de l'alphabet de context : le candidat entier, ou, pour un segment d'un chemin coupé
// par un point (isPathContinuation), le candidat dont il fait partie. Avec publicIDs (ce segment), un mot hexadécimal
// de 32, 40 ou 64 chiffres (isPublicID) compte comme un mot hexadécimal court.
func wordName(value []byte, publicIDs bool, context []byte) bool {
	if isCharacterSet(value) {
		return true
	}
	gap, ok := wordGap(value, publicIDs, context)
	return ok && gap >= wordNameMargin
}

// wordGap rend l'écart, en huitièmes de bit, entre le coût de value sous le modèle aléatoire de l'alphabet de context
// et son coût sous le modèle de nom ; faux si value n'est pas admissible (caractère hors des noms, valeur
// hexadécimale, mot sous son plancher, sigle mêlé dans un chemin relatif : wordName).
func wordGap(value []byte, publicIDs bool, context []byte) (int, bool) {
	nonHex := false
	for _, c := range value {
		switch {
		case isLower(c):
			nonHex = nonHex || c > 'f'
		case isUpper(c):
			nonHex = nonHex || c > 'F'
		case c >= '0' && c <= '9' || c == '/' || c == '-' || c == '_':
		default:
			return 0, false
		}
	}
	if !nonHex {
		return 0, false
	}
	var lower, upper, digit bool
	var separators [3]bool
	for _, c := range context {
		switch {
		case isLower(c):
			lower = true
		case isUpper(c):
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		case c == '/':
			separators[0] = true
		case c == '-':
			separators[1] = true
		case c == '_':
			separators[2] = true
		}
	}
	alphabet := 0
	for _, present := range []bool{lower, upper} {
		if present {
			alphabet += 26
		}
	}
	if digit {
		alphabet += 10
	}
	for _, present := range separators {
		if present {
			alphabet++
		}
	}
	perChar := charCost(alphabet)
	total, start := costNameEnd, 0
	for i := 0; i <= len(value); i++ {
		if i < len(value) && value[i] != '/' && value[i] != '-' && value[i] != '_' {
			continue
		}
		if word := value[start:i]; len(word) > 0 {
			if separators[0] && !publicIDs && hasAcronymHump(word) {
				return 0, false
			}
			cost := pieceCost(word, publicIDs)
			if len(word) >= wordFloorMin && !isShortHexWord(word) && !isPublicID(word) &&
				cost > min(len(word)*perChar, blockCost(word))+wordFloorSlack {
				return 0, false
			}
			total += cost
		}
		if i < len(value) {
			total += costSeparator
		}
		start = i + 1
	}
	return len(value)*perChar - total, true
}

// charCost rend log2(size) en huitièmes de bit, arrondi à l'inférieur (modèle aléatoire : jamais surestimé).
func charCost(size int) int {
	power := uint64(size)
	power *= power
	power *= power
	power *= power // size⁸, moins de 2⁶³ pour size ≤ 67
	return bits.Len64(power) - 1
}

// Modèle aléatoire par blocs (blockCost) : classe d'un bloc (une parmi trois : log2 3 arrondi à l'inférieur), puis sa
// longueur en code gamma, puis chaque caractère tiré dans sa classe.
const costBlockClass = 12

// characterClass rend la classe d'un caractère alphanumérique ASCII : 0 minuscule, 1 majuscule, 2 chiffre.
func characterClass(c byte) int {
	switch {
	case isLower(c):
		return 0
	case isUpper(c):
		return 1
	}
	return 2
}

// blockCost rend le coût de word sous le modèle aléatoire par blocs, en huitièmes de bit : une suite de blocs de
// minuscules, de majuscules ou de chiffres, chacun tiré au hasard dans sa classe. C'est la forme d'un jeton fait de
// blocs (« <16 minuscules><10 chiffres><6 majuscules> »), qu'un tirage dans 62 caractères juge trop cher.
func blockCost(word []byte) int {
	size := [3]int{26, 26, 10}
	cost := 0
	for i := 0; i < len(word); {
		j := i + 1
		for j < len(word) && characterClass(word[j]) == characterClass(word[i]) {
			j++
		}
		cost += costBlockClass + gammaCost(j-i) + (j-i)*charCost(size[characterClass(word[i])])
		i = j
	}
	return cost
}

// hasAcronymHump dit si word porte un sigle suivi de minuscules (« VSCode », « HTTPSClient ») : deux majuscules puis
// une minuscule. Règle gardée pour la parité, et seulement dans un chemin relatif : le corpus de l'origine garde un
// constat sur un chemin relatif fait de mots ordinaires dont l'un a cette forme (« does not broadly exempt a
// path-shaped entropy candidate »), que le score de mot prendrait pour un nom (UPSTREAM.md). Des minuscules suivies
// d'un sigle (« xSOM », « macOS ») et un mot tout en majuscules (« LICENSE ») restent admis.
func hasAcronymHump(word []byte) bool {
	for i := 2; i < len(word); i++ {
		if isUpper(word[i-2]) && isUpper(word[i-1]) && isLower(word[i]) {
			return true
		}
	}
	return false
}

// pieceCost rend le coût d'un mot sans séparateur : le plus bas entre un mot hexadécimal court (isShortHexWord, ou
// isPublicID avec publicIDs) et une suite de bosses de lettres et de suites de chiffres.
func pieceCost(word []byte, publicIDs bool) int {
	cost := 0
	for i := 0; i < len(word); {
		j := i
		if word[i] >= '0' && word[i] <= '9' {
			for j < len(word) && word[j] >= '0' && word[j] <= '9' {
				j++
			}
			cost += costDigitRun + gammaCost(j-i) + (j-i)*costDigit
		} else {
			for j < len(word) && (word[j] < '0' || word[j] > '9') {
				j++
			}
			for _, hump := range letterHumps(word[i:j]) {
				cost += humpCost(hump)
			}
		}
		i = j
	}
	if isShortHexWord(word) || publicIDs && isHexCandidate(string(word)) && isPublicID(word) {
		cost = min(cost, costHexWord+costHexCase+gammaCost(len(word))+len(word)*costHexDigit)
	}
	return cost
}

// characterSetRunMin : longueur au moins de chaque suite d'un jeu de caractères écrit en clair.
const characterSetRunMin = 8

// isCharacterSet dit si value n'est fait que de suites croissantes de caractères (« abcdefghijklmnopqrstuvwxyz »,
// « ABC…XYZabc…xyz0123456789 », « ABCDEFGHJKMNPQRSTUVWXYZ » sans les lettres qui se confondent), chacune de
// characterSetRunMin au moins, dans une même classe (minuscules, majuscules, chiffres) : un jeu de caractères écrit en
// clair, qui ne porte aucun secret. Une suite aléatoire de 8 caractères alphanumériques est croissante dans une même
// classe moins d'une fois sur cent millions. La table du score de mot n'apprend pas les suites alphabétiques
// (tools/bruit/motscore.go) : une fausse clé qui mêle de telles suites à autre chose
// (un préfixe de fournisseur, « _ », puis l'alphabet) reste un candidat.
func isCharacterSet(value []byte) bool {
	run := 0
	for i, c := range value {
		if !isASCIIAlphanumeric(c) {
			return false
		}
		if i > 0 && c > value[i-1] && characterClass(c) == characterClass(value[i-1]) {
			run++
			continue
		}
		if i > 0 && run < characterSetRunMin {
			return false
		}
		run = 1
	}
	return len(value) > 0 && run >= characterSetRunMin
}

// isShortHexWord dit si word est un mot hexadécimal d'une même casse de entropyHexWordMax caractères au plus, avec un
// chiffre décimal au moins (« a439d0012d476115b », « d80f13b30bb3 ») : forme d'un identifiant court de dossier ou de
// commit abrégé.
func isShortHexWord(word []byte) bool {
	return len(word) <= entropyHexWordMax && isHexCandidate(string(word))
}

// gammaCost rend la longueur en huitièmes de bit du code gamma d'Elias de n ≥ 1 : 2·⌊log2 n⌋ + 1 bits.
func gammaCost(n int) int {
	return (2*(bits.Len(uint(n))-1) + 1) * 8
}

// letterHumps coupe une suite de lettres aux changements de casse : une majuscule suivie de minuscules commence un mot,
// un sigle s'arrête avant la majuscule qui commence le mot suivant (« HTTPSClient » → « HTTPS », « Client »).
func letterHumps(letters []byte) [][]byte {
	var humps [][]byte
	start := 0
	for i := 1; i < len(letters); i++ {
		if isLower(letters[i-1]) && isUpper(letters[i]) ||
			isUpper(letters[i-1]) && isUpper(letters[i]) && i+1 < len(letters) && isLower(letters[i+1]) {
			humps = append(humps, letters[start:i])
			start = i
		}
	}
	return append(humps, letters[start:])
}

// humpCost rend le coût d'une bosse : sa forme (minuscules, majuscule initiale, majuscules) puis ses lettres sous le
// modèle de suites de trois lettres, fin de mot comprise.
func humpCost(hump []byte) int {
	cost := costLowerWord
	switch {
	case isUpper(hump[0]) && (len(hump) == 1 || isUpper(hump[1])):
		cost = costUpperWord
	case isUpper(hump[0]):
		cost = costTitleWord
	}
	a, b := 0, 0
	for i := 0; i <= len(hump); i++ {
		c := 0
		if i < len(hump) {
			c = int(hump[i]|0x20-'a') + 1
		}
		cost += int(wordScoreCosts[(a*wordScoreSymbols+b)*wordScoreSymbols+c])
		a, b = b, c
	}
	return cost
}
