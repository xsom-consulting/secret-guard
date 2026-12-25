// SPDX-License-Identifier: Apache-2.0

// Substituts et règles « motif seul » : les mots d'un Substitut ne sont pas un contexte (v0.18.0).
//
// Extension propre à ce module, sans origine dans Secret Guard (avis dans UPSTREAM.md). Une règle « à proximité » cherche
// le nom d'un fournisseur, puis un mot comme « key », « token » ou « secret », puis une valeur dans les caractères qui
// suivent. Or le texte d'un Substitut porte exactement ces mots (« [secret masqué par xSOM n°1 : clé d’API Alchemy, pas
// la vraie valeur] ») : un nom de dossier, un UUID ou une empreinte posés après lui devenaient un constat, dont le
// Substitut en faisait un autre plus loin. L'expurgation d'un texte ordinaire se répétait alors jusqu'à échouer.
//
// Les règles « motif seul » lisent donc une copie de la vue où chaque Substitut exact est couvert par un texte de même
// longueur qui ne porte aucun mot. Les positions ne changent pas, et tout ce qui est hors des Substituts est lu tel
// quel : un contexte écrit dans le texte garde sa portée, avant comme après un Substitut. Un texte sans Substitut n'est
// pas copié, et son résultat ne change pas.

package detect

// substituteCover couvre un Substitut : crochet, lettre seule, espace, répétés, un crochet à chaque bout. Aucun mot ni
// nombre ne s'y lit ; aucune suite d'espaces ou de caractères de jeton ne le traverse, pas plus que le Substitut ; ses
// bouts ne sont pas des caractères de mot, comme ceux d'un Substitut entre crochets.
const substituteCover = "]x "

// coverSubstitutes prépare la copie que rend fixedText si le texte de la vue porte un Substitut (FindSubstitutes). Elle
// est relevée par le budget de vues, qui l'efface à la fin de l'analyse, sans être débitée : au plus la taille de la vue,
// sans table de correspondance. À appeler dans le fil de l'analyse, avant que les familles ne se partagent la vue.
func (v *view) coverSubstitutes(budget *viewBudget) {
	if v.covered != nil {
		return
	}
	spans := FindSubstitutes(v.text)
	if len(spans) == 0 {
		return
	}
	covered := make([]byte, len(v.text))
	copy(covered, v.text)
	budget.own(covered)
	for _, span := range spans {
		for i := span.ByteStart; i < span.ByteEnd; i++ {
			covered[i] = substituteCover[(i-span.ByteStart)%len(substituteCover)]
		}
		covered[span.ByteEnd-1] = substituteCover[0]
	}
	v.covered = covered
}

// fixedText est le texte que lisent les règles « motif seul » : celui de la vue, Substituts couverts s'il en porte.
func (v *view) fixedText() []byte {
	if v.covered != nil {
		return v.covered
	}
	return v.text
}
