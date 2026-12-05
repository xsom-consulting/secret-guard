// SPDX-License-Identifier: Apache-2.0

package detect

import "testing"

// TestHasSecretShape : mots ordinaires, identifiants et phrases sans la forme ; valeur à trois classes, suite tirée,
// suite de casse mêlée sans forme de nom et valeur à blancs dont un mot a la forme, avec.
func TestHasSecretShape(t *testing.T) {
	drawn := randomFrom(t, "abcdefghijklmnopqrstuvwxyz"+"ABCDEFGHIJKLMNOPQRSTUVWXYZ"+"0123456789", 24)
	for value, want := range map[string]bool{
		"":                              false,
		"post" + "gres":                 false,
		"struct {":                      false,
		"aucun constat":                 false,
		"getUser" + "Name":              false,
		"database" + "_name":            false,
		"configu" + "ration":            false,
		"correct horse battery staple":  false,
		"qwhzkrtplmvn":                  false, // 12 minuscules : un mot
		"Ma1son" + "-de-verre":          true,  // trois classes
		"abcdefghij" + "12":             true,  // lettres et deux chiffres
		"qWhZkRtPlMvN":                  true,  // casse mêlée sans forme de nom
		"qwhzkrtplmvnbxcdf":             true,  // plus de 15 lettres d'une seule casse
		drawn:                           true,
		"Basic " + drawn:                true,
		"ligne\n" + drawn + "\nfin":     true,
		"ti/Documents/PRO/02-COMPANIES": true,
	} {
		if got := HasSecretShape([]byte(value)); got != want {
			t.Errorf("HasSecretShape(%q) = %v, attendu %v", value, got, want)
		}
	}
}
