package main

import (
	"errors"
	"sort"
	"strings"
)

const (
	CipherAlphabet = "ABCDEFGHIJKLMNOP"
	AlphabetSize   = 16
)

type CipherKey struct {
	Permutation     []rune
	SubstitutionMap map[rune]rune
	ReverseMap      map[rune]rune
}

func NewCipherKey(permutation []rune) (*CipherKey, error) {
	if len(permutation) != AlphabetSize {
		return nil, errors.New("permutation must contain exactly 16 characters")
	}

	seen := make(map[rune]bool)
	for _, r := range permutation {
		if seen[r] {
			return nil, errors.New("permutation contains duplicate characters")
		}
		seen[r] = true
		if !strings.ContainsRune(CipherAlphabet, r) {
			return nil, errors.New("permutation contains invalid character")
		}
	}

	substitutionMap := make(map[rune]rune)
	reverseMap := make(map[rune]rune)

	for i, standardChar := range CipherAlphabet {
		cipherChar := permutation[i]
		substitutionMap[standardChar] = cipherChar
		reverseMap[cipherChar] = standardChar
	}

	return &CipherKey{
		Permutation:     permutation,
		SubstitutionMap: substitutionMap,
		ReverseMap:      reverseMap,
	}, nil
}

type PageAnalyzer struct {
	CharCounts map[rune]int
}

func NewPageAnalyzer() *PageAnalyzer {
	return &PageAnalyzer{
		CharCounts: make(map[rune]int),
	}
}

func (pa *PageAnalyzer) CountCharacters(text string) {
	pa.CharCounts = make(map[rune]int)

	upperText := strings.ToUpper(text)
	for _, char := range upperText {
		if strings.ContainsRune(CipherAlphabet, char) {
			pa.CharCounts[char]++
		}
	}
}

func (pa *PageAnalyzer) GetSortedCharsByFrequency() []rune {
	type charCount struct {
		char  rune
		count int
	}

	var chars []charCount
	for char, count := range pa.CharCounts {
		chars = append(chars, charCount{char, count})
	}

	sort.Slice(chars, func(i, j int) bool {
		if chars[i].count != chars[j].count {
			return chars[i].count > chars[j].count
		}
		return chars[i].char < chars[j].char
	})

	var result []rune
	for _, cc := range chars {
		result = append(result, cc.char)
	}

	return result
}

func (pa *PageAnalyzer) HasCompleteAlphabet() bool {
	return len(pa.CharCounts) == AlphabetSize
}

func GenerateKeyFromPages(parameterPage, keyPage string) (*CipherKey, error) {
	paramAnalyzer := NewPageAnalyzer()
	paramAnalyzer.CountCharacters(parameterPage)

	if !paramAnalyzer.HasCompleteAlphabet() {
		return nil, errors.New("parameter page does not contain all required characters")
	}

	keyAnalyzer := NewPageAnalyzer()
	keyAnalyzer.CountCharacters(keyPage)

	if !keyAnalyzer.HasCompleteAlphabet() {
		return nil, errors.New("key page does not contain all required characters")
	}

	sortedChars := keyAnalyzer.GetSortedCharsByFrequency()

	return NewCipherKey(sortedChars)
}

func (ck *CipherKey) Encrypt(plaintext string) string {
	var result strings.Builder
	upperText := strings.ToUpper(plaintext)

	for _, char := range upperText {
		if cipherChar, exists := ck.SubstitutionMap[char]; exists {
			result.WriteRune(cipherChar)
		} else {
			result.WriteRune(char)
		}
	}

	return result.String()
}

func (ck *CipherKey) Decrypt(ciphertext string) string {
	var result strings.Builder
	upperText := strings.ToUpper(ciphertext)

	for _, char := range upperText {
		if plainChar, exists := ck.ReverseMap[char]; exists {
			result.WriteRune(plainChar)
		} else {
			result.WriteRune(char)
		}
	}

	return result.String()
}
