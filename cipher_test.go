package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestNewCipherKey(t *testing.T) {
	tests := []struct {
		name        string
		permutation []rune
		wantErr     bool
		errMsg      string
	}{
		{
			name:        "valid permutation",
			permutation: []rune("BCDEFGHIJKLMNOPA"),
			wantErr:     false,
		},
		{
			name:        "too short permutation",
			permutation: []rune("ABCDEF"),
			wantErr:     true,
			errMsg:      "permutation must contain exactly 16 characters",
		},
		{
			name:        "too long permutation",
			permutation: []rune("ABCDEFGHIJKLMNOPQ"),
			wantErr:     true,
			errMsg:      "permutation must contain exactly 16 characters",
		},
		{
			name:        "duplicate characters",
			permutation: []rune("ABCDEFGHIJKLMMOP"),
			wantErr:     true,
			errMsg:      "permutation contains duplicate characters",
		},
		{
			name:        "invalid character",
			permutation: []rune("ABCDEFGHIJKLMNOZ"),
			wantErr:     true,
			errMsg:      "permutation contains invalid character",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := NewCipherKey(tt.permutation)
			if tt.wantErr {
				if err == nil {
					t.Errorf("NewCipherKey() expected error, got nil")
					return
				}
				if err.Error() != tt.errMsg {
					t.Errorf("NewCipherKey() error = %v, want %v", err.Error(), tt.errMsg)
				}
				return
			}
			if err != nil {
				t.Errorf("NewCipherKey() unexpected error: %v", err)
				return
			}
			if !reflect.DeepEqual(key.Permutation, tt.permutation) {
				t.Errorf("NewCipherKey() permutation = %v, want %v", key.Permutation, tt.permutation)
			}
			// Check that substitution maps are correct
			for i, standardChar := range CipherAlphabet {
				expectedCipherChar := tt.permutation[i]
				if key.SubstitutionMap[standardChar] != expectedCipherChar {
					t.Errorf("SubstitutionMap[%c] = %c, want %c", standardChar, key.SubstitutionMap[standardChar], expectedCipherChar)
				}
				if key.ReverseMap[expectedCipherChar] != standardChar {
					t.Errorf("ReverseMap[%c] = %c, want %c", expectedCipherChar, key.ReverseMap[expectedCipherChar], standardChar)
				}
			}
		})
	}
}

func TestPageAnalyzer_CountCharacters(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected map[rune]int
	}{
		{
			name:  "basic counting",
			input: "ABCDEFG",
			expected: map[rune]int{
				'A': 1, 'B': 1, 'C': 1, 'D': 1, 'E': 1, 'F': 1, 'G': 1,
			},
		},
		{
			name:  "lowercase converted",
			input: "abcdefg",
			expected: map[rune]int{
				'A': 1, 'B': 1, 'C': 1, 'D': 1, 'E': 1, 'F': 1, 'G': 1,
			},
		},
		{
			name:  "repeated characters",
			input: "AABBCCDD",
			expected: map[rune]int{
				'A': 2, 'B': 2, 'C': 2, 'D': 2,
			},
		},
		{
			name:  "mixed with non-alphabet chars",
			input: "A1B2C3!@#",
			expected: map[rune]int{
				'A': 1, 'B': 1, 'C': 1,
			},
		},
		{
			name:     "no valid characters",
			input:    "123456!@#$",
			expected: map[rune]int{},
		},
		{
			name:  "full alphabet",
			input: "ABCDEFGHIJKLMNOP",
			expected: map[rune]int{
				'A': 1, 'B': 1, 'C': 1, 'D': 1, 'E': 1, 'F': 1, 'G': 1, 'H': 1,
				'I': 1, 'J': 1, 'K': 1, 'L': 1, 'M': 1, 'N': 1, 'O': 1, 'P': 1,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pa := NewPageAnalyzer()
			pa.CountCharacters(tt.input)
			if !reflect.DeepEqual(pa.CharCounts, tt.expected) {
				t.Errorf("CountCharacters() CharCounts = %v, want %v", pa.CharCounts, tt.expected)
			}
		})
	}
}

func TestPageAnalyzer_GetSortedCharsByFrequency(t *testing.T) {
	tests := []struct {
		name     string
		counts   map[rune]int
		expected []rune
	}{
		{
			name: "sorted by frequency desc",
			counts: map[rune]int{
				'A': 5, 'B': 3, 'C': 7, 'D': 1,
			},
			expected: []rune{'C', 'A', 'B', 'D'},
		},
		{
			name: "equal frequencies sorted alphabetically",
			counts: map[rune]int{
				'C': 2, 'A': 2, 'B': 2,
			},
			expected: []rune{'A', 'B', 'C'},
		},
		{
			name: "mixed frequencies",
			counts: map[rune]int{
				'F': 1, 'A': 3, 'C': 3, 'B': 2,
			},
			expected: []rune{'A', 'C', 'B', 'F'},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pa := &PageAnalyzer{CharCounts: tt.counts}
			result := pa.GetSortedCharsByFrequency()
			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("GetSortedCharsByFrequency() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestPageAnalyzer_HasCompleteAlphabet(t *testing.T) {
	tests := []struct {
		name     string
		counts   map[rune]int
		expected bool
	}{
		{
			name: "complete alphabet",
			counts: map[rune]int{
				'A': 1, 'B': 1, 'C': 1, 'D': 1, 'E': 1, 'F': 1, 'G': 1, 'H': 1,
				'I': 1, 'J': 1, 'K': 1, 'L': 1, 'M': 1, 'N': 1, 'O': 1, 'P': 1,
			},
			expected: true,
		},
		{
			name: "incomplete alphabet",
			counts: map[rune]int{
				'A': 1, 'B': 1, 'C': 1,
			},
			expected: false,
		},
		{
			name:     "empty alphabet",
			counts:   map[rune]int{},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pa := &PageAnalyzer{CharCounts: tt.counts}
			result := pa.HasCompleteAlphabet()
			if result != tt.expected {
				t.Errorf("HasCompleteAlphabet() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestGenerateKeyFromPages(t *testing.T) {
	fullAlphabet := "ABCDEFGHIJKLMNOP"

	tests := []struct {
		name          string
		parameterPage string
		keyPage       string
		wantErr       bool
		errMsg        string
	}{
		{
			name:          "valid pages",
			parameterPage: fullAlphabet + " some other text",
			keyPage:       "PPPOOONNNMMMLLLKKKJJJIIIHHHGGGFFFEEEDDDBBBCCCAAA",
			wantErr:       false,
		},
		{
			name:          "parameter page incomplete",
			parameterPage: "ABCDEFG",
			keyPage:       fullAlphabet,
			wantErr:       true,
			errMsg:        "parameter page does not contain all required characters",
		},
		{
			name:          "key page incomplete",
			parameterPage: fullAlphabet,
			keyPage:       "ABCDEFG",
			wantErr:       true,
			errMsg:        "key page does not contain all required characters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := GenerateKeyFromPages(tt.parameterPage, tt.keyPage)
			if tt.wantErr {
				if err == nil {
					t.Errorf("GenerateKeyFromPages() expected error, got nil")
					return
				}
				if err.Error() != tt.errMsg {
					t.Errorf("GenerateKeyFromPages() error = %v, want %v", err.Error(), tt.errMsg)
				}
				return
			}
			if err != nil {
				t.Errorf("GenerateKeyFromPages() unexpected error: %v", err)
				return
			}
			if key == nil {
				t.Errorf("GenerateKeyFromPages() returned nil key")
				return
			}
			if len(key.Permutation) != AlphabetSize {
				t.Errorf("GenerateKeyFromPages() permutation length = %d, want %d", len(key.Permutation), AlphabetSize)
			}
		})
	}
}

func TestCipherKey_Encrypt(t *testing.T) {
	// Create a simple test key: A->B, B->C, C->A, etc. (shift by 1)
	permutation := make([]rune, 16)
	for i := range CipherAlphabet {
		nextIndex := (i + 1) % 16
		permutation[i] = rune(CipherAlphabet[nextIndex])
	}

	key, err := NewCipherKey(permutation)
	if err != nil {
		t.Fatalf("Failed to create test key: %v", err)
	}

	tests := []struct {
		name      string
		plaintext string
		expected  string
	}{
		{
			name:      "single character",
			plaintext: "A",
			expected:  "B",
		},
		{
			name:      "multiple characters",
			plaintext: "ABC",
			expected:  "BCD",
		},
		{
			name:      "lowercase converted",
			plaintext: "abc",
			expected:  "BCD",
		},
		{
			name:      "mixed with non-alphabet",
			plaintext: "A1B2C3",
			expected:  "B1C2D3",
		},
		{
			name:      "wrap around",
			plaintext: "P",
			expected:  "A",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := key.Encrypt(tt.plaintext)
			if result != tt.expected {
				t.Errorf("Encrypt(%q) = %q, want %q", tt.plaintext, result, tt.expected)
			}
		})
	}
}

func TestCipherKey_Decrypt(t *testing.T) {
	// Create a simple test key: A->B, B->C, C->A, etc. (shift by 1)
	permutation := make([]rune, 16)
	for i := range CipherAlphabet {
		nextIndex := (i + 1) % 16
		permutation[i] = rune(CipherAlphabet[nextIndex])
	}

	key, err := NewCipherKey(permutation)
	if err != nil {
		t.Fatalf("Failed to create test key: %v", err)
	}

	tests := []struct {
		name       string
		ciphertext string
		expected   string
	}{
		{
			name:       "single character",
			ciphertext: "B",
			expected:   "A",
		},
		{
			name:       "multiple characters",
			ciphertext: "BCD",
			expected:   "ABC",
		},
		{
			name:       "mixed with non-alphabet",
			ciphertext: "B1C2D3",
			expected:   "A1B2C3",
		},
		{
			name:       "wrap around",
			ciphertext: "A",
			expected:   "P",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := key.Decrypt(tt.ciphertext)
			if result != tt.expected {
				t.Errorf("Decrypt(%q) = %q, want %q", tt.ciphertext, result, tt.expected)
			}
		})
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	// Test that encrypt followed by decrypt returns original text
	permutation := []rune("BCDEFGHIJKLMNOPA") // Simple rotation
	key, err := NewCipherKey(permutation)
	if err != nil {
		t.Fatalf("Failed to create test key: %v", err)
	}

	tests := []string{
		"A",
		"ABC",
		"HELLO WORLD",
		"THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG",
		"A1B2C3!@#",
		"abcDEF123",
	}

	for _, plaintext := range tests {
		t.Run(plaintext, func(t *testing.T) {
			ciphertext := key.Encrypt(plaintext)
			decrypted := key.Decrypt(ciphertext)

			// Convert to uppercase for comparison since our cipher converts to uppercase
			expectedUpper := strings.ToUpper(plaintext)
			if decrypted != expectedUpper {
				t.Errorf("Round trip failed: original=%q, encrypted=%q, decrypted=%q", plaintext, ciphertext, decrypted)
			}
		})
	}
}
