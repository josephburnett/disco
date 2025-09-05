package main

import (
	"strings"
	"testing"
)

func TestPageAnalyzer_CountCharacters(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected map[rune]int
	}{
		{
			name:  "basic counting",
			input: "ABCDEF",
			expected: map[rune]int{
				'A': 1, 'B': 1, 'C': 1, 'D': 1, 'E': 1, 'F': 1,
			},
		},
		{
			name:  "lowercase converted",
			input: "abcdef",
			expected: map[rune]int{
				'A': 1, 'B': 1, 'C': 1, 'D': 1, 'E': 1, 'F': 1,
			},
		},
		{
			name:  "repeated characters",
			input: "AAABBC",
			expected: map[rune]int{
				'A': 3, 'B': 2, 'C': 1,
			},
		},
		{
			name:  "mixed with non-alphabet chars",
			input: "A1B2C!D@E#F$",
			expected: map[rune]int{
				'A': 1, 'B': 1, 'C': 1, 'D': 1, 'E': 1, 'F': 1,
			},
		},
		{
			name:     "no valid characters",
			input:    "123!@#",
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

			if len(pa.CharCounts) != len(tt.expected) {
				t.Errorf("Expected %d characters, got %d", len(tt.expected), len(pa.CharCounts))
			}

			for char, expectedCount := range tt.expected {
				if actualCount := pa.GetCharCount(char); actualCount != expectedCount {
					t.Errorf("Expected count %d for char %c, got %d", expectedCount, char, actualCount)
				}
			}
		})
	}
}

func TestPageAnalyzer_HasCompleteAlphabet(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{
			name:     "complete alphabet",
			input:    "ABCDEFGHIJKLMNOP contains all characters we need",
			expected: true,
		},
		{
			name:     "incomplete alphabet",
			input:    "ABCDEFGHIJK missing some characters",
			expected: false,
		},
		{
			name:     "empty alphabet",
			input:    "123456789!@#$%^&*()",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pa := NewPageAnalyzer()
			pa.CountCharacters(tt.input)
			if result := pa.HasCompleteAlphabet(); result != tt.expected {
				t.Errorf("Expected %t, got %t", tt.expected, result)
			}
		})
	}
}

func TestKeyGenerator_CalculateNValues(t *testing.T) {
	kg := NewKeyGenerator()
	kg.Page1Analyzer.CountCharacters("AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKKLLLLMMMMNNNNOOOOPPPP")
	kg.calculateNValues()

	for _, char := range CipherAlphabet {
		charRune := rune(char)
		expected := 4 / 2 // Each character appears 4 times, so n_value = 2
		if actual := kg.NValues[charRune]; actual != expected {
			t.Errorf("Expected n_value %d for char %c, got %d", expected, char, actual)
		}
	}
}

func TestKeyGenerator_CalculateEffectiveN(t *testing.T) {
	kg := NewKeyGenerator()
	kg.Page1Analyzer.CountCharacters("AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKKLLLLMMMMNNNNOOOOPPPP")
	kg.Page2Analyzer.CountCharacters("ABCDEFGHIJKLMNOP" + "ABCDEFGHIJKLMNOP" + "ABCDEFGHIJKLMNOP") // Each char 3 times
	
	kg.calculateNValues()
	kg.calculateEffectiveN()

	for _, char := range CipherAlphabet {
		charRune := rune(char)
		nValue := 2      // From previous test
		page2Count := 3  // Each char appears 3 times
		expected := nValue % page2Count // 2 % 3 = 2
		
		if actual := kg.EffectiveN[charRune]; actual != expected {
			t.Errorf("Expected effective_n %d for char %c, got %d", expected, char, actual)
		}
	}
}

func TestGenerateKeyFromPages(t *testing.T) {
	tests := []struct {
		name        string
		paramPage   string
		keyPage     string
		expectError bool
		errorMsg    string
	}{
		{
			name:        "valid pages",
			paramPage:   "ABCDEFGHIJKLMNOP - This parameter page has all required characters for testing",
			keyPage:     "PONMLKJIHGFEDCBA - This key page also has all characters but in different order",
			expectError: false,
		},
		{
			name:        "parameter page incomplete",
			paramPage:   "ABCDEFGHIJK - Missing some characters",
			keyPage:     "ABCDEFGHIJKLMNOP - Complete key page",
			expectError: true,
			errorMsg:    "parameter page does not contain complete alphabet",
		},
		{
			name:        "key page incomplete",
			paramPage:   "ABCDEFGHIJKLMNOP - Complete parameter page",
			keyPage:     "ABCDEFGH - Missing characters",
			expectError: true,
			errorMsg:    "key page does not contain complete alphabet",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := GenerateKeyFromPages(tt.paramPage, tt.keyPage)

			if tt.expectError {
				if err == nil {
					t.Error("Expected an error, but got none")
				} else if !strings.Contains(err.Error(), tt.errorMsg) {
					t.Errorf("Expected error message to contain '%s', got '%s'", tt.errorMsg, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("Expected no error, but got: %s", err.Error())
				}
				if key == nil {
					t.Error("Expected a cipher key, but got nil")
				}
				if len(key.Permutation) != AlphabetSize {
					t.Errorf("Expected permutation length %d, got %d", AlphabetSize, len(key.Permutation))
				}
			}
		})
	}
}

func TestEncoder_EncodeDecodeRoundTrip(t *testing.T) {
	// Generate a test key using sample pages
	paramPage := "ABCDEFGHIJKLMNOP - This parameter page contains all needed characters for cipher"
	keyPage := "PONMLKJIHGFEDCBA - This key page has characters in reverse order for testing"
	
	key, err := GenerateKeyFromPages(paramPage, keyPage)
	if err != nil {
		t.Fatalf("Failed to generate key: %s", err.Error())
	}

	tests := []struct {
		name      string
		plaintext string
	}{
		{
			name:      "simple text",
			plaintext: "HELLO",
		},
		{
			name:      "text with spaces",
			plaintext: "HELLO WORLD",
		},
		{
			name:      "mixed case",
			plaintext: "Hello World",
		},
		{
			name:      "with numbers and symbols",
			plaintext: "Test123!@#",
		},
		{
			name:      "empty string",
			plaintext: "",
		},
		{
			name:      "unicode characters",
			plaintext: "Hello 世界",
		},
	}

	encoder := NewEncoder(key)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Encode
			ciphertext, err := encoder.EncodeText(tt.plaintext)
			if err != nil {
				t.Errorf("Encoding failed: %s", err.Error())
				return
			}

			// Decode
			decoded, err := encoder.DecodeText(ciphertext)
			if err != nil {
				t.Errorf("Decoding failed: %s", err.Error())
				return
			}

			if decoded != tt.plaintext {
				t.Errorf("Round trip failed: expected '%s', got '%s'", tt.plaintext, decoded)
			}
		})
	}
}

func TestEncoder_TextToBinary(t *testing.T) {
	key := &CipherKey{} // We don't need a real key for this test
	encoder := NewEncoder(key)

	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "single character",
			input:    "A",
			expected: "01000001",
		},
		{
			name:     "two characters",
			input:    "AB",
			expected: "0100000101000010",
		},
		{
			name:     "empty string",
			input:    "",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := encoder.textToBinary(tt.input)
			if result != tt.expected {
				t.Errorf("Expected '%s', got '%s'", tt.expected, result)
			}
		})
	}
}

func TestEncoder_BinaryToCustomHex(t *testing.T) {
	key := &CipherKey{} // We don't need a real key for this test
	encoder := NewEncoder(key)

	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "single nibble",
			input:    "0000",
			expected: "A",
		},
		{
			name:     "two nibbles",
			input:    "00001111",
			expected: "AP",
		},
		{
			name:     "all nibbles",
			input:    "0000000100100011010001010110011110001001101010111100110111101111",
			expected: "ABCDEFGHIJKLMNOP",
		},
		{
			name:     "empty string",
			input:    "",
			expected: "",
		},
		{
			name:     "padded binary",
			input:    "001",
			expected: "C", // Padded to "0010" -> 2 -> C
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := encoder.binaryToCustomHex(tt.input)
			if err != nil {
				t.Errorf("Unexpected error: %s", err.Error())
				return
			}
			if result != tt.expected {
				t.Errorf("Expected '%s', got '%s'", tt.expected, result)
			}
		})
	}
}

func TestEncoder_CustomHexToBinary(t *testing.T) {
	key := &CipherKey{} // We don't need a real key for this test
	encoder := NewEncoder(key)

	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "single character",
			input:    "A",
			expected: "0000",
		},
		{
			name:     "two characters",
			input:    "AP",
			expected: "00001111",
		},
		{
			name:     "all characters",
			input:    "ABCDEFGHIJKLMNOP",
			expected: "0000000100100011010001010110011110001001101010111100110111101111",
		},
		{
			name:     "empty string",
			input:    "",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := encoder.customHexToBinary(tt.input)
			if err != nil {
				t.Errorf("Unexpected error: %s", err.Error())
				return
			}
			if result != tt.expected {
				t.Errorf("Expected '%s', got '%s'", tt.expected, result)
			}
		})
	}
}