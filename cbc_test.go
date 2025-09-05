package main

import (
	"testing"
)

func TestXorBytes(t *testing.T) {
	tests := []struct {
		name     string
		a        []byte
		b        []byte
		expected []byte
	}{
		{
			name:     "same length",
			a:        []byte{0x01, 0x02, 0x03},
			b:        []byte{0x04, 0x05, 0x06},
			expected: []byte{0x05, 0x07, 0x05},
		},
		{
			name:     "different lengths - a shorter",
			a:        []byte{0x01, 0x02},
			b:        []byte{0x04, 0x05, 0x06},
			expected: []byte{0x05, 0x07},
		},
		{
			name:     "different lengths - b shorter",
			a:        []byte{0x01, 0x02, 0x03},
			b:        []byte{0x04, 0x05},
			expected: []byte{0x05, 0x07},
		},
		{
			name:     "empty input",
			a:        []byte{},
			b:        []byte{0x04, 0x05},
			expected: []byte{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := xorBytes(tt.a, tt.b)
			if len(result) != len(tt.expected) {
				t.Errorf("Expected length %d, got %d", len(tt.expected), len(result))
				return
			}
			for i, expected := range tt.expected {
				if result[i] != expected {
					t.Errorf("Expected %x at index %d, got %x", expected, i, result[i])
				}
			}
		})
	}
}

func TestPadUnpadPKCS7(t *testing.T) {
	tests := []struct {
		name      string
		data      []byte
		blockSize int
	}{
		{
			name:      "no padding needed",
			data:      []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
			blockSize: 8,
		},
		{
			name:      "padding needed",
			data:      []byte{0x01, 0x02, 0x03, 0x04, 0x05},
			blockSize: 8,
		},
		{
			name:      "empty data",
			data:      []byte{},
			blockSize: 8,
		},
		{
			name:      "single byte",
			data:      []byte{0x42},
			blockSize: 8,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Pad
			padded := padPKCS7(tt.data, tt.blockSize)

			// Check padding length is correct
			if len(padded)%tt.blockSize != 0 {
				t.Errorf("Padded data length %d is not multiple of block size %d", len(padded), tt.blockSize)
			}

			// Unpad
			unpadded, err := unpadPKCS7(padded)
			if err != nil {
				t.Errorf("Unpadding failed: %s", err.Error())
				return
			}

			// Check original data is recovered
			if len(unpadded) != len(tt.data) {
				t.Errorf("Expected length %d, got %d", len(tt.data), len(unpadded))
				return
			}
			for i, expected := range tt.data {
				if unpadded[i] != expected {
					t.Errorf("Expected %x at index %d, got %x", expected, i, unpadded[i])
				}
			}
		})
	}
}

func TestUnpadPKCS7Errors(t *testing.T) {
	tests := []struct {
		name        string
		data        []byte
		expectedErr string
	}{
		{
			name:        "empty data",
			data:        []byte{},
			expectedErr: "cannot unpad empty data",
		},
		{
			name:        "invalid padding length",
			data:        []byte{0x01, 0x02, 0x03, 0x09},
			expectedErr: "invalid padding",
		},
		{
			name:        "zero padding length",
			data:        []byte{0x01, 0x02, 0x03, 0x00},
			expectedErr: "invalid padding",
		},
		{
			name:        "inconsistent padding",
			data:        []byte{0x01, 0x02, 0x03, 0x02, 0x02, 0x03},
			expectedErr: "invalid padding",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := unpadPKCS7(tt.data)
			if err == nil {
				t.Error("Expected an error, but got none")
			} else if err.Error() != tt.expectedErr {
				t.Errorf("Expected error '%s', got '%s'", tt.expectedErr, err.Error())
			}
		})
	}
}

func TestNewCBCCipher(t *testing.T) {
	key := &CipherKey{
		Permutation: []rune("BCDEFGHIJKLMNOPA"),
	}

	tests := []struct {
		name         string
		blockSize    int
		expectedSize int
	}{
		{
			name:         "default block size",
			blockSize:    -1,
			expectedSize: DefaultBlockSize,
		},
		{
			name:         "negative block size",
			blockSize:    -5,
			expectedSize: DefaultBlockSize,
		},
		{
			name:         "custom block size",
			blockSize:    16,
			expectedSize: 16,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cbc := NewCBCCipher(key, tt.blockSize)
			if cbc.BlockSize != tt.expectedSize {
				t.Errorf("Expected block size %d, got %d", tt.expectedSize, cbc.BlockSize)
			}
		})
	}
}

func TestGenerateRandomIV(t *testing.T) {
	tests := []struct {
		name      string
		blockSize int
	}{
		{
			name:      "block size 1",
			blockSize: 1,
		},
		{
			name:      "block size 8",
			blockSize: 8,
		},
		{
			name:      "block size 16",
			blockSize: 16,
		},
		{
			name:      "block size 32",
			blockSize: 32,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			iv, err := generateRandomIV(tt.blockSize)
			if err != nil {
				t.Errorf("Unexpected error: %s", err.Error())
				return
			}
			if len(iv) != tt.blockSize {
				t.Errorf("Expected IV length %d, got %d", tt.blockSize, len(iv))
			}

			// Generate another IV and make sure they're different (very high probability)
			iv2, err := generateRandomIV(tt.blockSize)
			if err != nil {
				t.Errorf("Unexpected error on second generation: %s", err.Error())
				return
			}

			// For block sizes > 1, the IVs should be different with high probability
			if tt.blockSize > 1 {
				same := true
				for i := 0; i < len(iv); i++ {
					if iv[i] != iv2[i] {
						same = false
						break
					}
				}
				if same {
					t.Error("Generated IVs are identical, which is highly unlikely")
				}
			}
		})
	}
}

func TestCBCEncryptDecryptRoundTrip(t *testing.T) {
	// Generate a test key
	paramPage := "ABCDEFGHIJKLMNOP - This parameter page contains all needed characters for testing the cipher"
	keyPage := "PONMLKJIHGFEDCBA - This key page has all characters in different order for proper key generation"
	
	key, err := GenerateKeyFromPages(paramPage, keyPage)
	if err != nil {
		t.Fatalf("Failed to generate key: %s", err.Error())
	}

	cbc := NewCBCCipher(key, 8)

	tests := []struct {
		name      string
		plaintext string
	}{
		{
			name:      "short text",
			plaintext: "Hi",
		},
		{
			name:      "exact block size",
			plaintext: "12345678", // 8 bytes
		},
		{
			name:      "longer text",
			plaintext: "This is a longer message for testing CBC mode encryption and decryption.",
		},
		{
			name:      "empty text",
			plaintext: "",
		},
		{
			name:      "special characters",
			plaintext: "Test!@#$%^&*()_+{}|:<>?[]\\;',./",
		},
		{
			name:      "unicode text",
			plaintext: "Hello 世界 🌍",
		},
		{
			name:      "binary-like data",
			plaintext: string([]byte{0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0xFD}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Encrypt
			ciphertext, err := cbc.EncryptCBC(tt.plaintext)
			if err != nil {
				t.Errorf("Encryption failed: %s", err.Error())
				return
			}
			t.Logf("Plaintext: %q, Ciphertext: %q (len=%d)", tt.plaintext, ciphertext, len(ciphertext))

			// Decrypt
			decrypted, err := cbc.DecryptCBC(ciphertext)
			if err != nil {
				t.Errorf("Decryption failed: %s", err.Error())
				return
			}

			if decrypted != tt.plaintext {
				t.Errorf("Round trip failed: expected '%s', got '%s'", tt.plaintext, decrypted)
			}
		})
	}
}

func TestCBCDecryptErrors(t *testing.T) {
	key := &CipherKey{
		Permutation: []rune("BCDEFGHIJKLMNOPA"),
		SubstitutionMap: make(map[rune]rune),
		ReverseMap: make(map[rune]rune),
	}

	// Initialize the maps
	for i, char := range key.Permutation {
		standardChar := rune(CipherAlphabet[i])
		key.SubstitutionMap[standardChar] = char
		key.ReverseMap[char] = standardChar
	}

	cbc := NewCBCCipher(key, 8)

	tests := []struct {
		name        string
		ciphertext  string
		expectedErr string
	}{
		{
			name:        "too short for IV",
			ciphertext:  "SHORT",
			expectedErr: "ciphertext too short to contain IV",
		},
		{
			name:        "wrong actual ciphertext length",
			ciphertext:  "ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOPABCDEFG", // IV + partial block
			expectedErr: "ciphertext length must be multiple of block size",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := cbc.DecryptCBC(tt.ciphertext)
			if err == nil {
				t.Error("Expected an error, but got none")
			} else if err.Error() != tt.expectedErr {
				t.Errorf("Expected error '%s', got '%s'", tt.expectedErr, err.Error())
			}
		})
	}
}