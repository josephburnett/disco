package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestEncodeDecodeAlphabet(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "empty data",
			data: []byte{},
		},
		{
			name: "single byte",
			data: []byte{0x42},
		},
		{
			name: "multiple bytes",
			data: []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF},
		},
		{
			name: "text data",
			data: []byte("Hello World!"),
		},
		{
			name: "all byte values",
			data: func() []byte {
				var result []byte
				for i := 0; i < 256; i++ {
					result = append(result, byte(i))
				}
				return result
			}(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded := encodeToAlphabet(tt.data)

			// Check that encoded string only contains A-P characters
			for _, r := range encoded {
				if !strings.ContainsRune(CipherAlphabet, r) {
					t.Errorf("Encoded string contains invalid character: %c", r)
				}
			}

			// Check that encoded length is twice the original
			if len(encoded) != len(tt.data)*2 {
				t.Errorf("Encoded length = %d, want %d", len(encoded), len(tt.data)*2)
			}

			// Decode and verify round-trip
			decoded, err := decodeFromAlphabet(encoded)
			if err != nil {
				t.Errorf("decodeFromAlphabet() error = %v", err)
			}

			// Special case: empty data should decode to empty slice
			if len(tt.data) == 0 && len(decoded) == 0 {
				// Both are empty, this is correct
			} else if !reflect.DeepEqual(decoded, tt.data) {
				t.Errorf("Round-trip failed: original=%v, decoded=%v", tt.data, decoded)
			}
		})
	}
}

func TestDecodeFromAlphabetErrors(t *testing.T) {
	tests := []struct {
		name    string
		encoded string
		wantErr bool
		errMsg  string
	}{
		{
			name:    "odd length",
			encoded: "ABC",
			wantErr: true,
			errMsg:  "encoded string must have even length",
		},
		{
			name:    "invalid character",
			encoded: "AZ",
			wantErr: true,
			errMsg:  "invalid character in encoded string",
		},
		{
			name:    "valid encoding",
			encoded: "AB",
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decodeFromAlphabet(tt.encoded)
			if tt.wantErr {
				if err == nil {
					t.Errorf("decodeFromAlphabet() expected error, got nil")
				} else if err.Error() != tt.errMsg {
					t.Errorf("decodeFromAlphabet() error = %v, want %v", err.Error(), tt.errMsg)
				}
			} else {
				if err != nil {
					t.Errorf("decodeFromAlphabet() unexpected error: %v", err)
				}
			}
		})
	}
}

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
			a:        []byte{0xFF},
			b:        []byte{0x00, 0x11, 0x22},
			expected: []byte{0xFF},
		},
		{
			name:     "different lengths - b shorter",
			a:        []byte{0xAA, 0xBB, 0xCC},
			b:        []byte{0x11},
			expected: []byte{0xBB},
		},
		{
			name:     "empty input",
			a:        []byte{},
			b:        []byte{0x01, 0x02},
			expected: []byte{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := xorBytes(tt.a, tt.b)
			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("xorBytes() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestPadUnpadPKCS7(t *testing.T) {
	tests := []struct {
		name        string
		data        []byte
		blockSize   int
		expectedLen int
	}{
		{
			name:        "no padding needed",
			data:        []byte{0x01, 0x02, 0x03, 0x04},
			blockSize:   4,
			expectedLen: 8, // 4 bytes padding
		},
		{
			name:        "padding needed",
			data:        []byte{0x01, 0x02, 0x03},
			blockSize:   4,
			expectedLen: 4, // 1 byte padding
		},
		{
			name:        "empty data",
			data:        []byte{},
			blockSize:   8,
			expectedLen: 8, // full block padding
		},
		{
			name:        "single byte",
			data:        []byte{0xFF},
			blockSize:   3,
			expectedLen: 3, // 2 bytes padding
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Test padding
			padded := padPKCS7(tt.data, tt.blockSize)
			if len(padded) != tt.expectedLen {
				t.Errorf("padPKCS7() length = %d, want %d", len(padded), tt.expectedLen)
			}

			// Verify padding bytes
			paddingLength := tt.blockSize - (len(tt.data) % tt.blockSize)
			for i := len(tt.data); i < len(padded); i++ {
				if padded[i] != byte(paddingLength) {
					t.Errorf("Invalid padding byte at position %d: got %d, want %d", i, padded[i], paddingLength)
				}
			}

			// Test unpadding
			unpadded, err := unpadPKCS7(padded)
			if err != nil {
				t.Errorf("unpadPKCS7() error = %v", err)
			}

			if !reflect.DeepEqual(unpadded, tt.data) {
				t.Errorf("Pad/unpad round-trip failed: original=%v, unpadded=%v", tt.data, unpadded)
			}
		})
	}
}

func TestUnpadPKCS7Errors(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		wantErr bool
		errMsg  string
	}{
		{
			name:    "empty data",
			data:    []byte{},
			wantErr: true,
			errMsg:  "cannot unpad empty data",
		},
		{
			name:    "invalid padding length",
			data:    []byte{0x01, 0x02, 0x05}, // padding length 5 > data length 3
			wantErr: true,
			errMsg:  "invalid padding",
		},
		{
			name:    "zero padding length",
			data:    []byte{0x01, 0x02, 0x00},
			wantErr: true,
			errMsg:  "invalid padding",
		},
		{
			name:    "inconsistent padding",
			data:    []byte{0x01, 0x01, 0x02}, // last byte says padding=2, but only one previous byte is 0x02
			wantErr: true,
			errMsg:  "invalid padding",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := unpadPKCS7(tt.data)
			if tt.wantErr {
				if err == nil {
					t.Errorf("unpadPKCS7() expected error, got nil")
				} else if err.Error() != tt.errMsg {
					t.Errorf("unpadPKCS7() error = %v, want %v", err.Error(), tt.errMsg)
				}
			} else {
				if err != nil {
					t.Errorf("unpadPKCS7() unexpected error: %v", err)
				}
			}
		})
	}
}

func TestNewCBCCipher(t *testing.T) {
	key, err := NewCipherKey([]rune("BCDEFGHIJKLMNOPA"))
	if err != nil {
		t.Fatalf("Failed to create cipher key: %v", err)
	}

	tests := []struct {
		name              string
		blockSize         int
		expectedBlockSize int
	}{
		{
			name:              "default block size",
			blockSize:         0,
			expectedBlockSize: DefaultBlockSize,
		},
		{
			name:              "negative block size",
			blockSize:         -5,
			expectedBlockSize: DefaultBlockSize,
		},
		{
			name:              "custom block size",
			blockSize:         16,
			expectedBlockSize: 16,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cbc := NewCBCCipher(key, tt.blockSize)
			if cbc.BlockSize != tt.expectedBlockSize {
				t.Errorf("NewCBCCipher() BlockSize = %d, want %d", cbc.BlockSize, tt.expectedBlockSize)
			}
			if cbc.CipherKey != key {
				t.Errorf("NewCBCCipher() CipherKey not set correctly")
			}
		})
	}
}

func TestGenerateRandomIV(t *testing.T) {
	tests := []int{1, 8, 16, 32}

	for _, blockSize := range tests {
		t.Run("block_size_"+string(rune(blockSize+'0')), func(t *testing.T) {
			iv, err := generateRandomIV(blockSize)
			if err != nil {
				t.Errorf("generateRandomIV() error = %v", err)
			}

			if len(iv) != blockSize {
				t.Errorf("generateRandomIV() length = %d, want %d", len(iv), blockSize)
			}
		})
	}
}

func TestCBCEncryptDecryptRoundTrip(t *testing.T) {
	// Create test cipher key
	key, err := NewCipherKey([]rune("BCDEFGHIJKLMNOPA"))
	if err != nil {
		t.Fatalf("Failed to create cipher key: %v", err)
	}

	cbc := NewCBCCipher(key, 8)

	tests := []struct {
		name      string
		plaintext string
	}{
		{
			name:      "short text",
			plaintext: "Hello",
		},
		{
			name:      "exact block size",
			plaintext: "12345678", // 8 bytes
		},
		{
			name:      "longer text",
			plaintext: "This is a longer test message that spans multiple blocks and includes various characters!",
		},
		{
			name:      "empty text",
			plaintext: "",
		},
		{
			name:      "special characters",
			plaintext: "Special chars: !@#$%^&*()_+-=[]{}|;:,.<>?",
		},
		{
			name:      "unicode text",
			plaintext: "Unicode: 你好世界 🌍🚀",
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
				t.Errorf("EncryptCBC() error = %v", err)
				return
			}

			// Verify ciphertext is different (except for empty strings)
			if tt.plaintext != "" && ciphertext == tt.plaintext {
				t.Errorf("EncryptCBC() ciphertext same as plaintext")
			}

			// Decrypt
			decrypted, err := cbc.DecryptCBC(ciphertext)
			if err != nil {
				t.Errorf("DecryptCBC() error = %v", err)
				return
			}

			// Verify round-trip
			if decrypted != tt.plaintext {
				t.Errorf("Round-trip failed: original=%q, decrypted=%q", tt.plaintext, decrypted)
			}
		})
	}
}

func TestCBCDecryptErrors(t *testing.T) {
	key, err := NewCipherKey([]rune("BCDEFGHIJKLMNOPA"))
	if err != nil {
		t.Fatalf("Failed to create cipher key: %v", err)
	}

	cbc := NewCBCCipher(key, 8)

	tests := []struct {
		name       string
		ciphertext string
		wantErr    bool
		errMsg     string
	}{
		{
			name:       "too short for IV",
			ciphertext: "ABCDEFG", // 7 chars, too short to contain IV (needs 16)
			wantErr:    true,
			errMsg:     "ciphertext too short to contain IV",
		},
		{
			name:       "wrong actual ciphertext length",
			ciphertext: "ABCDEFGHIJKLMNOPABCDEFG", // 23 chars: 16 for IV + 7 for ciphertext (not multiple of 8)
			wantErr:    true,
			errMsg:     "ciphertext length must be multiple of block size",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := cbc.DecryptCBC(tt.ciphertext)
			if tt.wantErr {
				if err == nil {
					t.Errorf("DecryptCBC() expected error, got nil")
				} else if !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("DecryptCBC() error = %v, want to contain %v", err.Error(), tt.errMsg)
				}
			} else {
				if err != nil {
					t.Errorf("DecryptCBC() unexpected error: %v", err)
				}
			}
		})
	}
}
