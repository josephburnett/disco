# Cross-Page Entropy Cipher

A Go implementation of the Cross-Page Entropy Cipher algorithm using a 16-character alphabet (A-P). This cipher generates cryptographic permutation keys by extracting entropy from differences between two random text pages.

## Algorithm Overview

The Cross-Page Entropy Cipher uses a discovery process to generate cipher keys:

1. **Parameter Generation**: Count occurrences of each character (A-P) in Page 1 and calculate N-values using `n_letter = floor(count_letter / 2)`
2. **Effective N-Value Calculation**: For each letter, compute `effective_n_letter = n_letter mod count_letter_page2`
3. **Key Discovery**: Read through Page 2 character by character, incrementing counters until each letter's effective N-value is reached
4. **Binary Encoding**: Convert plaintext to binary, then to custom hex (A-P), then apply substitution cipher

## Features

- **16-character alphabet (A-P)**: Ensures reliable character coverage across different text sources
- **Cross-page frequency analysis**: Uses modulo operations to break correlation with natural letter frequencies
- **Binary-to-custom-hex encoding**: Handles any binary data by converting through A-P alphabet space
- **CBC mode support**: Cipher Block Chaining with embedded IV for secure binary data encryption
- **Flag-based CLI**: Modern command-line interface

## Installation

```bash
go build -o disco-cipher
```

## Usage

### Generate a Cipher Key

```bash
disco-cipher -param param.txt -key key.txt keygen
```

### Basic Text Encryption

```bash
disco-cipher -param param.txt -key key.txt -input message.txt -output encrypted.txt encrypt
```

### Basic Text Decryption

```bash
disco-cipher -param param.txt -key key.txt -input encrypted.txt -output decrypted.txt decrypt
```

### CBC Mode (for binary data)

```bash
# Encrypt
disco-cipher -param param.txt -key key.txt -input data.bin -output encrypted.txt -cbc encrypt

# Decrypt
disco-cipher -param param.txt -key key.txt -input encrypted.txt -output data.bin -cbc decrypt
```

## Input Files

Both parameter and key files must contain all 16 characters (A-P) for the algorithm to work:

**param.txt**: Used to generate N-values
```
ABCDEFGHIJKLMNOP - This parameter page contains all required characters for cipher key generation.
```

**key.txt**: Used for key discovery process
```  
PONMLKJIHGFEDCBA - This key page has characters in different frequency order for entropy.
```

## Encoding Process

1. **Plaintext → Binary**: Convert input to 8-bit binary representation
2. **Binary → Custom Hex**: Group into 4-bit chunks, map to A-P alphabet (A=0, B=1, ..., P=15)
3. **Substitution**: Apply discovered permutation key to custom hex characters
4. **CBC (optional)**: Apply Cipher Block Chaining for binary data security

## Security Notes

- Both source pages must remain secret for key security
- Different page combinations produce different keys  
- Cross-domain page selection maximizes entropy
- CBC mode uses cryptographically secure random IV generation

## Example

**Input**: "HELLO"
1. **Binary**: 0100100001000101010011000100110001001111
2. **Custom Hex**: EIEFEMEMEP
3. **Key Discovery**: Generate permutation from page analysis
4. **Substitution**: Apply key to get final ciphertext

## License

MIT License - see LICENSE file for details.