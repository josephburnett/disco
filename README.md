# Disco Cipher

Cross-Page Entropy Cipher implementation in Go using a 16-character alphabet (A-P).

## Overview

Generates cipher keys by analyzing character frequency differences between two text pages. One page provides parameters, the second determines key ordering through frequency analysis.

## Usage

### Build
```bash
go build -o disco-cipher
```

### Examples
```bash
# Generate cipher key
disco-cipher -param testdata/param.txt -key testdata/key.txt keygen

# Basic encryption
disco-cipher -param testdata/param.txt -key testdata/key.txt -input message.txt -output encrypted.txt encrypt

# CBC mode (for binary data)
disco-cipher -param testdata/param.txt -key testdata/key.txt -input data.bin -output encrypted.bin -cbc encrypt

# Decrypt
disco-cipher -param testdata/param.txt -key testdata/key.txt -input encrypted.txt -output decrypted.txt decrypt
```

### Flags
- `-param`: Parameter file (must contain A-P characters)
- `-key`: Key file (must contain A-P characters) 
- `-input`: Input file
- `-output`: Output file
- `-cbc`: Use CBC mode for binary data (embeds IV)
- `-help`: Show help

## Features

- **16-character alphabet**: A-P for reliable character coverage
- **Flag-based CLI**: Modern command-line interface
- **CBC mode**: Handles binary data with embedded IV
- **Cross-platform**: Pure Go implementation
- **Well-tested**: 50+ test cases with 66%+ coverage

## Algorithm

1. **Parameter Analysis**: Count A-P characters in parameter file
2. **Key Analysis**: Count A-P characters in key file
3. **Validation**: Ensure both files contain complete alphabet
4. **Key Generation**: Sort key characters by frequency (descending)
5. **Encryption**: Apply substitution cipher using generated key

## Security Note

This is a substitution cipher for educational/demonstration purposes. Not suitable for production cryptography.

## License

MIT License - see LICENSE file.