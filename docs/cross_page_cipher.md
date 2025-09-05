# Cross-Page Entropy Cipher Algorithm

## Overview
This algorithm generates cryptographic permutation keys by extracting entropy from the differences between two random text pages. It uses one page to generate parameters and applies them to a second page to discover a letter ordering that serves as a cipher key.

## Algorithm Steps

### Step 1: Source Selection
1. Select two random pages from different books/sources
   - **Page 1 (Parameter Source)**: Used to generate N-values
   - **Page 2 (Discovery Source)**: Used to discover the key permutation
   - For maximum entropy, choose pages from different domains (e.g., literature + technical manual)

### Step 2: Parameter Generation from Page 1
1. Count the occurrence of each letter (A-Z) in Page 1
   - Ignore case (convert all to uppercase)
   - Count only alphabetic characters, ignore punctuation and spaces
   - Example: A=47, B=12, C=31, D=18, E=89, ..., Z=3

2. Calculate N-values for each letter:
   ```
   n_letter = floor(count_letter / 2)
   ```
   - If any letter has count < 2, set n_letter = 1
   - Example: n_A=23, n_B=6, n_C=15, n_D=9, n_E=44, ..., n_Z=1

### Step 3: Letter Count Analysis of Page 2
1. Count the occurrence of each letter (A-Z) in Page 2
   - Same rules as Step 2 (uppercase, alphabetic only)
   - Example: A=31, B=4, C=8, D=22, E=67, ..., Z=7

### Step 4: Effective N-Value Calculation
1. For each letter, calculate the effective N-value using modulo operation:
   ```
   effective_n_letter = n_letter mod count_letter_page2
   ```
   - If count_letter_page2 = 0, skip this letter (it won't appear in final key)
   - If effective_n_letter = 0, set effective_n_letter = count_letter_page2
   - Example: 
     - effective_n_A = 23 mod 31 = 23
     - effective_n_B = 6 mod 4 = 2  
     - effective_n_C = 15 mod 8 = 7
     - effective_n_Z = 1 mod 7 = 1

### Step 5: Key Discovery Process
1. Initialize:
   - Empty permutation array
   - Letter occurrence counters (all set to 0)
   - Set of undiscovered letters

2. Read through Page 2 character by character:
   - For each alphabetic character encountered:
     - Increment that letter's occurrence counter
     - If counter equals the effective_n_value for that letter:
       - Add letter to permutation array
       - Remove letter from undiscovered set
   - Continue until all letters with valid effective_n_values are discovered

3. The final permutation array is your cipher key

### Step 6: Cipher Mapping Creation
1. Map the discovered permutation to the standard alphabet:
   ```
   Standard:    A B C D E F G H I J K L M N O P Q R S T U V W X Y Z
   Cipher Key:  [Your discovered permutation from Step 5]
   ```

2. Create substitution mapping:
   - A → first letter in your permutation
   - B → second letter in your permutation  
   - C → third letter in your permutation
   - etc.

## Implementation Considerations

### Edge Cases
- **Missing letters**: If a letter doesn't appear in Page 2, it won't be in the final permutation
- **Incomplete alphabet**: The algorithm may produce keys with fewer than 26 letters
- **Zero effective N**: Handle by using the full count instead of zero

### Security Notes
- Both source pages must remain secret for key security
- Different page combinations produce different keys
- Cross-domain page selection maximizes entropy
- The modulo operation breaks correlation with natural letter frequencies

### Example Pseudocode
```python
def generate_cipher_key(page1_text, page2_text, char_set='hex'):
    # Character set definitions
    char_sets = {
        'hex': '0123456789ABCDEF',
        'alphanumeric': 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
        'base32': 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',
        'letters': 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    }
    
    characters = char_sets[char_set]
    
    # Step 1: Count characters in Page 1
    page1_counts = count_characters(page1_text, characters)
    
    # Step 2: Generate N-values
    n_values = {}
    for char, count in page1_counts.items():
        n_values[char] = max(1, count // 2)
    
    # Step 3: Count characters in Page 2  
    page2_counts = count_characters(page2_text, characters)
    
    # Step 4: Calculate effective N-values
    effective_n = {}
    for char in characters:
        if char in page2_counts and page2_counts[char] > 0:
            eff_n = n_values.get(char, 1) % page2_counts[char]
            effective_n[char] = page2_counts[char] if eff_n == 0 else eff_n
    
    # Step 5: Discovery process
    permutation = []
    counters = {char: 0 for char in characters}
    undiscovered = set(effective_n.keys())
    
    for char in page1_text.upper():
        if char in undiscovered:
            counters[char] += 1
            if counters[char] == effective_n[char]:
                permutation.append(char)
                undiscovered.remove(char)
                if not undiscovered:
                    break
    
    return permutation

def count_characters(text, char_set):
    counts = {}
    text_upper = text.upper()
    for char in text_upper:
        if char in char_set:
            counts[char] = counts.get(char, 0) + 1
    return counts

def adaptive_char_set_selection(page1_text, page2_text):
    """Select the largest character set that guarantees completeness"""
    char_sets = {
        'alphanumeric': 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
        'hex': '0123456789ABCDEF', 
        'letters': 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    }
    
    for name, char_set in char_sets.items():
        # Check if both pages contain all characters in the set
        page1_chars = set(page1_text.upper()) & set(char_set)
        page2_chars = set(page2_text.upper()) & set(char_set)
        
        if len(page1_chars) == len(char_set) and len(page2_chars) == len(char_set):
            return name
    
    return 'letters'  # Fallback to most reliable
```

## Complete Encoding Process: Plaintext to Ciphertext

### Phase 1: Key Generation
Using the cross-page entropy algorithm to create a substitution key:

**Example Key Generation:**
- Page 1 + Page 2 → Discovery process → Permutation: "JHAFELBGPINKMODC"
- This becomes our substitution alphabet

### Phase 2: Plaintext to Binary Conversion
Convert your plaintext message to binary:
```
Plaintext: "HELLO"
H = 72 (ASCII) = 01001000 (binary)
E = 69 (ASCII) = 01000101 (binary)  
L = 76 (ASCII) = 01001100 (binary)
L = 76 (ASCII) = 01001100 (binary)
O = 79 (ASCII) = 01001111 (binary)

Combined binary: 0100100001000101010011000100110001001111
```

### Phase 3: Binary to Custom Hex Conversion
Group binary into 4-bit chunks and map to A-P alphabet:

**Custom Hex Mapping:**
- A=0, B=1, C=2, D=3, E=4, F=5, G=6, H=7, I=8, J=9, K=10, L=11, M=12, N=13, O=14, P=15

```
Binary chunks: 0100 1000 0100 0101 0100 1100 0100 1100 0100 1111
Decimal:       4    8    4    5    4    12   4    12   4    15
Custom hex:    E    I    E    F    E    M    E    M    E    P

Intermediate: "EIEFEMEMEP"
```

### Phase 4: Substitution Cipher Application
Apply the generated permutation key to the custom hex:

**Substitution mapping:**
```
Standard:     A B C D E F G H I J K L M N O P
Cipher key:   J H A F E L G B I N K C M D O P
```

Apply substitution to "EIEFEMEMEP":
```
E → E (5th position) → L
I → I (9th position) → I  
E → E → L
F → F (6th position) → L
E → E → L
M → M (13th position) → M
E → E → L
M → M → M
E → E → L
P → P (16th position) → P

Final ciphertext: "LILLLLMMLP"
```

### Complete Example

**Input:** "HELLO"  
**Step 1:** Generate key from two random book pages → "JHAFELBGPINKMODC"  
**Step 2:** Convert to binary → "0100100001000101010011000100110001001111"  
**Step 3:** Convert to custom hex → "EIEFEMEMEP"  
**Step 4:** Apply substitution → "LILLLLMMLP"  
**Output:** "LILLLLMMLP"

### Decryption Process

To decrypt "LILLLLMMLP":

**Step 1:** Reverse substitution using the same key
```
L → E, I → I, L → E, L → F, L → E, M → M, L → E, M → M, L → E, P → P
Result: "EIEFEMEMEP"
```

**Step 2:** Convert custom hex back to binary
```
E=4=0100, I=8=1000, E=4=0100, F=5=0101, E=4=0100, M=12=1100, E=4=0100, M=12=1100, E=4=0100, P=15=1111
Binary: "0100100001000101010011000100110001001111"
```

**Step 3:** Convert binary to ASCII
```
01001000 = 72 = 'H'
01000101 = 69 = 'E'  
01001100 = 76 = 'L'
01001100 = 76 = 'L'
01001111 = 79 = 'O'
```

**Result:** "HELLO"