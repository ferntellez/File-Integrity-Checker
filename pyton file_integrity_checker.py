import os # Provides a portable interface to interact with the OS. Allows to work with files, etc.
import hashlib # Provides a way to create hash objects, which can be used to generate hash values for data. Useful for integrity checks, etc.
import json # Provides functions to work with JSON data. Allows to parse JSON strings and convert Python objects to JSON format/Saving known hashes.

#Known bad hases 
KNOWN_BAD = {#WannaCry Ransomware
    "ce8264b0de142b4060b404f2544ccee921b7ea69e17e7e8753d7e900d6f531cd": "WannaCry Ransomware",
             
#Emotet Trojan
"5bad9f8a9f7e7c3a0c3a4b5c6d7e8f90a1b2c3d4e5f67890123456789abcdef0": "Emotet Trojan",

#WannaCry Worm
"24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c": "WannaCry Worm",

#WannaCry Encryptor
"ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa": "WannaCry Encryptor",

#Wanna Cry Killswitch
"b9318a66fa7f50f2f3ecaca02a96268ad2c63db7554ea3acbde43bf517328d06": "WannaCry Killswitch",

#WannaCry Sample
"07c44729e2c570b37db695323249474831f5861d45318bf49ccf5d2f5c8ea1cd": "WannaCry Sample",
 }



def compute_hash(file_path):
    """Computes the SHA-256 hash of a file."""
    sha256_hash = hashlib.sha256() # Create a new SHA-256 hash object
    with open(file_path, "rb") as f: # Open the file in binary mode
        for byte_block in iter(lambda: f.read(4096), b""): # Read the file in chunks of 4096 bytes
            sha256_hash.update(byte_block) # Update the hash object with the bytes read
    return sha256_hash.hexdigest() # Return the hexadecimal representation of the hash

def load_known_hashes(file_path):
    """Loads known bad hashes from a JSON file."""
    global KNOWN_BAD
    if os.path.exists(file_path): # Check if the file exists
        with open(file_path, "r") as f: # Open the file in read mode
            KNOWN_BAD = json.load(f) # Load the JSON data into the KNOWN_BAD dictionary

def save_known_hashes(file_path, hash_val, description):
    """Add new known bad hash to the JSON file."""
    known = load_known_hashes()
    known[hash_val] = description # Add the new hash and its description to the known bad hashes
    with open("known_bad.json", 'w') as f: # Open the file in write mode
        json.dump(known, f, indent=4) # Write the updated known bad hashes back to the file with indentation for readability
        print(f"Saved {description} for {file_path}") # Print a message indicating that the hash has been saved

def check_file(file_path):
    """Check if the file's hash matches any known bad hashes."""
    h = compute_hash(file_path)
    if not h:
        return
    print(f"File: {file_path} | Hash: {h}") # Print the file path and its computed hash
    if h in KNOWN_BAD: # Check if the computed hash is in the known bad hashes
            print(f"WARNING: Malware Detected!: {KNOWN_BAD[h]}") # Print a warning message with the description of the malware
    else:
        print("File is clean!") # Print a message indicating that the file is clean

def scan_directory(dir_path):
    """Scan all files in the given directory."""
    for root, _, files in os.walk(dir_path): # Walk through the directory and its subdirectories
        for file in files: # Iterate over each file found
            file_path = os.path.join(root, file) # Get the full path of the file
            check_file(file_path) # Check the file against known bad hashes

def test_known_hash(test_hash):
    """Test any hash (from VT)."""
    print(f"Testing hash: {test_hash}")
    if test_hash in KNOWN_BAD:
        print(f"WARNING: Malware Detected!: {KNOWN_BAD[test_hash]}")
    else:
        print("File is clean!")

# In main:
test_known_hash("24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c")
test_known_hash("5bad9f8a9f7e7c3a0c3a4b5c6d7e8f90a1b2c3d4e5f67890123456789abcdef0")
test_known_hash("ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa")
test_known_hash("b9318a66fa7f50f2f3ecaca02a96268ad2c63db7554ea3acbde43bf517328d06")
test_known_hash("07c44729e2c570b37db695323249474831f5861d45318bf49ccf5d2f5c8ea1cd")
test_known_hash("ce8264b0de142b4060b404f2544ccee921b7ea69e17e7e8753d7e900d6f531cd")


#USAGE
if __name__ == "__main__":
    load_known_hashes("known_bad.json") # Load known bad hashes from the JSON file
    scan_directory("path/to/scan") # Scan the specified directory for files to check against known bad hashes
    print("\n Scan Complete!") # Print a message indicating that the scan is complete
    