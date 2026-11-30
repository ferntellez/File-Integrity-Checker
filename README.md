<img width="1057" height="292" alt="Screenshot 2026-11-30 at 12 11 11 PM" src="https://github.com/user-attachments/assets/763847e8-ff17-4637-9653-9f4b84ed65f7" />


File-Integrity-Checker:

A command-line tool that scans files and folders for known SHA-256 signatures. It can also save a snapshot of a folder and later report which files were added, changed, or removed. Python handles scanning and reporting, with an optional C++ helper for hashing. The project includes JSON reports, automated tests, and a benchmark that compares the Python and C++ backends.

How To Run The Program: 
1. Clone the github repo (git clone https://github.com/ferntellez/File-Integrity-Checker.git)
2. Open Terminal and go to the cloned folder using cd hash-scanner.
3. Run python3 --version to check that you have Python 3.10 or later. The default scanner runs without installing any packages.
4. Scan a file or folder using python3 scanner.py scan "/path/to/folder" --verbose. Replace /path/to/folder with the path you want to scan.
5. Check the results in Terminal. MATCH means the file’s SHA-256 hash matches a signature in the catalog. The summary shows how many files were scanned, matched, or skipped, plus any errors.
6. To track changes to a folder, save a snapshot using python3 scanner.py baseline "/path/to/folder" --manifest baseline.json.
7. After making changes, run python3 scanner.py verify "/path/to/folder" --manifest baseline.json to see which files were added, changed, or removed.
